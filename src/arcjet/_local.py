"""Local WASM-based rule evaluation via arcjet-analyze.

This module provides local evaluation for rules that can run without the
remote Decide API: bot detection and email validation.

The AnalyzeComponent is instantiated lazily on first use and reused for all
subsequent calls (Engine/Component/Linker are expensive to create).
"""

from __future__ import annotations

import importlib.resources as _res
import json
import threading
from dataclasses import replace
from typing import Callable, Iterable

from arcjet._analyze import (
    AllowedBotConfig,
    AllowEmailValidationConfig,
    AnalyzeComponent,
    DeniedBotConfig,
    DenyEmailValidationConfig,
    DetectedSensitiveInfoEntity,
    Err,
    FilterResult,
    Ok,
    SensitiveInfoConfig,
    SensitiveInfoEntitiesAllow,
    SensitiveInfoEntitiesDeny,
    SensitiveInfoEntity,
    SensitiveInfoEntityCreditCardNumber,
    SensitiveInfoEntityCustom,
    SensitiveInfoEntityEmail,
    SensitiveInfoEntityIpAddress,
    SensitiveInfoEntityPhoneNumber,
    SensitiveInfoResult,
)
from arcjet.proto.decide.v1alpha1 import decide_pb2

from ._context import RequestContext
from ._enums import Mode
from ._logging import logger
from ._rules import (
    BotDetection,
    EmailValidation,
    Filter,
    SensitiveInfoDetection,
    SensitiveInfoEntityType,
)
from ._sensitive_info_backend import (
    BACKEND_ONLY_SENSITIVE_INFO_TYPES,
    NATIVE_SENSITIVE_INFO_TYPES,
    SensitiveInfoBackendContext,
    SensitiveInfoBackendOptions,
    SensitiveInfoIncompleteScanError,
    oversize_input_message,
)

# Shared mapping from WASM blocked-reason strings to proto EmailType values
_EMAIL_TYPE_MAP: dict[str, decide_pb2.EmailType] = {
    "DISPOSABLE": decide_pb2.EMAIL_TYPE_DISPOSABLE,
    "FREE": decide_pb2.EMAIL_TYPE_FREE,
    "NO_MX_RECORDS": decide_pb2.EMAIL_TYPE_NO_MX_RECORDS,
    "NO_GRAVATAR": decide_pb2.EMAIL_TYPE_NO_GRAVATAR,
    "INVALID": decide_pb2.EMAIL_TYPE_INVALID,
}

# ---------------------------------------------------------------------------
# Lazy singleton for the WASM component
# ---------------------------------------------------------------------------

_component_lock = threading.Lock()
_MISSING = object()  # sentinel: haven't tried to load yet
_FAILED = object()  # sentinel: tried and got a permanent error
_component_state: object = _MISSING  # _MISSING | _FAILED | AnalyzeComponent

# Errors that indicate the WASM binary will never load (don't retry).
_PERMANENT_ERRORS = (FileNotFoundError, ImportError, ModuleNotFoundError)


def _get_component() -> AnalyzeComponent | None:
    """Return the AnalyzeComponent singleton, or None if unavailable.

    On permanent errors (missing file/module), latches to None for the process
    lifetime.  On transient errors (e.g. OSError, RuntimeError), the next call
    retries.
    """
    global _component_state
    state = _component_state
    if state is _FAILED:
        return None
    if state is not _MISSING:
        return state  # type: ignore[return-value]
    with _component_lock:
        state = _component_state
        if state is not _MISSING:
            return state if isinstance(state, AnalyzeComponent) else None
        try:
            # The WASM binary lives inside the arcjet._analyze package
            wasm_ref = (
                _res.files("arcjet._analyze")
                / "wasm"
                / "arcjet_analyze_js_req.component.wasm"
            )
            wasm_path = str(wasm_ref)
            component = AnalyzeComponent(wasm_path)
            _component_state = component
            logger.debug("arcjet-analyze WASM component loaded from %s", wasm_path)
            return component
        except _PERMANENT_ERRORS as exc:
            logger.debug("arcjet-analyze WASM component not available: %s", exc)
            _component_state = _FAILED
            return None
        except Exception as exc:
            # Transient error — don't latch, allow retry on next call
            logger.debug(
                "arcjet-analyze WASM component load error (will retry): %s", exc
            )
            return None


# ---------------------------------------------------------------------------
# Request context → WASM JSON
# ---------------------------------------------------------------------------


# TTL (in seconds) applied to DENY results from local bot / filter evaluation,
# matching the values used by the Go decide service (bot_v2_rule.go, filter_rule.go).
_LOCAL_DENY_TTL_SECONDS = 60


def _rule_state(mode: Mode) -> decide_pb2.RuleState:
    """Map a rule Mode to the corresponding proto RuleState value."""
    if mode == Mode.DRY_RUN:
        return decide_pb2.RULE_STATE_DRY_RUN
    return decide_pb2.RULE_STATE_RUN


def _context_to_analyze_request(ctx: RequestContext) -> str:
    """Serialize a RequestContext to the JSON shape the WASM component expects."""
    headers: dict[str, str] = {}
    if ctx.headers:
        for k, v in ctx.headers.items():
            headers[str(k).lower()] = str(v)

    obj: dict[str, object] = {}
    if ctx.ip:
        obj["ip"] = ctx.ip
    if ctx.method:
        obj["method"] = ctx.method
    if ctx.host:
        obj["host"] = ctx.host
    if ctx.path:
        obj["path"] = ctx.path
    if headers:
        obj["headers"] = headers
    if ctx.cookies:
        obj["cookies"] = ctx.cookies
    if ctx.query:
        obj["query"] = ctx.query
    return json.dumps(obj)


# ---------------------------------------------------------------------------
# Local rule evaluators
# ---------------------------------------------------------------------------


def evaluate_bot_locally(
    ctx: RequestContext,
    rule: BotDetection,
) -> decide_pb2.RuleResult | None:
    """Evaluate a BotDetection rule locally via WASM.

    Returns a proto RuleResult, or None if WASM is unavailable.
    """
    component = _get_component()
    if component is None:
        return None

    request_json = _context_to_analyze_request(ctx)

    # Build the WASM config from the rule's allow/deny lists.
    # `is not None` so an empty allow list (block every bot) stays an allow
    # config, matching JS `detectBot({ allow: [] })`.
    if rule.allow is not None:
        entities = [str(e) for e in rule.allow]
        config = AllowedBotConfig(entities=entities, skip_custom_detect=True)
    else:
        entities = [str(e) for e in (rule.deny or ())]
        config = DeniedBotConfig(entities=entities, skip_custom_detect=True)

    try:
        result = component.detect_bot(request_json, config)
    except Exception as exc:
        logger.debug("local bot detection error: %s", exc)
        return None

    if isinstance(result, Err):
        logger.debug("local bot detection returned error: %s", result.value)
        return None

    if not isinstance(result, Ok):
        logger.debug("local bot detection returned unexpected type: %s", type(result))
        return None
    bot = result.value

    has_deny = len(bot.denied) > 0
    conclusion = decide_pb2.CONCLUSION_DENY if has_deny else decide_pb2.CONCLUSION_ALLOW
    state = _rule_state(rule.mode)

    reason = decide_pb2.Reason(
        bot_v2=decide_pb2.BotV2Reason(
            allowed=list(bot.allowed),
            denied=list(bot.denied),
            verified=bot.verified,
            spoofed=bot.spoofed,
        )
    )

    ttl = _LOCAL_DENY_TTL_SECONDS if has_deny else 0

    # Intentional: server uses empty rule_id too (arcjet-decide #4740).
    # The report handler passes rules/results independently without joining
    # on rule_id, so an empty string is safe here.
    return decide_pb2.RuleResult(
        rule_id="",
        state=state,
        conclusion=conclusion,
        reason=reason,
        ttl=ttl,
    )


def evaluate_email_locally(
    ctx: RequestContext,
    rule: EmailValidation,
) -> decide_pb2.RuleResult | None:
    """Evaluate an EmailValidation rule locally via WASM.

    Returns a proto RuleResult, or None if WASM is unavailable.
    """
    component = _get_component()
    if component is None:
        return None

    email = ctx.email
    if not email:
        return None

    # Build the WASM config from the rule
    if rule.allow is not None:
        email_config = AllowEmailValidationConfig(
            require_top_level_domain=rule.require_top_level_domain,
            allow_domain_literal=rule.allow_domain_literal,
            allow=[str(t.value) for t in rule.allow],
        )
    else:
        email_config = DenyEmailValidationConfig(
            require_top_level_domain=rule.require_top_level_domain,
            allow_domain_literal=rule.allow_domain_literal,
            deny=[str(t.value) for t in (rule.deny or ())],
        )

    try:
        result = component.is_valid_email(email, email_config)
    except Exception as exc:
        logger.debug("local email validation error: %s", exc)
        return None

    if isinstance(result, Err):
        logger.debug("local email validation returned error: %s", result.value)
        return None

    if not isinstance(result, Ok):
        logger.debug(
            "local email validation returned unexpected type: %s", type(result)
        )
        return None
    ev = result.value

    # Map blocked reasons to proto EmailType values
    email_types: list[decide_pb2.EmailType] = []
    for b in ev.blocked:
        if b in _EMAIL_TYPE_MAP:
            email_types.append(_EMAIL_TYPE_MAP[b])

    # Mark as invalid if validity check failed (avoid duplicating INVALID
    # if it was already added from the blocked list above)
    if ev.validity != "valid" and decide_pb2.EMAIL_TYPE_INVALID not in email_types:
        email_types.append(decide_pb2.EMAIL_TYPE_INVALID)

    is_denied = ev.validity != "valid" or len(ev.blocked) > 0
    conclusion = (
        decide_pb2.CONCLUSION_DENY if is_denied else decide_pb2.CONCLUSION_ALLOW
    )
    state = _rule_state(rule.mode)

    reason = decide_pb2.Reason(email=decide_pb2.EmailReason(email_types=email_types))

    # Intentional: server uses empty rule_id too (arcjet-decide #4740).
    # The report handler passes rules/results independently without joining
    # on rule_id, so an empty string is safe here.
    return decide_pb2.RuleResult(
        rule_id="",
        state=state,
        conclusion=conclusion,
        reason=reason,
    )


# ---------------------------------------------------------------------------
# Sensitive info entity mapping
# ---------------------------------------------------------------------------

# Map SDK SensitiveInfoEntityType values to WASM SensitiveInfoEntity types.
# The reverse map (_WASM_ENTITY_TYPE_TO_STR) is derived automatically so the
# two stay in sync when new entity types are added.
_SENSITIVE_INFO_ENTITY_MAP: dict[
    str,
    SensitiveInfoEntityEmail
    | SensitiveInfoEntityPhoneNumber
    | SensitiveInfoEntityIpAddress
    | SensitiveInfoEntityCreditCardNumber,
] = {
    SensitiveInfoEntityType.EMAIL: SensitiveInfoEntityEmail(),
    SensitiveInfoEntityType.PHONE_NUMBER: SensitiveInfoEntityPhoneNumber(),
    SensitiveInfoEntityType.IP_ADDRESS: SensitiveInfoEntityIpAddress(),
    SensitiveInfoEntityType.CREDIT_CARD_NUMBER: SensitiveInfoEntityCreditCardNumber(),
}

_WASM_ENTITY_TYPE_TO_STR: dict[type, str] = {
    type(v): k for k, v in _SENSITIVE_INFO_ENTITY_MAP.items()
}


def _to_wasm_entity(
    specifier: str,
) -> (
    SensitiveInfoEntityEmail
    | SensitiveInfoEntityPhoneNumber
    | SensitiveInfoEntityIpAddress
    | SensitiveInfoEntityCreditCardNumber
    | SensitiveInfoEntityCustom
):
    """Convert an SDK sensitive info specifier string to a WASM entity type."""
    if specifier in _SENSITIVE_INFO_ENTITY_MAP:
        return _SENSITIVE_INFO_ENTITY_MAP[specifier]
    return SensitiveInfoEntityCustom(value=specifier)


def _entity_type_str(entity: SensitiveInfoEntity) -> str:
    """Map a ``SensitiveInfoEntity`` to its Arcjet type string.

    Handles both a configured entity and a detected entity's
    ``identified_type``. The native variants are looked up in the
    auto-derived ``_WASM_ENTITY_TYPE_TO_STR`` map (so this stays the single
    source of truth for the reverse mapping); custom types carry their own
    value; anything else is reported as ``"UNKNOWN"``.
    """
    type_str = _WASM_ENTITY_TYPE_TO_STR.get(type(entity))
    if type_str is not None:
        return type_str
    if isinstance(entity, SensitiveInfoEntityCustom):
        return entity.value
    return "UNKNOWN"


def _detected_entity_type_str(entity: DetectedSensitiveInfoEntity) -> str:
    """Extract a string type name from a DetectedSensitiveInfoEntity."""
    return _entity_type_str(entity.identified_type)


def _to_proto_entities(
    entities: list[DetectedSensitiveInfoEntity],
) -> list[decide_pb2.IdentifiedEntity]:
    """Convert WASM DetectedSensitiveInfoEntity list to proto IdentifiedEntity list."""
    return [
        decide_pb2.IdentifiedEntity(
            identified_type=_detected_entity_type_str(e),
            start=e.start,
            end=e.end,
        )
        for e in entities
    ]


def _to_code_point_offsets(
    value: str,
    entities: list[DetectedSensitiveInfoEntity],
) -> list[DetectedSensitiveInfoEntity]:
    """Convert the UTF-8 byte offsets WASM reports into ``str`` indices.

    ``DetectedSensitiveInfoEntity.start``/``end`` are documented as indices
    into the value, and Python strings are indexed by code point. The component
    counts bytes, so without this ``value[entity.start : entity.end]`` returns
    the wrong substring for any value containing a non-ASCII character.

    A span is only ever widened, never narrowed, so it still covers the whole
    entity when an offset lands inside a character.
    """
    if not entities:
        return []

    # One pass over the value, recording the code point index that each byte
    # offset corresponds to.
    floors: dict[int, int] = {0: 0}
    ceilings: dict[int, int] = {0: 0}
    byte_offset = 0
    for index, character in enumerate(value):
        width = len(character.encode("utf-8"))
        for inner in range(1, width):
            # Inside a character: widen outwards in both directions.
            floors[byte_offset + inner] = index
            ceilings[byte_offset + inner] = index + 1
        byte_offset += width
        floors[byte_offset] = index + 1
        ceilings[byte_offset] = index + 1

    def resolve(offset: int, table: dict[int, int]) -> int:
        # Offsets past the end clamp to it, so a span is always sliceable.
        return table.get(offset, len(value))

    return [
        replace(
            entity,
            start=resolve(entity.start, floors),
            end=max(resolve(entity.start, floors), resolve(entity.end, ceilings)),
        )
        for entity in entities
    ]


class WasmSensitiveInfoBackend:
    """Default sensitive-info backend backed by the arcjet-analyze WASM engine.

    Used when a ``SensitiveInfoDetection`` rule does not configure a ``backend``.
    Preserves the existing behavior — local detection of email addresses, phone
    numbers, IP addresses, and credit card numbers.
    """

    def detect(
        self,
        context: SensitiveInfoBackendContext,
        value: str,
        entities: SensitiveInfoEntitiesAllow | SensitiveInfoEntitiesDeny,
        options: SensitiveInfoBackendOptions | None = None,
    ) -> SensitiveInfoResult:
        """Detect sensitive info via the WASM component."""
        component = _get_component()
        if component is None:
            raise RuntimeError("arcjet-analyze WASM component is unavailable")

        user_detect = options.detect if options is not None else None
        config = SensitiveInfoConfig(
            entities=entities,
            context_window_size=(
                options.context_window_size if options is not None else None
            ),
            skip_custom_detect=user_detect is None,
        )

        # Wrap the user's detect callback (str → SensitiveInfoEntity conversion).
        wasm_detect: Callable[[list[str]], list[SensitiveInfoEntity | None]] | None = (
            None
        )
        if user_detect is not None:

            def _wrapped_detect(tokens: list[str]) -> list[SensitiveInfoEntity | None]:
                results = user_detect(tokens)
                out: list[SensitiveInfoEntity | None] = []
                for r in results:
                    if r is None:
                        out.append(None)
                    else:
                        out.append(_to_wasm_entity(r))
                return out

            wasm_detect = _wrapped_detect

        result = component.detect_sensitive_info(value, config, detect=wasm_detect)
        # WASM reports UTF-8 byte offsets; the public dataclass is documented in
        # string indices.
        return replace(
            result,
            allowed=_to_code_point_offsets(value, result.allowed),
            denied=_to_code_point_offsets(value, result.denied),
        )


# Module-level default backend instance, reused across evaluations.
_WASM_SENSITIVE_INFO_BACKEND = WasmSensitiveInfoBackend()

# All recognized built-in sensitive-info types, used to validate the output of a
# third-party backend.
_RECOGNIZED_SENSITIVE_INFO_TYPES: frozenset[str] = (
    NATIVE_SENSITIVE_INFO_TYPES | BACKEND_ONLY_SENSITIVE_INFO_TYPES
)


def accepted_sensitive_info_types(
    allow: Iterable[SensitiveInfoEntityType | str],
    deny: Iterable[SensitiveInfoEntityType | str],
) -> frozenset[str]:
    """Types a backend result is allowed to report for a given rule.

    The recognized built-ins plus whatever the rule explicitly configured, so a
    backend can surface a custom specifier the caller opted into but not an
    arbitrary type it never asked for. Shared by the core and guard local
    evaluators so both validate backend output identically.
    """
    return _RECOGNIZED_SENSITIVE_INFO_TYPES | frozenset(
        e.value if isinstance(e, SensitiveInfoEntityType) else e
        for e in (*allow, *deny)
    )


def filter_recognized_entities(
    entities: list[DetectedSensitiveInfoEntity],
    accepted: frozenset[str],
) -> list[DetectedSensitiveInfoEntity]:
    """Drop detected entities whose type is not in ``accepted``."""
    return [e for e in entities if _detected_entity_type_str(e) in accepted]


def _sensitive_info_failure(rule: SensitiveInfoDetection) -> decide_pb2.RuleResult:
    """An ERROR result for a sensitive info scan that could not complete.

    The message is fixed: a backend's error can quote the scanned value.
    """
    return decide_pb2.RuleResult(
        rule_id="",
        state=_rule_state(rule.mode),
        conclusion=decide_pb2.CONCLUSION_ERROR,
        reason=decide_pb2.Reason(
            error=decide_pb2.ErrorReason(
                message="local sensitive info detection failed"
            )
        ),
    )


def evaluate_sensitive_info_locally(
    ctx: RequestContext,
    rule: SensitiveInfoDetection,
) -> decide_pb2.RuleResult | None:
    """Evaluate a SensitiveInfoDetection rule locally.

    Runs the rule's configured ``backend`` (or the default WASM engine) and
    returns a proto RuleResult, or None if no value was provided.

    The value is never sent to the remote Decide API, so the server cannot
    detect what a failed local scan missed. A scan that could not run, or
    failed, is an ERROR result rather than None, so the caller sees the failure
    instead of a clean allow. A scan that failed part way still denies what it
    found (see :class:`SensitiveInfoIncompleteScanError`).

    A value longer than the backend's declared ``max_input_chars`` is denied
    without running the backend: the result has conclusion DENY and an error
    reason that gives the input length and the limit.
    """
    value = ctx.sensitive_info_value
    if not value:
        return None

    # Build the entities config from the rule's allow/deny lists.
    # Use .value for enum members; str() on str/Enum subclasses returns
    # "ClassName.MEMBER" rather than the value.
    # allow takes precedence over deny (matches JS SDK and decide API).
    if rule.allow:
        wasm_entities = [
            _to_wasm_entity(e.value if isinstance(e, SensitiveInfoEntityType) else e)
            for e in rule.allow
        ]
        entities_config: SensitiveInfoEntitiesAllow | SensitiveInfoEntitiesDeny = (
            SensitiveInfoEntitiesAllow(entities=wasm_entities)
        )
    else:
        wasm_entities = [
            _to_wasm_entity(e.value if isinstance(e, SensitiveInfoEntityType) else e)
            for e in rule.deny
        ]
        entities_config = SensitiveInfoEntitiesDeny(entities=wasm_entities)

    backend = rule.backend
    if backend is None:
        # Without the WASM component nothing is scanned, which is a failure,
        # not a local allow.
        if _get_component() is None:
            return _sensitive_info_failure(rule)
        backend = _WASM_SENSITIVE_INFO_BACKEND

    # Deny input longer than the backend scans, without running it. Scanning a
    # prefix and allowing the rest would let content past the limit through
    # unscanned. This is a local result, never a fall-through to the remote
    # Decide API, and it matches the server, which denies oversize detection
    # input. The error reason carries the lengths only, never the text.
    oversize = oversize_input_message(backend, value)
    if oversize is not None:
        return decide_pb2.RuleResult(
            rule_id="",
            state=_rule_state(rule.mode),
            conclusion=decide_pb2.CONCLUSION_DENY,
            reason=decide_pb2.Reason(error=decide_pb2.ErrorReason(message=oversize)),
        )

    options = SensitiveInfoBackendOptions(
        context_window_size=rule.context_window_size,
        detect=rule.detect,
    )

    try:
        result = backend.detect(
            SensitiveInfoBackendContext(log=logger),
            value,
            entities_config,
            options,
        )
        # Read the result shape inside the exception boundary too: a malformed
        # backend return (e.g. not a SensitiveInfoResult) makes this access raise,
        # which is reported as an ERROR result rather than crash local
        # evaluation.
        allowed, denied = result.allowed, result.denied
    except Exception as exc:
        # A user-provided backend that raises is surfaced at error level. The
        # default WASM path logs at debug like the other local evaluators
        # (bot/email/filter); either way the failure is an ERROR result. Log
        # only the exception type: the message can embed the scanned value.
        log = logger.error if rule.backend is not None else logger.debug
        log("local sensitive info detection error: %s", type(exc).__name__)
        # A scan that failed part way still denies what it found, with the
        # error as the reason. With nothing denied, it is an ERROR result.
        if not isinstance(exc, SensitiveInfoIncompleteScanError):
            return _sensitive_info_failure(rule)
        try:
            denied = filter_recognized_entities(
                exc.denied, accepted_sensitive_info_types(rule.allow, rule.deny)
            )
        except Exception:
            return _sensitive_info_failure(rule)
        if not denied:
            return _sensitive_info_failure(rule)
        return decide_pb2.RuleResult(
            rule_id="",
            state=_rule_state(rule.mode),
            conclusion=decide_pb2.CONCLUSION_DENY,
            reason=decide_pb2.Reason(
                error=decide_pb2.ErrorReason(
                    message=f"sensitive info backend error: {type(exc).__name__}"
                )
            ),
        )

    if rule.backend is not None:
        # Validate the types a third-party backend returned rather than trusting
        # them: keep recognized built-ins and the types this rule configured, and
        # drop anything else. The default WASM path and custom `detect` callback
        # (backend is None) are left untouched to preserve their behavior.
        accepted = accepted_sensitive_info_types(rule.allow, rule.deny)
        allowed = filter_recognized_entities(allowed, accepted)
        denied = filter_recognized_entities(denied, accepted)

    allowed_entities = _to_proto_entities(allowed)
    denied_entities = _to_proto_entities(denied)

    has_deny = len(denied_entities) > 0
    conclusion = decide_pb2.CONCLUSION_DENY if has_deny else decide_pb2.CONCLUSION_ALLOW
    state = _rule_state(rule.mode)

    reason = decide_pb2.Reason(
        sensitive_info=decide_pb2.SensitiveInfoReason(
            allowed=allowed_entities,
            denied=denied_entities,
        )
    )

    # Intentional: server uses empty rule_id too (arcjet-decide #4740).
    # The report handler passes rules/results independently without joining
    # on rule_id, so an empty string is safe here.
    return decide_pb2.RuleResult(
        rule_id="",
        state=state,
        conclusion=conclusion,
        reason=reason,
    )


# ---------------------------------------------------------------------------
# Filter evaluation
# ---------------------------------------------------------------------------


def evaluate_filter_locally(
    ctx: RequestContext,
    rule: Filter,
) -> decide_pb2.RuleResult | None:
    """Evaluate a Filter rule locally via WASM.

    Returns a proto RuleResult, or None if WASM is unavailable.
    """
    component = _get_component()
    if component is None:
        return None

    request_json = _context_to_analyze_request(ctx)

    # Serialize filter_local fields to JSON for the WASM component.
    # Per ADR 2026-01-28, serialization failures must be handled gracefully
    # (not propagated as unhandled exceptions).
    local_fields = "{}"
    if ctx.filter_local:
        try:
            local_fields = json.dumps(ctx.filter_local)
        except (TypeError, ValueError) as exc:
            logger.debug("filter_local serialization error: %s", exc)
            return None

    # allow takes precedence over deny (matches JS SDK and decide API).
    if rule.allow:
        expressions = list(rule.allow)
        allow_if_match = True
    else:
        expressions = list(rule.deny)
        allow_if_match = False

    try:
        result = component.match_filters(
            request_json, local_fields, expressions, allow_if_match
        )
    except Exception as exc:
        logger.debug("local filter evaluation error: %s", exc)
        return None

    if isinstance(result, Err):
        logger.debug("local filter evaluation returned error: %s", result.value)
        return None

    if not isinstance(result, Ok):
        logger.debug(
            "local filter evaluation returned unexpected type: %s", type(result)
        )
        return None
    fr: FilterResult = result.value

    conclusion = (
        decide_pb2.CONCLUSION_ALLOW if fr.allowed else decide_pb2.CONCLUSION_DENY
    )
    state = _rule_state(rule.mode)

    reason = decide_pb2.Reason(
        filter=decide_pb2.FilterReason(
            matched_expressions=list(fr.matched_expressions),
            undetermined_expressions=list(fr.undetermined_expressions),
        )
    )

    ttl = _LOCAL_DENY_TTL_SECONDS if not fr.allowed else 0

    return decide_pb2.RuleResult(
        rule_id="",
        state=state,
        conclusion=conclusion,
        reason=reason,
        ttl=ttl,
    )
