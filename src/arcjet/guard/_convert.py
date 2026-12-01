"""Proto <-> SDK conversion functions for ``arcjet.guard``.

This module converts between the generated protobuf types and the public SDK
types defined in ``types.py``.  Callers should never import this module
directly.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence

from arcjet._errors import ArcjetError
from arcjet._metadata import LocalWarning, encode_metadata
from arcjet.guard.proto.decide.v2 import decide_pb2 as pb

from ._local import (
    LocalSensitiveInfoError,
    LocalSensitiveInfoResult,
    hash_text,
)
from ._rules import (
    FixedWindowWithInput,
    LocalCustomWithInput,
    ModerateContentWithInput,
    PromptInjectionWithInput,
    RuleWithInput,
    SensitiveInfoWithInput,
    SlidingWindowWithInput,
    TokenBucketWithInput,
)
from ._types import (
    ArcjetWarning,
    Billing,
    Conclusion,
    Decision,
    InputConstraintType,
    InternalResult,
    PolicyEvaluation,
    PolicyExecution,
    PolicyRuleResult,
    PolicyStatus,
    Reason,
    RuleResult,
    RuleResultCustom,
    RuleResultError,
    RuleResultFixedWindow,
    RuleResultInputConstraint,
    RuleResultIpThreat,
    RuleResultModerateContent,
    RuleResultNotRun,
    RuleResultPolicyExpression,
    RuleResultPromptInjection,
    RuleResultSensitiveInfo,
    RuleResultSlidingWindow,
    RuleResultTokenBucket,
    RuleResultUnknown,
    StringMatchOperator,
)

_CONCLUSION_MAP: dict[int, Conclusion] = {
    pb.GUARD_CONCLUSION_ALLOW: "ALLOW",
    pb.GUARD_CONCLUSION_DENY: "DENY",
}


def _conclusion_from_proto(c: int) -> Conclusion:
    """Map a proto ``GuardConclusion`` to the SDK ``Conclusion`` string.

    Unrecognized values default to ``"ALLOW"`` (fail-open).
    """
    return _CONCLUSION_MAP.get(c, "ALLOW")


def _reason_from_oneof(field_name: str) -> Reason:
    """Map a proto result's oneof field name to a broad SDK ``Reason``.

    Used as a fallback when the server does not send a ``GuardReason``.
    """
    mapping: dict[str, Reason] = {
        "token_bucket": "RATE_LIMIT",
        "fixed_window": "RATE_LIMIT",
        "sliding_window": "RATE_LIMIT",
        "prompt_injection": "PROMPT_INJECTION",
        "moderate_content": "MODERATE_CONTENT",
        "local_sensitive_info": "SENSITIVE_INFO",
        "local_custom": "CUSTOM",
        "policy_expression": "POLICY_EXPRESSION",
        "error": "ERROR",
        "not_run": "NOT_RUN",
    }
    return mapping.get(field_name, "UNKNOWN")


_REASON_MAP: dict[int, Reason] = {
    pb.GUARD_REASON_ERROR: "ERROR",
    pb.GUARD_REASON_NOT_RUN: "NOT_RUN",
    pb.GUARD_REASON_CUSTOM: "CUSTOM",
    pb.GUARD_REASON_RATE_LIMIT: "RATE_LIMIT",
    pb.GUARD_REASON_PROMPT_INJECTION: "PROMPT_INJECTION",
    pb.GUARD_REASON_MODERATE_CONTENT: "MODERATE_CONTENT",
    pb.GUARD_REASON_SENSITIVE_INFO: "SENSITIVE_INFO",
    pb.GUARD_REASON_INPUT_CONSTRAINT: "INPUT_CONSTRAINT",
    pb.GUARD_REASON_IP_THREAT: "IP_THREAT",
}


def _reason_from_proto(r: int) -> Reason:
    """Map a proto ``GuardReason`` enum to the SDK ``Reason`` string.

    ``GUARD_REASON_UNSPECIFIED`` and unknown values map to ``"UNKNOWN"``.
    """
    return _REASON_MAP.get(r, "UNKNOWN")


def _result_from_proto(pr: pb.GuardRuleResult) -> RuleResult:
    """Convert a single proto ``GuardRuleResult`` to the SDK ``RuleResult``.

    ``ResultError`` maps to ``RuleResultError`` with ``conclusion="ALLOW"``
    (fail-open).  ``ResultNotRun`` maps to ``RuleResultNotRun``.
    """
    # Proto uses a oneof; the active field tells us which result type.
    which = pr.WhichOneof("result")

    if which == "token_bucket":
        v = pr.token_bucket
        return RuleResultTokenBucket(
            conclusion=_conclusion_from_proto(v.conclusion),
            remaining_tokens=v.remaining_tokens,
            max_tokens=v.max_tokens,
            reset_at_unix_seconds=v.reset_at_unix_seconds,
            refill_rate=v.refill_rate,
            refill_interval_seconds=v.refill_interval_seconds,
        )

    if which == "fixed_window":
        v = pr.fixed_window
        return RuleResultFixedWindow(
            conclusion=_conclusion_from_proto(v.conclusion),
            remaining_requests=v.remaining_requests,
            max_requests=v.max_requests,
            reset_at_unix_seconds=v.reset_at_unix_seconds,
            window_seconds=v.window_seconds,
        )

    if which == "sliding_window":
        v = pr.sliding_window
        return RuleResultSlidingWindow(
            conclusion=_conclusion_from_proto(v.conclusion),
            remaining_requests=v.remaining_requests,
            max_requests=v.max_requests,
            reset_at_unix_seconds=v.reset_at_unix_seconds,
            interval_seconds=v.interval_seconds,
        )

    if which == "prompt_injection":
        v = pr.prompt_injection
        return RuleResultPromptInjection(
            conclusion=_conclusion_from_proto(v.conclusion),
            billing=(
                Billing(unit=v.billing.unit, count=v.billing.count)
                if v.HasField("billing")
                else None
            ),
        )

    if which == "moderate_content":
        v = pr.moderate_content
        return RuleResultModerateContent(
            conclusion=_conclusion_from_proto(v.conclusion),
            detected=v.detected,
            billing=(
                Billing(unit=v.billing.unit, count=v.billing.count)
                if v.HasField("billing")
                else None
            ),
            detected_categories=tuple(v.detected_categories),
        )

    if which == "local_sensitive_info":
        v = pr.local_sensitive_info
        return RuleResultSensitiveInfo(
            conclusion=_conclusion_from_proto(v.conclusion),
            detected_entity_types=tuple(v.detected_entity_types),
        )

    if which == "local_custom":
        v = pr.local_custom
        return RuleResultCustom(
            conclusion=_conclusion_from_proto(v.conclusion),
            data=dict(v.data),
        )

    if which == "error":
        v = pr.error
        return RuleResultError(
            message=v.message or "Unknown error",
            code=v.code or "UNKNOWN",
        )

    if which == "not_run":
        return RuleResultNotRun()

    return RuleResultUnknown()


def _policy_result_from_proto(pr: pb.GuardPolicyRuleResult) -> PolicyRuleResult:
    which = pr.WhichOneof("result")
    if which == "prompt_injection":
        result: RuleResult = RuleResultPromptInjection(
            conclusion=_conclusion_from_proto(pr.prompt_injection.conclusion)
        )
    elif which == "local_sensitive_info":
        result = RuleResultSensitiveInfo(
            conclusion=_conclusion_from_proto(pr.local_sensitive_info.conclusion),
            detected_entity_types=tuple(pr.local_sensitive_info.detected_entity_types),
        )
    elif which == "sensitive_info":
        # Server-side detection: Arcjet saw the value. ``execution`` (SERVER)
        # is what distinguishes it from a ``LocalDetectSensitiveInfo`` result.
        v = pr.sensitive_info
        result = RuleResultSensitiveInfo(
            conclusion=_conclusion_from_proto(v.conclusion),
            detected_entity_types=tuple(v.detected_entity_types),
            billing=(
                Billing(unit=v.billing.unit, count=v.billing.count)
                if v.HasField("billing")
                else None
            ),
        )
    elif which == "ip_threat":
        v = pr.ip_threat
        result = RuleResultIpThreat(
            conclusion=_conclusion_from_proto(v.conclusion),
            detected=v.detected,
            risk_level=v.risk_level,
            reputation=v.reputation,
            activities=tuple(v.activities),
            host=v.host,
            ip=v.ip,
        )
    elif which in ("allowed_string_values", "denied_string_values", "string_length"):
        constraint_types: dict[str, InputConstraintType] = {
            "allowed_string_values": "ALLOWED_STRING_VALUES",
            "denied_string_values": "DENIED_STRING_VALUES",
            "string_length": "STRING_LENGTH",
        }
        constraint = getattr(pr, which)
        match_operators: dict[int, StringMatchOperator] = {
            pb.GUARD_STRING_MATCH_OPERATOR_UNSPECIFIED: "EXACT",
            pb.GUARD_STRING_MATCH_OPERATOR_EXACT: "EXACT",
            pb.GUARD_STRING_MATCH_OPERATOR_EMAIL_DOMAIN: "EMAIL_DOMAIN",
        }
        result = RuleResultInputConstraint(
            conclusion=_conclusion_from_proto(constraint.conclusion),
            type=constraint_types[which],
            match_operator=(
                None
                if which == "string_length"
                else match_operators.get(constraint.match_operator, "UNKNOWN")
            ),
        )
    elif which == "string_list_membership":
        result = RuleResultInputConstraint(
            conclusion=_conclusion_from_proto(pr.string_list_membership.conclusion),
            type="STRING_LIST_MEMBERSHIP",
            matched=pr.string_list_membership.matched,
        )
    elif which == "policy_expression":
        result = RuleResultPolicyExpression(
            conclusion=_conclusion_from_proto(pr.policy_expression.conclusion),
        )
    elif which == "error":
        result = RuleResultError(
            message=pr.error.message or "Unknown error", code=pr.error.code or "UNKNOWN"
        )
    elif which == "not_run":
        result = RuleResultNotRun()
    else:
        result = RuleResultUnknown()
    executions: dict[int, PolicyExecution] = {
        pb.GUARD_RULE_EXECUTION_SDK: "SDK",
        pb.GUARD_RULE_EXECUTION_SERVER: "SERVER",
    }
    execution = executions.get(pr.execution, "UNKNOWN")
    return PolicyRuleResult(
        policy_id=pr.policy_id,
        policy_revision=pr.policy_revision,
        rule_id=pr.rule_id,
        mode="DRY_RUN" if pr.mode == pb.GUARD_RULE_MODE_DRY_RUN else "LIVE",
        execution=execution,
        result=result,
    )


_MODE_MAP = {
    "LIVE": pb.GUARD_RULE_MODE_LIVE,
    "DRY_RUN": pb.GUARD_RULE_MODE_DRY_RUN,
}


def rule_to_proto(
    rule: RuleWithInput,
    local_results: dict[str, LocalSensitiveInfoResult | LocalSensitiveInfoError]
    | None = None,
    *,
    rule_index: int = 0,
    warnings_out: list[LocalWarning] | None = None,
) -> pb.GuardRuleSubmission:
    """Convert a ``*WithInput`` to a proto ``GuardRuleSubmission``.

    Maps the SDK rule's config/input data into the proto message structure,
    preserving identity fields (``_config_id``, ``_input_id``) and mode.

    For ``SensitiveInfoWithInput`` rules, the raw text is hashed
    (SHA-256) before being placed on the wire.  Pre-computed local
    evaluation results are attached from *local_results*.

    Rate-limit keys are SHA-256 hashed client-side so the raw key never
    leaves the SDK.

    Per-rule ``metadata`` is JSON-encoded per top-level key into
    ``metadata_json``.  Keys the SDK cannot encode are dropped and appended to
    *warnings_out* (prefixed with ``rules[<rule_index>].``, matching the
    server's message convention) so they can ride on the request's
    ``local_warnings``.  ``GuardRuleSubmission`` has no ``local_warnings`` field
    of its own — client-side diagnostics sit on the request envelope.

    Raises:
        ArcjetError: If the rule cannot be encoded into protobuf (e.g.
            negative config values that violate uint32 constraints).
    """
    try:
        guard_rule = _rule_body_to_proto(rule, local_results)
    except (ValueError, TypeError, OverflowError) as exc:
        raise ArcjetError(
            f"Failed to encode rule {type(rule).__name__}: {exc}"
        ) from exc
    mode = _MODE_MAP.get(rule.mode, pb.GUARD_RULE_MODE_LIVE)

    metadata_json, metadata_warnings = encode_metadata(
        rule.metadata, message_prefix=f"rules[{rule_index}]."
    )
    if warnings_out is not None:
        warnings_out.extend(metadata_warnings)

    try:
        return pb.GuardRuleSubmission(
            config_id=rule._config_id,
            input_id=rule._input_id,
            label=rule.label or "",
            metadata_json=metadata_json,
            rule=guard_rule,
            mode=mode,
        )
    except (ValueError, TypeError, OverflowError) as exc:
        raise ArcjetError(f"Failed to encode rule submission: {exc}") from exc


def _rule_body_to_proto(
    rule: RuleWithInput,
    local_results: dict[str, LocalSensitiveInfoResult | LocalSensitiveInfoError]
    | None = None,
) -> pb.GuardRule:
    """Map a rule to a proto ``GuardRule``."""
    if isinstance(rule, TokenBucketWithInput):
        return pb.GuardRule(
            token_bucket=pb.RuleTokenBucket(
                config_refill_rate=rule.config.refill_rate,
                config_interval_seconds=rule.config.interval_seconds,
                config_max_tokens=rule.config.max_tokens,
                config_bucket=rule.config_bucket,
                input_key_hash=rule.key_hash,
                input_requested=rule.requested,
            ),
        )

    if isinstance(rule, FixedWindowWithInput):
        return pb.GuardRule(
            fixed_window=pb.RuleFixedWindow(
                config_max_requests=rule.config.max_requests,
                config_window_seconds=rule.config.window_seconds,
                config_bucket=rule.config_bucket,
                input_key_hash=rule.key_hash,
                input_requested=rule.requested,
            ),
        )

    if isinstance(rule, SlidingWindowWithInput):
        return pb.GuardRule(
            sliding_window=pb.RuleSlidingWindow(
                config_max_requests=rule.config.max_requests,
                config_interval_seconds=rule.config.interval_seconds,
                config_bucket=rule.config_bucket,
                input_key_hash=rule.key_hash,
                input_requested=rule.requested,
            ),
        )

    if isinstance(rule, PromptInjectionWithInput):
        return pb.GuardRule(
            detect_prompt_injection=pb.RuleDetectPromptInjection(
                input_text=rule.text,
            ),
        )

    if isinstance(rule, ModerateContentWithInput):
        return pb.GuardRule(
            moderate_content=pb.RuleModerateContent(
                input_text=rule.text,
            ),
        )

    if isinstance(rule, SensitiveInfoWithInput):
        text_hash = hash_text(rule.text)
        local_si = pb.RuleLocalSensitiveInfo(
            input_text_hash=text_hash,
        )
        if rule.config.allow:
            local_si.config_entities_allow.CopyFrom(
                pb.EntityList(entities=list(rule.config.allow))
            )
        elif rule.config.deny:
            local_si.config_entities_deny.CopyFrom(
                pb.EntityList(entities=list(rule.config.deny))
            )
        local_result = local_results.get(rule._input_id) if local_results else None
        if isinstance(local_result, LocalSensitiveInfoResult):
            local_si.result_computed.CopyFrom(
                pb.ResultLocalSensitiveInfo(
                    conclusion=(
                        pb.GUARD_CONCLUSION_DENY
                        if local_result.conclusion == "DENY"
                        else pb.GUARD_CONCLUSION_ALLOW
                    ),
                    detected=len(local_result.detected_entity_types) > 0,
                    detected_entity_types=local_result.detected_entity_types,
                    detected_entities=[
                        pb.GuardSensitiveInfoEntity(type=entity, start=start, end=end)
                        for entity, start, end in local_result.detected_entities
                    ],
                )
            )
            local_si.result_duration_ms = local_result.elapsed_ms
        elif isinstance(local_result, LocalSensitiveInfoError):
            local_si.result_error.CopyFrom(
                pb.ResultError(
                    message=local_result.message,
                    code=local_result.code,
                )
            )
        else:
            local_si.result_not_run.CopyFrom(pb.ResultNotRun())
        return pb.GuardRule(local_sensitive_info=local_si)

    if isinstance(rule, LocalCustomWithInput):
        local_cu = pb.RuleLocalCustom(
            config_data=dict(rule.config_data),
            input_data=dict(rule.input_data),
        )
        if rule.evaluate_result is not None:
            local_cu.result_computed.CopyFrom(
                pb.ResultLocalCustom(
                    conclusion=(
                        pb.GUARD_CONCLUSION_DENY
                        if rule.evaluate_result.conclusion == "DENY"
                        else pb.GUARD_CONCLUSION_ALLOW
                    ),
                    data=dict(rule.evaluate_result.data),
                )
            )
            local_cu.result_duration_ms = rule.evaluate_duration_ms
        elif rule.evaluate_error is not None:
            local_cu.result_error.CopyFrom(
                pb.ResultError(
                    message=rule.evaluate_error,
                    code="EVALUATE_ERROR",
                )
            )
        else:
            local_cu.result_not_run.CopyFrom(pb.ResultNotRun())
        return pb.GuardRule(local_custom=local_cu)

    raise ValueError(f"Unknown rule type: {type(rule).__name__}")


def _warnings_from_proto(errors: Iterable[pb.ResultError]) -> tuple[ArcjetWarning, ...]:
    """Convert the proto ``GuardResponse.errors`` payload (non-fatal request
    validation diagnostics) into decision-level :class:`ArcjetWarning` entries,
    coercing each field to ``str`` at the SDK boundary. Network data is
    untrusted — a malformed response can put a non-string where a string is
    expected."""
    warnings: list[ArcjetWarning] = []
    for err in errors:
        code = err.code if isinstance(err.code, str) else "UNKNOWN"
        message = err.message if isinstance(err.message, str) else "Unknown warning"
        warnings.append(ArcjetWarning(code=code, message=message))
    return tuple(warnings)


def local_warnings_to_proto(
    warnings: Iterable[LocalWarning],
) -> list[pb.Warning]:
    """Convert client-side :class:`LocalWarning` entries into proto ``Warning``
    messages for ``GuardRequest.local_warnings``.  The server bounds their count
    and length and persists them as untrusted, SDK-sourced warnings."""
    return [pb.Warning(code=w.code, message=w.message) for w in warnings]


def local_warnings_to_sdk(
    warnings: Iterable[LocalWarning],
) -> tuple[ArcjetWarning, ...]:
    """Convert client-side :class:`LocalWarning` entries into decision-level
    :class:`ArcjetWarning` entries.

    The server never echoes ``local_warnings`` back on the response — it only
    persists them — so the SDK merges its own drops into ``decision.warnings``
    to keep the guarantee that no dropped metadata key is silent.
    """
    return tuple(ArcjetWarning(code=w.code, message=w.message) for w in warnings)


def decision_from_proto(
    response: pb.GuardResponse,
    submissions: Sequence[pb.GuardRuleSubmission] | None = None,
) -> Decision:
    """Convert a proto ``GuardResponse`` to the SDK ``Decision``.

    Each proto ``GuardRuleResult`` carries its own ``config_id`` and
    ``input_id`` so Layer 3 lookups (``rule.result(decision)``) can
    correlate results back to submitted rules.

    The server now sends a ``GuardReason`` enum on the ``GuardDecision``
    using fixed priority (SensitiveInfo > RateLimit > PromptInjection >
    Custom).  If the server sends ``GUARD_REASON_UNSPECIFIED``, the SDK
    falls back to deriving the reason from the first DENY result.

    Response-level ``errors`` (recoverable validation diagnostics) are
    surfaced as ``decision.warnings``; they never change the conclusion.
    """
    # Top-level diagnostics are decision-level warnings; present whether or not
    # a decision came back. The decision remains valid when they are populated.
    warnings = _warnings_from_proto(response.errors)

    proto = response.decision
    if (
        not proto
        or not proto.id
        or (
            submissions is not None
            and proto.conclusion
            not in (pb.GUARD_CONCLUSION_ALLOW, pb.GUARD_CONCLUSION_DENY)
        )
    ):
        # No usable decision — synthesize a fail-open ALLOW carrying an error
        # result so error_results / has_failed_open() see the failure.
        error = RuleResultError(
            message="No decision in response",
            code="NO_DECISION",
        )
        return Decision(
            conclusion="DENY" if submissions is not None else "ALLOW",
            id="",
            results=(error,),
            reason="ERROR",
            _overridable_unavailable=submissions is not None
            and proto.conclusion != pb.GUARD_CONCLUSION_DENY
            and not has_local_live_denial(submissions),
            warnings=warnings,
            _internal_results=(
                InternalResult(result=error, config_id="", input_id=""),
            ),
        )

    internal_results: list[InternalResult] = []
    for pr in proto.rule_results:
        result = _result_from_proto(pr)
        internal_results.append(
            InternalResult(
                result=result,
                config_id=pr.config_id,
                input_id=pr.input_id,
            )
        )

    results = tuple(ir.result for ir in internal_results)
    policy_errors: tuple[RuleResultError, ...] = ()
    policy_evaluation: PolicyEvaluation | None = None
    if proto.HasField("policy_evaluation"):
        statuses: dict[int, PolicyStatus] = {
            pb.GUARD_POLICY_STATUS_NOT_CONFIGURED: "NOT_CONFIGURED",
            pb.GUARD_POLICY_STATUS_APPLIED: "APPLIED",
            pb.GUARD_POLICY_STATUS_INCOMPLETE: "INCOMPLETE",
            pb.GUARD_POLICY_STATUS_UNAVAILABLE: "UNAVAILABLE",
        }
        status = statuses.get(proto.policy_evaluation.status, "UNKNOWN")
        policy_evaluation = PolicyEvaluation(
            revision=proto.policy_evaluation.revision,
            status=status,
            refresh_required=proto.policy_evaluation.refresh_required,
        )
    if proto.HasField("policy_evaluation") and (
        proto.policy_evaluation.refresh_required
        or proto.policy_evaluation.status
        in (
            pb.GUARD_POLICY_STATUS_INCOMPLETE,
            pb.GUARD_POLICY_STATUS_UNAVAILABLE,
        )
    ):
        policy_errors = (
            RuleResultError(
                message="Remote Guard policy could not be fully evaluated",
                code="REMOTE_POLICY_UNAVAILABLE",
            ),
        )
    conclusion = _conclusion_from_proto(proto.conclusion)

    # Use the server-computed reason (priority-based).  Fall back to
    # client-side derivation only when the server sends UNSPECIFIED.
    reason = _reason_from_proto(proto.reason)
    if reason == "UNKNOWN":
        # Fallback: derive from the first DENY result's oneof case.
        for pr in proto.rule_results:
            which = pr.WhichOneof("result")
            if which and which not in ("error", "not_run"):
                sub = getattr(pr, which, None)
                if sub and hasattr(sub, "conclusion"):
                    if _conclusion_from_proto(sub.conclusion) == "DENY":
                        reason = _reason_from_oneof(which)
                        break

    policy_results = tuple(
        _policy_result_from_proto(r) for r in proto.policy_rule_results
    )
    overridable_unavailable = False
    if submissions is not None and conclusion == "ALLOW":
        if _required_submission_incomplete(submissions, proto.rule_results):
            policy_errors += (
                RuleResultError(
                    code="REQUIRED_RULE_INCOMPLETE",
                    message="A required Guard rule could not be evaluated",
                ),
            )
        if policy_errors or any(w.code == "AJ1023" for w in warnings):
            conclusion, reason = "DENY", "ERROR"
            overridable_unavailable = (
                not has_local_live_denial(submissions)
                and not any(result.conclusion == "DENY" for result in results)
                and not any(rule.result.conclusion == "DENY" for rule in policy_results)
            )

    return Decision(
        conclusion=conclusion,
        id=proto.id,
        results=results,
        reason=reason,
        warnings=warnings,
        _internal_results=tuple(internal_results),
        _policy_errors=policy_errors,
        _required_checks_completed=submissions is not None and conclusion == "ALLOW",
        _overridable_unavailable=overridable_unavailable,
        policy_evaluation=policy_evaluation,
        policy_results=policy_results,
    )


def has_local_live_denial(submissions: Sequence[pb.GuardRuleSubmission]) -> bool:
    for sub in submissions:
        if sub.mode == pb.GUARD_RULE_MODE_DRY_RUN:
            continue
        kind = sub.rule.WhichOneof("rule")
        if kind in ("local_custom", "local_sensitive_info"):
            local = getattr(sub.rule, kind)
            if (
                local.WhichOneof("local_result") == "result_computed"
                and local.result_computed.conclusion == pb.GUARD_CONCLUSION_DENY
            ):
                return True
    return False


_RESULT_TYPES = {
    "token_bucket": pb.GUARD_RULE_TYPE_TOKEN_BUCKET,
    "fixed_window": pb.GUARD_RULE_TYPE_FIXED_WINDOW,
    "sliding_window": pb.GUARD_RULE_TYPE_SLIDING_WINDOW,
    "prompt_injection": pb.GUARD_RULE_TYPE_PROMPT_INJECTION,
    "moderate_content": pb.GUARD_RULE_TYPE_MODERATE_CONTENT,
    "local_sensitive_info": pb.GUARD_RULE_TYPE_LOCAL_SENSITIVE_INFO,
    "local_custom": pb.GUARD_RULE_TYPE_LOCAL_CUSTOM,
}


def _required_submission_incomplete(
    submissions: Sequence[pb.GuardRuleSubmission],
    results: Sequence[pb.GuardRuleResult],
) -> bool:
    dry_run = {
        (sub.config_id, sub.input_id)
        for sub in submissions
        if sub.mode == pb.GUARD_RULE_MODE_DRY_RUN
    }
    if any(
        result.WhichOneof("result") == "error"
        and (result.config_id, result.input_id) not in dry_run
        for result in results
    ):
        return True
    complete: Counter[tuple[str, str, str | None]] = Counter()
    denied: set[tuple[str, str, str]] = set()
    for result in results:
        kind = result.WhichOneof("result")
        if (
            kind is None
            or kind not in _RESULT_TYPES
            or result.type != _RESULT_TYPES[kind]
            or result.mode
            not in (pb.GUARD_RULE_MODE_LIVE, pb.GUARD_RULE_MODE_UNSPECIFIED)
        ):
            continue
        key = (result.config_id, result.input_id, kind)
        verdict = getattr(result, kind).conclusion
        if verdict == pb.GUARD_CONCLUSION_DENY:
            denied.add(key)
        elif verdict == pb.GUARD_CONCLUSION_ALLOW:
            complete[key] += 1
    for sub in submissions:
        if sub.mode == pb.GUARD_RULE_MODE_DRY_RUN:
            continue
        kind = sub.rule.WhichOneof("rule")
        if kind in ("local_custom", "local_sensitive_info"):
            local = getattr(sub.rule, kind)
            if (
                local.WhichOneof("local_result") != "result_computed"
                or local.result_computed.conclusion != pb.GUARD_CONCLUSION_ALLOW
            ):
                return True
        result_kind = "prompt_injection" if kind == "detect_prompt_injection" else kind
        key = (sub.config_id, sub.input_id, result_kind)
        if not complete[key] or key in denied:
            return True
        complete[key] -= 1
    return False
