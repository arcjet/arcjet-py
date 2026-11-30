"""On-device Rampart NER backend for Arcjet sensitive info detection.

Provides :func:`rampart`, a pluggable ``SensitiveInfoBackend`` powered by the
bundled on-device `Rampart <https://huggingface.co/nationaldesignstudio/rampart>`_
named-entity-recognition model. Pass the returned backend to the
``detect_sensitive_info`` rule (or ``arcjet.guard.LocalDetectSensitiveInfo``):

    from arcjet import arcjet, detect_sensitive_info, Mode
    from arcjet_sensitive_info_rampart import rampart

    aj = arcjet(
        key=...,
        rules=[
            detect_sensitive_info(
                mode=Mode.LIVE,
                deny=["EMAIL", "GIVEN_NAME", "SURNAME"],
                backend=rampart(),
            ),
        ],
    )

It runs entirely locally using the model weights bundled with this package, so
no data leaves your environment. The model is loaded once on first use and
reused for every subsequent request.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Optional, Sequence

from arcjet._analyze import (
    DetectedSensitiveInfoEntity,
    SensitiveInfoEntities,
    SensitiveInfoEntitiesDeny,
    SensitiveInfoEntityCreditCardNumber,
    SensitiveInfoResult,
)
from arcjet._local import _RECOGNIZED_SENSITIVE_INFO_TYPES, WasmSensitiveInfoBackend
from arcjet._sensitive_info_backend import (
    SensitiveInfoBackend,
    SensitiveInfoBackendContext,
    SensitiveInfoBackendOptions,
)

from ._entities import (
    from_analyze_entity,
    normalize_label,
    rampart_entities,
    to_analyze_entity,
)
from ._model import (
    ModelOptions,
    ModelRunner,
    RawToken,
    aggregate_tokens,
    create_model_runner,
)
from ._recognizers import (
    DetectedSpan,
    Recognizer,
    credit_card_recognizer,
    default_recognizers,
    run_recognizers,
)

__all__ = [
    "rampart",
    "RampartOptions",
    "DEFAULT_MAX_INPUT_CHARS",
    "rampart_entities",
    "default_recognizers",
    "run_recognizers",
    "DetectedSpan",
    "Recognizer",
    "ModelOptions",
    "ModelRunner",
    "RawToken",
    "aggregate_tokens",
    "normalize_label",
]


# Default ceiling on the number of characters scanned per request. Model
# inference is synchronous and its cost grows with the input length (each
# overlapping window is a full inference pass), so unbounded input is a
# denial-of-service vector. The Arcjet rules deny longer input without running
# the backend. Generous enough for typical request fields while bounding
# worst-case CPU.
DEFAULT_MAX_INPUT_CHARS = 100_000


@dataclass(frozen=True, slots=True)
class RampartOptions:
    """Options for the :func:`rampart` backend."""

    model_path: Optional[str] = None
    """Directory containing the bundled model files (default: the ``models``
    directory shipped with this package)."""

    threshold: float = 0.5
    """Minimum confidence score for a model token to count (default: ``0.5``)."""

    max_input_chars: Optional[int] = None
    """Maximum number of characters (code points) scanned per request (default:
    :data:`DEFAULT_MAX_INPUT_CHARS`). Must be a positive ``int``. Model inference
    runs synchronously on the request path, so an unbounded input would be a
    denial-of-service vector.

    The ``detect_sensitive_info`` rule and ``arcjet.guard`` sensitive info
    detection **deny** longer input without running the model, and log a
    warning with the length and the limit. Input is never truncated and
    allowed, so content past the limit cannot get through unscanned. Raise the
    limit if you need to accept larger payloads and can afford the latency, or
    lower it to tighten the request-cost bound. For longer text, or to detect
    PHI, use the server-side sensitive information detector in an agent guard
    policy instead."""

    providers: Optional[tuple[str, ...]] = None
    """ONNX Runtime execution providers (default: ``("CPUExecutionProvider",)``)."""

    recognizers: Optional[Sequence[Recognizer]] = None
    """Deterministic recognizers to run alongside the model (default:
    :data:`~arcjet_sensitive_info_rampart._recognizers.default_recognizers`).
    These handle structured, validatable types other than phone numbers, whose
    digit shape overlaps with financial and government identifiers. They are
    the supported extension point for custom detection. Pass ``()`` to disable
    these recognizers; the model and card detection still run.

    Card numbers are detected by Arcjet's own card detection in the core
    ``arcjet`` package, whatever recognizers are configured, so a recognizer's
    card labels are ignored. If card detection fails, the deprecated
    :func:`credit_card_recognizer` finds card numbers instead, even with
    ``()``; see :func:`rampart`."""

    run_model: Optional[ModelRunner] = None
    """Override the model runner. Intended for testing — supply a function that
    returns spans without loading the ONNX model."""

    def __post_init__(self) -> None:
        limit = self.max_input_chars
        if limit is None:
            return
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError(
                "RampartOptions.max_input_chars must be a positive int, got "
                f"{type(limit).__name__}"
            )
        if limit <= 0:
            raise ValueError(
                f"RampartOptions.max_input_chars must be a positive int, got {limit}"
            )


def _overlaps(a: DetectedSpan, b: DetectedSpan) -> bool:
    return a.start < b.end and b.start < a.end


def merge_spans(groups: Sequence[Sequence[DetectedSpan]]) -> list[DetectedSpan]:
    """Merge spans from several sources, resolving overlaps.

    A higher-precedence group wins over any lower-precedence group it overlaps,
    regardless of length: the deterministic, validated recognizers are
    authoritative over the model on overlapping text (as the caller relies on —
    see :meth:`_RampartBackend.detect`). Without this, a longer model span could
    swallow a recognizer span and relabel it, so an allow-listed type detected by
    a recognizer could be mis-bucketed as denied. Within a single group the
    longer span wins (so a short match cannot delete a longer, distinct entity it
    overlaps), and remaining ties break by earliest start.

    Args:
        groups: Span groups in precedence order (highest first).

    Returns:
        Non-overlapping spans, ordered by start offset.
    """
    ranked: list[tuple[DetectedSpan, int]] = []
    for priority, group in enumerate(groups):
        for span in group:
            ranked.append((span, priority))

    # Higher-precedence group first, then longest, then earliest start.
    ranked.sort(
        key=lambda item: (item[1], -(item[0].end - item[0].start), item[0].start)
    )

    # Accept spans in rank order, skipping any that overlaps one already kept.
    # The accepted spans are held sorted by start and are pairwise disjoint, so a
    # candidate can only overlap its immediate neighbours — a binary search finds
    # them without scanning the whole set (the earlier ``any(_overlaps ...)`` scan
    # was O(n^2), a CPU spike on input with many detected spans).
    accepted: list[DetectedSpan] = []
    starts: list[int] = []
    for span, _priority in ranked:
        i = bisect.bisect_right(starts, span.start)
        left_overlaps = i > 0 and accepted[i - 1].end > span.start
        right_overlaps = i < len(accepted) and accepted[i].start < span.end
        if left_overlaps or right_overlaps:
            continue
        accepted.insert(i, span)
        starts.insert(i, span.start)

    return accepted


class _CardIndex:
    """Card spans indexed for containment checks in ``O(log n)``."""

    def __init__(self, cards: Sequence[DetectedSpan]) -> None:
        ordered = sorted(cards, key=lambda c: c.start)
        self._starts = [c.start for c in ordered]
        # The largest end among the cards that start at or before each index.
        self._max_ends: list[int] = []
        furthest = -1
        for card in ordered:
            furthest = max(furthest, card.end)
            self._max_ends.append(furthest)

    def contains(self, span: DetectedSpan) -> bool:
        """Whether one card covers all of ``span``."""
        i = bisect.bisect_right(self._starts, span.start)
        return i > 0 and self._max_ends[i - 1] >= span.end


_CARD_ENTITIES = SensitiveInfoEntitiesDeny(
    entities=[SensitiveInfoEntityCreditCardNumber()]
)
_WASM_BACKEND = WasmSensitiveInfoBackend()


def _detect_card_numbers(
    context: SensitiveInfoBackendContext, value: str
) -> list[DetectedSpan]:
    """Find card numbers with Arcjet's card detection in the core package."""
    result = _WASM_BACKEND.detect(context, value, _CARD_ENTITIES)
    return [
        DetectedSpan(start=e.start, end=e.end, type="CREDIT_CARD_NUMBER")
        for e in result.denied
        if isinstance(e.identified_type, SensitiveInfoEntityCreditCardNumber)
    ]


class _RampartBackend:
    """A :class:`SensitiveInfoBackend` backed by the Rampart model + recognizers."""

    def __init__(
        self,
        run_model: ModelRunner,
        recognizers: Sequence[Recognizer],
        max_input_chars: int,
    ) -> None:
        self._run_model = run_model
        self._recognizers = recognizers
        self._max_input_chars = max_input_chars

    @property
    def max_input_chars(self) -> int:
        """The largest input, in characters, this backend scans.

        The Arcjet sensitive info rules read this and deny longer input without
        calling :meth:`detect`.
        """
        return self._max_input_chars

    def detect(
        self,
        context: SensitiveInfoBackendContext,
        value: str,
        entities: SensitiveInfoEntities,
        options: Optional[SensitiveInfoBackendOptions] = None,
    ) -> SensitiveInfoResult:
        """Detect sensitive information in ``value`` (see :class:`SensitiveInfoBackend`)."""
        if options is not None and options.detect is not None:
            context.log.debug(
                "the `detect` callback is ignored by the Rampart backend; use "
                "the `recognizers` option instead"
            )

        # The Arcjet rules deny input over ``max_input_chars`` before calling
        # this method, so through them this branch never runs. It remains for
        # code that calls ``detect()`` directly: bound synchronous inference
        # cost by scanning only the first ``max_input_chars`` characters.
        # Truncating a prefix keeps span offsets valid, but the rest is NOT
        # scanned, so a direct caller must treat a truncated result as
        # incomplete. Log a warning so the unscanned remainder is visible.
        if len(value) > self._max_input_chars:
            context.log.warning(
                "input of %d characters exceeds the Rampart backend limit of "
                "%d; scanning only the first %d (raise "
                "RampartOptions.max_input_chars to scan more)",
                len(value),
                self._max_input_chars,
                self._max_input_chars,
            )
            value = value[: self._max_input_chars]

        model_spans = self._run_model(value)
        recognizer_spans = run_recognizers(value, self._recognizers)
        card_error: Optional[Exception] = None
        try:
            card_spans = _detect_card_numbers(context, value)
        except Exception as error:  # noqa: BLE001 - falls back below
            # Without the card scan, the deprecated recognizer finds what cards
            # it can. It misses layouts Arcjet's card detection finds, so what
            # it finds is denied but finding nothing proves nothing (below).
            context.log.warning(
                "card detection failed, so card numbers were found with the "
                "built-in recognizer instead"
            )
            card_error = error
            card_spans = credit_card_recognizer(value)

        # Card numbers come from Arcjet's card detection alone, the same
        # definition the default backend and the server use, so the model's own
        # card labels, and a recognizer's, are ignored. Cards are kept apart
        # from the merge, where a longer overlapping span would otherwise
        # replace them, and a span that lies within a card names the same
        # digits, so it is dropped.
        # A fallback card is added but suppresses nothing: the recognizer is
        # weaker than card detection, so it must not erase another finding.
        within_card = (
            _CardIndex(card_spans).contains
            if card_error is None
            else (lambda _span: False)
        )

        # Recognizers take precedence over the model on overlapping text.
        merged = sorted(
            [
                *card_spans,
                *merge_spans(
                    [
                        [
                            s
                            for s in recognizer_spans
                            if s.type != "CREDIT_CARD_NUMBER" and not within_card(s)
                        ],
                        [
                            s
                            for s in model_spans
                            if s.type != "CREDIT_CARD_NUMBER" and not within_card(s)
                        ],
                    ]
                ),
            ],
            key=lambda span: (span.start, span.end),
        )

        listed = {from_analyze_entity(e) for e in entities.entities}
        deny_listed = isinstance(entities, SensitiveInfoEntitiesDeny)

        allowed: list[DetectedSensitiveInfoEntity] = []
        denied: list[DetectedSensitiveInfoEntity] = []
        for span in merged:
            entity = DetectedSensitiveInfoEntity(
                start=span.start,
                end=span.end,
                identified_type=to_analyze_entity(span.type),
            )
            is_listed = span.type in listed
            # deny mode: deny the listed types. allow mode: deny everything else.
            if is_listed if deny_listed else not is_listed:
                denied.append(entity)
            else:
                allowed.append(entity)

        # A failed card scan with nothing denied is not a clean result when
        # cards would be denied: report the failure instead.
        cards_denied = (
            "CREDIT_CARD_NUMBER" in listed
            if deny_listed
            else "CREDIT_CARD_NUMBER" not in listed
        )
        # Only a denial the SDK keeps counts: one of a recognized built-in or
        # listed type. Another is dropped downstream.
        enforced = any(
            from_analyze_entity(entity.identified_type)
            in _RECOGNIZED_SENSITIVE_INFO_TYPES
            or from_analyze_entity(entity.identified_type) in listed
            for entity in denied
        )
        if card_error is not None and not enforced and cards_denied:
            raise card_error

        return SensitiveInfoResult(allowed=allowed, denied=denied)


def rampart(options: RampartOptions = RampartOptions()) -> SensitiveInfoBackend:
    """Create a sensitive info detection backend powered by the Rampart model.

    Pass the returned backend to the ``detect_sensitive_info`` rule via its
    ``backend`` option. It runs entirely locally using the bundled model
    weights, so no data leaves your environment.

    Supported types detected by the on-device NER model: ``GIVEN_NAME``,
    ``SURNAME``, ``EMAIL``, ``PHONE_NUMBER``, ``URL``, ``TAX_ID``,
    ``BANK_ACCOUNT``, ``ROUTING_NUMBER``, ``GOVERNMENT_ID``, ``PASSPORT``,
    ``DRIVERS_LICENSE``, ``BUILDING_NUMBER``, ``STREET_NAME``,
    ``SECONDARY_ADDRESS``, ``CITY``, ``STATE``, ``ZIP_CODE``. Detected by
    deterministic recognizers: ``EMAIL``, ``URL``, ``IP_ADDRESS``, ``SSN``.
    ``CREDIT_CARD_NUMBER`` is detected by Arcjet's own card detection, the same
    as the default backend, whatever recognizers are configured. If card
    detection fails, the deprecated :func:`credit_card_recognizer` finds card
    numbers instead. It misses some layouts card detection finds and reads some
    other numbers as cards, so its cards are added like any other finding,
    classified by the rule, and hide no other finding. When no denial of a
    built-in or listed type remains and card numbers would be denied, the
    backend raises the card detection error rather than return a clean result.

    The token-based ``detect`` callback of the ``detect_sensitive_info`` rule is
    **not** used by this backend (the model works on spans, not tokens). Use the
    :attr:`RampartOptions.recognizers` option to add custom detection instead.

    Args:
        options: Backend options.

    Returns:
        A backend for ``detect_sensitive_info(backend=...)``.
    """
    recognizers = (
        options.recognizers if options.recognizers is not None else default_recognizers
    )
    run_model = options.run_model or create_model_runner(
        ModelOptions(
            model_path=options.model_path,
            threshold=options.threshold,
            providers=options.providers,
        )
    )
    max_input_chars = (
        options.max_input_chars
        if options.max_input_chars is not None
        else DEFAULT_MAX_INPUT_CHARS
    )
    return _RampartBackend(
        run_model=run_model,
        recognizers=recognizers,
        max_input_chars=max_input_chars,
    )
