"""Rule builders and types for the Arcjet Python SDK.

This module defines the user-facing rule specs you configure on the client and
converts them into the protobuf messages consumed by the Decide API. Use the
builder functions for a concise, IDE-friendly experience and to get validation
errors early.

Quick examples
--------------

Shield common sensitive endpoints:

    from arcjet import shield, Mode
    rules = [
        shield(mode=Mode.LIVE),
    ]

Detect bots with allow/deny lists:

    from arcjet import detect_bot, BotCategory, Mode
    rules = [
        detect_bot(
            mode=Mode.LIVE,
            allow=(BotCategory.GOOGLE, "OPENAI_CRAWLER_SEARCH"),
        )
    ]

Rate limiting (token bucket):

    from arcjet import token_bucket, Mode
    rules = [
        token_bucket(mode=Mode.LIVE, refill_rate=10, interval=60, capacity=20),
    ]
    # When using token buckets, pass `requested` to charge tokens per request:
    #   decision = await aj.protect(req, requested=1)

Email validation:

    from arcjet import validate_email, EmailType, Mode
    rules = [
        validate_email(
            mode=Mode.LIVE, deny=(EmailType.DISPOSABLE, EmailType.INVALID)
        )
    ]
    # When configured, pass `email=...` to `protect()`:
    #   decision = await aj.protect(req, email="alice@example.com")
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Iterable, Mapping, Sequence, Tuple, Union
from urllib.parse import urlsplit

from arcjet.proto.decide.v1alpha1 import decide_pb2

from ._enums import Mode, _mode_to_proto
from ._sensitive_info_backend import (
    BACKEND_ONLY_SENSITIVE_INFO_TYPES,
    NATIVE_SENSITIVE_INFO_TYPES,
    SensitiveInfoBackend,
    backend_only_error_message,
    is_invalid_backend,
    unsupported_backend_only_types,
)
from ._signed_bots import SIGNED_BOT_CATEGORIES, SIGNED_BOT_IDS


class RuleSpec:
    """Base class for Arcjet rule definitions.

    Do not instantiate this class directly. Use the provided factory functions
    — ``shield()``, ``detect_bot()``, ``token_bucket()``, ``fixed_window()``,
    ``sliding_window()``, and ``validate_email()`` — to create rule instances,
    then pass them in the ``rules`` list of ``arcjet()`` / ``arcjet_sync()``.
    """

    def to_proto(self) -> decide_pb2.Rule:
        raise NotImplementedError

    def get_characteristics(self) -> tuple[str, ...]:
        """Return characteristics for cache key derivation.

        Defaults to empty; subclasses may define a `characteristics` field.
        """
        ch = getattr(self, "characteristics", ())
        if not isinstance(ch, tuple):
            try:
                ch = tuple(ch)  # best effort
            except Exception:
                return ()
        out: list[str] = []
        for c in ch:
            if isinstance(c, str) and c:
                out.append(c)
        return tuple(out)


@dataclass(frozen=True, slots=True)
class Shield(RuleSpec):
    """Shield WAF rule configuration.

    Prefer the ``shield()`` factory function over constructing this directly.
    """

    mode: Mode
    characteristics: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("Shield.mode must be a Mode enum")
        # characteristics are strings; enforce tuple[str, ...]
        if not isinstance(self.characteristics, tuple):
            raise TypeError("Shield.characteristics must be a tuple of strings")
        for c in self.characteristics:
            if not isinstance(c, str):
                raise TypeError("Shield.characteristics entries must be strings")

    def to_proto(self) -> decide_pb2.Rule:
        sr = decide_pb2.ShieldRule(mode=_mode_to_proto(self.mode))
        sr.characteristics.extend(self.characteristics)
        return decide_pb2.Rule(shield=sr)


@dataclass(frozen=True, slots=True)
class PromptInjectionDetection(RuleSpec):
    """Prompt injection detection rule configuration.

    Prefer the ``detect_prompt_injection()`` factory function over constructing this directly.
    """

    mode: Mode

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("PromptInjectionDetection.mode must be a Mode enum")

    def to_proto(self) -> decide_pb2.Rule:
        pidr = decide_pb2.PromptInjectionDetectionRule(
            mode=_mode_to_proto(self.mode),
        )
        return decide_pb2.Rule(prompt_injection_detection=pidr)


class BotCategory(str, Enum):
    """Known bot categories for use with ``detect_bot()``.

    Pass category values in the ``allow`` or ``deny`` lists of ``detect_bot()``
    to match entire families of bots at once. You can also mix these with
    individual bot-name strings (e.g. ``"GOOGLE_CRAWLER"``).

    See https://docs.arcjet.com/bot-protection/identifying-bots for the
    complete list of categories and named bots.

    The identifiers on the bot list are generated from a collection of known
    bots at https://github.com/arcjet/well-known-bots which includes details of
    their owner and any variations.

    If a bot is detected but cannot be identified as a known bot, it will be
    labeled as ``UNKNOWN_BOT``. This is separate from the ``CATEGORY:UNKNOWN``
    category, which is for bots that cannot be classified into any category but
    can still be identified as a specific bot.

    If you configure an allow rule and do not include ``UNKNOWN_BOT``, then
    detected bots that cannot be identified will be blocked. This is the
    default behavior to protect against new and rapidly evolving bots.

    Example::

        from arcjet import detect_bot, BotCategory, Mode

        rules = [
            detect_bot(
                mode=Mode.LIVE,
                # Allow search engines, uptime monitors, and CURL; block all other bots.
                allow=[
                    BotCategory.SEARCH_ENGINE,
                    BotCategory.MONITOR,
                    "CURL",
                ],
            )
        ]
    """

    ACADEMIC = "CATEGORY:ACADEMIC"
    """Scrape data for research purposes."""

    ADVERTISING = "CATEGORY:ADVERTISING"
    """Advertising and ad-verification bots."""

    AI = "CATEGORY:AI"
    """AI training and data-collection bots."""

    AI_AGENT = "CATEGORY:AI_AGENT"
    """AI products fetching a page on demand for a person, such as ChatGPT-User,
    Claude-User, or a coding agent. Every ``AI_AGENT`` bot is also in ``AI``."""

    AMAZON = "CATEGORY:AMAZON"
    """Amazon-operated bots (e.g. Alexa)."""

    APPLE = "CATEGORY:APPLE"
    """Apple-operated bots (e.g. Applebot, iMessage link previews)."""

    ARCHIVE = "CATEGORY:ARCHIVE"
    """Web archiving bots (e.g. Internet Archive / Wayback Machine)."""

    BOTNET = "CATEGORY:BOTNET"
    """Botnet-operated malicious bots."""

    FEEDFETCHER = "CATEGORY:FEEDFETCHER"
    """RSS/Atom feed readers."""

    GOOGLE = "CATEGORY:GOOGLE"
    """Google-operated bots (e.g. Googlebot)."""

    META = "CATEGORY:META"
    """Meta/Facebook-operated bots."""

    MICROSOFT = "CATEGORY:MICROSOFT"
    """Microsoft-operated bots (e.g. Bingbot)."""

    MONITOR = "CATEGORY:MONITOR"
    """Uptime-monitoring and health-check services."""

    OPTIMIZER = "CATEGORY:OPTIMIZER"
    """Page-speed and SEO optimization crawlers."""

    PREVIEW = "CATEGORY:PREVIEW"
    """Link-preview bots (e.g. Slack, Discord, Twitter card fetchers)."""

    PROGRAMMATIC = "CATEGORY:PROGRAMMATIC"
    """Headless browsers and programmatic HTTP clients."""

    SEARCH_ENGINE = "CATEGORY:SEARCH_ENGINE"
    """Search-engine indexers (e.g. Google, Bing, DuckDuckGo)."""

    SECURITY_SCANNER = "CATEGORY:SECURITY_SCANNER"
    """Security testing tools (e.g. sqlmap, ffuf, Nmap)."""

    SLACK = "CATEGORY:SLACK"
    """Slack-operated bots."""

    SOCIAL = "CATEGORY:SOCIAL"
    """Social-media crawlers."""

    TOOL = "CATEGORY:TOOL"
    """Developer tools and CLI utilities."""

    UNKNOWN = "CATEGORY:UNKNOWN"
    """Bots that are detected but cannot be classified into another category."""

    VERCEL = "CATEGORY:VERCEL"
    """Vercel-operated bots."""

    WEBHOOK = "CATEGORY:WEBHOOK"
    """Webhook delivery agents (e.g. Stripe, Adyen)."""

    YAHOO = "CATEGORY:YAHOO"
    """Yahoo-operated bots."""


def _bot_category_to_proto(value: Union[BotCategory, str]) -> str:
    if isinstance(value, BotCategory):
        return str(value.value)
    v = str(value)
    return v


# A bot specifier can be a known category or an arbitrary bot name string
BotSpecifier = Union[BotCategory, str]

_SIGNED_BOT_PREFIX = "SIGNED_BOT:"
_SIGNED_BOT_DIRECTORY_PATH = "/.well-known/http-message-signatures-directory"


def _validate_signed_bot_entity(entity: str) -> None:
    """Check directory URL syntax; Arcjet Cloud enforces fetch safety."""
    if entity == "SIGNED_BOT":
        raise ValueError("SIGNED_BOT requires an HTTPS Web Bot Auth directory URL")
    if not entity.startswith(_SIGNED_BOT_PREFIX):
        return
    directory = entity[len(_SIGNED_BOT_PREFIX) :]
    try:
        parsed = urlsplit(directory)
        valid = (
            parsed.scheme.lower() == "https"
            and bool(parsed.hostname)
            and parsed.path == _SIGNED_BOT_DIRECTORY_PATH
            and not parsed.query
            and not parsed.fragment
            and not any(ord(char) <= 0x20 or ord(char) == 0x7F for char in directory)
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("SIGNED_BOT requires an HTTPS Web Bot Auth directory URL")


def _bot_rule_may_verify_signature(rule: BotDetection) -> bool:
    """Whether Cloud could match one of this rule's entities to a signed bot."""
    for entity in (*(rule.allow or ()), *(rule.deny or ())):
        value = entity.value if isinstance(entity, BotCategory) else entity
        if (
            value in SIGNED_BOT_IDS
            or value.startswith(_SIGNED_BOT_PREFIX)
            or value in SIGNED_BOT_CATEGORIES
        ):
            return True
    return False


@dataclass(frozen=True, slots=True)
class BotDetection(RuleSpec):
    """Bot detection rule configuration.

    Prefer the ``detect_bot()`` factory function over constructing this directly.
    """

    mode: Mode
    allow: tuple[BotSpecifier, ...] | None = None
    deny: tuple[BotSpecifier, ...] | None = None
    characteristics: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("BotDetection.mode must be a Mode enum")
        if self.allow is not None and self.deny is not None:
            raise ValueError(
                "BotDetection options error: `allow` and `deny` cannot be provided together"
            )
        if self.allow is None and self.deny is None:
            raise ValueError(
                "BotDetection options error: either `allow` or `deny` must be specified"
            )
        for seq, name in ((self.allow, "allow"), (self.deny, "deny")):
            if seq is None:
                continue
            if not isinstance(seq, tuple):
                raise TypeError(
                    f"BotDetection.{name} must be a tuple of BotCategory or str"
                )
            for item in seq:
                if not (isinstance(item, BotCategory) or isinstance(item, str)):
                    raise TypeError(
                        f"BotDetection.{name} entries must be BotCategory or str"
                    )
                if isinstance(item, str) and item == "":
                    raise ValueError(
                        f"BotDetection.{name} entries cannot be empty strings"
                    )
                if isinstance(item, str):
                    _validate_signed_bot_entity(item)
        if not isinstance(self.characteristics, tuple):
            raise TypeError("BotDetection.characteristics must be a tuple of strings")
        for c in self.characteristics:
            if not isinstance(c, str):
                raise TypeError("BotDetection.characteristics entries must be strings")

    def to_proto(self) -> decide_pb2.Rule:
        br = decide_pb2.BotV2Rule(mode=_mode_to_proto(self.mode))
        br.allow.extend([_bot_category_to_proto(a) for a in (self.allow or ())])
        br.deny.extend([_bot_category_to_proto(d) for d in (self.deny or ())])
        return decide_pb2.Rule(bot_v2=br)


class RateLimitAlgorithm(Enum):
    """Internal enum mapping to Decide API algorithms.

    You normally do not set this directly—use the provided helpers:
    `token_bucket`, `fixed_window`, or `sliding_window`.
    """

    TOKEN_BUCKET = "TOKEN_BUCKET"
    FIXED_WINDOW = "FIXED_WINDOW"
    SLIDING_WINDOW = "SLIDING_WINDOW"


def _rate_limit_algorithm_to_proto(
    alg: RateLimitAlgorithm,
) -> decide_pb2.RateLimitAlgorithm:
    if alg is RateLimitAlgorithm.TOKEN_BUCKET:
        return decide_pb2.RATE_LIMIT_ALGORITHM_TOKEN_BUCKET
    if alg is RateLimitAlgorithm.FIXED_WINDOW:
        return decide_pb2.RATE_LIMIT_ALGORITHM_FIXED_WINDOW
    if alg is RateLimitAlgorithm.SLIDING_WINDOW:
        return decide_pb2.RATE_LIMIT_ALGORITHM_SLIDING_WINDOW
    raise ValueError("Unsupported rate limit algorithm")


@dataclass(frozen=True, slots=True)
class TokenBucket(RuleSpec):
    """Token bucket rate limiting rule configuration.

    Prefer the ``token_bucket()`` factory function over constructing this directly.
    """

    mode: Mode
    refill_rate: int
    interval: int
    capacity: int
    characteristics: tuple[str, ...] = ()
    algorithm: RateLimitAlgorithm = RateLimitAlgorithm.TOKEN_BUCKET

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("TokenBucket.mode must be a Mode enum")
        for name, val in (
            ("refill_rate", self.refill_rate),
            ("interval", self.interval),
            ("capacity", self.capacity),
        ):
            if not isinstance(val, int) or val <= 0:
                raise ValueError(f"TokenBucket.{name} must be a positive integer")
        if not isinstance(self.algorithm, RateLimitAlgorithm):
            raise TypeError("TokenBucket.algorithm must be a RateLimitAlgorithm enum")
        if not isinstance(self.characteristics, tuple):
            raise TypeError("TokenBucket.characteristics must be a tuple of strings")
        for c in self.characteristics:
            if not isinstance(c, str):
                raise TypeError("TokenBucket.characteristics entries must be strings")

    def to_proto(self) -> decide_pb2.Rule:
        rr = decide_pb2.RateLimitRule(
            mode=_mode_to_proto(self.mode),
            algorithm=_rate_limit_algorithm_to_proto(self.algorithm),
            refill_rate=int(self.refill_rate),
            interval=int(self.interval),
            capacity=int(self.capacity),
        )
        rr.characteristics.extend(self.characteristics)
        return decide_pb2.Rule(rate_limit=rr)


@dataclass(frozen=True, slots=True)
class FixedWindow(RuleSpec):
    """Fixed window rate limiting rule configuration.

    Prefer the ``fixed_window()`` factory function over constructing this directly.
    """

    mode: Mode
    max: int
    window_in_seconds: int
    characteristics: tuple[str, ...] = ()
    algorithm: RateLimitAlgorithm = RateLimitAlgorithm.FIXED_WINDOW

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("FixedWindow.mode must be a Mode enum")
        for name, val in (
            ("max", self.max),
            ("window_in_seconds", self.window_in_seconds),
        ):
            if not isinstance(val, int) or val <= 0:
                raise ValueError(f"FixedWindow.{name} must be a positive integer")
        if not isinstance(self.algorithm, RateLimitAlgorithm):
            raise TypeError("FixedWindow.algorithm must be a RateLimitAlgorithm enum")
        if self.algorithm is not RateLimitAlgorithm.FIXED_WINDOW:
            raise ValueError("FixedWindow.algorithm must be FIXED_WINDOW")
        if not isinstance(self.characteristics, tuple):
            raise TypeError("FixedWindow.characteristics must be a tuple of strings")
        for c in self.characteristics:
            if not isinstance(c, str):
                raise TypeError("FixedWindow.characteristics entries must be strings")

    def to_proto(self) -> decide_pb2.Rule:
        rr = decide_pb2.RateLimitRule(
            mode=_mode_to_proto(self.mode),
            algorithm=_rate_limit_algorithm_to_proto(self.algorithm),
            max=int(self.max),
            window_in_seconds=int(self.window_in_seconds),
        )
        rr.characteristics.extend(self.characteristics)
        return decide_pb2.Rule(rate_limit=rr)


@dataclass(frozen=True, slots=True)
class SlidingWindow(RuleSpec):
    """Sliding window rate limiting rule configuration.

    Prefer the ``sliding_window()`` factory function over constructing this directly.
    """

    mode: Mode
    max: int
    interval: int
    characteristics: tuple[str, ...] = ()
    algorithm: RateLimitAlgorithm = RateLimitAlgorithm.SLIDING_WINDOW

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("SlidingWindow.mode must be a Mode enum")
        for name, val in (("max", self.max), ("interval", self.interval)):
            if not isinstance(val, int) or val <= 0:
                raise ValueError(f"SlidingWindow.{name} must be a positive integer")
        if not isinstance(self.algorithm, RateLimitAlgorithm):
            raise TypeError("SlidingWindow.algorithm must be a RateLimitAlgorithm enum")
        if self.algorithm is not RateLimitAlgorithm.SLIDING_WINDOW:
            raise ValueError("SlidingWindow.algorithm must be SLIDING_WINDOW")
        if not isinstance(self.characteristics, tuple):
            raise TypeError("SlidingWindow.characteristics must be a tuple of strings")
        for c in self.characteristics:
            if not isinstance(c, str):
                raise TypeError("SlidingWindow.characteristics entries must be strings")

    def to_proto(self) -> decide_pb2.Rule:
        rr = decide_pb2.RateLimitRule(
            mode=_mode_to_proto(self.mode),
            algorithm=_rate_limit_algorithm_to_proto(self.algorithm),
            max=int(self.max),
            interval=int(self.interval),
        )
        rr.characteristics.extend(self.characteristics)
        return decide_pb2.Rule(rate_limit=rr)


class SensitiveInfoEntityType(str, Enum):
    """Entity types for sensitive information detection.

    Pass these values in the ``allow`` or ``deny`` lists of
    ``detect_sensitive_info()`` to configure which types of sensitive
    information to detect.

    Example::

        from arcjet import detect_sensitive_info, SensitiveInfoEntityType, Mode
        from arcjet_sensitive_info_rampart import rampart

        rules = [
            detect_sensitive_info(
                mode=Mode.LIVE,
                deny=[
                    SensitiveInfoEntityType.EMAIL,
                    SensitiveInfoEntityType.CREDIT_CARD_NUMBER,
                ],
                backend=rampart(),
            )
        ]
    """

    EMAIL = "EMAIL"
    """Email addresses."""

    PHONE_NUMBER = "PHONE_NUMBER"
    """Phone numbers."""

    IP_ADDRESS = "IP_ADDRESS"
    """IP addresses."""

    CREDIT_CARD_NUMBER = "CREDIT_CARD_NUMBER"
    """Credit card numbers."""

    # The following types are only detected when a ``backend`` that supports
    # them is configured (such as ``arcjet-sensitive-info-rampart``). Listing one
    # in ``allow``/``deny`` without such a backend (and without a custom
    # ``detect`` function) raises, since the default backend can never match it.

    GIVEN_NAME = "GIVEN_NAME"
    """Given (first) names."""

    SURNAME = "SURNAME"
    """Surnames (last names)."""

    SSN = "SSN"
    """US Social Security numbers."""

    URL = "URL"
    """URLs."""

    TAX_ID = "TAX_ID"
    """Tax identifiers."""

    BANK_ACCOUNT = "BANK_ACCOUNT"
    """Bank account numbers."""

    ROUTING_NUMBER = "ROUTING_NUMBER"
    """Bank routing numbers."""

    GOVERNMENT_ID = "GOVERNMENT_ID"
    """Government identifiers."""

    PASSPORT = "PASSPORT"
    """Passport numbers."""

    DRIVERS_LICENSE = "DRIVERS_LICENSE"
    """Driver's license numbers."""

    BUILDING_NUMBER = "BUILDING_NUMBER"
    """Street/building numbers."""

    STREET_NAME = "STREET_NAME"
    """Street names."""

    SECONDARY_ADDRESS = "SECONDARY_ADDRESS"
    """Secondary address lines (apartment, suite, etc.)."""

    CITY = "CITY"
    """Cities."""

    STATE = "STATE"
    """States/regions."""

    ZIP_CODE = "ZIP_CODE"
    """Postal/ZIP codes."""


# Fail fast if the enum drifts from the frozensets in ``_sensitive_info_backend``
# (which ``guard/_types.py`` also derives from). Adding a member here without
# updating the frozensets — or vice versa — would silently break validation. An
# explicit check (not ``assert``) so it still runs under ``python -O``.
if {member.value for member in SensitiveInfoEntityType} != (
    NATIVE_SENSITIVE_INFO_TYPES | BACKEND_ONLY_SENSITIVE_INFO_TYPES
):
    raise RuntimeError(
        "SensitiveInfoEntityType is out of sync with the sensitive-info type frozensets"
    )


# A sensitive info specifier can be a known entity type or an arbitrary string
# (for custom entity types)
SensitiveInfoSpecifier = Union[SensitiveInfoEntityType, str]


def _normalize_entity_name(value: str) -> str:
    # Compatibility forms fold first, so a full-width name matches its ASCII
    # form; letters and digits in any script count.
    return "".join(
        c for c in unicodedata.normalize("NFKC", value).lower() if c.isalnum()
    )


def _within_one_edit(a: str, b: str) -> bool:
    """Whether ``a`` and ``b`` differ by at most one insertion, deletion,
    substitution or swap of neighbouring characters."""
    if abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < len(a) and i < len(b) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1 :] == b[i + 1 :] or (
            i + 1 < len(a)
            and a[i] == b[i + 1]
            and a[i + 1] == b[i]
            and a[i + 2 :] == b[i + 2 :]
        )
    if len(a) > len(b):
        return a[i + 1 :] == b[i:]
    return a[i:] == b[i + 1 :]


def _lookalike_builtin(name: str) -> str | None:
    """The built-in type ``name`` most likely meant, when it is not built in but
    looks like one: equal once case and punctuation are ignored, or, for names
    of five or more letters and digits, a prefix of a built-in or one edit
    away.
    Letters and digits in any script count, so a name with a non-ASCII suffix
    is its own name."""
    builtins = NATIVE_SENSITIVE_INFO_TYPES | BACKEND_ONLY_SENSITIVE_INFO_TYPES
    if name in builtins:
        return None
    wanted = _normalize_entity_name(name)
    for builtin in sorted(builtins):
        candidate = _normalize_entity_name(builtin)
        if candidate == wanted:
            return builtin
        if len(wanted) >= 5 and (
            candidate.startswith(wanted) or _within_one_edit(wanted, candidate)
        ):
            return builtin
    return None


@dataclass(frozen=True, slots=True)
class SensitiveInfoDetection(RuleSpec):
    """Sensitive information detection rule configuration.

    Prefer the ``detect_sensitive_info()`` factory function over constructing
    this directly.
    """

    mode: Mode
    allow: tuple[SensitiveInfoSpecifier, ...] = ()
    deny: tuple[SensitiveInfoSpecifier, ...] = ()
    context_window_size: int | None = None
    detect: Callable[[list[str]], Sequence[str | None]] | None = None
    characteristics: tuple[str, ...] = ()
    backend: SensitiveInfoBackend | None = None

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("SensitiveInfoDetection.mode must be a Mode enum")
        if self.backend is not None and is_invalid_backend(self.backend):
            raise TypeError(
                "SensitiveInfoDetection.backend must be None or an instance with "
                "a callable `detect` method (not a class)"
            )
        for seq, name in ((self.allow, "allow"), (self.deny, "deny")):
            if not isinstance(seq, tuple):
                raise TypeError(
                    f"SensitiveInfoDetection.{name} must be a tuple of "
                    "SensitiveInfoEntityType or str"
                )
            for item in seq:
                if not (
                    isinstance(item, SensitiveInfoEntityType) or isinstance(item, str)
                ):
                    raise TypeError(
                        f"SensitiveInfoDetection.{name} entries must be "
                        "SensitiveInfoEntityType or str"
                    )
                if isinstance(item, str) and item == "":
                    raise ValueError(
                        f"SensitiveInfoDetection.{name} entries cannot be empty strings"
                    )
        if self.allow and self.deny:
            raise ValueError(
                "SensitiveInfoDetection: expressions must be passed in either "
                "allow or deny, not both"
            )
        # A name that looks like a built-in type is almost always a typo for
        # it, and a custom `detect` function or backend would never report it.
        for e in (*self.allow, *self.deny):
            if isinstance(e, SensitiveInfoEntityType):
                continue
            meant = _lookalike_builtin(e)
            if meant is not None:
                raise ValueError(
                    f'SensitiveInfoDetection options error: "{e}" looks like the '
                    f'built-in type "{meant}". Use "{meant}", or give a custom type '
                    "a name that is not close to a built-in one."
                )
        # Without a custom `detect` or a backend, only the default (WASM) engine
        # runs, and it cannot identify a name that is not a built-in type, so
        # reject it rather than silently never matching.
        if self.detect is None and self.backend is None:
            unknown = sorted(
                {
                    e
                    for e in (*self.allow, *self.deny)
                    if not isinstance(e, SensitiveInfoEntityType)
                    and e
                    not in NATIVE_SENSITIVE_INFO_TYPES
                    | BACKEND_ONLY_SENSITIVE_INFO_TYPES
                }
            )
            if unknown:
                names = ", ".join(f'"{e}"' for e in unknown)
                raise ValueError(
                    f"SensitiveInfoDetection options error: {names} "
                    + (
                        "is not a built-in sensitive information type"
                        if len(unknown) == 1
                        else "are not built-in sensitive information types"
                    )
                    + ". Use a built-in type, or provide a custom `detect` function "
                    "or a `backend` that identifies "
                    + ("it." if len(unknown) == 1 else "them.")
                )
        # Without a backend or custom `detect`, only the default (WASM) engine
        # runs, which can never match a backend-only type. Surface that as a
        # configuration error here — not just in the factory — so directly
        # constructing the rule cannot silently allow all traffic.
        if self.backend is None and self.detect is None:
            unsupported = unsupported_backend_only_types(
                e.value if isinstance(e, SensitiveInfoEntityType) else e
                for e in (*self.allow, *self.deny)
            )
            if unsupported:
                raise ValueError(
                    backend_only_error_message(
                        unsupported,
                        prefix="SensitiveInfoDetection options error",
                        mention_detect=True,
                    )
                )
        if not isinstance(self.characteristics, tuple):
            raise TypeError(
                "SensitiveInfoDetection.characteristics must be a tuple of strings"
            )
        for c in self.characteristics:
            if not isinstance(c, str):
                raise TypeError(
                    "SensitiveInfoDetection.characteristics entries must be strings"
                )

    def to_proto(self) -> decide_pb2.Rule:
        sir = decide_pb2.SensitiveInfoRule(mode=_mode_to_proto(self.mode))
        # Use .value for enum members; str() on str/Enum subclasses returns
        # "ClassName.MEMBER" rather than the value.
        sir.allow.extend(
            [
                e.value if isinstance(e, SensitiveInfoEntityType) else e
                for e in self.allow
            ]
        )
        sir.deny.extend(
            [
                e.value if isinstance(e, SensitiveInfoEntityType) else e
                for e in self.deny
            ]
        )
        return decide_pb2.Rule(sensitive_info=sir)


@dataclass(frozen=True, slots=True)
class Filter(RuleSpec):
    """Expression-based request filter rule configuration.

    Prefer the ``filter_request()`` factory function over constructing this directly.
    """

    mode: Mode
    allow: tuple[str, ...] = ()
    deny: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("Filter.mode must be a Mode enum")
        for seq, name in ((self.allow, "allow"), (self.deny, "deny")):
            if not isinstance(seq, tuple):
                raise TypeError(f"Filter.{name} must be a tuple of strings")
            for item in seq:
                if not isinstance(item, str):
                    raise TypeError(f"Filter.{name} entries must be strings")
                if item == "":
                    raise ValueError(f"Filter.{name} entries cannot be empty strings")
        if self.allow and self.deny:
            raise ValueError(
                "Filter: expressions must be passed in either allow or deny, not both"
            )
        if not self.allow and not self.deny:
            raise ValueError(
                "Filter: one or more expressions must be passed in allow or deny"
            )

    def to_proto(self) -> decide_pb2.Rule:
        fr = decide_pb2.FilterRule(mode=_mode_to_proto(self.mode))
        fr.allow.extend(self.allow)
        fr.deny.extend(self.deny)
        return decide_pb2.Rule(filter=fr)


class EmailType(str, Enum):
    """Email address classifier types used by ``validate_email()``.

    Pass these values in the ``allow`` or ``deny`` lists of
    ``validate_email()`` to filter email addresses by type.

    Example::

        from arcjet import validate_email, EmailType, Mode

        rules = [
            validate_email(
                mode=Mode.LIVE,
                deny=[EmailType.DISPOSABLE, EmailType.INVALID],
            )
        ]
    """

    DISPOSABLE = "DISPOSABLE"
    """Addresses from temporary or throw-away email providers."""

    FREE = "FREE"
    """Addresses from free email providers (e.g. Gmail, Yahoo Mail)."""

    NO_MX_RECORDS = "NO_MX_RECORDS"
    """Domains with no valid MX DNS records — mail cannot be delivered."""

    NO_GRAVATAR = "NO_GRAVATAR"
    """Addresses with no associated Gravatar profile."""

    INVALID = "INVALID"
    """Addresses that fail syntax or format validation."""


@dataclass(frozen=True, slots=True)
class EmailValidation(RuleSpec):
    """Email validation rule configuration.

    Prefer the ``validate_email()`` factory function over constructing this directly.
    """

    mode: Mode
    deny: tuple[EmailType, ...] | None = None
    allow: tuple[EmailType, ...] | None = None
    require_top_level_domain: bool = True
    allow_domain_literal: bool = False
    characteristics: tuple[str, ...] = ()

    def __post_init__(self):
        if not isinstance(self.mode, Mode):
            raise TypeError("EmailValidation.mode must be a Mode enum")
        if self.allow is not None and self.deny is not None:
            raise ValueError(
                "EmailValidation options error: `allow` and `deny` cannot be provided together"
            )
        if self.allow is None and self.deny is None:
            raise ValueError(
                "EmailValidation options error: either `allow` or `deny` must be specified"
            )
        for seq, name in ((self.allow, "allow"), (self.deny, "deny")):
            if seq is None:
                continue
            if not isinstance(seq, tuple):
                raise TypeError(f"EmailValidation.{name} must be a tuple of EmailType")
            for item in seq:
                if not isinstance(item, EmailType):
                    raise TypeError(
                        f"EmailValidation.{name} entries must be EmailType enums"
                    )
        if not isinstance(self.characteristics, tuple):
            raise TypeError(
                "EmailValidation.characteristics must be a tuple of strings"
            )
        for c in self.characteristics:
            if not isinstance(c, str):
                raise TypeError(
                    "EmailValidation.characteristics entries must be strings"
                )

    def to_proto(self) -> decide_pb2.Rule:
        er = decide_pb2.EmailRule(
            mode=_mode_to_proto(self.mode),
            require_top_level_domain=bool(self.require_top_level_domain),
            allow_domain_literal=bool(self.allow_domain_literal),
        )
        er.allow.extend([_email_type_to_proto(t.value) for t in (self.allow or ())])
        er.deny.extend([_email_type_to_proto(t.value) for t in (self.deny or ())])
        # Do not set version explicitly; server will use the latest
        return decide_pb2.Rule(email=er)


def _email_type_to_proto(value: str) -> decide_pb2.EmailType:
    v = (value or "").upper()
    mapping = {
        "DISPOSABLE": decide_pb2.EMAIL_TYPE_DISPOSABLE,
        "FREE": decide_pb2.EMAIL_TYPE_FREE,
        "NO_MX_RECORDS": decide_pb2.EMAIL_TYPE_NO_MX_RECORDS,
        "NO_GRAVATAR": decide_pb2.EMAIL_TYPE_NO_GRAVATAR,
        "INVALID": decide_pb2.EMAIL_TYPE_INVALID,
    }
    if v.startswith("EMAIL_TYPE_"):
        # Allow power users to pass enum names directly
        v2 = v
        for k in mapping:
            if v2 == f"EMAIL_TYPE_{k}":
                return mapping[k]
    if v in mapping:
        return mapping[v]
    raise ValueError(
        f"Unknown email type: {value!r}. Expected one of {sorted(mapping)}"
    )


def _coerce_mode(mode: Union[str, Mode]) -> Mode:
    if isinstance(mode, Mode):
        return mode
    m = str(mode).upper()
    if m in ("LIVE", "DRY_RUN", "DRYRUN", "DRY-RUN"):
        return Mode.LIVE if m == "LIVE" else Mode.DRY_RUN
    raise ValueError(f"Unknown mode: {mode!r}")


def _require_allow_xor_deny(
    allow: object | None,
    deny: object | None,
    *,
    name: str,
) -> None:
    """Reject allow+deny together or neither, matching the JS SDK builders."""
    if allow is not None and deny is not None:
        raise ValueError(
            f"`{name}` options error: `allow` and `deny` cannot be provided together"
        )
    if allow is None and deny is None:
        raise ValueError(
            f"`{name}` options error: either `allow` or `deny` must be specified"
        )


def shield(*, mode: Union[str, Mode], characteristics: Sequence[str] = ()) -> Shield:
    """Protect your app against common attacks such as SQL injection, XSS, and CSRF.

    Shield analyzes each request server-side and blocks those that match known
    attack patterns. It requires no additional configuration beyond setting the
    enforcement mode.

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.
        characteristics: Request attributes used to fingerprint the client
            (e.g. ``["ip.src"]``). Defaults to IP address.

    Returns:
        A ``Shield`` rule to include in the ``rules`` list of ``arcjet()``.

    Example::

        from arcjet import arcjet, shield, Mode

        aj = arcjet(
            key="ajkey_...",
            rules=[shield(mode=Mode.LIVE)],
        )
    """
    return Shield(mode=_coerce_mode(mode), characteristics=tuple(characteristics))


def detect_prompt_injection(*, mode: Union[str, Mode]) -> PromptInjectionDetection:
    """Detect prompt injection attacks in user messages.

    Analyzes messages for prompt injection attempts where users try to override
    or manipulate AI system prompts. Requires passing
    ``detect_prompt_injection_message=`` to ``protect()`` when this rule is
    configured.

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.

    Returns:
        A ``PromptInjectionDetection`` rule to include in the ``rules`` list of
        ``arcjet()``.

    Example::

        from arcjet import arcjet, detect_prompt_injection, Mode

        aj = arcjet(
            key="ajkey_...",
            rules=[detect_prompt_injection(mode=Mode.LIVE)],
        )

        # In your route handler, pass the user message:
        decision = await aj.protect(request, detect_prompt_injection_message=user_input)
        if decision.is_denied():
            # Handle detected prompt injection
            return {"error": "Invalid message"}, 400
    """
    return PromptInjectionDetection(mode=_coerce_mode(mode))


def _coerce_bot_categories(
    items: Iterable[Union[str, BotCategory]],
) -> Tuple[BotSpecifier, ...]:
    out: list[BotSpecifier] = []
    for it in items:
        if isinstance(it, BotCategory):
            out.append(it)
            continue
        v = str(it)
        for bc in BotCategory:
            if bc.value == v or bc.name == v.upper():
                out.append(bc)
                break
        else:
            # Allow arbitrary bot names as strings (e.g., "OPENAI_CRAWLER_SEARCH")
            out.append(v)
    return tuple(out)


def detect_bot(
    *,
    mode: Union[str, Mode],
    allow: Sequence[Union[str, BotCategory]] | None = None,
    deny: Sequence[Union[str, BotCategory]] | None = None,
) -> BotDetection:
    """Detect and filter automated bot traffic.

    Configure an allowlist or a denylist of bot categories and/or named bots:

    - If ``allow`` is non-empty: only the listed bots are permitted; all other
      bots are denied.
    - If ``deny`` is non-empty: only the listed bots are blocked; all other
      bots are allowed.
    - Both lists accept ``BotCategory`` enum values and arbitrary bot-name
      strings (e.g. ``"CURL"``). See
      https://docs.arcjet.com/bot-protection/identifying-bots for the full
      list of named bots.
    - Signed bots use the same known names, such as ``"CHATGPT_AGENT"``.
      A custom signing operator can be named by
      ``"SIGNED_BOT:https://bot.example.com/.well-known/http-message-signatures-directory"``.
      Arcjet Cloud verifies the signature.

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.
        allow: Bots to permit. All other bots are denied. An empty list
            denies every bot. Do not combine with ``deny``.
        deny: Bots to block. All other bots are allowed. Do not combine
            with ``allow``. Exactly one of ``allow`` or ``deny`` must be
            provided.

    Returns:
        A ``BotDetection`` rule to include in the ``rules`` list of
        ``arcjet()``.

    Example::

        from arcjet import detect_bot, BotCategory, Mode

        rules = [
            detect_bot(
                mode=Mode.LIVE,
                # Allow search engines and a specific AI bot; block everything else
                allow=[BotCategory.SEARCH_ENGINE, "CURL"],
            )
        ]
    """
    _require_allow_xor_deny(allow, deny, name="detect_bot")
    return BotDetection(
        mode=_coerce_mode(mode),
        allow=_coerce_bot_categories(allow) if allow is not None else None,
        deny=_coerce_bot_categories(deny) if deny is not None else None,
    )


def token_bucket(
    *,
    mode: Union[str, Mode],
    refill_rate: int,
    interval: int,
    capacity: int,
    characteristics: Sequence[str] = (),
) -> TokenBucket:
    """Rate-limit requests using the token bucket algorithm.

    Each client starts with a full bucket of tokens. Every call to
    ``protect(..., requested=N)`` consumes N tokens. Tokens are replenished at
    ``refill_rate`` per ``interval`` seconds up to ``capacity``. Requests are
    denied when the bucket is empty.

    When this rule is configured, pass ``requested=N`` to ``protect()`` to
    specify how many tokens each request costs (defaults to 1).

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.
        refill_rate: Number of tokens added to the bucket each interval.
        interval: How often (in seconds) tokens are refilled.
        capacity: Maximum number of tokens the bucket can hold.
        characteristics: Request attributes used to identify the client for
            per-client tracking (e.g. ``["ip.src"]``). Defaults to IP
            address. See https://docs.arcjet.com/fingerprints.

    Returns:
        A ``TokenBucket`` rule to include in the ``rules`` list of
        ``arcjet()``.

    Example::

        from arcjet import token_bucket, Mode

        rules = [
            token_bucket(
                mode=Mode.LIVE,
                refill_rate=5,   # add 5 tokens every 10 seconds
                interval=10,
                capacity=10,     # max 10 tokens in the bucket
            )
        ]
        # Then call protect() with a cost per request:
        # decision = await aj.protect(request, requested=1)
    """
    # Basic validation before constructing dataclass for clearer errors
    for name, val in (
        ("refill_rate", refill_rate),
        ("interval", interval),
        ("capacity", capacity),
    ):
        if not isinstance(val, int) or val <= 0:
            raise ValueError(f"token_bucket: {name} must be a positive integer")
    return TokenBucket(
        mode=_coerce_mode(mode),
        refill_rate=refill_rate,
        interval=interval,
        capacity=capacity,
        characteristics=tuple(characteristics),
        algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
    )


def fixed_window(
    *,
    mode: Union[str, Mode],
    max: int,
    window: int,
    characteristics: Sequence[str] = (),
) -> FixedWindow:
    """Rate-limit requests using the fixed window algorithm.

    Counts requests in fixed time windows of ``window`` seconds. Once a client
    reaches ``max`` requests within a window, subsequent requests are denied
    until the window resets. Note that request bursts can occur at window
    boundaries — use ``sliding_window()`` to avoid this.

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.
        max: Maximum number of requests allowed per window.
        window: Window duration in seconds.
        characteristics: Request attributes used to identify the client for
            per-client tracking (e.g. ``["ip.src"]``). Defaults to IP
            address. See https://docs.arcjet.com/fingerprints.

    Returns:
        A ``FixedWindow`` rule to include in the ``rules`` list of
        ``arcjet()``.

    Example::

        from arcjet import fixed_window, Mode

        rules = [fixed_window(mode=Mode.LIVE, max=100, window=60)]
    """
    if not isinstance(max, int) or max <= 0:
        raise ValueError("fixed_window: max must be a positive integer")
    if not isinstance(window, int) or window <= 0:
        raise ValueError("fixed_window: window must be a positive integer (seconds)")
    return FixedWindow(
        mode=_coerce_mode(mode),
        max=max,
        window_in_seconds=window,
        characteristics=tuple(characteristics),
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
    )


def sliding_window(
    *,
    mode: Union[str, Mode],
    max: int,
    interval: int,
    characteristics: Sequence[str] = (),
) -> SlidingWindow:
    """Rate-limit requests using the sliding window algorithm.

    Counts requests in a rolling time window of ``interval`` seconds. Unlike
    ``fixed_window()``, the window slides continuously which prevents request
    bursts at window boundaries.

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.
        max: Maximum number of requests allowed per window.
        interval: Window duration in seconds.
        characteristics: Request attributes used to identify the client for
            per-client tracking (e.g. ``["ip.src"]``). Defaults to IP
            address. See https://docs.arcjet.com/fingerprints.

    Returns:
        A ``SlidingWindow`` rule to include in the ``rules`` list of
        ``arcjet()``.

    Example::

        from arcjet import sliding_window, Mode

        rules = [sliding_window(mode=Mode.LIVE, max=100, interval=60)]
    """
    if not isinstance(max, int) or max <= 0:
        raise ValueError("sliding_window: max must be a positive integer")
    if not isinstance(interval, int) or interval <= 0:
        raise ValueError(
            "sliding_window: interval must be a positive integer (seconds)"
        )
    return SlidingWindow(
        mode=_coerce_mode(mode),
        max=max,
        interval=interval,
        characteristics=tuple(characteristics),
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
    )


def _coerce_email_types(
    items: Iterable[Union[str, EmailType]],
) -> Tuple[EmailType, ...]:
    out: list[EmailType] = []
    for it in items:
        if isinstance(it, EmailType):
            out.append(it)
        else:
            v = str(it).upper()
            try:
                out.append(EmailType[v])
            except KeyError:
                try:
                    out.append(EmailType(v))
                except Exception:
                    raise ValueError(f"Unknown email type: {it!r}") from None
    return tuple(out)


def validate_email(
    *,
    mode: Union[str, Mode],
    deny: Sequence[Union[str, EmailType]] | None = None,
    allow: Sequence[Union[str, EmailType]] | None = None,
    require_top_level_domain: bool = True,
    allow_domain_literal: bool = False,
) -> EmailValidation:
    """Validate and verify email addresses on signup or form submission.

    Checks the email passed to ``protect(email=...)`` against configurable
    criteria. Use ``deny`` to block specific email types (e.g. disposable
    addresses), or ``allow`` to restrict to only certain types. An empty
    ``allow`` list permits no email types.

    When this rule is configured, you **must** pass ``email=...`` to every
    ``protect()`` call, otherwise an ``ArcjetMisconfiguration`` is raised.

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.
        deny: Email types to reject. Common choices: ``EmailType.DISPOSABLE``,
            ``EmailType.INVALID``, ``EmailType.NO_MX_RECORDS``. Exactly one of
            ``allow`` or ``deny`` must be provided.
        allow: Email types to permit. All other types are rejected.
        require_top_level_domain: Reject addresses without a valid TLD.
            Defaults to ``True``.
        allow_domain_literal: Allow IP-literal domain addresses such as
            ``user@[192.0.2.1]``. Defaults to ``False``.

    Returns:
        An ``EmailValidation`` rule to include in the ``rules`` list of
        ``arcjet()``.

    Example::

        from arcjet import validate_email, EmailType, Mode

        rules = [
            validate_email(
                mode=Mode.LIVE,
                deny=[EmailType.DISPOSABLE, EmailType.INVALID],
            )
        ]
        # Then pass the email address on each protect() call:
        # decision = await aj.protect(request, email="alice@example.com")
    """
    _require_allow_xor_deny(allow, deny, name="validate_email")
    return EmailValidation(
        mode=_coerce_mode(mode),
        deny=_coerce_email_types(deny) if deny is not None else None,
        allow=_coerce_email_types(allow) if allow is not None else None,
        require_top_level_domain=require_top_level_domain,
        allow_domain_literal=allow_domain_literal,
    )


def detect_sensitive_info(
    *,
    mode: Union[str, Mode],
    allow: Sequence[Union[str, SensitiveInfoEntityType]] = (),
    deny: Sequence[Union[str, SensitiveInfoEntityType]] = (),
    context_window_size: int | None = None,
    detect: Callable[[list[str]], Sequence[str | None]] | None = None,
    characteristics: Sequence[str] = (),
    backend: SensitiveInfoBackend | None = None,
) -> SensitiveInfoDetection:
    """Detect sensitive information (PII) in request content.

    Scans the content passed to ``protect(sensitive_info_value=...)`` for
    sensitive data like names, addresses, email addresses, phone numbers, and
    government/financial identifiers. Use ``deny`` to block requests
    containing specific entity types, or ``allow`` to permit only certain
    types.

    Pass ``backend=rampart()`` from ``arcjet-sensitive-info-rampart``
    (``pip install "arcjet[sensitive-info-rampart]"``) to run detection with
    the on-device Rampart NER model. This is the recommended configuration.

    When this rule is configured, you **must** pass
    ``sensitive_info_value=...`` to every ``protect()`` call, otherwise
    the rule is silently skipped.

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.
        allow: Entity types to permit. All other detected types are denied.
        deny: Entity types to deny.
        context_window_size: Optional context window size for detection.
        detect: Optional custom detection callback. Not used by the Rampart
            backend; add a Rampart recognizer instead.
        characteristics: Optional characteristics for rate limiting.
        backend: Detection backend. Use
            ``arcjet_sensitive_info_rampart.rampart()``.

    Returns:
        A ``SensitiveInfoDetection`` rule to include in the ``rules`` list
        of ``arcjet()``.

    Example::

        from arcjet import detect_sensitive_info, SensitiveInfoEntityType, Mode
        from arcjet_sensitive_info_rampart import rampart

        rules = [
            detect_sensitive_info(
                mode=Mode.LIVE,
                deny=[
                    SensitiveInfoEntityType.EMAIL,
                    SensitiveInfoEntityType.CREDIT_CARD_NUMBER,
                    SensitiveInfoEntityType.GIVEN_NAME,
                ],
                backend=rampart(),
            )
        ]
        # Then pass the content to scan on each protect() call:
        # decision = await aj.protect(request, sensitive_info_value="...")
    """
    allow_tuple: tuple[SensitiveInfoSpecifier, ...] = tuple(
        e if isinstance(e, SensitiveInfoEntityType) else str(e) for e in allow
    )
    deny_tuple: tuple[SensitiveInfoSpecifier, ...] = tuple(
        e if isinstance(e, SensitiveInfoEntityType) else str(e) for e in deny
    )

    # A configured backend handles its own supported entity types, and a custom
    # `detect` function can identify anything the caller lists. Without either,
    # only the default (WASM) backend runs, which detects EMAIL, PHONE_NUMBER,
    # IP_ADDRESS, and CREDIT_CARD_NUMBER. Listing any other built-in type in that
    # case can never match, so surface it as a configuration error rather than
    # silently doing nothing.
    if backend is None and detect is None:
        unsupported = unsupported_backend_only_types(
            e.value if isinstance(e, SensitiveInfoEntityType) else e
            for e in (*allow_tuple, *deny_tuple)
        )
        if unsupported:
            raise ValueError(
                backend_only_error_message(
                    unsupported,
                    prefix="detect_sensitive_info() options error",
                    mention_detect=True,
                )
            )

    return SensitiveInfoDetection(
        mode=_coerce_mode(mode),
        allow=allow_tuple,
        deny=deny_tuple,
        context_window_size=context_window_size,
        detect=detect,
        characteristics=tuple(str(c) for c in characteristics),
        backend=backend,
    )


def filter_request(
    *,
    mode: Union[str, Mode],
    allow: Sequence[str] = (),
    deny: Sequence[str] = (),
) -> Filter:
    """Filter requests using expression-based rules.

    Evaluate Wireshark-like filter expressions against request properties
    (IP, headers, path, method, etc.) and locally-provided fields. Use
    ``allow`` to permit requests matching any expression (deny everything
    else), or ``deny`` to block matching requests (allow everything else).

    Expressions reference request fields with dot notation, e.g.:

    - ``'ip.src == "1.2.3.4"'``
    - ``'http.host == "example.com"'``
    - ``'http.request.uri.path contains "/admin"'``

    See https://docs.arcjet.com/filters/reference#expression-language for
    the full expression language reference and available fields.

    When this rule is configured, you can optionally pass
    ``filter_local={...}`` to ``protect()`` to provide additional fields
    available as ``local.<key>`` in expressions.

    Args:
        mode: Required. Enforcement mode with no default. ``Mode.LIVE``
            blocks matching requests; ``Mode.DRY_RUN`` logs matches without
            blocking. We do not silently default so a port cannot change
            observe-only vs live.
        allow: Expressions that allow a request when matched. All other
            requests are denied. Do not combine with ``deny``.
        deny: Expressions that deny a request when matched. All other
            requests are allowed. Do not combine with ``allow``.

    Returns:
        A ``Filter`` rule to include in the ``rules`` list of ``arcjet()``.

    Example::

        from arcjet import filter_request, Mode

        rules = [
            filter_request(
                mode=Mode.LIVE,
                deny=['ip.src == "1.2.3.4"'],
            )
        ]
    """
    return Filter(
        mode=_coerce_mode(mode),
        allow=tuple(str(e) for e in allow),
        deny=tuple(str(e) for e in deny),
    )


def protect_signup(
    *,
    rate_limit: Mapping[str, Any],
    bots: Mapping[str, Any],
    email: Mapping[str, Any],
) -> Tuple[SlidingWindow, BotDetection, EmailValidation]:
    """Signup protection: sliding window + bot detection + email validation.

    Sugar over the three rules the JS ``protectSignup`` helper composes.
    Returns a tuple you can unpack into ``arcjet(..., rules=...)``.

    Args:
        rate_limit: Options forwarded to ``sliding_window()``. Typical keys:
            ``mode``, ``max``, and ``interval``.
        bots: Options forwarded to ``detect_bot()``. Typical keys: ``mode``
            and either ``allow`` or ``deny``. Use ``allow=[]`` to block every
            detected bot.
        email: Options forwarded to ``validate_email()``. Typical keys:
            ``mode`` and either ``allow`` or ``deny``.

    Returns:
        ``(sliding_window, detect_bot, validate_email)`` rule specs.

    Example::

        from arcjet import (
            EmailType,
            Mode,
            arcjet,
            protect_signup,
        )

        aj = arcjet(
            key="ajkey_...",
            rules=[
                *protect_signup(
                    rate_limit={"mode": Mode.LIVE, "max": 5, "interval": 600},
                    bots={"mode": Mode.LIVE, "allow": []},
                    email={
                        "mode": Mode.LIVE,
                        "deny": [
                            EmailType.DISPOSABLE,
                            EmailType.INVALID,
                            EmailType.NO_MX_RECORDS,
                        ],
                    },
                )
            ],
        )
    """
    return (
        sliding_window(**rate_limit),
        detect_bot(**bots),
        validate_email(**email),
    )
