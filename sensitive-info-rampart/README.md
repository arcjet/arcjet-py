# `arcjet-sensitive-info-rampart`

[Arcjet][arcjet] helps developers protect their apps in just a few lines of
code. Implement rate limiting, bot protection, email verification, and defense
against common attacks.

This package is the recommended **detection backend** for Arcjet's
[sensitive information][sensitive-info] rule. It runs the on-device
[Rampart][rampart] named-entity-recognition model — a ~15&nbsp;MB quantized ONNX
model — so the rule can detect names, addresses, government/financial
identifiers, and contact details. Everything runs locally; no data leaves your
environment, and the model weights are bundled so nothing is fetched at
runtime.

## Installation

Install Arcjet with the `sensitive-info-rampart` extra, which pulls in this
package and its runtime dependencies (`onnxruntime`, `tokenizers`, `numpy`):

```shell
pip install "arcjet[sensitive-info-rampart]"
```

## Usage

Pass the backend to the `detect_sensitive_info` rule via its `backend` option.
The rest of the rule — `mode`, `allow`/`deny`, and the result shape — works as
documented for the rule.

```python
import os

from arcjet import arcjet, detect_sensitive_info, Mode
from arcjet_sensitive_info_rampart import rampart

aj = arcjet(
    key=os.environ["ARCJET_KEY"],
    rules=[
        detect_sensitive_info(
            mode=Mode.LIVE,
            # Every Rampart entity is a built-in type.
            deny=["EMAIL", "GIVEN_NAME", "SURNAME", "STREET_NAME", "SSN"],
            backend=rampart(),
        ),
    ],
)

decision = await aj.protect(
    request,
    sensitive_info_value="My name is Alex Rivera and my SSN is 472-81-0094.",
)
```

It also works with `arcjet.guard`:

```python
from arcjet.guard import LocalDetectSensitiveInfo
from arcjet_sensitive_info_rampart import rampart

sensitive = LocalDetectSensitiveInfo(deny=["GIVEN_NAME", "SSN"], backend=rampart())
```

## Detected entities

The model detects: `GIVEN_NAME`, `SURNAME`, `EMAIL`, `PHONE_NUMBER`, `URL`,
`TAX_ID`, `BANK_ACCOUNT`, `ROUTING_NUMBER`, `GOVERNMENT_ID`, `PASSPORT`,
`DRIVERS_LICENSE`, `BUILDING_NUMBER`, `STREET_NAME`, `SECONDARY_ADDRESS`,
`CITY`, `STATE`, and `ZIP_CODE`.

Deterministic recognizers additionally detect `EMAIL`, `URL`, `IP_ADDRESS`, and
`SSN`. Labelled candidates cover 6–17 digit bank accounts, checksum-valid
ABA routing numbers, numbered apartment or suite units, and named US states
in a state field. These candidates retain the exact value span; an ABA checksum
does not prove that a number was issued. Phone numbers are left to the model because their digit shape
overlaps with financial and government identifiers. On overlapping text the
recognizer result wins over the model. A card is always kept and a span inside
it is dropped; a span that only partly overlaps a card is kept alongside it.

`CREDIT_CARD_NUMBER` is detected by Arcjet's own card detection from the core
`arcjet` package, the same as the default backend, whatever recognizers are
configured. The model's card labels are not used. If card detection, the
model or a recognizer fails, the backend raises
`arcjet.SensitiveInfoIncompleteScanError`, carrying what the rest of the scan
denied. In `LIVE` mode the rule still denies those, with the error as the
reason, and with nothing denied `protect()` returns an `ERROR` decision rather
than a clean allow. In `DRY_RUN` mode the failure is listed in the decision's
results and the decision is unchanged.

### Phone recognizer migration

The default recognizer set no longer includes the deterministic phone
recognizer. Phone numbers are detected by the model by default, reducing false
positives for bank accounts, routing numbers, and government identifiers. If
you intentionally relied on the previous deterministic behavior, opt back in
with `RampartOptions(recognizers=(*default_recognizers, phone_recognizer))`.

The full set is exported as `rampart_entities`:

```python
from arcjet_sensitive_info_rampart import rampart, rampart_entities

detect_sensitive_info(deny=list(rampart_entities), backend=rampart())
```

## Options

```python
from arcjet_sensitive_info_rampart import RampartOptions, default_recognizers, rampart

rampart(
    RampartOptions(
        # Minimum confidence for a model token to count (default: 0.5).
        threshold=0.6,
        # ONNX Runtime execution providers (default: ("CPUExecutionProvider",)).
        providers=("CPUExecutionProvider",),
        # Add or replace the deterministic recognizers. This is the extension
        # point for custom detection with this backend.
        recognizers=(*default_recognizers, my_recognizer),
        # Max characters scanned per request (default: DEFAULT_MAX_INPUT_CHARS,
        # i.e. 100_000). Must be a positive int. The rule denies longer input
        # without scanning it. See "Limiting input size" below.
        max_input_chars=100_000,
    )
)
```

The model loads once on first use and is reused for every request. The
token-based `detect` callback of the `detect_sensitive_info` rule is not used by
this backend; add a recognizer instead.

### Limiting input size

Inference is synchronous and its cost grows with the input length, so an
unbounded value is a denial-of-service vector. By default the backend scans at
most `DEFAULT_MAX_INPUT_CHARS` (100,000) characters per request. Characters are
counted as Python string length (code points), not bytes.

The backend exposes its limit as `max_input_chars`. The `detect_sensitive_info`
rule and `arcjet.guard` sensitive info detection deny input over the limit
without running the model, and log a warning with the length and the limit
(never the text). The input is not truncated and allowed, because the part
past the limit would go unscanned. With `protect()`, the denial has an `ERROR`
reason that gives the input length and the limit; in `DRY_RUN` mode it is
logged but not enforced.

If you call the backend's `detect()` method directly, it still scans only the
first `max_input_chars` characters and logs a warning, so treat that result as
incomplete.

`max_input_chars` must be a positive `int`; other values raise an error when
you create `RampartOptions`. Raise the limit to accept larger payloads (at the
cost of latency), or lower it to tighten the per-request bound:

```python
from arcjet_sensitive_info_rampart import (
    DEFAULT_MAX_INPUT_CHARS,
    RampartOptions,
    rampart,
)

# Scan up to 500k characters instead of the default 100k.
backend = rampart(RampartOptions(max_input_chars=500_000))

# Or tighten it for a latency-sensitive path.
strict = rampart(RampartOptions(max_input_chars=10_000))

print(DEFAULT_MAX_INPUT_CHARS)  # 100000
```

### Longer text and PHI

Rampart suits typical request fields. For longer text, raise `max_input_chars`
when the extra latency fits your budget, or send the text as a `SERVER` input
to the server-side sensitive information detector in an
[agent guard policy](https://docs.arcjet.com/guards/remote-policies#detectors),
which screens values up to about 100 KB. Only the server-side detector detects
the [PHI types](https://docs.arcjet.com/sensitive-info/phi), such as medical
record numbers, so screen PHI with a server input.

The server-side detector allows up to 3 seconds to screen a value over 2 KB,
and a live rule fails closed if the scan doesn't finish. Set `timeout_ms` on
`launch_arcjet()` above `3000` (the default is `2000`) so the client doesn't
stop waiting first, and deny when `decision.has_failed_open()` is `True`.

Each `guard()` call screens up to two `SERVER` inputs longer than 2 KB, and a
third fails a live rule closed. To screen text longer than about 100 KB, split
it into parts and screen each part in its own call.

> [!NOTE]
> Inference runs synchronously in the request path, so its latency affects
> request handling. The model performs best on Latin-script text; see the
> [model card][rampart] for accuracy and language details.

## License

The source code of this package is licensed under the
[Apache License, Version 2.0][apache-license] © [Arcjet Labs, Inc.][arcjet]

### Bundled model

This package bundles the [Rampart][rampart] model and its tokenizer/configuration
files (under `src/arcjet_sensitive_info_rampart/models/rampart/`), which are a
separate work:

> "Rampart: Client-side PII redaction for AI assistants" by
> [National Design Studio][rampart], Copyright 2026 National Design Studio,
> licensed under [CC BY 4.0][cc-by-4]. The files are redistributed unmodified.

The full model license is in
[`models/rampart/LICENSE`](./src/arcjet_sensitive_info_rampart/models/rampart/LICENSE)
and the attribution is recorded in [`NOTICE`](./NOTICE). If you redistribute this
package or the model files, retain that attribution as required by CC BY 4.0.

[arcjet]: https://arcjet.com
[sensitive-info]: https://docs.arcjet.com/sensitive-info
[rampart]: https://huggingface.co/nationaldesignstudio/rampart
[apache-license]: http://www.apache.org/licenses/LICENSE-2.0
[cc-by-4]: https://creativecommons.org/licenses/by/4.0/
