# Upgrading

## 1.7.0

### Guard fails closed

A direct `guard()` or `guard_sync()` call now returns `DENY` with reason
`ERROR` when a required check has no result: a timeout, an unavailable
response, a missing or invalid `LIVE` rule verdict, or no registered client.
Before, these calls returned an `ALLOW` for which `has_failed_open()` was
`True`, so code that checked only `decision.conclusion == "DENY"` let the call
through.

`has_failed_open()` is `True` only when `conclusion` is `"ALLOW"`, so it is now
`False` for these failures. Code that blocks on
`decision.conclusion == "DENY" or decision.has_failed_open()` needs no change.
Code that blocks only on `has_failed_open()` must also block when `conclusion`
is `"DENY"`. To see which check failed, read `decision.error_results()`; each
entry has a `code` and a `message`.

Tool and action wrappers already blocked by default and still do. Set
`on_guard_error="allow"` on a wrapper to let an unavailable check through. A
Guard service denial or a `LIVE` rule denial still blocks. `DRY_RUN` checks and
`protect()` are unchanged. The README section "Migrating to fail-closed Guard"
has the details.

### Unknown sensitive info entity names raise `ValueError`

`detect_sensitive_info` (and `SensitiveInfoDetection`) now raise `ValueError`
when `allow` or `deny` lists a name that is not a built-in
`SensitiveInfoEntityType` and neither a `detect` function nor a `backend` is
configured. Before, such a name was accepted and matched nothing, so the rule
never denied it.

If the name is a misspelled built-in type, correct it, or use the enum:

```python
# Before: "CREDITCARD" matched nothing.
detect_sensitive_info(mode=Mode.LIVE, deny=["CREDITCARD"])

# After:
detect_sensitive_info(
    mode=Mode.LIVE,
    deny=[SensitiveInfoEntityType.CREDIT_CARD_NUMBER],
)
```

If the name is an intentional custom type, pass a `detect` function that returns
it, or a `backend` that detects it:

```python
def detect(tokens: list[str]) -> list[str | None]:
    return ["ACCOUNT_ID" if t.startswith("ACC-") else None for t in tokens]


detect_sensitive_info(mode=Mode.LIVE, deny=["ACCOUNT_ID"], detect=detect)
```

### Names that look like built-in types raise `ValueError`

A name in `allow` or `deny` that looks like a built-in type now raises
`ValueError`, even with a `detect` function or a `backend`. A name looks like a
built-in type when it matches one with case and punctuation ignored, or, at
five or more letters and digits, is a prefix of one or one typo away from it. Use the
built-in type, or give a custom type a name that is not close to a built-in
one.

### Email detection

The default detector reports an email only when its domain has a dot or is a
bracketed literal (`user@[192.0.2.1]`). An address with a single-label domain,
such as `user@localhost`, is no longer detected or redacted. Use a custom
`detect` function if you need to match such addresses.

### Card number detection

Card numbers are detected with the same definition the Arcjet server uses. Some
issuer ranges and lengths are now detected and some are not; see the release
notes for the list.

With `arcjet-sensitive-info-rampart`, card numbers come from the core package's
card detection. `credit_card_recognizer` is deprecated and no longer in
`default_recognizers`, and card labels from a recognizer or the model are
ignored. If card detection fails, the backend raises
`arcjet.SensitiveInfoIncompleteScanError`, carrying what the rest of the scan
denied. A custom backend can raise it too. The rule still denies those
entities, with the error as the reason.

A `detect_sensitive_info` rule that cannot scan its value (the WASM component
is unavailable, or the backend raises) is no longer skipped. The value is never
sent to Arcjet, so the server cannot detect what the local scan missed. In
`LIVE` mode, `protect()` turns an `ALLOW` from Arcjet into an `ERROR` decision
and lists the failed rule in its results. In `DRY_RUN` mode, the failed rule is
only listed.

For an `ERROR` decision, both `is_allowed()` and `is_denied()` are false. An
application that admits a request only when `is_allowed()` is true will now
block a request it previously admitted. To keep failing open, block only when
`is_denied()` is true, and log or alert on `is_error()`.
