# Upgrading

## Next release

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
ignored. If card detection fails, card numbers are found with
`credit_card_recognizer` instead, even with `recognizers=()`. It uses a pattern
and the Luhn check, not the core issuer table. It misses some layouts card detection finds and reads some other numbers as
cards, so its cards are added like any other finding, classified by the rule,
and hide no other finding. When no denial of a built-in or listed type remains
and card numbers would be denied, the backend raises the card detection error
rather than return a clean result.
