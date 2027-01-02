# Changelog

## [0.7.0b5] - 2027-01-01

0.7.0b5: Add verify-receipt for QSG hybrid ML-DSA-65 + Ed25519 receipts. Clarify dual licensing and contribution terms.

### Fixed

- F1: `loads_strict`/`loads_bounded` decode strict UTF-8 and normalise every decode or `ValueError` to `StrictJSONError`, so non-UTF-8 input can no longer raise `UnicodeDecodeError`.
- F7: a leading UTF-8 BOM is rejected as `StrictJSONError` for both bytes and text input.
- F5: `verify_receipt_v2` rejects a signed timestamp more than `max_future_skew` (default 300 s) after `now` as "receipt timestamp is in the future".
- F6: `verify_receipt_v2` and `verify_checkpoint` reject top-level fields outside the signed set as "unexpected field <name>".
- F4: tests that need the optional `pqcrypto` backend skip in a base install instead of failing or aborting collection, and a base-install test asserts the exact install hint.
- F8: the suite-registry test loads `suites.json` from the installed package through `importlib.resources`.
- F2: the source distribution no longer ships `tests/`.
- F3: the source distribution includes `constraints/checkpoints.txt`, `CHANGELOG.md` and `SECURITY.md`.

## [0.7.0b4] - 2026-12-28

### Changed

- Clarified the local anti-rollback anchor file and noted that no independent
  external anchor exists today.
- Clarified the planned managed /v1/custody/ API and the /custody/
  documentation page.
- Documented the combiner as hybrid ML-KEM-768 + ECDH P-256 key establishment,
  SHA3-256 combiner.
- Updated the LICENSING.md link to its absolute GitHub URL.
- Added the Source, Issues and Changelog project URLs.
- Added the Python 3.13 classifier and bumped the version to 0.7.0b4.
