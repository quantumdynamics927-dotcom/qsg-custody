"""Transition statement and the v1 cutoff ``T``.

The statement says: the old S-LEGACY-V1 key handed over to this list of new
keys, and from ``T`` on its receipts are no longer accepted. It is signed by the
old suite (ML-DSA-65 + Ed25519) and by every new key, all over the same message
with context ``QSG-TRANSITION-v1``::

    version | old_key_id | new_key_ids | T | issued_at

``new_key_ids`` is one length-prefixed field holding a 4-byte big-endian count
followed by each identifier, length-prefixed. ``T`` is one length-prefixed field
holding the canonical timestamp, or empty when unset, so "no cutoff" and "a
cutoff at the epoch" can never collide.

``T`` is configuration, and it is unset by default: with no cutoff the v1
verifier behaves exactly as it did before this module existed. When a cutoff is
configured, a v1 receipt is accepted only if both signatures verify and its
timestamp is strictly before ``T``; at or after ``T`` it is rejected.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any, Final

from .encoding import (
    EncodingError,
    decode_hex,
    encode_hex,
    is_canonical_timestamp,
    lp,
    lp_text,
    parse_timestamp,
    uint32be,
)
from .keys import KeySet
from .registry import SuiteRegistryError

__all__ = [
    "CUTOFF_ENV",
    "LEGACY_KEY_ID_SHA3",
    "STATEMENT_PURPOSE",
    "STATEMENT_VERSION",
    "build_transition_message",
    "cutoff_from_env",
    "verify_transition",
    "verify_v1_with_cutoff",
]

STATEMENT_VERSION: Final = "1"
STATEMENT_PURPOSE: Final = "transition"
CUTOFF_ENV: Final = "QSG_CUSTODY_V1_CUTOFF"
LEGACY_KEY_ID_SHA3: Final = "533ec8c71e7c0269e96daea18ff36644"

REQUIRED_FIELDS: Final = (
    "v",
    "old_key_id",
    "new_key_ids",
    "T",
    "issued_at",
    "signatures_old",
    "signatures_new",
)


def _new_key_ids_field(new_key_ids: Sequence[bytes]) -> bytes:
    material = uint32be(len(new_key_ids))
    for key_id in new_key_ids:
        material += lp(bytes(key_id))
    return material


def build_transition_message(
    old_key_id: bytes,
    new_key_ids: Sequence[bytes],
    cutoff: str | None,
    issued_at: str,
) -> bytes:
    """Build the message every signer of the statement signs.

    ``cutoff`` is ``None`` when T is unset; otherwise it must already be in the
    canonical ``YYYY-MM-DDTHH:MM:SSZ`` form.
    """
    if cutoff is not None and not is_canonical_timestamp(cutoff):
        raise EncodingError("T is not in YYYY-MM-DDTHH:MM:SSZ form")
    return b"".join(
        (
            lp_text(STATEMENT_VERSION),
            lp(bytes(old_key_id)),
            lp(_new_key_ids_field(new_key_ids)),
            lp(b"" if cutoff is None else cutoff.encode("ascii")),
            lp_text(issued_at),
        )
    )


def cutoff_from_env(environ: Mapping[str, str] | None = None) -> datetime | None:
    """Read ``QSG_CUSTODY_V1_CUTOFF``; ``None`` when unset or empty.

    A set but malformed value raises: silently ignoring a typo would leave v1
    receipts accepted past the cutover the operator believes is configured.
    """
    source = os.environ if environ is None else environ
    raw = source.get(CUTOFF_ENV, "").strip()
    if not raw:
        return None
    if not is_canonical_timestamp(raw):
        raise EncodingError(
            f"{CUTOFF_ENV} must be YYYY-MM-DDTHH:MM:SSZ, got {raw!r}"
        )
    return parse_timestamp(raw)


def verify_transition(statement: Any, keyset: KeySet) -> tuple[bool, str]:
    """Verify the old key's signature and every new key's signature."""
    if not isinstance(statement, dict):
        return False, "statement must be a JSON object"
    if not isinstance(keyset, KeySet):
        return False, "keyset must be a KeySet"
    for name in REQUIRED_FIELDS:
        if name not in statement:
            return False, f"missing field {name}"

    if statement["v"] != STATEMENT_VERSION:
        return False, "unsupported statement version"
    if not is_canonical_timestamp(statement["issued_at"]):
        return False, "issued_at is not in YYYY-MM-DDTHH:MM:SSZ form"
    cutoff = statement["T"]
    if cutoff is not None and not is_canonical_timestamp(cutoff):
        return False, "T is not in YYYY-MM-DDTHH:MM:SSZ form"

    try:
        old_key_id = decode_hex(statement["old_key_id"], "old_key_id")
    except EncodingError as exc:
        return False, str(exc)
    if len(old_key_id) != 16:
        return False, "old_key_id must be 16 bytes"

    raw_new = statement["new_key_ids"]
    if not isinstance(raw_new, list) or not raw_new:
        return False, "new_key_ids must be a non-empty array"
    new_key_ids: list[bytes] = []
    for position, item in enumerate(raw_new):
        try:
            key_id = decode_hex(item, f"new_key_ids[{position}]")
        except EncodingError as exc:
            return False, str(exc)
        if len(key_id) != 16:
            return False, f"new_key_ids[{position}] must be 16 bytes"
        new_key_ids.append(key_id)
    if len(set(new_key_ids)) != len(new_key_ids):
        return False, "new_key_ids contains a duplicate"

    old_entry = keyset.get(old_key_id)
    if old_entry is None:
        return False, "unknown old_key_id"
    try:
        if old_entry.recomputed_key_id() != old_entry.key_id:
            return False, "old_key_id does not match its recomputed value"
        old_suite = old_entry.suite
    except SuiteRegistryError as exc:
        return False, str(exc)
    if old_suite.definition.suite_id != "S-LEGACY-V1":
        return False, "old_key_id is not an S-LEGACY-V1 key"
    if not old_entry.usages_allowed(STATEMENT_PURPOSE):
        return False, f"old key status {old_entry.status!r} does not allow a transition"

    try:
        message = build_transition_message(old_key_id, new_key_ids, cutoff, statement["issued_at"])
    except (EncodingError, UnicodeEncodeError):
        return False, "malformed statement"

    raw_old = statement["signatures_old"]
    if not isinstance(raw_old, dict) or set(raw_old) != set(old_suite.definition.algorithms):
        return False, "signatures_old must name exactly ML-DSA-65 and Ed25519"
    try:
        old_signatures = {
            name: decode_hex(raw_old[name], f"signatures_old[{name}]")
            for name in old_suite.definition.algorithms
        }
    except EncodingError as exc:
        return False, str(exc)
    ok, reason = old_suite.verify(
        STATEMENT_PURPOSE, message, old_signatures, old_entry.public_keys
    )
    if not ok:
        return False, f"old key: {reason}"

    raw_new_signatures = statement["signatures_new"]
    if not isinstance(raw_new_signatures, dict):
        return False, "signatures_new must be a JSON object"
    expected_ids = {encode_hex(key_id) for key_id in new_key_ids}
    if set(raw_new_signatures) != expected_ids:
        return False, "signatures_new must cover exactly the new_key_ids"

    for key_id in new_key_ids:
        entry = keyset.get(key_id)
        if entry is None:
            return False, f"unknown new key_id {encode_hex(key_id)}"
        try:
            if entry.recomputed_key_id() != entry.key_id:
                return False, "new key_id does not match its recomputed value"
            suite = entry.suite
        except SuiteRegistryError as exc:
            return False, str(exc)
        if suite.definition.suite_id == "S-LEGACY-V1":
            return False, "a new key may not be an S-LEGACY-V1 key"
        if not entry.usages_allowed(STATEMENT_PURPOSE):
            return False, f"new key status {entry.status!r} does not allow a transition"

        raw = raw_new_signatures[encode_hex(key_id)]
        if not isinstance(raw, dict) or set(raw) != set(suite.definition.algorithms):
            return False, (
                f"signature for {encode_hex(key_id)} must name exactly "
                + ", ".join(suite.definition.algorithms)
            )
        try:
            signatures = {
                name: decode_hex(raw[name], f"signatures_new[{name}]")
                for name in suite.definition.algorithms
            }
        except EncodingError as exc:
            return False, str(exc)
        ok, reason = suite.verify(STATEMENT_PURPOSE, message, signatures, entry.public_keys)
        if not ok:
            return False, f"new key {encode_hex(key_id)}: {reason}"

    return True, "valid"


def verify_v1_with_cutoff(
    receipt: Any,
    reveal: Any,
    pubkeys: Any,
    *,
    cutoff: datetime | None = None,
) -> tuple[bool, str]:
    """Verify a v1 receipt and apply the transition cutoff.

    With ``cutoff`` unset (the default) this is exactly
    :func:`qsg_custody.receipts.verify_receipt`. With a cutoff configured, a
    receipt whose timestamp is not before ``T`` is rejected even when both
    signatures are valid; an unparsable timestamp cannot be shown to precede
    ``T`` and is rejected too.
    """
    from qsg_custody.receipts import verify_receipt

    return verify_receipt(receipt, reveal, pubkeys, cutoff=cutoff)
