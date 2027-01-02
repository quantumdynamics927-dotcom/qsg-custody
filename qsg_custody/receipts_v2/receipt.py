"""Verification of ``QSG-RECEIPT-v2`` receipts.

Signed message (every field 4-byte big-endian length-prefixed, in order)::

    "2" | suite_id | key_id | request_id | timestamp | n_bytes(uint64 BE) |
    SHA3-256(salt || bytes)

The algorithm is never taken from the document. The verifier resolves
``key_id`` in the key set, refuses a key that is revoked, outside its validity
window, or only legacy-verify-only, and dispatches to the suite registered for
that key. The JSON ``v``, ``suite`` and ``alg`` fields are cross-checked against
the key's suite and the signed bytes; they are never an input to the choice of
algorithm.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from .encoding import (
    EncodingError,
    decode_hex,
    encode_hex,
    is_canonical_timestamp,
    lp,
    lp_text,
    parse_timestamp,
    uint64be,
)
from .keys import KeySet
from .registry import SuiteRegistryError

__all__ = [
    "COMMITMENT_BYTES",
    "MAX_FUTURE_SKEW",
    "PURPOSE_RECEIPT",
    "PURPOSE_RESPONSE",
    "RECEIPT_VERSION",
    "REQUIRED_FIELDS",
    "SIGNATURE_FIELD",
    "build_signed_message",
    "compute_commitment",
    "verify_receipt_v2",
]

RECEIPT_VERSION: Final = "2"
REQUIRED_FIELDS: Final = (
    "v",
    "suite",
    "alg",
    "key_id",
    "request_id",
    "timestamp",
    "n_bytes",
    "commitment",
    "signatures",
)
SIGNATURE_FIELD: Final = "signatures"
COMMITMENT_BYTES: Final = 32
PURPOSE_RECEIPT: Final = "receipt"
PURPOSE_RESPONSE: Final = "response"

#: How far a signed receipt timestamp may run ahead of the verifier's clock.
#: A small window absorbs clock skew between the issuer and the verifier without
#: letting a receipt dated in the future pass as current.
MAX_FUTURE_SKEW: Final = timedelta(seconds=300)


def build_signed_message(
    suite_id: str,
    key_id: bytes,
    request_id: str,
    timestamp: str,
    n_bytes: int,
    commitment: bytes,
) -> bytes:
    """Build the byte string the suite signs (and the checkpoint tree hashes)."""
    return b"".join(
        (
            lp_text(RECEIPT_VERSION),
            lp_text(suite_id),
            lp(key_id),
            lp_text(request_id),
            lp_text(timestamp),
            lp(uint64be(n_bytes)),
            lp(commitment),
        )
    )


def compute_commitment(salt: bytes, payload: bytes) -> bytes:
    return hashlib.sha3_256(salt + payload).digest()


def _parse_signatures(value: Any, expected: tuple[str, ...]) -> dict[str, bytes]:
    if not isinstance(value, dict):
        raise EncodingError("signatures must be a JSON object")
    if set(value) != set(expected):
        raise EncodingError(
            "signatures must name exactly " + ", ".join(expected)
        )
    return {name: decode_hex(value[name], f"signatures[{name}]") for name in expected}


def verify_receipt_v2(
    receipt: Any,
    reveal: Any,
    keyset: KeySet,
    *,
    now: datetime | None = None,
    purpose: str = PURPOSE_RECEIPT,
    max_future_skew: timedelta = MAX_FUTURE_SKEW,
) -> tuple[bool, str]:
    """Verify one v2 receipt (or response) against ``keyset``.

    ``reveal`` carries ``salt`` and ``bytes`` as hex. When it is present the
    commitment is recomputed and the revealed length is checked against
    ``n_bytes``; when it is ``None`` only the commitment authenticated by the
    signature is checked. Never raises: every rejection is ``(False, reason)``.

    ``now`` is the verifier's clock: it bounds the key's validity window and,
    through ``max_future_skew`` (default :data:`MAX_FUTURE_SKEW`, 300 s), the
    signed receipt timestamp. A receipt dated more than ``max_future_skew``
    after ``now`` is rejected as ``receipt timestamp is in the future``; a
    receipt dated in the past is still accepted, because age is a caller policy
    and the checkpoint chain, not this function, establishes ordering.

    The document must name exactly the top-level fields in
    :data:`REQUIRED_FIELDS`; any other field is rejected as
    ``unexpected field <name>`` so unsigned data cannot ride along with a
    signed receipt.
    """
    if not isinstance(receipt, dict):
        return False, "receipt must be a JSON object"
    if not isinstance(keyset, KeySet):
        return False, "keyset must be a KeySet"

    for name in REQUIRED_FIELDS:
        if name not in receipt:
            return False, f"missing field {name}"

    unexpected = set(receipt) - set(REQUIRED_FIELDS)
    if unexpected:
        return False, f"unexpected field {min(unexpected)}"

    instant = now or datetime.now(UTC)
    if not isinstance(max_future_skew, timedelta):
        return False, "max_future_skew must be a timedelta"

    try:
        key_id = decode_hex(receipt["key_id"], "key_id")
    except EncodingError as exc:
        return False, str(exc)
    if len(key_id) != 16:
        return False, "key_id must be 16 bytes"

    entry = keyset.get(key_id)
    if entry is None:
        return False, f"unknown key_id {encode_hex(key_id)}"

    try:
        recomputed = entry.recomputed_key_id()
    except SuiteRegistryError as exc:
        return False, str(exc)
    if recomputed != entry.key_id:
        return False, "key_id does not match its recomputed value"

    if not entry.within_validity(instant):
        return False, "key is outside its validity window"
    if not entry.usages_allowed(purpose):
        return False, f"key status {entry.status!r} does not allow {purpose!r}"

    try:
        suite = entry.suite
    except SuiteRegistryError as exc:
        return False, str(exc)
    definition = suite.definition

    if receipt["v"] != RECEIPT_VERSION:
        return False, "unsupported receipt version"
    if receipt["suite"] != definition.suite_id:
        return False, "suite field does not match the key's suite"
    if receipt["alg"] != definition.algorithm_label:
        return False, "alg field does not match the key's suite"

    timestamp = receipt["timestamp"]
    if not is_canonical_timestamp(timestamp):
        return False, "timestamp is not in YYYY-MM-DDTHH:MM:SSZ form"
    if parse_timestamp(timestamp) > instant + max_future_skew:
        return False, "receipt timestamp is in the future"

    n_bytes = receipt["n_bytes"]
    if isinstance(n_bytes, bool) or not isinstance(n_bytes, int) or n_bytes < 0:
        return False, "n_bytes must be a non-negative integer"

    request_id = receipt["request_id"]
    if not isinstance(request_id, str):
        return False, "request_id must be a string"

    try:
        commitment_wire = decode_hex(receipt["commitment"], "commitment")
    except EncodingError as exc:
        return False, str(exc)
    if len(commitment_wire) != COMMITMENT_BYTES:
        return False, f"commitment must be {COMMITMENT_BYTES} bytes"

    if reveal is not None:
        if not isinstance(reveal, dict):
            return False, "reveal must be a JSON object"
        try:
            salt = decode_hex(reveal["salt"], "salt")
            payload = decode_hex(reveal["bytes"], "bytes")
        except (EncodingError, KeyError):
            return False, "malformed reveal"
        if n_bytes != len(payload):
            return False, "n_bytes does not match the revealed payload length"
        commitment = compute_commitment(salt, payload)
        if commitment != commitment_wire:
            return False, "commitment does not match the reveal"
    else:
        commitment = commitment_wire

    try:
        signatures = _parse_signatures(receipt[SIGNATURE_FIELD], definition.algorithms)
        message = build_signed_message(
            definition.suite_id,
            key_id,
            request_id,
            timestamp,
            n_bytes,
            commitment,
        )
    except (EncodingError, UnicodeEncodeError):
        return False, "malformed receipt"

    return suite.verify(purpose, message, signatures, entry.public_keys)
