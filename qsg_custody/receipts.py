"""Offline verification of ``QSG-RECEIPT-v1`` receipts.

The format is the one exercised by the receipt proof of concept in the QSG
repository (``scripts/receipts-poc``): a payload commitment plus one ML-DSA-65
(FIPS 204) signature and one Ed25519 signature over the same canonical message.
Both signatures are required; a receipt carrying only one is rejected.

Canonical message, every field prefixed with its own 4-byte big-endian length::

    "QSG-RECEIPT-v1" | key_id | request_id | timestamp | n_bytes |
    SHA3-256(salt || bytes)

``key_id`` is the first 16 bytes of ``SHA3-256(ML-DSA-65 public key ||
Ed25519 public key)``, so one identifier binds both halves of the keyset.
Verification never touches the network and never raises on malformed input:
every rejection is returned as ``(False, reason)``.

Transition cutoff: ``verify_receipt`` accepts an optional ``cutoff`` (the
transition statement's ``T``). It is unset by default, and while it is unset
this module behaves exactly as before. When it is set, a receipt is accepted as
legacy only if both signatures verify and its timestamp is strictly before
``T``; at or after ``T`` it is always rejected. A timestamp that cannot be
parsed cannot be shown to precede ``T`` and is rejected too.
"""

from __future__ import annotations

import hashlib
import re
import struct
from datetime import UTC, datetime
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

DOMAIN: Final = b"QSG-RECEIPT-v1"
DOCUMENT_VERSION: Final = "qsg-receipt-v1"
ALG_LABEL: Final = "ML-DSA-65+Ed25519"
KEY_ID_LENGTH: Final = 16
_CUTOFF_TIMESTAMP_RE: Final = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z\Z"
)

REQUIRED_FIELDS: Final = ("key_id", "request_id", "timestamp", "n_bytes", "commitment")
SIGNATURE_FIELDS: Final = ("sig_mldsa65", "sig_ed25519")
PUBLIC_KEY_FIELDS: Final = ("mldsa65_public", "ed25519_public")

__all__ = [
    "DOMAIN",
    "KEY_ID_LENGTH",
    "ReceiptError",
    "canonical_message",
    "keyset_id",
    "verify_receipt",
]


class ReceiptError(ValueError):
    """Raised when a receipt structure cannot be interpreted."""


def _sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _field(value: bytes) -> bytes:
    """Prefix ``value`` with its own 4-byte big-endian length."""
    return struct.pack(">I", len(value)) + value


def _hex_bytes(value: Any, name: str) -> bytes:
    if not isinstance(value, str):
        raise ReceiptError(f"{name} must be a hex string")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ReceiptError(f"{name} is not valid hex") from exc


def keyset_id(mldsa_public: bytes, ed_public: bytes) -> bytes:
    """First 16 bytes of ``SHA3-256(ML-DSA-65 public key || Ed25519 public key)``."""
    return _sha3_256(mldsa_public + ed_public)[:KEY_ID_LENGTH]


def canonical_message(
    key_id: bytes,
    request_id: str,
    timestamp: str,
    n_bytes: int,
    commitment: bytes,
) -> bytes:
    """Build the length-prefixed message both signatures cover."""
    return b"".join(
        (
            _field(DOMAIN),
            _field(key_id),
            _field(request_id.encode("ascii")),
            _field(timestamp.encode("ascii")),
            _field(struct.pack(">I", n_bytes)),
            _field(commitment),
        )
    )


def _public_key_bytes(pubkeys: dict[str, Any], name: str) -> bytes:
    if name not in pubkeys:
        raise ReceiptError(f"missing public key {name}")
    return _hex_bytes(pubkeys[name], name)


def verify_receipt(
    receipt: dict,
    reveal: dict | None,
    pubkeys: dict,
    *,
    cutoff: datetime | None = None,
) -> tuple[bool, str]:
    """Verify one ``QSG-RECEIPT-v1`` receipt.

    ``reveal`` carries ``salt`` and ``bytes`` as hex; when it is present the
    commitment is recomputed from those values and the payload length is
    checked against ``n_bytes``. When it is ``None`` only the commitment stored
    in the receipt is authenticated, and the payload stays hidden.

    ``cutoff`` is the transition statement's ``T``. Unset (the default) means no
    cutoff, which is the behaviour this function has always had. When set, a
    receipt is accepted only if both signatures verify and its timestamp is
    strictly before ``T``.

    Returns ``(True, "valid")`` or ``(False, reason)``. The function never
    raises for malformed input.
    """
    if not isinstance(receipt, dict):
        return False, "receipt must be a JSON object"
    if not isinstance(pubkeys, dict):
        return False, "pubkeys must be a JSON object"

    for name in REQUIRED_FIELDS:
        if name not in receipt:
            return False, f"missing field {name}"
    for name in SIGNATURE_FIELDS:
        if not receipt.get(name):
            return False, "missing signature: both signatures are required"

    # The document version is part of what a reader is told it is holding even
    # though it is not part of the signed bytes; a receipt that claims another
    # version is not a v1 receipt.
    if receipt.get("v") != DOCUMENT_VERSION:
        return False, "unsupported receipt version"
    # The v1 format has no algorithm field. If one is present it must describe
    # this receipt exactly; it is never used to choose an algorithm.
    if "alg" in receipt and receipt["alg"] != ALG_LABEL:
        return False, "alg field does not match the v1 suite"

    try:
        key_id = _hex_bytes(receipt["key_id"], "key_id")
        commitment_wire = _hex_bytes(receipt["commitment"], "commitment")
        sig_mldsa = _hex_bytes(receipt["sig_mldsa65"], "sig_mldsa65")
        sig_ed = _hex_bytes(receipt["sig_ed25519"], "sig_ed25519")
        mldsa_public = _public_key_bytes(pubkeys, "mldsa65_public")
        ed_public = _public_key_bytes(pubkeys, "ed25519_public")
        n_bytes = int(receipt["n_bytes"])
        request_id = str(receipt["request_id"])
        timestamp = str(receipt["timestamp"])
    except (ReceiptError, KeyError, TypeError, ValueError):
        return False, "malformed receipt"

    expected_key_id = keyset_id(mldsa_public, ed_public)
    if "key_id" in pubkeys:
        try:
            published = _hex_bytes(pubkeys["key_id"], "pubkeys.key_id")
        except ReceiptError:
            return False, "published key_id is malformed"
        if published != expected_key_id:
            return False, "published key_id does not match the published keys"
    if key_id != expected_key_id:
        return False, "key_id does not match the published keyset"

    if reveal is not None:
        if not isinstance(reveal, dict):
            return False, "reveal must be a JSON object"
        try:
            salt = _hex_bytes(reveal["salt"], "salt")
            payload = _hex_bytes(reveal["bytes"], "bytes")
        except (ReceiptError, KeyError, TypeError, ValueError):
            return False, "malformed reveal"
        if n_bytes != len(payload):
            return False, "n_bytes does not match the revealed payload length"
        commitment = _sha3_256(salt + payload)
        if commitment != commitment_wire:
            return False, "commitment does not match the reveal"
    else:
        commitment = commitment_wire

    try:
        message = canonical_message(key_id, request_id, timestamp, n_bytes, commitment)
    except (UnicodeEncodeError, struct.error, ValueError):
        return False, "malformed receipt"

    try:
        mldsa_key = MLDSA65PublicKey.from_public_bytes(mldsa_public)
    except Exception:  # noqa: BLE001 - a malformed key is a rejection
        return False, "ML-DSA-65 public key unusable"
    try:
        mldsa_key.verify(sig_mldsa, message)
    except InvalidSignature:
        return False, "ML-DSA-65 signature invalid"
    except Exception:  # noqa: BLE001 - never let a backend error escape
        return False, "ML-DSA-65 signature invalid"

    try:
        ed_key = Ed25519PublicKey.from_public_bytes(ed_public)
    except Exception:  # noqa: BLE001 - a malformed key is a rejection
        return False, "Ed25519 public key unusable"
    try:
        ed_key.verify(sig_ed, message)
    except InvalidSignature:
        return False, "Ed25519 signature invalid"
    except Exception:  # noqa: BLE001 - never let a backend error escape
        return False, "Ed25519 signature invalid"

    if cutoff is not None:
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=UTC)
        # v1 receipts carry millisecond timestamps ("...T14:25:36.170Z"), so the
        # cutoff comparison accepts the v1 grammar; v2 receipts are minted with
        # exactly YYYY-MM-DDTHH:MM:SSZ and are checked strictly elsewhere.
        if not isinstance(receipt["timestamp"], str) or not _CUTOFF_TIMESTAMP_RE.match(
            receipt["timestamp"]
        ):
            return False, "timestamp is not a v1 ISO timestamp"
        try:
            instant = datetime.fromisoformat(receipt["timestamp"])
        except ValueError:
            return False, "timestamp is not a real instant"
        if instant >= cutoff:
            return False, "v1 receipt is at or after the transition cutoff"

    return True, "valid"
