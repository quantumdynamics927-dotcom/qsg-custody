"""Hourly checkpoint: RFC 9162 root over v2 receipts, signed twice.

Checkpoint message (length-prefixed, in order)::

    version | suite_id | key_id | period_start | period_end | tree_size(uint64 BE)
    | root(SHA-384) | prev_checkpoint_hash(SHA-384)

``version`` is ``"1"`` — the checkpoint format has its own numbering; the
receipts it covers are v2. ``prev_checkpoint_hash`` is the SHA-384 of the
previous checkpoint's signed message, or 48 zero bytes for the first one, so a
checkpoint commits to its predecessor and an hourly chain cannot be rewritten.

The signature is ``ML-DSA-87 + SLH-DSA`` with context ``QSG-CHECKPOINT-v2``;
both are required (see the ``S-CKP-1`` and ``S-CKP-1F`` suite modules).
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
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
from .merkle import HASH_SIZE, parse_proof, verify_inclusion
from .receipt import build_signed_message as build_receipt_signed_message
from .registry import SuiteRegistryError

__all__ = [
    "CHECKPOINT_PURPOSE",
    "CHECKPOINT_VERSION",
    "DEFAULT_CHECKPOINT_SUITE",
    "FIRST_PREVIOUS_CHECKPOINT",
    "REQUIRED_FIELDS",
    "build_checkpoint_message",
    "checkpoint_hash",
    "verify_checkpoint",
    "verify_checkpoint_inclusion",
]

CHECKPOINT_VERSION: Final = "1"
CHECKPOINT_PURPOSE: Final = "checkpoint"
DEFAULT_CHECKPOINT_SUITE: Final = "S-CKP-1"
FIRST_PREVIOUS_CHECKPOINT: Final = bytes(HASH_SIZE)
REQUIRED_FIELDS: Final = (
    "v",
    "suite",
    "key_id",
    "period_start",
    "period_end",
    "tree_size",
    "root",
    "prev_checkpoint_hash",
    "signatures",
)


def build_checkpoint_message(
    suite_id: str,
    key_id: bytes,
    period_start: str,
    period_end: str,
    tree_size: int,
    root: bytes,
    prev_checkpoint_hash: bytes,
) -> bytes:
    """Build the signed checkpoint message."""
    return b"".join(
        (
            lp_text(CHECKPOINT_VERSION),
            lp_text(suite_id),
            lp(key_id),
            lp_text(period_start),
            lp_text(period_end),
            lp(uint64be(tree_size)),
            lp(root),
            lp(prev_checkpoint_hash),
        )
    )


def checkpoint_hash(signed_message: bytes) -> bytes:
    """SHA-384 that the next checkpoint carries as ``prev_checkpoint_hash``."""
    return hashlib.sha384(signed_message).digest()


def _digest(value: Any, name: str) -> bytes:
    digest = decode_hex(value, name)
    if len(digest) != HASH_SIZE:
        raise EncodingError(f"{name} must be {HASH_SIZE} bytes")
    return digest


def verify_checkpoint(
    checkpoint: Any,
    keyset: KeySet,
    *,
    now: datetime | None = None,
    expected_prev: bytes | None = None,
) -> tuple[bool, str]:
    """Verify one checkpoint's shape, key binding and both signatures.

    The document must name exactly the top-level fields in
    :data:`REQUIRED_FIELDS`; any other field is rejected as
    ``unexpected field <name>`` so unsigned data cannot ride along with a
    signed checkpoint.
    """
    if not isinstance(checkpoint, dict):
        return False, "checkpoint must be a JSON object"
    if not isinstance(keyset, KeySet):
        return False, "keyset must be a KeySet"
    for name in REQUIRED_FIELDS:
        if name not in checkpoint:
            return False, f"missing field {name}"

    unexpected = set(checkpoint) - set(REQUIRED_FIELDS)
    if unexpected:
        return False, f"unexpected field {min(unexpected)}"

    instant = now or datetime.now(UTC)

    try:
        key_id = decode_hex(checkpoint["key_id"], "key_id")
    except EncodingError as exc:
        return False, str(exc)
    if len(key_id) != 16:
        return False, "key_id must be 16 bytes"
    entry = keyset.get(key_id)
    if entry is None:
        return False, f"unknown key_id {encode_hex(key_id)}"
    try:
        if entry.recomputed_key_id() != entry.key_id:
            return False, "key_id does not match its recomputed value"
        suite = entry.suite
    except SuiteRegistryError as exc:
        return False, str(exc)
    definition = suite.definition

    if not entry.within_validity(instant):
        return False, "key is outside its validity window"
    if not entry.usages_allowed(CHECKPOINT_PURPOSE):
        return False, f"key status {entry.status!r} does not allow checkpoints"

    if checkpoint["v"] != CHECKPOINT_VERSION:
        return False, "unsupported checkpoint version"
    if checkpoint["suite"] != definition.suite_id:
        return False, "suite field does not match the key's suite"

    for name in ("period_start", "period_end"):
        if not is_canonical_timestamp(checkpoint[name]):
            return False, f"{name} is not in YYYY-MM-DDTHH:MM:SSZ form"
    if parse_timestamp(checkpoint["period_end"]) < parse_timestamp(checkpoint["period_start"]):
        return False, "period_end precedes period_start"

    tree_size = checkpoint["tree_size"]
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 0:
        return False, "tree_size must be a non-negative integer"

    try:
        root = _digest(checkpoint["root"], "root")
        prev = _digest(checkpoint["prev_checkpoint_hash"], "prev_checkpoint_hash")
    except EncodingError as exc:
        return False, str(exc)
    if expected_prev is not None and prev != expected_prev:
        return False, "prev_checkpoint_hash does not match the expected predecessor"

    raw_signatures = checkpoint["signatures"]
    if not isinstance(raw_signatures, dict):
        return False, "signatures must be a JSON object"
    if set(raw_signatures) != set(definition.algorithms):
        return False, "signatures must name exactly " + ", ".join(definition.algorithms)
    try:
        signatures = {
            name: decode_hex(raw_signatures[name], f"signatures[{name}]")
            for name in definition.algorithms
        }
        message = build_checkpoint_message(
            definition.suite_id,
            key_id,
            checkpoint["period_start"],
            checkpoint["period_end"],
            tree_size,
            root,
            prev,
        )
    except (EncodingError, UnicodeEncodeError):
        return False, "malformed checkpoint"

    return suite.verify(CHECKPOINT_PURPOSE, message, signatures, entry.public_keys)


def verify_checkpoint_inclusion(
    receipt: dict,
    proof: Any,
    index: Any,
    checkpoint: dict,
) -> tuple[bool, str]:
    """Verify that ``receipt`` is the ``index``-th leaf of ``checkpoint``.

    The leaf is the receipt's v2 signed message rebuilt from the receipt's own
    fields, so a receipt that was not in the tree cannot borrow someone else's
    proof. This does not re-verify the checkpoint's signatures — call
    :func:`verify_checkpoint` for that.
    """
    if not isinstance(receipt, dict) or not isinstance(checkpoint, dict):
        return False, "receipt and checkpoint must be JSON objects"
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        return False, "index must be a non-negative integer"
    if not isinstance(proof, list):
        return False, "proof must be a JSON array"
    try:
        root = _digest(checkpoint.get("root"), "root")
        tree_size = checkpoint.get("tree_size")
        if isinstance(tree_size, bool) or not isinstance(tree_size, int):
            return False, "tree_size must be an integer"
        key_id = decode_hex(receipt.get("key_id"), "key_id")
        commitment = decode_hex(receipt.get("commitment"), "commitment")
        n_bytes = receipt.get("n_bytes")
        if isinstance(n_bytes, bool) or not isinstance(n_bytes, int):
            return False, "n_bytes must be an integer"
        suite_id = receipt.get("suite")
        if not isinstance(suite_id, str):
            return False, "suite must be a string"
        timestamp = receipt.get("timestamp")
        request_id = receipt.get("request_id")
        if not isinstance(timestamp, str) or not isinstance(request_id, str):
            return False, "receipt fields are malformed"
        if not is_canonical_timestamp(timestamp):
            return False, "timestamp is not in YYYY-MM-DDTHH:MM:SSZ form"
        message = build_receipt_signed_message(
            suite_id, key_id, request_id, timestamp, n_bytes, commitment
        )
        siblings = parse_proof(proof)
    except (EncodingError, UnicodeEncodeError) as exc:
        return False, str(exc)

    if verify_inclusion(message, index, tree_size, root, siblings):
        return True, "valid"
    return False, "inclusion proof does not reach the checkpoint root"
