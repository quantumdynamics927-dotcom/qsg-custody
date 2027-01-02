"""O-013b hardening: Merkle shapes, non-canonical encodings, size and depth.

Every case must be REJECTED, and must match the verdict the Worker verifier in
``workers/api-gateway/src/receipts/v2/hardening.test.ts`` gives for the same
shape.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time

import pytest
import receipts_v2_support as support

from qsg_custody.receipts_v2 import (
    MAX_DOCUMENT_BYTES,
    MAX_DOCUMENT_DEPTH,
    StrictJSONError,
    loads_bounded,
    verify_checkpoint,
    verify_receipt_v2,
)
from qsg_custody.receipts_v2.algorithms import verify_slh_dsa
from qsg_custody.receipts_v2.merkle import (
    LEAF_PREFIX,
    NODE_PREFIX,
    leaf_hash,
    merkle_root,
    node_hash,
    verify_inclusion,
)

PAYLOAD = bytes(range(32))
SALT = bytes(range(0x40, 0x50))
TIMESTAMP = "2027-01-02T00:00:00Z"

BASE_RECEIPT = support.receipt_document(
    key="sig1",
    request_id="req-hardening",
    timestamp=TIMESTAMP,
    payload=PAYLOAD,
    salt=SALT,
)
REVEAL = {"salt": SALT.hex(), "bytes": PAYLOAD.hex()}


# --------------------------------------------------------------------------- #
# Merkle: RFC 6962 domain separation and the two new negative shapes.
# --------------------------------------------------------------------------- #


def test_leaf_and_node_use_distinct_domain_prefixes() -> None:
    assert LEAF_PREFIX == b"\x00"
    assert NODE_PREFIX == b"\x01"
    assert LEAF_PREFIX != NODE_PREFIX

    leaf = b"leaf-bytes"
    assert leaf_hash(leaf) == hashlib.sha384(LEAF_PREFIX + leaf).digest()
    left = leaf_hash(b"a")
    right = leaf_hash(b"b")
    assert node_hash(left, right) == hashlib.sha384(NODE_PREFIX + left + right).digest()
    # The 0x00 prefix is real: a leaf hash is not the bare digest of the leaf.
    assert leaf_hash(leaf) != hashlib.sha384(leaf).digest()


def test_internal_node_presented_as_a_leaf_with_a_shortened_proof_is_rejected() -> None:
    values = [b"a", b"b", b"c", b"d"]
    hashes = [leaf_hash(value) for value in values]
    left = node_hash(hashes[0], hashes[1])
    right = node_hash(hashes[2], hashes[3])
    root = node_hash(left, right)

    # The honest proof for leaf 0 is [hashes[1], right].
    assert verify_inclusion(values[0], 0, 4, root, [hashes[1], right]) is True
    # Claim the internal node `left` is itself a leaf of a 2-leaf tree.
    assert verify_inclusion(left, 0, 2, root, [right]) is False


def test_proof_built_by_duplicating_the_last_leaf_is_rejected() -> None:
    values = [b"a", b"b", b"c"]
    root3 = merkle_root(values)
    proper = [node_hash(leaf_hash(values[0]), leaf_hash(values[1]))]
    assert verify_inclusion(values[2], 2, 3, root3, proper) is True

    # RFC 6962 promotes the odd node; it never duplicates it. A proof taken
    # from the duplicated 4-leaf shape carries an extra sibling.
    duplicated = [*proper, leaf_hash(values[2])]
    assert verify_inclusion(values[2], 2, 3, root3, duplicated) is False
    assert merkle_root([*values, values[2]]) != root3


# --------------------------------------------------------------------------- #
# Non-canonical encodings of keys, hashes and signatures.
# --------------------------------------------------------------------------- #

_BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _variants(hex_value: str) -> dict[str, str]:
    """Spellings of one value that are not canonical lowercase hex."""
    raw = bytes.fromhex(hex_value)
    encoded = base64.b64encode(raw).decode("ascii")
    unpadded = encoded.rstrip("=")
    position = len(unpadded) - 1
    next_character = _BASE64_ALPHABET[
        (_BASE64_ALPHABET.index(unpadded[position]) + 1) % 64
    ]
    return {
        "base64 missing padding": unpadded,
        "base64 extra padding": encoded + "===",
        "base64url alphabet": encoded.replace("+", "-").replace("/", "_"),
        "embedded whitespace": f"{hex_value[:8]} {hex_value[8:]}",
        "embedded newline": f"{hex_value[:8]}\n{hex_value[8:]}",
        "non-zero trailing bits": unpadded[:position] + next_character,
        "uppercase hex": hex_value.upper(),
    }


_ENCODING_FIELDS = {
    "key_id": BASE_RECEIPT["key_id"],
    "commitment": BASE_RECEIPT["commitment"],
    "signature": BASE_RECEIPT["signatures"]["ML-DSA-87"],
}

ENCODING_CASES = [
    (field, name, value)
    for field, hex_value in _ENCODING_FIELDS.items()
    for name, value in _variants(hex_value).items()
]


@pytest.mark.parametrize(
    "field,name,value",
    ENCODING_CASES,
    ids=[f"{field}: {name}" for field, name, _ in ENCODING_CASES],
)
def test_non_canonical_encoding_is_rejected(field: str, name: str, value: str) -> None:
    document = json.loads(json.dumps(BASE_RECEIPT))
    if field == "signature":
        document["signatures"]["ML-DSA-87"] = value
    else:
        document[field] = value
    ok, reason = verify_receipt_v2(document, REVEAL, support.KEY_SET, now=support.NOW)
    assert ok is False, f"{field} accepted the {name} spelling"
    assert isinstance(reason, str) and reason


@support.needs_pqcrypto
def test_non_canonical_checkpoint_root_is_rejected() -> None:
    tree = [
        support.receipt_document(
            key="sig1",
            request_id=f"req-root-{index}",
            timestamp=f"2027-01-02T00:0{index}:00Z",
            payload=bytes([index]) * (8 + index),
            salt=bytes([0x50 + index]) * 16,
        )
        for index in range(3)
    ]
    checkpoint = support.checkpoint_document(tree)
    for name, value in _variants(checkpoint["root"]).items():
        document = json.loads(json.dumps(checkpoint))
        document["root"] = value
        ok, _ = verify_checkpoint(document, support.checkpoint_key_set(), now=support.NOW)
        assert ok is False, f"checkpoint root accepted the {name} spelling"


# --------------------------------------------------------------------------- #
# Size and depth, checked before parsing.
# --------------------------------------------------------------------------- #


def _rejection_ms(text: str) -> float:
    start = time.perf_counter()
    with pytest.raises(StrictJSONError):
        loads_bounded(text)
    return (time.perf_counter() - start) * 1000.0


def test_rejects_a_document_over_256_kib() -> None:
    oversized = '{"v":"2","pad":"' + "a" * (300 * 1024) + '"}'
    assert _rejection_ms(oversized) < 100.0


def test_rejects_a_10_mb_receipt() -> None:
    huge = '{"v":"2","pad":"' + "a" * (10 * 1024 * 1024) + '"}'
    assert _rejection_ms(huge) < 100.0


def test_rejects_json_nested_deeper_than_32_levels() -> None:
    too_deep = "[" * (MAX_DOCUMENT_DEPTH + 1) + "0" + "]" * (MAX_DOCUMENT_DEPTH + 1)
    with pytest.raises(StrictJSONError, match="nesting"):
        loads_bounded(too_deep)


def test_rejects_100000_levels_without_a_recursion_error() -> None:
    absurd = "[" * 100000 + "0" + "]" * 100000
    # pytest.raises(StrictJSONError) fails if json's RecursionError escapes.
    assert _rejection_ms(absurd) < 100.0


@support.needs_pqcrypto
def test_largest_valid_object_is_a_256f_checkpoint_with_proofs() -> None:
    tree = [
        support.receipt_document(
            key="sig1",
            request_id=f"req-large-{index}",
            timestamp=f"2027-01-02T00:0{index}:00Z",
            payload=bytes([index]) * (8 + index),
            salt=bytes([0x60 + index]) * 16,
        )
        for index in range(4)
    ]
    checkpoint = support.checkpoint_document(tree, key="ckp1f")
    assert checkpoint["suite"] == "S-CKP-1F"
    ok, reason = verify_checkpoint(
        checkpoint, support.checkpoint_key_set(), now=support.NOW
    )
    assert ok is True, reason

    envelope = {
        "checkpoint": checkpoint,
        "proofs": [support.proof_for(tree, index) for index in range(len(tree))],
        "leaves": [support.signed_message_of(receipt).hex() for receipt in tree],
    }
    text = json.dumps(envelope)
    size = len(text.encode("utf-8"))
    assert size < MAX_DOCUMENT_BYTES
    assert isinstance(loads_bounded(text), dict)


@support.needs_pqcrypto
def test_slh_backend_still_verifies_a_real_signature() -> None:
    """The optional import works when present (control for the hidden test)."""
    message = b"control-message"
    signature = support.sign_slh("ckp1", message, support.CHECKPOINT_CONTEXT)
    public, _ = support.slh_keypair("ckp1")
    ok, reason = verify_slh_dsa(
        "SLH-DSA-SHA2-256s",
        public,
        message,
        signature,
        support.CHECKPOINT_CONTEXT,
    )
    assert ok is True, reason
