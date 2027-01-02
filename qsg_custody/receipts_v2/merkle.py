"""RFC 9162 Merkle tree with SHA-384.

Leaf hash: ``SHA-384(0x00 || leaf_bytes)``.
Node hash: ``SHA-384(0x01 || left || right)``.

The tree shape is the one in ``qsg_custody.crypto.merkle`` (RFC 9162 recursive
split at the largest power of two below ``n``), but the hash is SHA-384 rather
than SHA-256, so this is a separate module: the checkpoint root must never be
confused with the SHA-256 tree used elsewhere in the package.

The leaf input is the receipt's v2 signed message, byte for byte.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence

from .encoding import EncodingError, decode_hex, encode_hex

__all__ = [
    "EMPTY_ROOT",
    "HASH_SIZE",
    "LEAF_PREFIX",
    "NODE_PREFIX",
    "MerkleV2Error",
    "inclusion_proof",
    "leaf_hash",
    "merkle_root",
    "node_hash",
    "parse_proof",
    "proof_to_hex",
    "verify_inclusion",
]

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
HASH_SIZE = 48
EMPTY_ROOT = hashlib.sha384(b"").digest()


class MerkleV2Error(ValueError):
    """Raised for invalid Merkle inputs or proofs."""


def leaf_hash(leaf_bytes: bytes) -> bytes:
    if not isinstance(leaf_bytes, bytes):
        raise MerkleV2Error("Merkle leaves must be bytes")
    return hashlib.sha384(LEAF_PREFIX + leaf_bytes).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != HASH_SIZE or len(right) != HASH_SIZE:
        raise MerkleV2Error("node children must be SHA-384 digests")
    return hashlib.sha384(NODE_PREFIX + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    if n < 2:
        raise MerkleV2Error("n must be at least 2")
    return 1 << ((n - 1).bit_length() - 1)


def _root_from_hashes(hashes: Sequence[bytes]) -> bytes:
    if len(hashes) == 1:
        return hashes[0]
    split = _largest_power_of_two_less_than(len(hashes))
    return node_hash(
        _root_from_hashes(hashes[:split]),
        _root_from_hashes(hashes[split:]),
    )


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Return the RFC 9162 root over ``leaves`` (raw leaf bytes, not hashed)."""
    if not leaves:
        return EMPTY_ROOT
    return _root_from_hashes([leaf_hash(leaf) for leaf in leaves])


def _inclusion_path(index: int, hashes: Sequence[bytes]) -> list[bytes]:
    if len(hashes) == 1:
        return []
    split = _largest_power_of_two_less_than(len(hashes))
    if index < split:
        return _inclusion_path(index, hashes[:split]) + [
            _root_from_hashes(hashes[split:])
        ]
    return _inclusion_path(index - split, hashes[split:]) + [
        _root_from_hashes(hashes[:split])
    ]


def inclusion_proof(leaves: Sequence[bytes], index: int) -> list[bytes]:
    """Return the RFC 9162 inclusion proof for ``leaves[index]``."""
    if not 0 <= index < len(leaves):
        raise MerkleV2Error("index is out of range")
    return _inclusion_path(index, [leaf_hash(leaf) for leaf in leaves])


def verify_inclusion(
    leaf_bytes: bytes,
    index: int,
    tree_size: int,
    root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify an RFC 9162 inclusion proof for one receipt leaf."""
    try:
        if tree_size <= 0 or not 0 <= index < tree_size:
            return False
        if len(root) != HASH_SIZE:
            return False
        fn = index
        sn = tree_size - 1
        result = leaf_hash(leaf_bytes)
        for sibling in proof:
            if len(sibling) != HASH_SIZE:
                return False
            if sn == 0:
                return False
            if fn & 1 or fn == sn:
                result = node_hash(sibling, result)
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                result = node_hash(result, sibling)
            fn >>= 1
            sn >>= 1
        return sn == 0 and hmac.compare_digest(result, root)
    except MerkleV2Error:
        return False


def parse_proof(proof: Sequence[object], name: str = "proof") -> list[bytes]:
    """Decode a JSON hex proof; raises :class:`EncodingError`."""
    out: list[bytes] = []
    for position, item in enumerate(proof):
        digest = decode_hex(item, f"{name}[{position}]")
        if len(digest) != HASH_SIZE:
            raise EncodingError(f"{name}[{position}] must be {HASH_SIZE} bytes")
        out.append(digest)
    return out


def proof_to_hex(proof: Sequence[bytes]) -> list[str]:
    return [encode_hex(node) for node in proof]
