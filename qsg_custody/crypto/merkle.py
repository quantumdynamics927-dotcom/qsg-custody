"""RFC 9162 Merkle tree hashing, inclusion, and consistency proofs.

Leaf hash: ``SHA256(0x00 || entry)``.
Node hash: ``SHA256(0x01 || left || right)``.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_ROOT = hashlib.sha256(b"").digest()


class MerkleError(ValueError):
    """Raised for invalid Merkle inputs or proofs."""


def leaf_hash(entry: bytes) -> bytes:
    if not isinstance(entry, bytes):
        raise MerkleError("Merkle leaves must be bytes")
    return hashlib.sha256(LEAF_PREFIX + entry).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    if n < 2:
        raise MerkleError("n must be at least 2")
    return 1 << ((n - 1).bit_length() - 1)


def merkle_root(entries: Sequence[bytes]) -> bytes:
    """Return the RFC 9162 Merkle tree hash for ``entries``."""
    if not entries:
        return EMPTY_ROOT
    hashes = [leaf_hash(entry) for entry in entries]
    return _root_from_hashes(hashes)


def _root_from_hashes(hashes: Sequence[bytes]) -> bytes:
    if len(hashes) == 1:
        return hashes[0]
    split = _largest_power_of_two_less_than(len(hashes))
    return node_hash(
        _root_from_hashes(hashes[:split]),
        _root_from_hashes(hashes[split:]),
    )


def inclusion_proof(entries: Sequence[bytes], index: int) -> list[bytes]:
    """Return the RFC 9162 inclusion proof for ``entries[index]``."""
    if not 0 <= index < len(entries):
        raise MerkleError("index is out of range")
    return _inclusion_path(index, [leaf_hash(entry) for entry in entries])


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


def verify_inclusion(
    entry: bytes,
    index: int,
    tree_size: int,
    root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify an RFC 9162 inclusion proof."""
    if tree_size <= 0 or not 0 <= index < tree_size:
        return False
    fn = index
    sn = tree_size - 1
    result = leaf_hash(entry)
    for sibling in proof:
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


def consistency_proof(entries: Sequence[bytes], old_size: int) -> list[bytes]:
    """Return the RFC 9162 consistency proof between ``old_size`` and now."""
    new_size = len(entries)
    if not 0 < old_size < new_size:
        raise MerkleError("consistency proof requires 0 < old_size < new_size")
    return _subproof(
        old_size,
        [leaf_hash(entry) for entry in entries],
        True,
    )


def _subproof(
    old_size: int,
    hashes: Sequence[bytes],
    complete: bool,
) -> list[bytes]:
    if old_size == len(hashes):
        return [] if complete else [_root_from_hashes(hashes)]
    split = _largest_power_of_two_less_than(len(hashes))
    if old_size <= split:
        return _subproof(old_size, hashes[:split], complete) + [
            _root_from_hashes(hashes[split:])
        ]
    return _subproof(old_size - split, hashes[split:], False) + [
        _root_from_hashes(hashes[:split])
    ]


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify an RFC 9162 consistency proof (append-only growth)."""
    if old_size < 0 or new_size < old_size:
        return False
    if old_size == 0:
        return hmac.compare_digest(old_root, EMPTY_ROOT)
    if old_size == new_size:
        return hmac.compare_digest(old_root, new_root) and not proof

    fn = old_size - 1
    sn = new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    if fn == 0:
        first = old_root
        second = old_root
        rest = list(proof)
    else:
        if not proof:
            return False
        first = second = proof[0]
        rest = list(proof[1:])

    for sibling in rest:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            first = node_hash(sibling, first)
            second = node_hash(sibling, second)
            while not (fn & 1) and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            second = node_hash(second, sibling)
        fn >>= 1
        sn >>= 1

    return (
        sn == 0
        and hmac.compare_digest(first, old_root)
        and hmac.compare_digest(second, new_root)
    )
