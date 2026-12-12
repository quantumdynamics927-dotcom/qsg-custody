"""RFC 9162 Merkle tree tests."""

from __future__ import annotations

import hashlib

import pytest

from qsg_custody.crypto.merkle import (
    EMPTY_ROOT,
    MerkleError,
    consistency_proof,
    inclusion_proof,
    leaf_hash,
    merkle_root,
    node_hash,
    verify_consistency,
    verify_inclusion,
)


def test_rfc9162_leaf_and_node_prefixes() -> None:
    assert leaf_hash(b"a") == hashlib.sha256(b"\x00a").digest()
    assert node_hash(b"l", b"r") == hashlib.sha256(b"\x01lr").digest()
    assert merkle_root([]) == EMPTY_ROOT


def test_small_tree_roots_match_reference_formula() -> None:
    leaves = [b"a", b"b", b"c", b"d"]
    h = [leaf_hash(leaf) for leaf in leaves]
    assert merkle_root(leaves) == node_hash(
        node_hash(h[0], h[1]), node_hash(h[2], h[3])
    )

    three = [b"a", b"b", b"c"]
    h3 = [leaf_hash(leaf) for leaf in three]
    assert merkle_root(three) == node_hash(node_hash(h3[0], h3[1]), h3[2])


@pytest.mark.parametrize("size", range(1, 21))
def test_inclusion_proofs_verify(size: int) -> None:
    leaves = [f"leaf-{i}".encode() for i in range(size)]
    root = merkle_root(leaves)
    for index in range(size):
        proof = inclusion_proof(leaves, index)
        assert verify_inclusion(leaves[index], index, size, root, proof)
        assert not verify_inclusion(b"tampered", index, size, root, proof)
        if proof:
            broken = [b"\x00" * 32] + list(proof[1:])
            assert not verify_inclusion(leaves[index], index, size, root, broken)


@pytest.mark.parametrize("new_size", range(2, 21))
def test_consistency_proofs_verify_for_all_old_sizes(new_size: int) -> None:
    leaves = [f"leaf-{i}".encode() for i in range(new_size)]
    new_root = merkle_root(leaves)
    for old_size in range(1, new_size):
        old_root = merkle_root(leaves[:old_size])
        proof = consistency_proof(leaves, old_size)
        assert verify_consistency(old_size, new_size, old_root, new_root, proof)
        if proof:
            broken = [b"\x00" * 32] + list(proof[1:])
            assert not verify_consistency(
                old_size, new_size, old_root, new_root, broken
            )


def test_consistency_rejects_rollback_and_wrong_root() -> None:
    leaves = [f"leaf-{i}".encode() for i in range(6)]
    proof = consistency_proof(leaves, 3)
    old_root = merkle_root(leaves[:3])
    new_root = merkle_root(leaves)

    assert not verify_consistency(4, 6, old_root, new_root, proof)
    assert not verify_consistency(3, 6, b"\x00" * 32, new_root, proof)
    with pytest.raises(MerkleError):
        consistency_proof(leaves, 0)
    with pytest.raises(MerkleError):
        consistency_proof(leaves, 6)
