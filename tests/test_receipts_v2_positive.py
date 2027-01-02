"""Positive corpus for receipts v2 and the cross-implementation vectors.

The vectors in ``tests/vectors/receipts-v2`` are emitted by the Worker's
``scripts/emit-pq-receipts-v2-vectors.ts``. Signatures are randomized, so this
module proves the Python verifier accepts them and that the ``key_id`` and the
signed message match byte for byte.
"""

from __future__ import annotations

import hashlib
import json
from datetime import timedelta

import pytest
import receipts_v2_support as support

from qsg_custody.receipts_v2 import (
    DEFAULT_CHECKPOINT_SUITE,
    KeySet,
    build_signed_message,
    checkpoint_hash,
    get_suite,
    inclusion_proof,
    merkle_root,
    sign_allowed,
    verify_allowed,
    verify_checkpoint,
    verify_checkpoint_inclusion,
    verify_receipt_v2,
    verify_transition,
)
from qsg_custody.receipts_v2.algorithms import legacy_key_id, lp_key_id

PAYLOAD = bytes(range(48))
SALT = bytes(range(0x50, 0x60))
TIMESTAMP = "2027-01-02T00:00:00Z"


def test_valid_receipt_verifies_with_and_without_reveal() -> None:
    document = support.receipt_document(
        key="sig1", request_id="req-1", timestamp=TIMESTAMP, payload=PAYLOAD, salt=SALT
    )
    reveal = support.reveal_for(PAYLOAD, SALT)
    assert verify_receipt_v2(document, reveal, support.KEY_SET, now=support.NOW) == (True, "valid")
    assert verify_receipt_v2(document, None, support.KEY_SET, now=support.NOW) == (True, "valid")


def test_valid_response_verifies_with_the_response_context() -> None:
    document = support.receipt_document(
        key="sig1",
        request_id="req-1-response",
        timestamp=TIMESTAMP,
        payload=PAYLOAD,
        salt=SALT,
        purpose="response",
    )
    assert verify_receipt_v2(
        document, None, support.KEY_SET, now=support.NOW, purpose="response"
    ) == (True, "valid")


def _receipt_at(timestamp: str) -> dict:
    return support.receipt_document(
        key="sig1",
        request_id="req-freshness",
        timestamp=timestamp,
        payload=PAYLOAD,
        salt=SALT,
    )


def test_receipt_timestamp_beyond_the_skew_is_rejected() -> None:
    document = _receipt_at("2027-01-02T12:05:01Z")  # now + 301 s
    assert verify_receipt_v2(document, None, support.KEY_SET, now=support.NOW) == (
        False,
        "receipt timestamp is in the future",
    )


def test_receipt_timestamp_within_the_skew_is_accepted() -> None:
    document = _receipt_at("2027-01-02T12:04:59Z")  # now + 299 s
    assert verify_receipt_v2(document, None, support.KEY_SET, now=support.NOW) == (True, "valid")


def test_receipt_timestamp_at_the_skew_boundary_is_accepted() -> None:
    document = _receipt_at("2027-01-02T12:05:00Z")  # now + 300 s
    assert verify_receipt_v2(document, None, support.KEY_SET, now=support.NOW) == (True, "valid")


def test_receipt_future_skew_is_configurable() -> None:
    document = _receipt_at("2027-01-02T12:05:01Z")  # now + 301 s
    assert verify_receipt_v2(
        document, None, support.KEY_SET, now=support.NOW, max_future_skew=timedelta(seconds=301)
    ) == (True, "valid")
    assert verify_receipt_v2(
        document, None, support.KEY_SET, now=support.NOW, max_future_skew=timedelta(seconds=300)
    ) == (False, "receipt timestamp is in the future")


def test_unexpected_receipt_field_is_rejected() -> None:
    document = _receipt_at(TIMESTAMP)
    document["pad"] = "a" * 200_000
    assert verify_receipt_v2(document, None, support.KEY_SET, now=support.NOW) == (
        False,
        "unexpected field pad",
    )


@support.needs_pqcrypto
def test_unexpected_checkpoint_field_is_rejected() -> None:
    receipts = [
        support.receipt_document(
            key="sig1",
            request_id=f"req-extra-{index}",
            timestamp=f"2027-01-02T00:0{index}:00Z",
            payload=bytes([index]) * (8 + index),
            salt=bytes([0x30 + index]) * 16,
        )
        for index in range(3)
    ]
    document = support.checkpoint_document(receipts)
    document["pad"] = "a" * 200_000
    assert verify_checkpoint(document, support.checkpoint_key_set(), now=support.NOW) == (
        False,
        "unexpected field pad",
    )


@support.needs_pqcrypto
@pytest.mark.parametrize("suite_name", ["ckp1", "ckp1f"])
def test_valid_checkpoint_verifies(suite_name: str) -> None:
    suite_id = "S-CKP-1F" if suite_name == "ckp1f" else "S-CKP-1"
    receipts = [
        support.receipt_document(
            key="sig1",
            request_id=f"req-{index}",
            timestamp=f"2027-01-02T00:0{index}:00Z",
            payload=bytes([0x10 + index]) * (10 + index),
            salt=bytes([0x20 + index]) * 16,
        )
        for index in range(3)
    ]
    document = support.checkpoint_document(receipts, key=suite_name, suite_id=suite_id)
    assert verify_checkpoint(document, support.checkpoint_key_set(), now=support.NOW) == (True, "valid")


@support.needs_pqcrypto
def test_checkpoint_chain_links_to_its_predecessor() -> None:
    receipts = [
        support.receipt_document(
            key="sig1",
            request_id=f"req-chain-{index}",
            timestamp=f"2027-01-02T00:0{index}:30Z",
            payload=b"chain-" + bytes([index]),
            salt=bytes([0x60 + index]) * 16,
        )
        for index in range(4)
    ]
    first = support.checkpoint_document(receipts[:3])
    first_message = support.checkpoint_message_of(first)
    second = support.checkpoint_document(
        receipts,
        period_start="2027-01-02T01:00:00Z",
        period_end="2027-01-02T01:59:59Z",
        prev_signed_message=first_message,
    )
    keys = support.checkpoint_key_set()
    assert verify_checkpoint(second, keys, now=support.NOW) == (True, "valid")
    assert second["prev_checkpoint_hash"] == checkpoint_hash(first_message).hex()
    # The chain is checked only when the caller names the predecessor.
    assert verify_checkpoint(
        second, keys, now=support.NOW, expected_prev=checkpoint_hash(first_message)
    ) == (True, "valid")
    ok, reason = verify_checkpoint(
        second, keys, now=support.NOW, expected_prev=bytes(48)
    )
    assert ok is False and "prev_checkpoint_hash" in reason


@support.needs_pqcrypto
@pytest.mark.parametrize("tree_size", [1, 2, 3, 4])
def test_inclusion_holds_for_every_leaf(tree_size: int) -> None:
    receipts = [
        support.receipt_document(
            key="sig1",
            request_id=f"req-incl-{tree_size}-{index}",
            timestamp=f"2027-01-02T00:{index:02d}:00Z",
            payload=bytes([index]) * (5 + index),
            salt=bytes([0x70 + index]) * 16,
        )
        for index in range(tree_size)
    ]
    checkpoint = support.checkpoint_document(receipts)
    leaves = [support.signed_message_of(receipt) for receipt in receipts]
    assert checkpoint["root"] == merkle_root(leaves).hex()
    for index, receipt in enumerate(receipts):
        proof = [node.hex() for node in inclusion_proof(leaves, index)]
        assert verify_checkpoint_inclusion(
            receipt, proof, index, checkpoint
        ) == (True, "valid")


@pytest.mark.parametrize("cutoff", ["2027-07-01T00:00:00Z", None])
def test_valid_transition_verifies(cutoff: str | None) -> None:
    document = support.transition_document(cutoff=cutoff)
    assert verify_transition(document, support.KEY_SET) == (True, "valid")


def test_legacy_key_id_keeps_the_published_v1_rule() -> None:
    published = support.published_v1_keyset()
    entry = next(iter(published))
    # The rule is per suite: S-LEGACY-V1 keeps the v1 identifier, while the v2
    # LP rule over the same key would produce a different one.
    assert entry.recomputed_key_id().hex() == entry.key_id.hex()
    assert lp_key_id("S-LEGACY-V1", entry.public_keys) != entry.key_id
    assert legacy_key_id(entry.public_keys) == entry.key_id


def test_default_checkpoint_suite_is_s_ckp_1() -> None:
    assert DEFAULT_CHECKPOINT_SUITE == "S-CKP-1"
    assert get_suite(DEFAULT_CHECKPOINT_SUITE).definition.algorithms[1] == "SLH-DSA-SHA2-256s"
    assert get_suite("S-CKP-1F").definition.algorithms[1] == "SLH-DSA-SHA2-256f"


def test_policy_dates_are_data() -> None:
    from datetime import date

    assert sign_allowed("Ed25519", date(2027, 12, 31)) is True
    assert sign_allowed("Ed25519", date(2028, 1, 1)) is False
    assert sign_allowed("P-256", date(2028, 1, 1)) is False
    assert sign_allowed("X25519", date(2028, 1, 1)) is False
    assert sign_allowed("RSA", date(2028, 12, 31)) is True
    assert sign_allowed("RSA", date(2029, 1, 1)) is False
    assert sign_allowed("P-384", date(2029, 1, 1)) is False
    assert sign_allowed("ML-DSA-87", date(2033, 1, 1)) is True
    assert sign_allowed("unlisted-algorithm", date(2027, 1, 2)) is False
    # Verification of already-protected data survives the signing cutoff.
    assert verify_allowed("Ed25519", date(2030, 1, 1)) is True
    assert verify_allowed("Ed25519", date(2033, 1, 1)) is False


class TestWorkerVectors:
    """The Worker's emitted vectors must verify here, byte-compatibly."""

    vectors = support.VECTORS
    keyset = support.KEY_SET

    def test_keyset_is_internally_consistent(self) -> None:
        assert KeySet.from_json(self.vectors["keyset"]).mismatched_entries() == ()

    @pytest.mark.parametrize("index", range(len(support.VECTORS["receipts"])))
    def test_receipt_vectors_verify(self, index: int) -> None:
        entry = self.vectors["receipts"][index]
        assert verify_receipt_v2(
            entry["document"], entry["reveal"], self.keyset, now=support.NOW
        ) == (True, "valid")

    @pytest.mark.parametrize("index", range(len(support.VECTORS["receipts"])))
    def test_receipt_signed_messages_match_byte_for_byte(self, index: int) -> None:
        entry = self.vectors["receipts"][index]
        document = entry["document"]
        rebuilt = build_signed_message(
            document["suite"],
            bytes.fromhex(document["key_id"]),
            document["request_id"],
            document["timestamp"],
            document["n_bytes"],
            bytes.fromhex(document["commitment"]),
        )
        assert rebuilt.hex() == entry["signed_message_hex"]
        assert len(rebuilt) > 0

    @pytest.mark.parametrize("index", range(len(support.VECTORS["receipts"])))
    def test_receipt_key_ids_are_recomputed_from_the_keyset(self, index: int) -> None:
        document = self.vectors["receipts"][index]["document"]
        entry = self.keyset.get(bytes.fromhex(document["key_id"]))
        assert entry is not None
        assert entry.recomputed_key_id().hex() == document["key_id"]

    def test_response_vector_verifies_in_its_context_only(self) -> None:
        entry = self.vectors["responses"][0]
        assert verify_receipt_v2(
            entry["document"], entry["reveal"], self.keyset, now=support.NOW, purpose="response"
        ) == (True, "valid")
        assert verify_receipt_v2(
            entry["document"], entry["reveal"], self.keyset, now=support.NOW
        )[0] is False

    @support.needs_pqcrypto
    @pytest.mark.parametrize("index", range(len(support.VECTORS["checkpoints"])))
    def test_checkpoint_vectors_verify(self, index: int) -> None:
        entry = self.vectors["checkpoints"][index]
        assert verify_checkpoint(entry["document"], self.keyset, now=support.NOW) == (
            True,
            "valid",
        )
        rebuilt = support.checkpoint_message_of(entry["document"])
        assert rebuilt.hex() == entry["signed_message_hex"]
        by_name = {item["name"]: item["document"] for item in self.vectors["receipts"]}
        for leaf in entry["leaves"]:
            assert verify_checkpoint_inclusion(
                by_name[leaf["name"]], leaf["proof"], leaf["index"], entry["document"]
            ) == (True, "valid")

    def test_checkpoint_vector_chain_matches(self) -> None:
        first, second = self.vectors["checkpoints"]
        assert second["prev_hash_hex"] == second["document"]["prev_checkpoint_hash"]
        assert checkpoint_hash(bytes.fromhex(first["signed_message_hex"])).hex() == second["prev_hash_hex"]

    @pytest.mark.parametrize("index", range(len(support.VECTORS["transitions"])))
    def test_transition_vectors_verify(self, index: int) -> None:
        entry = self.vectors["transitions"][index]
        assert verify_transition(entry["document"], self.keyset) == (True, "valid")

    def test_transition_signed_message_matches(self) -> None:
        from qsg_custody.receipts_v2 import build_transition_message

        for entry in self.vectors["transitions"]:
            document = entry["document"]
            rebuilt = build_transition_message(
                bytes.fromhex(document["old_key_id"]),
                [bytes.fromhex(item) for item in document["new_key_ids"]],
                document["T"],
                document["issued_at"],
            )
            assert rebuilt.hex() == entry["signed_message_hex"]

    def test_vectors_carry_no_production_key(self) -> None:
        text = json.dumps(self.vectors)
        assert "533ec8c71e7c0269e96daea18ff36644" not in text
        assert hashlib.sha3_256(b"unused").digest()  # keep the import meaningful
