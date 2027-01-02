"""Negative corpus for receipts v2: one case per attack, all must be rejected.

``CASES`` is importable so a report can evaluate every case and print
case -> verdict without running pytest.
"""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Callable
from typing import Any

import pytest
import receipts_v2_support as support

from qsg_custody.receipts import verify_receipt as verify_receipt_v1
from qsg_custody.receipts_v2 import (
    KeyEntry,
    KeySet,
    build_signed_message,
    checkpoint_hash,
    verify_checkpoint,
    verify_checkpoint_inclusion,
    verify_receipt_v2,
    verify_transition,
)
from qsg_custody.receipts_v2.strictjson import StrictJSONError, loads_strict

PAYLOAD = bytes(range(32))
SALT = bytes(range(0x40, 0x50))
TIMESTAMP = "2027-01-02T00:00:00Z"
REQUEST_ID = "req-negative"

Verdict = tuple[bool, str]


def _receipt(**overrides) -> dict:
    document = support.receipt_document(
        key="sig1",
        request_id=REQUEST_ID,
        timestamp=TIMESTAMP,
        payload=PAYLOAD,
        salt=SALT,
    )
    document.update(overrides)
    return document


def _check_receipt(document: dict, keyset: KeySet | None = None, reveal: dict | None = None) -> Verdict:
    return verify_receipt_v2(document, reveal, keyset or support.KEY_SET, now=support.NOW)


def _receipts_for_tree() -> list[dict]:
    return [
        support.receipt_document(
            key="sig1",
            request_id=f"req-tree-{index}",
            timestamp=f"2027-01-02T00:0{index}:00Z",
            payload=bytes([index]) * (8 + index),
            salt=bytes([0x30 + index]) * 16,
        )
        for index in range(3)
    ]


_CP_STATE: dict[str, Any] = {}


def _checkpoint_state() -> dict[str, Any]:
    """Build the checkpoint fixtures on first use, skipping without pqcrypto.

    The SLH-DSA half of every checkpoint needs the optional ``pqcrypto``
    backend. Building this at import time made the whole module fail to
    collect in a base install; here the skip is reported per test instead.
    """
    if not _CP_STATE:
        support.require_pqcrypto()
        tree = _receipts_for_tree()
        checkpoint = support.checkpoint_document(tree)
        message = support.checkpoint_message_of(checkpoint)
        second = support.checkpoint_document(
            tree,
            period_start="2027-01-02T01:00:00Z",
            period_end="2027-01-02T01:59:59Z",
            prev_signed_message=message,
        )
        _CP_STATE.update(
            tree=tree, checkpoint=checkpoint, message=message, second=second
        )
    return _CP_STATE


def _flip(hex_value: str, position: int = 0) -> str:
    raw = bytearray.fromhex(hex_value)
    raw[position] ^= 0x01
    return raw.hex()


def _mismatched_keyset() -> KeySet:
    """A key set whose stored key_id does not match its public keys."""
    entry = support.entry("sig1")
    wrong = support.key_id("sig1_alt")
    return KeySet(
        [
            KeyEntry(
                key_id=wrong,
                suite_id=entry.suite_id,
                public_keys=entry.public_keys,
                status="active",
                not_before=None,
                not_after=None,
                successor=None,
            )
        ]
    )


def _checkpoint_with_signatures(signatures: dict[str, str]) -> dict:
    document = copy.deepcopy(_checkpoint_state()["checkpoint"])
    document["signatures"] = signatures
    return document


def _checkpoint_signature(variant: str) -> dict[str, str]:
    signatures = dict(_checkpoint_state()["checkpoint"]["signatures"])
    signatures.pop(variant)
    return signatures


def _sign_with_context(message: bytes, context: bytes) -> str:
    return support.sign_mldsa87("sig1", message, context).hex()


def _duplicate_then_verify(text: str) -> Verdict:
    try:
        document = loads_strict(text)
    except StrictJSONError as exc:
        return False, f"strict parse rejected: {exc}"
    return _check_receipt(document)


def _v1_receipt() -> tuple[dict, dict, dict]:
    import json
    from pathlib import Path

    base = Path(support.VECTORS_DIR).parent / "receipts-v1"
    receipt = json.loads((base / "receipt-01.json").read_text(encoding="utf-8"))
    reveal = json.loads((base / "reveal-01.json").read_text(encoding="utf-8"))
    pubkeys = json.loads((base / "pubkeys.json").read_text(encoding="utf-8"))
    return receipt, reveal, pubkeys


def _cases() -> list[tuple[str, Callable[[], Verdict]]]:
    base = _receipt()
    reveal = {"salt": SALT.hex(), "bytes": PAYLOAD.hex()}

    def altered(field: str, value) -> Callable[[], Verdict]:
        document = copy.deepcopy(base)
        document[field] = value
        return lambda: _check_receipt(document, reveal=reveal)

    def altered_signature(position: int = 3) -> Verdict:
        document = copy.deepcopy(base)
        document["signatures"]["ML-DSA-87"] = _flip(document["signatures"]["ML-DSA-87"], position)
        return _check_receipt(document, reveal=reveal)

    def signature_stripped() -> Verdict:
        document = copy.deepcopy(base)
        document["signatures"] = {}
        return _check_receipt(document, reveal=reveal)

    def unknown_key() -> Verdict:
        document = copy.deepcopy(base)
        document["key_id"] = "00" * 16
        return _check_receipt(document, reveal=reveal)

    def key_id_mismatch() -> Verdict:
        # The key set stores a key_id that does not match its own public keys,
        # and the receipt names that stored id, so the key is found and only the
        # recomputation can reject it.
        document = support.receipt_document(
            key="sig1",
            request_id=REQUEST_ID,
            timestamp=TIMESTAMP,
            payload=PAYLOAD,
            salt=SALT,
            key_id_override=support.key_id("sig1_alt"),
        )
        return _check_receipt(document, keyset=_mismatched_keyset(), reveal=reveal)

    def different_key_signature() -> Verdict:
        document = support.receipt_document(
            key="sig1",
            request_id=REQUEST_ID,
            timestamp=TIMESTAMP,
            payload=PAYLOAD,
            salt=SALT,
            signing_key="sig1_alt",
        )
        return _check_receipt(document, reveal=reveal)

    def v1_after_cutoff() -> Verdict:
        receipt, reveal_doc, pubkeys = _v1_receipt()
        from datetime import datetime

        cutoff = datetime.fromisoformat(receipt["timestamp"])
        return verify_receipt_v1(receipt, reveal_doc, pubkeys, cutoff=cutoff)

    def legacy_key_signs_v2() -> Verdict:
        message = build_signed_message(
            "S-LEGACY-V1",
            support.key_id("legacy"),
            REQUEST_ID,
            TIMESTAMP,
            len(PAYLOAD),
            hashlib.sha3_256(SALT + PAYLOAD).digest(),
        )
        document = _receipt(
            suite="S-LEGACY-V1",
            alg="ML-DSA-65+Ed25519",
            key_id=support.key_id("legacy").hex(),
            signatures={
                "ML-DSA-65": support.mldsa65_private("legacy")
                .sign(message, support.TRANSITION_CONTEXT)
                .hex(),
                "Ed25519": support.ed25519_private("legacy").sign(message).hex(),
            },
        )
        return _check_receipt(document, reveal=reveal)

    def revoked_key() -> Verdict:
        document = support.receipt_document(
            key="revoked",
            request_id=REQUEST_ID,
            timestamp=TIMESTAMP,
            payload=PAYLOAD,
            salt=SALT,
        )
        return _check_receipt(document, reveal=reveal)

    def expired_key() -> Verdict:
        document = support.receipt_document(
            key="expired",
            request_id=REQUEST_ID,
            timestamp=TIMESTAMP,
            payload=PAYLOAD,
            salt=SALT,
        )
        return _check_receipt(document, reveal=reveal)

    def future_key() -> Verdict:
        document = support.receipt_document(
            key="future",
            request_id=REQUEST_ID,
            timestamp=TIMESTAMP,
            payload=PAYLOAD,
            salt=SALT,
        )
        return _check_receipt(document, reveal=reveal)

    def bad_inclusion() -> Verdict:
        tree = _checkpoint_state()["tree"]
        proof = support.proof_for(tree, 1)
        proof[0] = _flip(proof[0])
        return verify_checkpoint_inclusion(tree[1], proof, 1, _checkpoint_state()["checkpoint"])

    def wrong_inclusion_index() -> Verdict:
        tree = _checkpoint_state()["tree"]
        return verify_checkpoint_inclusion(
            tree[1], support.proof_for(tree, 1), 2, _checkpoint_state()["checkpoint"]
        )

    def wrong_tree_size() -> Verdict:
        # A correctly signed checkpoint that claims two leaves for a three-leaf
        # tree: its inclusion proofs cannot reach the root.
        tree = _checkpoint_state()["tree"]
        document = support.checkpoint_document(tree, tree_size_override=2)
        return verify_checkpoint_inclusion(tree[2], support.proof_for(tree, 2), 2, document)

    def broken_prev() -> Verdict:
        state = _checkpoint_state()
        document = support.checkpoint_document(
            state["tree"],
            period_start="2027-01-02T01:00:00Z",
            period_end="2027-01-02T01:59:59Z",
            prev_hash_override=bytes(range(48)),
        )
        return verify_checkpoint(
            document,
            support.checkpoint_key_set(),
            now=support.NOW,
            expected_prev=checkpoint_hash(state["message"]),
        )

    def test_only_key_against_published_keyset() -> Verdict:
        document = copy.deepcopy(base)
        return verify_receipt_v2(document, reveal, support.published_v1_keyset(), now=support.NOW)

    def context_swap_receipt_as_response() -> Verdict:
        return verify_receipt_v2(copy.deepcopy(base), reveal, support.KEY_SET, now=support.NOW, purpose="response")

    def context_swap_response_as_receipt() -> Verdict:
        document = support.receipt_document(
            key="sig1",
            request_id=REQUEST_ID,
            timestamp=TIMESTAMP,
            payload=PAYLOAD,
            salt=SALT,
            purpose="response",
        )
        return _check_receipt(document, reveal=reveal)

    def context_swap_receipt_as_checkpoint() -> Verdict:
        # A checkpoint-shaped message signed with the receipt context.
        state = _checkpoint_state()
        message = support.checkpoint_message_of(state["checkpoint"])
        document = _checkpoint_with_signatures(
            {
                "ML-DSA-87": _sign_with_context(message, support.RECEIPT_CONTEXT),
                "SLH-DSA-SHA2-256s": state["checkpoint"]["signatures"]["SLH-DSA-SHA2-256s"],
            }
        )
        return verify_checkpoint(document, support.checkpoint_key_set(), now=support.NOW)

    def context_swap_checkpoint_as_receipt() -> Verdict:
        support.require_pqcrypto()
        message = support.signed_message_of(base)
        signature = support.sign_mldsa87("ckp1", message, support.CHECKPOINT_CONTEXT)
        document = copy.deepcopy(base)
        document["key_id"] = support.key_id("ckp1").hex()
        document["suite"] = "S-CKP-1"
        document["alg"] = "ML-DSA-87+SLH-DSA-SHA2-256s"
        message = build_signed_message(
            "S-CKP-1", support.key_id("ckp1"), REQUEST_ID, TIMESTAMP, len(PAYLOAD), bytes.fromhex(base["commitment"])
        )
        document["signatures"] = {
            "ML-DSA-87": support.sign_mldsa87("ckp1", message, support.CHECKPOINT_CONTEXT).hex(),
            "SLH-DSA-SHA2-256s": support.sign_slh("ckp1", message, support.CHECKPOINT_CONTEXT).hex(),
        }
        del signature
        return _check_receipt(document, reveal=reveal)

    def checkpoint_without_slh() -> Verdict:
        return verify_checkpoint(
            _checkpoint_with_signatures(_checkpoint_signature("SLH-DSA-SHA2-256s")),
            support.checkpoint_key_set(),
            now=support.NOW,
        )

    def checkpoint_without_mldsa() -> Verdict:
        return verify_checkpoint(
            _checkpoint_with_signatures(_checkpoint_signature("ML-DSA-87")),
            support.checkpoint_key_set(),
            now=support.NOW,
        )

    def checkpoint_suite_changed() -> Verdict:
        document = copy.deepcopy(_checkpoint_state()["checkpoint"])
        document["suite"] = "S-CKP-1F"
        return verify_checkpoint(document, support.checkpoint_key_set(), now=support.NOW)

    def checkpoint_unknown_key() -> Verdict:
        document = copy.deepcopy(_checkpoint_state()["checkpoint"])
        document["key_id"] = "11" * 16
        return verify_checkpoint(document, support.checkpoint_key_set(), now=support.NOW)

    def checkpoint_bad_root() -> Verdict:
        # A correctly signed checkpoint over an unrelated root: the signature is
        # fine, so only the inclusion proof can tell the root is not ours.
        tree = _checkpoint_state()["tree"]
        document = support.checkpoint_document(tree, root_override=bytes(range(48)))
        return verify_checkpoint_inclusion(tree[0], support.proof_for(tree, 0), 0, document)

    def checkpoint_period_inverted() -> Verdict:
        document = support.checkpoint_document(
            _checkpoint_state()["tree"],
            period_start="2027-01-02T02:00:00Z",
            period_end="2027-01-02T01:00:00Z",
        )
        return verify_checkpoint(document, support.checkpoint_key_set(), now=support.NOW)

    def transition_wrong_new_key() -> Verdict:
        document = support.transition_document()
        document["signatures_new"][document["new_key_ids"][0]] = document["signatures_new"][
            document["new_key_ids"][1]
        ]
        return verify_transition(document, support.KEY_SET)

    def transition_missing_new_key() -> Verdict:
        document = support.transition_document()
        document["signatures_new"].pop(document["new_key_ids"][0])
        return verify_transition(document, support.KEY_SET)

    def transition_old_signature_stripped() -> Verdict:
        document = support.transition_document()
        document["signatures_old"].pop("Ed25519")
        return verify_transition(document, support.KEY_SET)

    def transition_issued_at_imprecise() -> Verdict:
        document = support.transition_document()
        document["issued_at"] = "2026-12-15T12:00:00.500Z"
        return verify_transition(document, support.KEY_SET)

    def transition_cutoff_imprecise() -> Verdict:
        document = support.transition_document()
        document["T"] = "2027-07-01T00:00:00+00:00"
        return verify_transition(document, support.KEY_SET)

    def transition_new_key_is_legacy() -> Verdict:
        document = support.transition_document(new_keys=("legacy",))
        return verify_transition(document, support.KEY_SET)

    duplicate_top_first_wins = (
        '{"v":"2","suite":"S-SIG-1","alg":"ML-DSA-87",'
        + f'"key_id":"{support.key_id_hex("sig1")}",'
        + f'"request_id":"{REQUEST_ID}","timestamp":"2027-01-02T00:00:01Z",'
        + f'"timestamp":"{TIMESTAMP}","n_bytes":{len(PAYLOAD)},'
        + f'"commitment":"{hashlib.sha3_256(SALT + PAYLOAD).hexdigest()}",'
        + f'"signatures":{{"ML-DSA-87":"{base["signatures"]["ML-DSA-87"]}"}}}}'
    )
    duplicate_top_last_wins = duplicate_top_first_wins.replace(
        '"v":"2"', '"v":"1"', 1
    )
    duplicate_nested = (
        '{"v":"2","suite":"S-SIG-1","alg":"ML-DSA-87",'
        + f'"key_id":"{support.key_id_hex("sig1")}",'
        + f'"request_id":"{REQUEST_ID}","timestamp":"{TIMESTAMP}",'
        + f'"n_bytes":{len(PAYLOAD)},"commitment":"{hashlib.sha3_256(SALT + PAYLOAD).hexdigest()}",'
        + f'"signatures":{{"ML-DSA-87":"{base["signatures"]["ML-DSA-87"]}",'
        + f'"ML-DSA-87":"{base["signatures"]["ML-DSA-87"]}"}}}}'
    )

    return [
        ("field altered: v", altered("v", "3")),
        ("field altered: suite", altered("suite", "S-CKP-1")),
        ("field altered: alg", altered("alg", "ML-DSA-65")),
        ("field altered: key_id", altered("key_id", support.key_id_hex("sig1_alt"))),
        ("field altered: request_id", altered("request_id", "req-other")),
        ("field altered: timestamp", altered("timestamp", "2027-01-02T00:00:01Z")),
        ("field altered: n_bytes", altered("n_bytes", len(PAYLOAD) + 1)),
        ("field altered: commitment", altered("commitment", _flip(base["commitment"]))),
        ("field altered: signature", altered_signature),
        ("ML-DSA signature stripped (receipt)", signature_stripped),
        ("SLH signature stripped from checkpoint", checkpoint_without_slh),
        ("ML-DSA signature stripped from checkpoint", checkpoint_without_mldsa),
        ("unknown key_id", unknown_key),
        ("key_id not matching its recomputed value", key_id_mismatch),
        ("timestamp with fractions", altered("timestamp", "2027-01-02T00:00:00.000Z")),
        ("timestamp with offset", altered("timestamp", "2027-01-02T00:00:00+00:00")),
        ("timestamp missing Z", altered("timestamp", "2027-01-02T00:00:00")),
        ("timestamp lowercase z", altered("timestamp", "2027-01-02T00:00:00z")),
        ("valid signature from a different key", different_key_signature),
        ("suite field changed", altered("suite", "S-CKP-1F")),
        ("suite field unknown", altered("suite", "S-ENC-1")),
        ("Neo 9a: version field changed", altered("v", "1")),
        ("Neo 9b: alg ML-DSA-65", altered("alg", "ML-DSA-65")),
        ("Neo 9b: alg Ed25519", altered("alg", "Ed25519")),
        ("Neo 9b: alg none", altered("alg", "none")),
        ("Neo 10: duplicate keys, top level, first wins", lambda: _duplicate_then_verify(duplicate_top_first_wins)),
        ("Neo 10: duplicate keys, top level, last wins", lambda: _duplicate_then_verify(duplicate_top_last_wins)),
        ("Neo 10: duplicate keys, nested", lambda: _duplicate_then_verify(duplicate_nested)),
        ("context swap: receipt as response", context_swap_receipt_as_response),
        ("context swap: response as receipt", context_swap_response_as_receipt),
        ("context swap: receipt context as checkpoint", context_swap_receipt_as_checkpoint),
        ("context swap: checkpoint context as receipt", context_swap_checkpoint_as_receipt),
        ("v1 with timestamp >= T", v1_after_cutoff),
        ("S-LEGACY-V1 key signing a v2", legacy_key_signs_v2),
        ("revoked key", revoked_key),
        ("timestamp before not_before", future_key),
        ("timestamp after not_after", expired_key),
        ("bad Merkle inclusion proof", bad_inclusion),
        ("wrong inclusion index", wrong_inclusion_index),
        ("wrong tree_size", wrong_tree_size),
        ("broken prev_checkpoint_hash", broken_prev),
        ("checkpoint suite field changed", checkpoint_suite_changed),
        ("checkpoint unknown key_id", checkpoint_unknown_key),
        ("checkpoint root not over the leaves", checkpoint_bad_root),
        ("checkpoint period inverted", checkpoint_period_inverted),
        ("transition: new-key signature swapped", transition_wrong_new_key),
        ("transition: new-key signature missing", transition_missing_new_key),
        ("transition: old Ed25519 signature stripped", transition_old_signature_stripped),
        ("transition: issued_at imprecise", transition_issued_at_imprecise),
        ("transition: T imprecise", transition_cutoff_imprecise),
        ("transition: new key is S-LEGACY-V1", transition_new_key_is_legacy),
        ("TEST-ONLY-key receipt vs the published keyset", test_only_key_against_published_keyset),
    ]


CASES = _cases()


@pytest.mark.parametrize("name,case", CASES, ids=[name for name, _ in CASES])
def test_every_negative_case_is_rejected(name: str, case: Callable[[], Verdict]) -> None:
    ok, reason = case()
    assert ok is False, f"{name} was ACCEPTED: {reason}"
    assert isinstance(reason, str) and reason
