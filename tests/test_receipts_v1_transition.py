"""v1 receipt hardening: version/algorithm fields, duplicate keys, cutoff T.

Before this change the v1 verifier accepted a receipt whose ``v`` field said
something else and one that carried an arbitrary ``alg`` field: neither value is
used, so nothing rejected them. The CLI also parsed JSON with ``json.loads``, so
a document with two identical keys silently took the last one.

The cutoff ``T`` is configuration and unset by default: with no ``T`` the v1
verifier behaves exactly as it did before, and the original 8/8 matrix in
``test_receipts.py`` is untouched.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from qsg_custody.receipts import verify_receipt
from qsg_custody.receipts_v2 import (
    CUTOFF_ENV,
    EncodingError,
    cutoff_from_env,
    verify_v1_with_cutoff,
)

VECTORS = Path(__file__).resolve().parent / "vectors" / "receipts-v1"
RECEIPT = json.loads((VECTORS / "receipt-01.json").read_text(encoding="utf-8"))
REVEAL = json.loads((VECTORS / "reveal-01.json").read_text(encoding="utf-8"))
PUBKEYS = json.loads((VECTORS / "pubkeys.json").read_text(encoding="utf-8"))
RECEIPT_INSTANT = datetime.fromisoformat(RECEIPT["timestamp"])

PAYLOAD = bytes(range(16))
SALT = bytes(range(0x20, 0x30))


def _self_signed_v1(timestamp: str) -> tuple[dict, None, dict]:
    """A v1 receipt signed with a TEST-ONLY key pair, so the cutoff branch runs.

    The published vectors carry no secret keys, and changing their timestamp
    would break their signatures before the cutoff is ever consulted.
    """
    import hashlib

    import receipts_v2_support as support

    from qsg_custody.receipts import canonical_message, keyset_id

    mldsa = support.mldsa65_private("legacy")
    ed25519 = support.ed25519_private("legacy")
    mldsa_public = mldsa.public_key().public_bytes_raw()
    ed25519_public = ed25519.public_key().public_bytes_raw()
    key_id = keyset_id(mldsa_public, ed25519_public)
    commitment = hashlib.sha3_256(SALT + PAYLOAD).digest()
    message = canonical_message(key_id, "req-cutoff", timestamp, len(PAYLOAD), commitment)
    document = {
        "v": "qsg-receipt-v1",
        "key_id": key_id.hex(),
        "request_id": "req-cutoff",
        "timestamp": timestamp,
        "n_bytes": len(PAYLOAD),
        "commitment": commitment.hex(),
        "sig_mldsa65": mldsa.sign(message).hex(),
        "sig_ed25519": ed25519.sign(message).hex(),
    }
    pubkeys = {
        "mldsa65_public": mldsa_public.hex(),
        "ed25519_public": ed25519_public.hex(),
    }
    return document, None, pubkeys


def test_baseline_receipt_still_verifies() -> None:
    assert verify_receipt(RECEIPT, REVEAL, PUBKEYS) == (True, "valid")
    assert verify_receipt(RECEIPT, None, PUBKEYS) == (True, "valid")


@pytest.mark.parametrize("version", ["2", "3", "qsg-receipt-v2", "", None])
def test_version_field_must_be_the_v1_document_version(version) -> None:
    document = dict(RECEIPT, v=version)
    ok, reason = verify_receipt(document, REVEAL, PUBKEYS)
    assert ok is False and "version" in reason


@pytest.mark.parametrize("alg", ["ML-DSA-65", "Ed25519", "none", "", None])
def test_algorithm_field_must_match_the_v1_suite(alg) -> None:
    document = dict(RECEIPT, alg=alg)
    ok, reason = verify_receipt(document, REVEAL, PUBKEYS)
    assert ok is False and "alg" in reason


def test_correct_algorithm_label_is_accepted() -> None:
    document = dict(RECEIPT, alg="ML-DSA-65+Ed25519")
    assert verify_receipt(document, REVEAL, PUBKEYS) == (True, "valid")


def test_cutoff_unset_keeps_the_old_behaviour() -> None:
    assert verify_receipt(RECEIPT, REVEAL, PUBKEYS, cutoff=None) == (True, "valid")
    assert verify_v1_with_cutoff(RECEIPT, REVEAL, PUBKEYS) == (True, "valid")
    assert cutoff_from_env({}) is None
    assert cutoff_from_env({CUTOFF_ENV: ""}) is None
    assert cutoff_from_env({CUTOFF_ENV: "   "}) is None


def test_receipt_before_the_cutoff_is_accepted_as_legacy() -> None:
    cutoff = RECEIPT_INSTANT + timedelta(seconds=1)
    assert verify_receipt(RECEIPT, REVEAL, PUBKEYS, cutoff=cutoff) == (True, "valid")
    assert verify_v1_with_cutoff(RECEIPT, REVEAL, PUBKEYS, cutoff=cutoff) == (True, "valid")


def test_receipt_at_the_cutoff_is_rejected() -> None:
    ok, reason = verify_receipt(RECEIPT, REVEAL, PUBKEYS, cutoff=RECEIPT_INSTANT)
    assert ok is False and "cutoff" in reason


def test_receipt_after_the_cutoff_is_rejected() -> None:
    cutoff = RECEIPT_INSTANT - timedelta(seconds=1)
    ok, reason = verify_receipt(RECEIPT, REVEAL, PUBKEYS, cutoff=cutoff)
    assert ok is False and "cutoff" in reason


def test_naive_cutoff_is_read_as_utc() -> None:
    naive = RECEIPT_INSTANT.replace(tzinfo=None) + timedelta(seconds=1)
    assert verify_receipt(RECEIPT, REVEAL, PUBKEYS, cutoff=naive) == (True, "valid")


@pytest.mark.parametrize("timestamp", ["not-a-time", "2027-01-02T00:00:00+02:00", "2027-01-02"])
def test_unparsable_timestamp_cannot_precede_the_cutoff(timestamp: str) -> None:
    document, reveal, pubkeys = _self_signed_v1(timestamp)
    ok, reason = verify_receipt(
        document, reveal, pubkeys, cutoff=RECEIPT_INSTANT + timedelta(days=400)
    )
    assert ok is False and "timestamp" in reason


@pytest.mark.parametrize(
    "timestamp",
    ["2027-01-02T00:00:00Z", "2027-01-02T00:00:00.123Z", "2027-01-02T00:00:00.123456789Z"],
)
def test_v1_timestamp_grammar_is_accepted_before_the_cutoff(timestamp: str) -> None:
    document, reveal, pubkeys = _self_signed_v1(timestamp)
    assert verify_receipt(
        document, reveal, pubkeys, cutoff=datetime(2028, 1, 1, tzinfo=UTC)
    ) == (True, "valid")


def test_v1_receipt_after_the_cutoff_is_rejected_even_with_valid_signatures() -> None:
    document, reveal, pubkeys = _self_signed_v1("2027-06-01T00:00:00.000Z")
    cutoff = datetime(2027, 1, 1, tzinfo=UTC)
    ok, reason = verify_receipt(document, reveal, pubkeys, cutoff=cutoff)
    assert ok is False and "cutoff" in reason


def test_cutoff_from_env_parses_a_canonical_timestamp() -> None:
    parsed = cutoff_from_env({CUTOFF_ENV: "2027-07-01T00:00:00Z"})
    assert parsed == datetime(2027, 7, 1, tzinfo=UTC)


@pytest.mark.parametrize("value", ["2027-07-01", "2027-07-01T00:00:00", "soon"])
def test_cutoff_from_env_rejects_a_malformed_timestamp(value: str) -> None:
    with pytest.raises(EncodingError):
        cutoff_from_env({CUTOFF_ENV: value})


def test_cutoff_does_not_rescue_an_invalid_signature() -> None:
    tampered = dict(RECEIPT, request_id="req-tampered")
    ok, _ = verify_receipt(
        tampered, REVEAL, PUBKEYS, cutoff=RECEIPT_INSTANT + timedelta(days=1)
    )
    assert ok is False
