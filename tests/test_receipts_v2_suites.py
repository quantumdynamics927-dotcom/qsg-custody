"""Suite registry: one module per suite, data that only documents it.

``suites.json`` must match the code registry exactly, and it must never be an
input to algorithm selection. A test-only suite can be registered from this
file and then verifies end to end, which is the extension hook a future hybrid
suite will use.
"""

from __future__ import annotations

import json
from importlib import resources

import pytest
import receipts_v2_support as support
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from qsg_custody.receipts_v2 import (
    KeyEntry,
    KeySet,
    KeySetError,
    SuiteDefinition,
    SuiteRegistryError,
    build_signed_message,
    get_suite,
    register_suite,
    registered_suite_ids,
    verify_receipt_v2,
)
from qsg_custody.receipts_v2.algorithms import lp_key_id, verify_ed25519

DATA = resources.files("qsg_custody.receipts_v2").joinpath("data")
SUITES_JSON = json.loads(DATA.joinpath("suites.json").read_text(encoding="utf-8"))
BUILTIN_IDS = {"S-SIG-1", "S-CKP-1", "S-CKP-1F", "S-LEGACY-V1"}


def test_every_builtin_suite_is_registered() -> None:
    assert BUILTIN_IDS <= set(registered_suite_ids())


def test_suites_json_matches_the_code_registry() -> None:
    table = {entry["suite_id"]: entry for entry in SUITES_JSON["suites"]}
    code = {item for item in registered_suite_ids() if not item.startswith("S-TEST-")}
    assert set(table) == code
    for suite_id, entry in table.items():
        definition = get_suite(suite_id).definition
        assert entry["algorithms"] == list(definition.algorithms)
        assert entry["status"] == definition.status
        assert entry["purposes"] == list(definition.purposes)
        assert entry["contexts"] == dict(definition.contexts)


def test_encryption_suite_is_not_built() -> None:
    assert "S-ENC-1" not in registered_suite_ids()
    assert SUITES_JSON["not_built"] == ["S-ENC-1"]
    with pytest.raises(SuiteRegistryError):
        get_suite("S-ENC-1")


def test_unknown_suite_is_rejected() -> None:
    with pytest.raises(SuiteRegistryError):
        get_suite("S-NOT-A-SUITE")


def test_key_set_with_unknown_suite_is_rejected() -> None:
    document = {
        "schema": 1,
        "keys": [
            {
                "key_id": "00" * 16,
                "suite": "S-ENC-1",
                "status": "active",
                "public_keys": {"ML-DSA-87": "00" * 2592},
            }
        ],
    }
    with pytest.raises(KeySetError):
        KeySet.from_json(document)


def test_key_set_requires_exact_algorithm_set() -> None:
    entry = support.entry("ckp1")
    document = {
        "schema": 1,
        "keys": [
            {
                "key_id": entry.key_id.hex(),
                "suite": "S-CKP-1",
                "status": "active",
                "public_keys": {"ML-DSA-87": entry.public_keys[0].hex()},
            }
        ],
    }
    with pytest.raises(KeySetError):
        KeySet.from_json(document)


DUMMY_DEFINITION = SuiteDefinition(
    suite_id="S-TEST-X",
    algorithms=("Ed25519-TEST",),
    status="active",
    purposes=("receipt",),
    contexts={"receipt": "QSG-TEST-X-v1"},
    description="Test-only suite registered from tests, never shipped",
)


class DummySuite:
    """A suite object defined in this test file, not in the package."""

    definition = DUMMY_DEFINITION

    def compute_key_id(self, public_keys):
        return lp_key_id("S-TEST-X", public_keys)

    def verify(self, purpose, message, signatures, public_keys):
        if set(signatures) != {"Ed25519-TEST"}:
            return False, "S-TEST-X requires exactly one Ed25519-TEST signature"
        return verify_ed25519(public_keys[0], message, signatures["Ed25519-TEST"])


class TestDummySuite:
    """Register ``S-TEST-X`` from the test file only and use it end to end."""

    def test_dummy_suite_verifies_a_receipt(self) -> None:
        suite = DummySuite()
        register_suite(suite)
        assert "S-TEST-X" in registered_suite_ids()

        private = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
        public = private.public_key().public_bytes_raw()
        key_id = lp_key_id("S-TEST-X", [public])
        keyset = KeySet(
            [
                KeyEntry(
                    key_id=key_id,
                    suite_id="S-TEST-X",
                    public_keys=(public,),
                    status="active",
                    not_before=None,
                    not_after=None,
                    successor=None,
                )
            ]
        )
        message = build_signed_message(
            "S-TEST-X", key_id, "req-test", "2027-01-02T00:00:00Z", 3, b"\x01" * 32
        )
        document = {
            "v": "2",
            "suite": "S-TEST-X",
            "alg": "Ed25519-TEST",
            "key_id": key_id.hex(),
            "request_id": "req-test",
            "timestamp": "2027-01-02T00:00:00Z",
            "n_bytes": 3,
            "commitment": "01" * 32,
            "signatures": {"Ed25519-TEST": private.sign(message).hex()},
        }
        assert verify_receipt_v2(document, None, keyset, now=support.NOW) == (True, "valid")

    def test_dummy_suite_is_not_in_the_data_table(self) -> None:
        text = DATA.joinpath("suites.json").read_text(encoding="utf-8")
        assert "S-TEST-X" not in text
