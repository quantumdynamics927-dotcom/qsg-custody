"""TEST-ONLY helpers for the receipts-v2 suites.

ML-DSA keys come from the fixed seeds in ``tests/vectors/receipts-v2/test-keys.json``.
No private key bytes for SLH-DSA are stored anywhere: the Python tests generate a
throwaway SLH-DSA key pair per parameter set at run time, and the committed
vectors carry the signatures the Worker made. The shipped key set and
``suites.json`` contain none of this material.

The helpers deliberately sign in the test file rather than in the package: the
custody package is the authoritative *verifier* and ships no receipt signer.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)

from qsg_custody.receipts_v2 import (
    KeyEntry,
    KeySet,
    build_checkpoint_message,
    build_signed_message,
    build_transition_message,
    compute_commitment,
    inclusion_proof,
    merkle_root,
)
from qsg_custody.receipts_v2.algorithms import SLH_DSA_INSTALL_HINT, lp_key_id

VECTORS_DIR = Path(__file__).resolve().parent / "vectors" / "receipts-v2"
NOW = datetime(2027, 1, 2, 12, 0, 0, tzinfo=UTC)


def _pqcrypto_available() -> bool:
    try:
        return importlib.util.find_spec("pqcrypto") is not None
    except (ImportError, ValueError):
        return False


#: True when the optional SLH-DSA (checkpoint) backend is installed.
HAS_PQCRYPTO = _pqcrypto_available()


def require_pqcrypto() -> None:
    """Skip the running test when the optional SLH-DSA backend is absent."""
    pytest.importorskip("pqcrypto", reason=SLH_DSA_INSTALL_HINT)


#: Decorator for a test that only runs with the ``checkpoints`` extra.
needs_pqcrypto = pytest.mark.skipif(not HAS_PQCRYPTO, reason=SLH_DSA_INSTALL_HINT)

RECEIPT_CONTEXT = b"QSG-RECEIPT-v2"
RESPONSE_CONTEXT = b"QSG-RESPONSE-v2"
CHECKPOINT_CONTEXT = b"QSG-CHECKPOINT-v2"
TRANSITION_CONTEXT = b"QSG-TRANSITION-v1"

FIRST_PREV = bytes(48)

_SLH_MODULES = {
    "SLH-DSA-SHA2-256s": "slh_dsa_sha2_256s",
    "SLH-DSA-SHA2-256f": "slh_dsa_sha2_256f",
}
_SLH_PAIRS: dict[str, tuple[bytes, bytes]] = {}
_CHECKPOINT_KEY_SET: KeySet | None = None


def load_json(name: str) -> dict:
    return json.loads((VECTORS_DIR / name).read_text(encoding="utf-8"))


TEST_KEYS: dict = load_json("test-keys.json")
VECTORS: dict = load_json("receipts-v2-vectors.json")
KEY_SET = KeySet.from_json(TEST_KEYS["key_set"])


def material(name: str) -> dict:
    return TEST_KEYS["keys"][name]


def key_id_hex(name: str) -> str:
    return material(name)["key_id"]


def key_id(name: str) -> bytes:
    return bytes.fromhex(key_id_hex(name))


def entry(name: str) -> KeyEntry:
    found = KEY_SET.get(key_id(name))
    assert found is not None, f"test key {name} is missing from the key set"
    return found


def public_keys(name: str) -> list[bytes]:
    return list(entry(name).public_keys)


def mldsa87_private(name: str) -> MLDSA87PrivateKey:
    return MLDSA87PrivateKey.from_seed_bytes(bytes.fromhex(material(name)["seed"]))


def mldsa65_private(name: str) -> MLDSA65PrivateKey:
    return MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(material(name)["seed"]))


def ed25519_private(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(material(name)["ed25519_seed"])
    )


def sign_mldsa87(name: str, message: bytes, context: bytes) -> bytes:
    return mldsa87_private(name).sign(message, context)


def slh_module(variant: str):
    return importlib.import_module(f"pqcrypto.sign.{_SLH_MODULES[variant]}")


def slh_keypair(name: str) -> tuple[bytes, bytes]:
    """A throwaway SLH-DSA key pair for this test session (public, secret)."""
    if name not in _SLH_PAIRS:
        variant = material(name)["slh"]["variant"]
        public, secret = slh_module(variant).keygen()
        _SLH_PAIRS[name] = (public, secret)
    return _SLH_PAIRS[name]


def sign_slh(name: str, message: bytes, context: bytes) -> bytes:
    variant = material(name)["slh"]["variant"]
    _, secret = slh_keypair(name)
    return slh_module(variant).sign(secret, message, context)


def receipt_document(
    *,
    key: str,
    request_id: str,
    timestamp: str,
    payload: bytes,
    salt: bytes,
    purpose: str = "receipt",
    suite_id: str = "S-SIG-1",
    key_id_override: bytes | None = None,
    signing_key: str | None = None,
) -> dict:
    """Build one signed v2 receipt with the fixed test key ``key``."""
    commitment = compute_commitment(salt, payload)
    signed_key_id = key_id_override if key_id_override is not None else key_id(key)
    message = build_signed_message(
        suite_id, signed_key_id, request_id, timestamp, len(payload), commitment
    )
    context = RECEIPT_CONTEXT if purpose == "receipt" else RESPONSE_CONTEXT
    signature = sign_mldsa87(signing_key or key, message, context)
    return {
        "v": "2",
        "suite": suite_id,
        "alg": "ML-DSA-87",
        "key_id": signed_key_id.hex(),
        "request_id": request_id,
        "timestamp": timestamp,
        "n_bytes": len(payload),
        "commitment": commitment.hex(),
        "signatures": {"ML-DSA-87": signature.hex()},
    }


def reveal_for(payload: bytes, salt: bytes) -> dict:
    return {"salt": salt.hex(), "bytes": payload.hex()}


def signed_message_of(receipt: dict) -> bytes:
    return build_signed_message(
        receipt["suite"],
        bytes.fromhex(receipt["key_id"]),
        receipt["request_id"],
        receipt["timestamp"],
        receipt["n_bytes"],
        bytes.fromhex(receipt["commitment"]),
    )


def checkpoint_entry(name: str) -> KeyEntry:
    """The key entry matching the checkpoint key this session will sign with."""
    suite_id = material(name)["suite"]
    ml_public = mldsa87_private(name).public_key().public_bytes_raw()
    slh_public, _ = slh_keypair(name)
    public = (ml_public, slh_public)
    return KeyEntry(
        key_id=lp_key_id(suite_id, public),
        suite_id=suite_id,
        public_keys=public,
        status="active",
        not_before=None,
        not_after=None,
        successor=None,
    )


def checkpoint_key_set() -> KeySet:
    """The fixture key set plus this session's throwaway checkpoint keys."""
    global _CHECKPOINT_KEY_SET
    if _CHECKPOINT_KEY_SET is None:
        _CHECKPOINT_KEY_SET = KEY_SET.with_entries(
            [checkpoint_entry("ckp1"), checkpoint_entry("ckp1f")]
        )
    return _CHECKPOINT_KEY_SET


def checkpoint_document(
    receipts: Sequence[dict],
    *,
    key: str = "ckp1",
    suite_id: str | None = None,
    period_start: str = "2027-01-02T00:00:00Z",
    period_end: str = "2027-01-02T00:59:59Z",
    prev_signed_message: bytes | None = None,
    root_override: bytes | None = None,
    tree_size_override: int | None = None,
    prev_hash_override: bytes | None = None,
) -> dict:
    checkpoint_key = checkpoint_entry(key)
    suite = suite_id or checkpoint_key.suite_id
    leaves = [signed_message_of(receipt) for receipt in receipts]
    root = root_override if root_override is not None else merkle_root(leaves)
    tree_size = tree_size_override if tree_size_override is not None else len(leaves)
    if prev_hash_override is not None:
        prev = prev_hash_override
    elif prev_signed_message is not None:
        import hashlib

        prev = hashlib.sha384(prev_signed_message).digest()
    else:
        prev = FIRST_PREV
    message = build_checkpoint_message(
        suite,
        lp_key_id(suite, checkpoint_key.public_keys),
        period_start,
        period_end,
        tree_size,
        root,
        prev,
    )
    slh_algorithm = material(key)["slh"]["variant"]
    signature_by_algorithm = {
        "ML-DSA-87": sign_mldsa87(key, message, CHECKPOINT_CONTEXT),
        slh_algorithm: sign_slh(key, message, CHECKPOINT_CONTEXT),
    }
    return {
        "v": "1",
        "suite": suite,
        "key_id": lp_key_id(suite, checkpoint_key.public_keys).hex(),
        "period_start": period_start,
        "period_end": period_end,
        "tree_size": tree_size,
        "root": root.hex(),
        "prev_checkpoint_hash": prev.hex(),
        "signatures": {
            name: value.hex() for name, value in signature_by_algorithm.items()
        },
    }


def checkpoint_message_of(checkpoint: dict) -> bytes:
    return build_checkpoint_message(
        checkpoint["suite"],
        bytes.fromhex(checkpoint["key_id"]),
        checkpoint["period_start"],
        checkpoint["period_end"],
        checkpoint["tree_size"],
        bytes.fromhex(checkpoint["root"]),
        bytes.fromhex(checkpoint["prev_checkpoint_hash"]),
    )


def proof_for(receipts: Sequence[dict], index: int) -> list[str]:
    leaves = [signed_message_of(receipt) for receipt in receipts]
    return [node.hex() for node in inclusion_proof(leaves, index)]


def transition_document(
    *,
    old_key: str = "legacy",
    new_keys: Sequence[str] = ("sig1", "sig1_alt"),
    cutoff: str | None = "2027-07-01T00:00:00Z",
    issued_at: str = "2026-12-15T12:00:00Z",
) -> dict:
    old_key_id = key_id(old_key)
    new_ids = [key_id(name) for name in new_keys]
    message = build_transition_message(old_key_id, new_ids, cutoff, issued_at)
    signatures_old = {
        "ML-DSA-65": mldsa65_private(old_key).sign(message, TRANSITION_CONTEXT).hex(),
        "Ed25519": ed25519_private(old_key).sign(message).hex(),
    }
    signatures_new: dict[str, dict[str, str]] = {}
    for name, new_id in zip(new_keys, new_ids):
        signatures_new[new_id.hex()] = {
            "ML-DSA-87": sign_mldsa87(name, message, TRANSITION_CONTEXT).hex()
        }
    return {
        "v": "1",
        "old_key_id": old_key_id.hex(),
        "new_key_ids": [new_id.hex() for new_id in new_ids],
        "T": cutoff,
        "issued_at": issued_at,
        "signatures_old": signatures_old,
        "signatures_new": signatures_new,
    }


def keyset_from(entries: Sequence[KeyEntry]) -> KeySet:
    return KeySet(entries)


def published_v1_keyset() -> KeySet:
    """The published v1 receipt keys as an S-LEGACY-V1 key set (public data only).

    Used to show that a receipt signed with a TEST-ONLY v2 key is unknown to a
    published key set.
    """
    pubkeys = json.loads(
        (VECTORS_DIR.parent / "receipts-v1" / "pubkeys.json").read_text(
            encoding="utf-8"
        )
    )
    return KeySet(
        [
            KeyEntry(
                key_id=bytes.fromhex(pubkeys["key_id"]),
                suite_id="S-LEGACY-V1",
                public_keys=(
                    bytes.fromhex(pubkeys["mldsa65_public"]),
                    bytes.fromhex(pubkeys["ed25519_public"]),
                ),
                status="legacy-verify-only",
                not_before=None,
                not_after=None,
                successor=None,
            )
        ]
    )


def flatten(value: Any) -> str:
    return json.dumps(value, sort_keys=True)
