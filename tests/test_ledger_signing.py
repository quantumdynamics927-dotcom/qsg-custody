"""Phase 3 detached ML-DSA-65 ledger signing tests."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from typer.testing import CliRunner

from qsg_custody.cli_qsg import app as qsg_app
from qsg_custody.crypto import (
    ExternalAnchor,
    KeystoreError,
    LedgerHead,
    RollbackError,
    VaultKeyPair,
    VaultKeystore,
    build_ledger_head,
    canonicalize_signed,
    consistency_proof,
    leaf_hash,
    merkle_root,
    mldsa65_fingerprint,
    sign_head,
    verify_head,
)
from qsg_custody.crypto.keystore import _build_signing_bundle
from qsg_custody.crypto.ledger_signing import LedgerSignatureError, head_hash
from qsg_custody.crypto.suite import MLDSA_CONTEXT_LEDGER_V1
from qsg_custody.crypto.vector_guard import (
    TEST_ONLY_MLDSA_PUBKEY_SHA256,
    TEST_ONLY_MLDSA_SEED_HEX,
    ForbiddenTestVectorError,
)

PASSPHRASE = b"correct horse battery staple"
FAST_PBKDF2 = 100_000


@pytest.fixture()
def keystore(tmp_path: Path) -> VaultKeystore:
    return VaultKeystore.create(
        tmp_path / "keystore.json",
        PASSPHRASE,
        kdf="pbkdf2",
        pbkdf2_iterations=FAST_PBKDF2,
    )


@pytest.fixture()
def key_pair(keystore: VaultKeystore):
    return keystore.unlock(PASSPHRASE)


def _entries() -> list[bytes]:
    return [canonicalize_signed({"index": i, "value": f"entry-{i}"}) for i in range(5)]


def _head(entries: list[bytes], counter: int = 1, prev: str | None = None):
    return build_ledger_head(
        entries,
        log_id="test-log",
        monotonic_counter=counter,
        key_id="a" * 64,
        evidence_status="COMPLETE",
        prev_head_sha256=prev,
    )


def test_keystore_exposes_mldsa_public_key(keystore: VaultKeystore, key_pair) -> None:
    assert len(keystore.mldsa65_public_key_b64) > 100
    fingerprint = mldsa65_fingerprint(keystore.public_keys)
    assert fingerprint == keystore.mldsa65_fingerprint
    assert key_pair.public_keys.mldsa65.public_bytes_raw() == (
        keystore.public_keys.mldsa65.public_bytes_raw()
    )


def test_sign_and_verify_head(keystore: VaultKeystore, key_pair) -> None:
    head = _head(_entries())
    signature = sign_head(
        head,
        key_pair,
        pinned_fingerprint=keystore.mldsa65_fingerprint,
    )

    assert verify_head(
        head,
        signature,
        keystore.public_keys.mldsa65,
        pinned_fingerprint=keystore.mldsa65_fingerprint,
    )


def test_wrong_context_is_rejected(keystore: VaultKeystore, key_pair) -> None:
    head = _head(_entries())
    bad_signature = key_pair.mldsa65.sign(
        head.canonical_bytes(),
        context=b"",
    )

    with pytest.raises(LedgerSignatureError, match="invalid"):
        verify_head(
            head,
            bad_signature,
            keystore.public_keys.mldsa65,
            pinned_fingerprint=keystore.mldsa65_fingerprint,
        )


def test_tampered_entries_change_root(
    keystore: VaultKeystore, key_pair, tmp_path: Path
) -> None:
    entries = _entries()
    head = _head(entries)
    signature = sign_head(
        head, key_pair, pinned_fingerprint=keystore.mldsa65_fingerprint
    )

    tampered = list(entries)
    tampered[2] = canonicalize_signed({"index": 2, "value": "tampered"})
    tampered_head = _head(tampered, counter=2, prev=head_hash(head))
    assert tampered_head.merkle_root_sha256 != head.merkle_root_sha256

    assert verify_head(
        head,
        signature,
        keystore.public_keys.mldsa65,
        pinned_fingerprint=keystore.mldsa65_fingerprint,
    )
    with pytest.raises(RollbackError, match="different Merkle root"):
        anchor = ExternalAnchor(tmp_path / "anchor.json")
        anchor.commit(head)
        anchor.check(tampered_head, consistency_proof=[])


def test_anchor_rejects_rollback_and_replay(tmp_path: Path, key_pair) -> None:
    entries = _entries()
    anchor = ExternalAnchor(tmp_path / "anchor.json")
    old = _head(entries[:3], counter=2)
    new = _head(entries, counter=3, prev=head_hash(old))
    anchor.commit(old)

    with pytest.raises(RollbackError, match="tree_size"):
        anchor.check(_head(entries[:2], counter=4, prev=head_hash(old)))
    with pytest.raises(RollbackError, match="monotonic_counter"):
        anchor.check(_head(entries, counter=2, prev=head_hash(old)))
    anchor.commit(new, consistency_proof=consistency_proof(entries, 3))
    assert anchor.load().tree_size == len(entries)

    same = _head(entries, counter=4, prev=head_hash(new))
    with pytest.raises(LedgerSignatureError, match="consistency proof"):
        anchor.check(same)
    anchor.check(same, consistency_proof=[])


def test_prev_head_chain_verification(keystore: VaultKeystore, key_pair) -> None:
    first = _head(_entries()[:3], counter=1)
    first_sig = sign_head(
        first, key_pair, pinned_fingerprint=keystore.mldsa65_fingerprint
    )
    second = _head(_entries(), counter=2, prev=head_hash(first))
    second_sig = sign_head(
        second, key_pair, pinned_fingerprint=keystore.mldsa65_fingerprint
    )

    assert verify_head(
        second,
        second_sig,
        keystore.public_keys.mldsa65,
        pinned_fingerprint=keystore.mldsa65_fingerprint,
        previous_head=first,
    )
    with pytest.raises(LedgerSignatureError, match="previous head"):
        verify_head(
            second,
            second_sig,
            keystore.public_keys.mldsa65,
            pinned_fingerprint=keystore.mldsa65_fingerprint,
        )
    assert first_sig


def test_forked_history_is_rejected(tmp_path: Path) -> None:
    original = _entries()
    anchor = ExternalAnchor(tmp_path / "anchor.json")
    old = _head(original[:3], counter=2)
    anchor.commit(old)

    fork = [original[0], canonicalize_signed({"index": 1, "value": "fork"})] + original[
        2:
    ]
    fork_head = _head(fork, counter=3, prev=head_hash(old))
    with pytest.raises(RollbackError, match="forked history"):
        anchor.commit(
            fork_head,
            consistency_proof=consistency_proof(fork, 3),
        )


def test_head_timestamp_type_and_domain() -> None:
    entries = _entries()
    integer_head = build_ledger_head(
        entries,
        log_id="test-log",
        monotonic_counter=1,
        key_id="a" * 64,
        evidence_status="COMPLETE",
        signed_at_utc=1234567890,
    )
    assert integer_head.signed_at_utc == 1234567890

    with pytest.raises(LedgerSignatureError, match="float"):
        build_ledger_head(
            entries,
            log_id="test-log",
            monotonic_counter=1,
            key_id="a" * 64,
            evidence_status="COMPLETE",
            signed_at_utc=1.5,
        )

    with pytest.raises(LedgerSignatureError, match="domain"):
        build_ledger_head(
            entries,
            log_id="test-log",
            monotonic_counter=1,
            key_id="a" * 64,
            evidence_status="COMPLETE",
        ).__class__(
            log_id="test-log",
            ledger_format_version=3,
            tree_size=1,
            merkle_root_sha256="0" * 64,
            monotonic_counter=1,
            signed_at_utc="2026-12-06T00:00:00+00:00",
            key_id="a" * 64,
            evidence_status="COMPLETE",
            domain_label="wrong",
        )


def test_change_passphrase_failure_leaves_file_byte_identical(
    keystore: VaultKeystore,
) -> None:
    import hashlib

    before = hashlib.sha256(keystore.path.read_bytes()).hexdigest()
    before_mtime = keystore.path.stat().st_mtime_ns

    with pytest.raises(KeystoreError):
        keystore.change_passphrase(b"wrong passphrase", b"new passphrase")

    assert hashlib.sha256(keystore.path.read_bytes()).hexdigest() == before
    assert keystore.path.stat().st_mtime_ns == before_mtime


def test_evidence_status_propagates(keystore: VaultKeystore, key_pair) -> None:
    head = build_ledger_head(
        _entries(),
        log_id="test-log",
        monotonic_counter=1,
        key_id=keystore.key_id,
        evidence_status="INCOMPLETE_MISSING_RAW_FILES",
    )
    assert head.to_dict()["evidence_status"] == "INCOMPLETE_MISSING_RAW_FILES"
    assert b"INCOMPLETE_MISSING_RAW_FILES" in head.canonical_bytes()


def test_change_passphrase_preserves_keys(
    keystore: VaultKeystore, key_pair, tmp_path: Path
) -> None:
    old_fingerprint = keystore.mldsa65_fingerprint
    updated = keystore.change_passphrase(PASSPHRASE, b"new passphrase")

    assert updated.key_id == keystore.key_id
    assert updated.mldsa65_fingerprint == old_fingerprint
    with pytest.raises(KeystoreError):
        updated.unlock(PASSPHRASE)
    assert updated.unlock(b"new passphrase").key_id == keystore.key_id
    if os.name != "nt":
        assert (updated.path.stat().st_mode & 0o777) == 0o600


def test_qsg_sign_and_verify_commands(tmp_path: Path) -> None:
    keystore_path = tmp_path / "qsg-keystore.json"
    input_path = tmp_path / "entries.json"
    input_path.write_text(
        json.dumps([{"index": i, "value": f"entry-{i}"} for i in range(4)]),
        encoding="utf-8",
    )
    head_path = tmp_path / "head.json"
    sig_path = tmp_path / "head.sig"
    runner = CliRunner()
    env = {"QSG_CUSTODY_PASSPHRASE": "command passphrase"}

    init = runner.invoke(
        qsg_app,
        [
            "keystore",
            "init",
            "--keystore",
            str(keystore_path),
            "--passphrase-env",
            "QSG_CUSTODY_PASSPHRASE",
        ],
        env=env,
    )
    assert init.exit_code == 0, init.output

    signed = runner.invoke(
        qsg_app,
        [
            "sign",
            str(input_path),
            "--head",
            str(head_path),
            "--sig",
            str(sig_path),
            "--keystore",
            str(keystore_path),
            "--passphrase-env",
            "QSG_CUSTODY_PASSPHRASE",
            "--evidence-status",
            "COMPLETE",
        ],
        env=env,
    )
    assert signed.exit_code == 0, signed.output
    assert head_path.exists() and sig_path.exists()

    verified = runner.invoke(
        qsg_app,
        [
            "verify",
            str(head_path),
            str(sig_path),
            "--keystore",
            str(keystore_path),
        ],
        env=env,
    )
    assert verified.exit_code == 0, verified.output
    assert "Signature: valid" in verified.output


def test_published_phase3_end_to_end_vector() -> None:
    vector_path = (
        Path(__file__).resolve().parents[1]
        / "docs"
        / "vectors"
        / "TEST_ONLY_phase3_e2e.json"
    )
    data = json.loads(vector_path.read_text(encoding="utf-8"))
    entries = [canonicalize_signed(item) for item in data["entries"]]

    assert [entry.hex() for entry in entries] == data["canonical_entry_hex"]
    assert [leaf_hash(entry).hex() for entry in entries] == data["leaf_sha256"]
    assert merkle_root(entries).hex() == data["merkle_root_sha256"]

    head = LedgerHead(**data["head"])
    assert head.canonical_bytes().hex() == data["head_canonical_hex"]
    public_key = mldsa.MLDSA65PublicKey.from_public_bytes(
        base64.b64decode(data["mldsa65_public_key_b64"])
    )
    signature = base64.b64decode(data["signature_b64"])
    public_key.verify(
        signature,
        head.canonical_bytes(),
        context=MLDSA_CONTEXT_LEDGER_V1,
    )


def test_test_only_seed_is_rejected_by_keystore_and_signing() -> None:
    from cryptography.hazmat.primitives.asymmetric import ec, mlkem

    test_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(
        bytes.fromhex(TEST_ONLY_MLDSA_SEED_HEX)
    )
    pair = VaultKeyPair(
        key_id="a" * 64,
        mlkem=mlkem.MLKEM768PrivateKey.generate(),
        p256=ec.generate_private_key(ec.SECP256R1()),
        mldsa65=test_key,
    )
    with pytest.raises(ForbiddenTestVectorError):
        _build_signing_bundle(pair)
    head = _head(_entries())
    with pytest.raises(ForbiddenTestVectorError):
        sign_head(
            head,
            pair,
            pinned_fingerprint=TEST_ONLY_MLDSA_PUBKEY_SHA256,
        )


def test_test_only_fingerprint_is_rejected_by_pin(
    keystore: VaultKeystore, key_pair
) -> None:
    head = _head(_entries())
    signature = sign_head(
        head, key_pair, pinned_fingerprint=keystore.mldsa65_fingerprint
    )
    with pytest.raises(ForbiddenTestVectorError):
        verify_head(
            head,
            signature,
            keystore.public_keys.mldsa65,
            pinned_fingerprint=TEST_ONLY_MLDSA_PUBKEY_SHA256,
        )


def test_no_production_config_pins_the_test_vector() -> None:
    root = Path(__file__).resolve().parents[1]
    candidates = [root / "pyproject.toml", root / "vault_config.json"]
    candidates.extend((root / ".github" / "workflows").glob("*.yml"))
    for path in candidates:
        if path.exists():
            assert TEST_ONLY_MLDSA_PUBKEY_SHA256 not in path.read_text(encoding="utf-8")


def test_test_only_keystore_v2_vector_is_rejected() -> None:
    vector = (
        Path(__file__).resolve().parents[1]
        / "docs"
        / "vectors"
        / "TEST_ONLY_keystore_v2.json"
    )
    with pytest.raises(ForbiddenTestVectorError):
        VaultKeystore.load(vector)


def test_keystore_format_1_is_rejected_with_clear_error(tmp_path: Path) -> None:
    path = tmp_path / "old-keystore.json"
    path.write_text('{"format_version": 1}', encoding="utf-8")
    with pytest.raises(KeystoreError, match="format 1 is unsupported"):
        VaultKeystore.load(path)
