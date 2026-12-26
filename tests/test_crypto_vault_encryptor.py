#!/usr/bin/env python3
"""
Tests for qsg_custody.crypto.vault_encryptor — AES-256-GCM encryption.

These tests cover:
- AES-256-GCM round-trip integrity.
- Negative security cases: wrong key, tampered ciphertext, tampered AAD/metadata.
- Artifact serialization and rejection of legacy/unknown algorithms.
- File and directory encryption workflows.
- Regression guards against reintroducing a false KEM or an XOR fallback.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from qsg_custody.crypto.vault_encryptor import (
    ALGORITHM_AES_256_GCM,
    KEY_SIZE,
    NONCE_SIZE,
    AESGCMEncryptor,
    EncryptedArtifact,
    VaultDecryptor,
    VaultEncryptor,
)

# ══════════════════════════════════════════════════════════════════════════════
# STATIC INVARIANTS
# ══════════════════════════════════════════════════════════════════════════════


def test_no_xor_fallback_in_source() -> None:
    """The XOR fallback (F-004) must not return to vault_encryptor.py."""
    src_path = (
        Path(__file__).resolve().parent.parent
        / "qsg_custody"
        / "crypto"
        / "vault_encryptor.py"
    )
    src = src_path.read_text(encoding="utf-8")
    bad_patterns = [
        r"bytes\(\s*a\s*\^\s*b\s+for\b",
        r"\^\s*b\s+for\s+a,\s*b\s+in\s+zip",
    ]
    for pattern in bad_patterns:
        assert not re.search(pattern, src), (
            f"vault_encryptor.py contains XOR fallback pattern `{pattern}`. "
            "This regresses F-004."
        )


def test_cryptography_is_a_hard_dependency_in_pyproject() -> None:
    """`cryptography` must be declared in [project].dependencies, not optional."""
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    match = re.search(r"dependencies\s*=\s*\[([^\]]+)\]", text, re.DOTALL)
    assert match, "Could not find [project].dependencies block in pyproject.toml"
    assert "cryptography" in match.group(1).lower()


def test_no_false_kem_claims_or_fields_in_source() -> None:
    """The module must not expose a Kyber/ML-KEM implementation or artifact field."""
    src_path = (
        Path(__file__).resolve().parent.parent
        / "qsg_custody"
        / "crypto"
        / "vault_encryptor.py"
    )
    src = src_path.read_text(encoding="utf-8")
    assert "class Kyber768" not in src
    assert "kyber_ciphertext" not in src
    assert "kyber_ct" not in src
    assert "ALGORITHM_ML_KEM_768" not in src


# ══════════════════════════════════════════════════════════════════════════════
# AES-GCM PRIMITIVES
# ══════════════════════════════════════════════════════════════════════════════


def test_aesgcm_round_trip() -> None:
    key = b"k" * KEY_SIZE
    plaintext = b"vault secret payload"
    nonce = b"n" * NONCE_SIZE
    ciphertext = AESGCMEncryptor.encrypt(key, plaintext, nonce)
    assert ciphertext != plaintext
    assert AESGCMEncryptor.decrypt(key, ciphertext, nonce) == plaintext


def test_aesgcm_rejects_wrong_key() -> None:
    plaintext = b"vault secret payload"
    nonce = b"n" * NONCE_SIZE
    ciphertext = AESGCMEncryptor.encrypt(b"a" * KEY_SIZE, plaintext, nonce)
    with pytest.raises(ValueError, match="authentication failed"):
        AESGCMEncryptor.decrypt(b"b" * KEY_SIZE, ciphertext, nonce)


def test_aesgcm_rejects_tampered_ciphertext() -> None:
    key = b"k" * KEY_SIZE
    nonce = b"n" * NONCE_SIZE
    ciphertext = bytearray(AESGCMEncryptor.encrypt(key, b"payload", nonce))
    ciphertext[0] ^= 0x01
    with pytest.raises(ValueError, match="authentication failed"):
        AESGCMEncryptor.decrypt(key, bytes(ciphertext), nonce)


def test_aesgcm_rejects_tampered_aad() -> None:
    key = b"k" * KEY_SIZE
    nonce = b"n" * NONCE_SIZE
    ciphertext = AESGCMEncryptor.encrypt(key, b"payload", nonce, aad=b"metadata-v1")
    with pytest.raises(ValueError, match="authentication failed"):
        AESGCMEncryptor.decrypt(key, ciphertext, nonce, aad=b"metadata-v2")


def test_aesgcm_rejects_wrong_key_length() -> None:
    with pytest.raises(ValueError, match="Key must be 32 bytes"):
        AESGCMEncryptor.encrypt(b"short", b"payload")


def test_aesgcm_rejects_wrong_nonce_length() -> None:
    with pytest.raises(ValueError, match="Nonce must be 12 bytes"):
        AESGCMEncryptor.encrypt(b"k" * KEY_SIZE, b"payload", b"short")


def test_aesgcm_decrypt_rejects_wrong_nonce_length() -> None:
    with pytest.raises(ValueError, match="Nonce must be 12 bytes"):
        AESGCMEncryptor.decrypt(b"k" * KEY_SIZE, b"ciphertext", b"short")


# ══════════════════════════════════════════════════════════════════════════════
# ARTIFACT SERIALIZATION
# ══════════════════════════════════════════════════════════════════════════════


def test_encrypted_artifact_round_trip() -> None:
    artifact = EncryptedArtifact(
        ciphertext=b"ciphertext",
        nonce=b"n" * NONCE_SIZE,
    )
    restored = EncryptedArtifact.from_dict(artifact.to_dict())
    assert restored == artifact


def test_encrypted_artifact_rejects_unknown_algorithm() -> None:
    payload = EncryptedArtifact(
        ciphertext=b"ciphertext",
        nonce=b"n" * NONCE_SIZE,
    ).to_dict()
    payload["algorithm"] = "ML-KEM-768+AES-256-GCM"
    with pytest.raises(ValueError, match="Unsupported encrypted artifact algorithm"):
        EncryptedArtifact.from_dict(payload)


def test_encrypted_artifact_has_no_kem_fields() -> None:
    payload = EncryptedArtifact(
        ciphertext=b"ciphertext",
        nonce=b"n" * NONCE_SIZE,
    ).to_dict()
    assert payload["algorithm"] == ALGORITHM_AES_256_GCM
    assert "kyber_ct" not in payload
    assert not any("kyber" in key.lower() for key in payload)


def test_encrypted_artifact_aad_binds_metadata() -> None:
    artifact = EncryptedArtifact(ciphertext=b"c", nonce=b"n" * NONCE_SIZE)
    original_aad = artifact.aad()
    artifact.created_at = "2000-01-01T00:00:00+00:00"
    assert artifact.aad() != original_aad


# ══════════════════════════════════════════════════════════════════════════════
# FILE WORKFLOWS
# ══════════════════════════════════════════════════════════════════════════════


def test_encrypt_file_round_trip(tmp_path: Path) -> None:
    source = tmp_path / "ledger.json"
    source.write_text('{"secret": "value"}', encoding="utf-8")

    encryptor = VaultEncryptor(tmp_path)
    encrypted, key = encryptor.encrypt_file(source, allow_v2_write=True)

    assert encrypted.exists()
    assert len(key) == KEY_SIZE
    artifact = json.loads(encrypted.read_text(encoding="utf-8"))
    assert artifact["algorithm"] == ALGORITHM_AES_256_GCM

    output = VaultDecryptor().decrypt_file(encrypted, key, allow_v2_reads=True)
    assert output.read_text(encoding="utf-8") == source.read_text(encoding="utf-8")


def test_encrypt_file_custom_output_path(tmp_path: Path) -> None:
    source = tmp_path / "ledger.json"
    source.write_text("payload", encoding="utf-8")
    custom = tmp_path / "custom.enc.json"

    encrypted, _ = VaultEncryptor(tmp_path).encrypt_file(
        source, custom, allow_v2_write=True
    )
    assert encrypted == custom
    assert custom.exists()


def test_encrypt_file_generates_unique_keys_and_nonces(tmp_path: Path) -> None:
    source = tmp_path / "ledger.json"
    source.write_text("payload", encoding="utf-8")
    encryptor = VaultEncryptor(tmp_path)

    first_path, first_key = encryptor.encrypt_file(
        source, tmp_path / "first.enc.json", allow_v2_write=True
    )
    second_path, second_key = encryptor.encrypt_file(
        source, tmp_path / "second.enc.json", allow_v2_write=True
    )

    first = json.loads(first_path.read_text(encoding="utf-8"))
    second = json.loads(second_path.read_text(encoding="utf-8"))
    assert first_key != second_key
    assert first["nonce"] != second["nonce"]
    assert first["artifact_id"] != second["artifact_id"]


def test_decrypt_file_rejects_wrong_key(tmp_path: Path) -> None:
    source = tmp_path / "ledger.json"
    source.write_text("payload", encoding="utf-8")
    encrypted, _ = VaultEncryptor(tmp_path).encrypt_file(source, allow_v2_write=True)

    with pytest.raises(ValueError, match="authentication failed"):
        VaultDecryptor().decrypt_file(encrypted, b"x" * KEY_SIZE, allow_v2_reads=True)


def test_decrypt_file_rejects_tampered_metadata(tmp_path: Path) -> None:
    source = tmp_path / "ledger.json"
    source.write_text("payload", encoding="utf-8")
    encrypted, key = VaultEncryptor(tmp_path).encrypt_file(source, allow_v2_write=True)

    payload = json.loads(encrypted.read_text(encoding="utf-8"))
    payload["created_at"] = "2000-01-01T00:00:00+00:00"
    encrypted.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError, match="authentication failed"):
        VaultDecryptor().decrypt_file(encrypted, key, allow_v2_reads=True)


def test_decrypt_file_rejects_unknown_algorithm(tmp_path: Path) -> None:
    encrypted = tmp_path / "ledger.enc.json"
    encrypted.write_text(
        json.dumps(
            {
                "ciphertext": "00",
                "nonce": "00" * NONCE_SIZE,
                "algorithm": "ML-KEM-768+AES-256-GCM",
                "artifact_id": "abc",
                "created_at": "2026-01-01T00:00:00+00:00",
                "version": "1.0",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Unsupported encrypted artifact algorithm"):
        VaultDecryptor().decrypt_file(encrypted, b"k" * KEY_SIZE, allow_v2_reads=True)


def test_encrypt_evidence_ledger_raises_when_missing(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="Evidence ledger not found"):
        VaultEncryptor(tmp_path).encrypt_evidence_ledger(allow_v2_write=True)


def test_encrypt_directory(tmp_path: Path) -> None:
    source_dir = tmp_path / "source"
    output_dir = tmp_path / "encrypted"
    source_dir.mkdir()
    output_dir.mkdir()
    (source_dir / "a.json").write_text('{"a": 1}', encoding="utf-8")
    (source_dir / "b.json").write_text('{"b": 2}', encoding="utf-8")

    results = VaultEncryptor(tmp_path).encrypt_directory(
        source_dir, output_dir, allow_v2_write=True
    )

    assert len(results) == 2
    decryptor = VaultDecryptor()
    for encrypted, key in results:
        output = decryptor.decrypt_file(encrypted, key, allow_v2_reads=True)
        assert output.exists()
        assert json.loads(output.read_text(encoding="utf-8")) in ({"a": 1}, {"b": 2})


def test_evidence_ledger_round_trip(tmp_path: Path) -> None:
    ledger_dir = tmp_path / "evidence_ledger"
    ledger_dir.mkdir()
    ledger = ledger_dir / "hardware_evidence_ledger_v2.json"
    ledger.write_text('{"ledger": "v2"}', encoding="utf-8")

    encrypted, key = VaultEncryptor(tmp_path).encrypt_evidence_ledger(
        allow_v2_write=True
    )
    assert encrypted.name == "hardware_evidence_ledger_v2.enc.json"

    output = VaultDecryptor().decrypt_file(encrypted, key, allow_v2_reads=True)
    assert output.read_text(encoding="utf-8") == '{"ledger": "v2"}'
