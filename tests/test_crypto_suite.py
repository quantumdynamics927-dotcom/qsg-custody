"""Tests for the v3 crypto-suite identifiers."""

from __future__ import annotations

import pytest

import qsg_custody.crypto.suite as suite_module
from qsg_custody.crypto import (
    LEGACY_SUITE_ID,
    NONCE_SIZE,
    RESERVED_V3_SUITE,
    V3_SUITE,
    V3_SUITE_ID,
    EncryptedArtifact,
    UnsupportedCryptoSuiteError,
    detect_suite,
    ensure_pqc_primitives,
    get_suite,
    verify_pqc_capabilities,
)


def _payload() -> dict[str, object]:
    return EncryptedArtifact(
        ciphertext=b"ciphertext",
        nonce=b"n" * NONCE_SIZE,
    ).to_dict()


def test_v3_suite_identifier_is_stable() -> None:
    assert V3_SUITE_ID == "P256-MLKEM768-AES256KW-AES256GCM"
    assert V3_SUITE.suite_id == V3_SUITE_ID
    assert RESERVED_V3_SUITE is V3_SUITE
    assert V3_SUITE.format_version == 3
    assert V3_SUITE.status == "active"
    assert V3_SUITE.kem == "ML-KEM-768 + ECDH P-256"
    assert V3_SUITE.kdf == "HKDF-SHA256"
    assert V3_SUITE.key_wrap == "AES-256-KW"
    assert V3_SUITE.content_cipher == "AES-256-GCM"


def test_get_suite_rejects_unknown_identifier() -> None:
    with pytest.raises(UnsupportedCryptoSuiteError, match="Known suites"):
        get_suite("ML-KEM-768+AES-256-GCM")


def test_legacy_artifact_without_suite_fields_is_detected() -> None:
    assert detect_suite(_payload()).suite_id == LEGACY_SUITE_ID


def test_explicit_legacy_suite_is_accepted() -> None:
    payload = _payload()
    payload["format_version"] = 2
    payload["crypto_suite"] = LEGACY_SUITE_ID
    restored = EncryptedArtifact.from_dict(payload)
    assert restored.crypto_suite == LEGACY_SUITE_ID


def test_v3_suite_is_active_but_legacy_reader_rejects_it() -> None:
    payload = _payload()
    payload["format_version"] = 3
    payload["crypto_suite"] = V3_SUITE_ID

    assert detect_suite(payload).status == "active"
    with pytest.raises(NotImplementedError, match="HybridDecryptor"):
        EncryptedArtifact.from_dict(payload)


def test_v3_artifact_is_routed_to_the_hybrid_reader_error() -> None:
    payload = {
        "format_version": 3,
        "crypto_suite": V3_SUITE_ID,
    }
    with pytest.raises(NotImplementedError, match="HybridDecryptor"):
        EncryptedArtifact.from_dict(payload)


def test_format_version_without_suite_is_rejected() -> None:
    payload = _payload()
    payload["format_version"] = 3
    with pytest.raises(UnsupportedCryptoSuiteError, match="requires an explicit"):
        EncryptedArtifact.from_dict(payload)


def test_suite_and_format_version_must_agree() -> None:
    payload = _payload()
    payload["format_version"] = 2
    payload["crypto_suite"] = V3_SUITE_ID
    with pytest.raises(UnsupportedCryptoSuiteError, match="does not match suite"):
        EncryptedArtifact.from_dict(payload)


def test_active_writer_does_not_emit_reserved_fields() -> None:
    payload = _payload()
    assert set(payload) == {
        "ciphertext",
        "nonce",
        "algorithm",
        "artifact_id",
        "created_at",
        "version",
    }
    assert "crypto_suite" not in payload
    assert "format_version" not in payload


def test_ensure_pqc_primitives_passes() -> None:
    ensure_pqc_primitives()


def test_verify_pqc_capabilities_runs_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    suite_module._reset_pqc_capabilities_for_tests()
    calls: list[int] = []
    original = suite_module._load_mlkem_module

    def counting() -> object:
        calls.append(1)
        return original()

    monkeypatch.setattr(suite_module, "_load_mlkem_module", counting)
    verify_pqc_capabilities()
    verify_pqc_capabilities()
    assert len(calls) == 1


def test_ensure_pqc_primitives_reports_missing_openssl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail() -> None:
        raise ImportError("mlkem is unavailable")

    suite_module._reset_pqc_capabilities_for_tests()
    monkeypatch.setattr(suite_module, "_load_mlkem_module", fail)
    with pytest.raises(UnsupportedCryptoSuiteError, match="cryptography>=51.0.1"):
        ensure_pqc_primitives()
    suite_module._reset_pqc_capabilities_for_tests()
