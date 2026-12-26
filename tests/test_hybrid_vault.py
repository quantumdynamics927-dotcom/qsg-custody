"""Tests for the v3 Composite ML-KEM-24 envelope and custody keystore."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from typer.testing import CliRunner

from qsg_custody.cli_crypto import _read_passphrase
from qsg_custody.cli_qsg import app as qsg_app
from qsg_custody.crypto import (
    V3_SUITE_ID,
    HybridArtifactError,
    HybridEncryptedArtifact,
    KeystoreError,
    UnsupportedCryptoSuiteError,
    VaultDecryptor,
    VaultEncryptor,
    VaultKeystore,
    composite_shared_secret,
    decrypt_ledger_cli,
    derive_kek,
    encrypt_ledger_cli,
    kek_info,
    public_key_fingerprints,
    verify_pqc_capabilities,
)
from qsg_custody.crypto.keystore import (
    KEYSTORE_ALGORITHM,
    KEYSTORE_KDF_HASH,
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
def key_pair(keystore: VaultKeystore) -> Any:
    return keystore.unlock(PASSPHRASE)


def _artifact(keystore: VaultKeystore) -> HybridEncryptedArtifact:
    return HybridEncryptedArtifact.encrypt(
        b"payload",
        keystore.public_keys,
        pinned_fingerprint=keystore.pinned_fingerprint,
    )


def _flip_b64(data: dict[str, Any], field: str) -> dict[str, Any]:
    raw = bytearray(base64.b64decode(data[field]))
    raw[0] ^= 0x01
    data[field] = base64.b64encode(bytes(raw)).decode("ascii")
    return data


def _other_keystore(tmp_path: Path, name: str = "other.json") -> VaultKeystore:
    return VaultKeystore.create(
        tmp_path / name,
        PASSPHRASE,
        kdf="pbkdf2",
        pbkdf2_iterations=FAST_PBKDF2,
    )


def test_composite_combiner_known_answer() -> None:
    digest = composite_shared_secret(
        b"\x01" * 32,
        b"\x02" * 32,
        b"\x03" * 65,
        b"\x04" * 65,
    )
    assert digest.hex() == (
        "da20e05a6f6067742e54bcc311a1827e" "1b11798f61cc982a2db075d6d0261692"
    )


def test_composite_combiner_ietf_draft_vector() -> None:
    """Official vector from draft-ietf-lamps-pq-composite-kem-24.

    Appendix "Examples of KEM Combiner Intermediate Values",
    ``src/kemCombiner_MLKEM768_ECDH_P256_SHA3_256.md``.
    The combiner is ``SHA3-256(mlkemSS || tradSS || tradCT || tradPK ||
    b"MLKEM768-P256")``, with both P-256 points as 65-byte uncompressed SEC1.
    """
    mlkem_ss = bytes.fromhex(
        "6d3276357ad978c1bd5e29a868548505" "4050f9e1053d7069c5f4835268a6c491"
    )
    trad_ss = bytes.fromhex(
        "ceafe405ce8f90f9c63f46bd8d1a1957" "198a30158086d6fef9c79ed5554f71da"
    )
    trad_ct = bytes.fromhex(
        "049eac6c0971e46b8f372467a8088879"
        "6fc2d73e7c3791c883e7faacf22a238e"
        "e6f30e25fb794f857bb922190b53451e"
        "1870768894482ae1947c3b598df79035a8"
    )
    trad_pk = bytes.fromhex(
        "049fff7dd66e18dc54735c554d3c8d22"
        "4e21a4356836e9cb09037a305649c995"
        "32b741da10e1e954e67a9177513019f7"
        "d805943bcc8accf41b36345120243c79b7"
    )

    assert len(mlkem_ss) == 32
    assert len(trad_ss) == 32
    assert len(trad_ct) == 65 and trad_ct[0] == 0x04
    assert len(trad_pk) == 65 and trad_pk[0] == 0x04

    assert composite_shared_secret(mlkem_ss, trad_ss, trad_ct, trad_pk).hex() == (
        "16e8fab0756916e3ca976caf5ac4c645" "03e3f16ad616e2a8454c4377774454f4"
    )


def test_kek_derivation_known_answer() -> None:
    ss_composite = composite_shared_secret(
        b"\x01" * 32,
        b"\x02" * 32,
        b"\x03" * 65,
        b"\x04" * 65,
    )
    info = kek_info(
        ct_mlkem=b"\x06" * 1088,
        eph_p256_pub=b"\x07" * 65,
        recip_p256_pub=b"\x08" * 65,
        recip_mlkem_sha256="09" * 32,
        key_id="a" * 64,
    )
    assert len(info) == 1384
    assert derive_kek(ss_composite, b"\x05" * 32, info).hex() == (
        "288048a425ec8d058009c35a68f5832c" "e15097c5366a63e79ddddb9f4df93677"
    )


def test_keystore_stores_only_encrypted_private_keys(keystore: VaultKeystore) -> None:
    raw = keystore.path.read_text(encoding="utf-8")
    assert "mlkem_private_b64" not in raw
    assert "p256_private_der_b64" not in raw
    assert "mlkem_public_sha256" not in raw

    document = json.loads(raw)
    assert document["algorithm"] == KEYSTORE_ALGORITHM
    assert document["key_id"] == keystore.key_id
    assert document["kdf"]["algorithm"] == "PBKDF2"
    assert document["kdf"]["hash"] == KEYSTORE_KDF_HASH
    assert document["kdf"]["iterations"] == FAST_PBKDF2
    assert document["kem"]["nonce_b64"]
    assert document["kem"]["ciphertext_b64"]
    assert document["signing"]["nonce_b64"]
    assert document["signing"]["ciphertext_b64"]
    assert document["kem"]["ciphertext_b64"] != document["signing"]["ciphertext_b64"]
    assert document["public_keys"]["mlkem768_b64"]
    assert document["public_keys"]["p256_uncompressed_b64"]


def test_default_keystore_uses_pbkdf2_sha256_600k(tmp_path: Path) -> None:
    store = VaultKeystore.create(tmp_path / "default.json", PASSPHRASE)
    document = json.loads(store.path.read_text(encoding="utf-8"))

    assert document["kdf"]["algorithm"] == "PBKDF2"
    assert document["kdf"]["hash"] == "SHA256"
    assert document["kdf"]["iterations"] >= 600_000
    assert store.unlock(PASSPHRASE).key_id == store.key_id


def test_keystore_supports_argon2id_mode(tmp_path: Path) -> None:
    store = VaultKeystore.create(
        tmp_path / "argon2.json",
        PASSPHRASE,
        kdf="argon2id",
        memory_cost=8192,
        iterations=1,
        lanes=1,
    )
    document = json.loads(store.path.read_text(encoding="utf-8"))

    assert document["kdf"]["algorithm"] == "Argon2id"
    assert document["kdf"]["memory_cost_kib"] == 8192
    assert store.unlock(PASSPHRASE).key_id == store.key_id


def test_wrong_passphrase_is_rejected(keystore: VaultKeystore) -> None:
    with pytest.raises(KeystoreError, match="invalid passphrase"):
        keystore.unlock(b"wrong passphrase")


def test_hybrid_roundtrip(keystore: VaultKeystore, key_pair: Any) -> None:
    artifact = _artifact(keystore)

    assert artifact.format_version == 3
    assert artifact.crypto_suite == V3_SUITE_ID
    assert artifact.key_id == keystore.key_id
    assert len(artifact.epk_p256) == 65
    assert len(artifact.recip_mlkem_sha256) == 64
    assert len(artifact.recip_p256_sha256) == 64
    assert artifact.decrypt(key_pair) == b"payload"


def test_artifact_dict_roundtrip(keystore: VaultKeystore, key_pair: Any) -> None:
    artifact = _artifact(keystore)
    document = artifact.to_dict()
    restored = HybridEncryptedArtifact.from_dict(document)

    assert restored.to_dict() == document
    assert restored.decrypt(key_pair) == b"payload"


def test_compressed_p256_point_is_rejected(keystore: VaultKeystore) -> None:
    artifact = _artifact(keystore)
    document = artifact.to_dict()
    epk = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), artifact.epk_p256
    )
    compressed = epk.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.CompressedPoint,
    )
    document["epk_p256_b64"] = base64.b64encode(compressed).decode("ascii")

    with pytest.raises(HybridArtifactError, match="65-byte"):
        HybridEncryptedArtifact.from_dict(document)


def test_tampered_aad_is_rejected(keystore: VaultKeystore, key_pair: Any) -> None:
    document = _flip_b64(_artifact(keystore).to_dict(), "content_nonce_b64")

    with pytest.raises(HybridArtifactError, match="decryption failed"):
        HybridEncryptedArtifact.from_dict(document).decrypt(key_pair)


@pytest.mark.parametrize(
    "field",
    [
        "ct_mlkem_b64",
        "wrapped_dek_b64",
        "ciphertext_b64",
    ],
)
def test_tampered_fields_raise_generic_error(
    keystore: VaultKeystore,
    key_pair: Any,
    field: str,
) -> None:
    document = _flip_b64(_artifact(keystore).to_dict(), field)

    with pytest.raises(HybridArtifactError, match="decryption failed"):
        HybridEncryptedArtifact.from_dict(document).decrypt(key_pair)


def test_invalid_ephemeral_point_prefix_is_rejected(
    keystore: VaultKeystore,
) -> None:
    document = _flip_b64(_artifact(keystore).to_dict(), "epk_p256_b64")

    with pytest.raises(HybridArtifactError, match="65-byte"):
        HybridEncryptedArtifact.from_dict(document)


def test_public_key_swap_is_rejected(
    keystore: VaultKeystore,
    tmp_path: Path,
) -> None:
    other = _other_keystore(tmp_path)
    other_pair = other.unlock(PASSPHRASE)
    artifact = _artifact(keystore)

    # Simulate a swapped recipient key with a rewritten header. The
    # fingerprints, HKDF info, and AAD all change; decryption fails.
    artifact.key_id = other_pair.key_id
    (
        artifact.recip_mlkem_sha256,
        artifact.recip_p256_sha256,
    ) = public_key_fingerprints(other.public_keys)

    with pytest.raises(HybridArtifactError, match="decryption failed"):
        artifact.decrypt(other_pair)


def test_pinned_fingerprint_is_required(keystore: VaultKeystore) -> None:
    with pytest.raises(HybridArtifactError, match="pinned fingerprint"):
        HybridEncryptedArtifact.encrypt(
            b"payload",
            keystore.public_keys,
            pinned_fingerprint="0" * 64,
        )


def test_missing_pqc_backend_fails_first_and_second_use(
    keystore: VaultKeystore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from cryptography.exceptions import UnsupportedAlgorithm

    import qsg_custody.crypto.suite as suite_module

    calls: list[int] = []

    def missing() -> None:
        calls.append(1)
        raise UnsupportedAlgorithm("ML-KEM is unavailable")

    suite_module._reset_pqc_capabilities_for_tests()
    monkeypatch.setattr(suite_module, "_load_mlkem_module", missing)
    try:
        for _ in range(2):
            with pytest.raises(UnsupportedCryptoSuiteError):
                HybridEncryptedArtifact.encrypt(
                    b"payload",
                    keystore.public_keys,
                    pinned_fingerprint=keystore.pinned_fingerprint,
                )
        assert len(calls) == 1
    finally:
        suite_module._reset_pqc_capabilities_for_tests()


def test_keystore_bundle_aad_binds_version_purpose_and_algorithms() -> None:
    from qsg_custody.crypto.keystore import (
        KEYSTORE_FORMAT_VERSION,
        _bundle_aad,
    )

    kdf = {"algorithm": "pbkdf2", "hash": "sha256", "iterations": 600_000}
    public_keys = {"mlkem768_b64": "aa", "p256_b64": "bb", "mldsa65_b64": "cc"}
    kem_aad = _bundle_aad(
        purpose="kem",
        purpose_algorithm="ML-KEM-768+ECDH-P256",
        key_id="key-1",
        kdf=kdf,
        public_keys=public_keys,
    )
    signing_aad = _bundle_aad(
        purpose="signing",
        purpose_algorithm="ML-DSA-65",
        key_id="key-1",
        kdf=kdf,
        public_keys=public_keys,
    )
    payload = json.loads(kem_aad)
    assert payload["keystore_version"] == KEYSTORE_FORMAT_VERSION
    assert payload["purpose"] == "kem"
    assert payload["purpose_algorithm"] == "ML-KEM-768+ECDH-P256"
    assert payload["kdf_algorithm"] == "pbkdf2"
    assert payload["content_algorithm"]
    assert payload["key_id"] == "key-1"
    assert payload["kdf"] == kdf
    assert payload["public_keys"] == public_keys
    assert kem_aad != signing_aad


def test_keystore_rejects_tampered_public_key(keystore: VaultKeystore) -> None:
    document = json.loads(keystore.path.read_text(encoding="utf-8"))
    document["public_keys"]["mlkem768_b64"] = base64.b64encode(b"\x00" * 1184).decode(
        "ascii"
    )
    keystore.path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(KeystoreError):
        VaultKeystore.load(keystore.path)


def test_v2_writes_are_disabled_by_default(tmp_path: Path) -> None:
    source = tmp_path / "ledger.json"
    source.write_bytes(b'{"legacy": true}')

    with pytest.raises(ValueError, match="v2 writes are disabled"):
        VaultEncryptor(tmp_path).encrypt_file(source)


def test_v2_legacy_requires_explicit_read_flag(tmp_path: Path) -> None:
    source = tmp_path / "ledger.json"
    source.write_bytes(b'{"legacy": true}')
    encrypted, key = VaultEncryptor(tmp_path).encrypt_file(source, allow_v2_write=True)

    with pytest.raises(ValueError, match="v2 reads are disabled"):
        VaultDecryptor().decrypt_file(encrypted, key)

    output = VaultDecryptor().decrypt_file(encrypted, key, allow_v2_reads=True)
    assert output.read_bytes() == source.read_bytes()


def test_v2_downgrade_is_blocked_by_default(tmp_path: Path) -> None:
    root = tmp_path / "custody"
    ledger = root / "evidence_ledger" / "hardware_evidence_ledger_v2.json"
    ledger.parent.mkdir(parents=True)
    ledger.write_text('{"ledger": "payload"}', encoding="utf-8")

    encrypted, key = VaultEncryptor(root).encrypt_evidence_ledger(allow_v2_write=True)
    key_path = tmp_path / "legacy.bin"
    key_path.write_bytes(key)

    with pytest.raises(ValueError, match="v2 artifact blocked"):
        decrypt_ledger_cli(
            str(root),
            str(encrypted),
            str(key_path),
            output_path=str(tmp_path / "decrypted.json"),
        )

    decrypt_ledger_cli(
        str(root),
        str(encrypted),
        str(key_path),
        output_path=str(tmp_path / "decrypted.json"),
        allow_v2_reads=True,
    )
    assert (tmp_path / "decrypted.json").read_text(encoding="utf-8") == (
        '{"ledger": "payload"}'
    )


def test_cli_helpers_write_no_plaintext_key(tmp_path: Path) -> None:
    root = tmp_path / "custody"
    ledger = root / "evidence_ledger" / "hardware_evidence_ledger_v2.json"
    ledger.parent.mkdir(parents=True)
    ledger.write_text('{"ledger": "payload"}', encoding="utf-8")

    keystore_path = tmp_path / "keystore.json"
    output_dir = tmp_path / "out"

    encrypt_ledger_cli(
        str(root),
        output_dir=str(output_dir),
        keystore_path=keystore_path,
        passphrase=b"test passphrase",
    )

    artifact_path = output_dir / "hardware_evidence_ledger_v2.enc.json"
    document = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert document["format_version"] == 3
    assert document["crypto_suite"] == V3_SUITE_ID
    assert not (root / "evidence_ledger" / "secret_key.bin").exists()
    assert not (output_dir / "secret_key.bin").exists()

    decrypt_ledger_cli(
        str(root),
        str(artifact_path),
        output_path=str(tmp_path / "decrypted.json"),
        keystore_path=keystore_path,
        passphrase=b"test passphrase",
    )
    assert (tmp_path / "decrypted.json").read_text(encoding="utf-8") == (
        '{"ledger": "payload"}'
    )


def test_cli_commands_use_keystore_and_passphrase_env(tmp_path: Path) -> None:
    root = tmp_path / "custody"
    ledger = root / "evidence_ledger" / "hardware_evidence_ledger_v2.json"
    ledger.parent.mkdir(parents=True)
    ledger.write_text('{"ledger": "payload"}', encoding="utf-8")

    keystore_path = tmp_path / "keystore.json"
    output_dir = tmp_path / "out"
    decrypted = tmp_path / "decrypted.json"
    runner = CliRunner()
    env = {"QSG_CUSTODY_PASSPHRASE": "cli passphrase"}

    init_result = runner.invoke(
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
    assert init_result.exit_code == 0, init_result.output
    assert "cli passphrase" not in init_result.output

    encrypted_result = runner.invoke(
        qsg_app,
        [
            "encrypt",
            "--root",
            str(root),
            "--output-dir",
            str(output_dir),
            "--keystore",
            str(keystore_path),
        ],
        env=env,
    )
    assert encrypted_result.exit_code == 0, encrypted_result.output

    artifact_path = output_dir / "hardware_evidence_ledger_v2.enc.json"
    assert artifact_path.exists()
    document = json.loads(artifact_path.read_text(encoding="utf-8"))
    assert document["format_version"] == 3
    assert document["key_id"] in encrypted_result.output
    assert not (root / "evidence_ledger" / "secret_key.bin").exists()

    decrypted_result = runner.invoke(
        qsg_app,
        [
            "decrypt",
            str(artifact_path),
            "--keystore",
            str(keystore_path),
            "--passphrase-env",
            "QSG_CUSTODY_PASSPHRASE",
            "--output",
            str(decrypted),
        ],
        env=env,
    )
    assert decrypted_result.exit_code == 0, decrypted_result.output
    assert decrypted.read_text(encoding="utf-8") == '{"ledger": "payload"}'


def test_passphrase_defaults_to_getpass_and_never_logs(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import getpass

    monkeypatch.setenv("QSG_CUSTODY_PASSPHRASE", "env-secret")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "prompt-secret")

    assert _read_passphrase(None, confirm=False) == b"prompt-secret"
    captured = capsys.readouterr()
    assert "prompt-secret" not in captured.out + captured.err
    assert "env-secret" not in captured.out + captured.err


def test_passphrase_file_is_supported(tmp_path: Path) -> None:
    passphrase_file = tmp_path / "passphrase.txt"
    passphrase_file.write_bytes(b"file-secret\r\n")

    assert (
        _read_passphrase(None, passphrase_file=passphrase_file, confirm=False)
        == b"file-secret"
    )


def test_verify_pqc_capabilities_passes_in_this_environment() -> None:
    verify_pqc_capabilities()


def test_change_passphrase_error_before_replace_preserves_original(
    keystore: VaultKeystore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hashlib

    before = hashlib.sha256(keystore.path.read_bytes()).hexdigest()
    before_mtime = keystore.path.stat().st_mtime_ns

    def fail_replace(src, dst):
        raise OSError("forced replace failure")

    monkeypatch.setattr("qsg_custody.crypto.keystore.os.replace", fail_replace)
    with pytest.raises(OSError, match="forced replace"):
        keystore.change_passphrase(PASSPHRASE, b"new passphrase")

    assert hashlib.sha256(keystore.path.read_bytes()).hexdigest() == before
    assert keystore.path.stat().st_mtime_ns == before_mtime
    assert not list(keystore.path.parent.glob(f".{keystore.path.name}.*.tmp"))
