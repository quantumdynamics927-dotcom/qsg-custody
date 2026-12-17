"""Offline evidence bundles: format, verification codes, and determinism."""

from __future__ import annotations

import base64
import json
import socket
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from typer.testing import CliRunner

from qsg_custody.bundle import (
    RESULT_HEAD_MISMATCH,
    RESULT_INCOMPLETE,
    RESULT_MALFORMED,
    RESULT_MISSING_FILE,
    RESULT_OK,
    RESULT_SIGNATURE_INVALID,
    RESULT_SIGNER_MISMATCH,
    RESULT_TAMPERED_FILE,
    RESULT_UNEXPECTED_FILE,
    RESULT_UNKNOWN_SUITE,
    RESULT_UNSUPPORTED_VERSION,
    create_bundle,
    format_json_report,
    format_text_report,
    verify_bundle,
)
from qsg_custody.cli_qsg import app
from qsg_custody.crypto import VaultKeystore, canonicalize, loads_strict
from qsg_custody.files import ArchiveEntry, build_tar, read_tar, sha256_hex

PASSPHRASE = b"bundle test passphrase"
FAST_PBKDF2 = 100_000


@pytest.fixture(scope="module")
def keystore(tmp_path_factory: pytest.TempPathFactory) -> VaultKeystore:
    path = tmp_path_factory.mktemp("bundle-keystore") / "keystore.json"
    return VaultKeystore.create(
        path,
        PASSPHRASE,
        kdf="pbkdf2",
        pbkdf2_iterations=FAST_PBKDF2,
    )


@pytest.fixture(scope="module")
def key_pair(keystore: VaultKeystore):
    return keystore.unlock(PASSPHRASE)


@pytest.fixture()
def source(tmp_path: Path) -> Path:
    root = tmp_path / "evidence"
    (root / "logs").mkdir(parents=True)
    (root / "logs" / "entry.txt").write_text("hola", encoding="utf-8")
    (root / "empty.dat").write_bytes(b"")
    return root


def _members(blob: bytes) -> dict[str, bytes]:
    return {
        member.name: member.data
        for member in read_tar(blob)
        if member.data is not None
    }


def _rebuild(files: dict[str, bytes]) -> bytes:
    entries = sorted(
        (ArchiveEntry(name, data) for name, data in files.items()),
        key=lambda entry: entry.name,
    )
    return build_tar(entries)


def _bundle(tmp_path: Path, source: Path, key_pair, *, include_raw: bool, name="evidence.qsgevidence") -> Path:
    out = tmp_path / name
    create_bundle(source, out, key_pair=key_pair, include_raw=include_raw)
    return out


def test_include_raw_bundle_is_ok(source: Path, tmp_path: Path, key_pair) -> None:
    path = _bundle(tmp_path, source, key_pair, include_raw=True)
    verification = verify_bundle(path.read_bytes())
    assert verification.code == RESULT_OK
    assert verification.exit_code == 0
    assert verification.report["evidence_status"] == "COMPLETE"
    assert verification.report["files_verified"] == 2
    assert verification.report["missing_raw"] == []
    assert verification.report["result"] == RESULT_OK


def test_without_raw_bundle_is_incomplete(source: Path, tmp_path: Path, key_pair) -> None:
    path = _bundle(tmp_path, source, key_pair, include_raw=False)
    verification = verify_bundle(path.read_bytes())
    assert verification.code == RESULT_INCOMPLETE
    assert verification.exit_code == 2
    assert verification.report["missing_raw"] == ["empty.dat", "logs/entry.txt"]


def test_cli_create_and_verify_exit_codes(
    source: Path,
    tmp_path: Path,
    keystore: VaultKeystore,
    key_pair,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    passphrase = tmp_path / "passphrase.txt"
    passphrase.write_text(PASSPHRASE.decode("utf-8") + "\n", encoding="utf-8")
    runner = CliRunner()

    created = runner.invoke(
        app,
        [
            "bundle",
            "create",
            str(source),
            "--out",
            str(tmp_path / "cli.qsgevidence"),
            "--keystore",
            str(keystore.path),
            "--passphrase-file",
            str(passphrase),
            "--include-raw",
            "--json",
        ],
    )
    assert created.exit_code == 0, created.output

    first_report = tmp_path / "report1.json"
    second_report = tmp_path / "report2.json"
    for report in (first_report, second_report):
        result = runner.invoke(
            app,
            [
                "bundle",
                "verify",
                str(tmp_path / "cli.qsgevidence"),
                "--report",
                "json",
                "--report-out",
                str(report),
            ],
        )
        assert result.exit_code == 0, result.output
    assert first_report.read_bytes() == second_report.read_bytes()

    text_one = runner.invoke(
        app, ["bundle", "verify", str(tmp_path / "cli.qsgevidence"), "--report", "text"]
    )
    text_two = runner.invoke(
        app, ["bundle", "verify", str(tmp_path / "cli.qsgevidence"), "--report", "text"]
    )
    assert text_one.exit_code == 0
    assert text_one.output == text_two.output
    assert "RESULT: OK" in text_one.output

    incomplete = runner.invoke(
        app,
        [
            "bundle",
            "create",
            str(source),
            "--out",
            str(tmp_path / "cli-no-raw.qsgevidence"),
            "--keystore",
            str(keystore.path),
            "--passphrase-file",
            str(passphrase),
        ],
    )
    assert incomplete.exit_code == 0, incomplete.output
    failed = runner.invoke(
        app,
        ["bundle", "verify", str(tmp_path / "cli-no-raw.qsgevidence")],
    )
    assert failed.exit_code == 2, failed.output


def test_tampered_sealed_file(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    sealed_name = next(name for name in files if name.startswith("sealed/"))
    files[sealed_name] = b"X" + files[sealed_name][1:]
    assert verify_bundle(_rebuild(files)).code == RESULT_TAMPERED_FILE


def test_tampered_raw_file(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    raw_name = next(name for name in files if name.startswith("raw/"))
    files[raw_name] = files[raw_name] + b"!"
    assert verify_bundle(_rebuild(files)).code == RESULT_TAMPERED_FILE


def test_missing_sealed_file(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    del files[next(name for name in files if name.startswith("sealed/"))]
    assert verify_bundle(_rebuild(files)).code == RESULT_MISSING_FILE


def test_missing_raw_file(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    del files[next(name for name in files if name.startswith("raw/"))]
    assert verify_bundle(_rebuild(files)).code == RESULT_MISSING_FILE


def test_unexpected_file(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    files["unexpected.txt"] = b"surprise"
    assert verify_bundle(_rebuild(files)).code == RESULT_UNEXPECTED_FILE


def test_invalid_signature(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    signature = bytearray(files["head.sig"])
    signature[0] ^= 0x01
    files["head.sig"] = bytes(signature)
    assert verify_bundle(_rebuild(files)).code == RESULT_SIGNATURE_INVALID


def test_manifest_altered_after_signing(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    manifest = loads_strict(files["manifest.json"])
    manifest["log_id"] = "another-log"
    files["manifest.json"] = canonicalize(manifest)
    assert verify_bundle(_rebuild(files)).code == RESULT_HEAD_MISMATCH


def test_public_key_replaced(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    replacement = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
    files["public_key.json"] = canonicalize(
        {
            "mldsa65_b64": base64.b64encode(replacement).decode("ascii"),
            "mldsa65_sha256": sha256_hex(replacement),
        }
    )
    assert verify_bundle(_rebuild(files)).code == RESULT_SIGNATURE_INVALID


def test_unknown_suite(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    manifest = loads_strict(files["manifest.json"])
    manifest["crypto_suite"] = "ROT13"
    files["manifest.json"] = canonicalize(manifest)
    assert verify_bundle(_rebuild(files)).code == RESULT_UNKNOWN_SUITE


def test_unsupported_bundle_version(source: Path, tmp_path: Path, key_pair) -> None:
    files = _members(_bundle(tmp_path, source, key_pair, include_raw=True).read_bytes())
    manifest = loads_strict(files["manifest.json"])
    manifest["bundle_format_version"] = 2
    files["manifest.json"] = canonicalize(manifest)
    assert verify_bundle(_rebuild(files)).code == RESULT_UNSUPPORTED_VERSION


def test_pinned_fingerprint_mismatch(source: Path, tmp_path: Path, key_pair) -> None:
    path = _bundle(tmp_path, source, key_pair, include_raw=True)
    assert verify_bundle(
        path.read_bytes(), pinned_fingerprint="00" * 32
    ).code == RESULT_SIGNER_MISMATCH


def test_pinned_fingerprint_match(source: Path, tmp_path: Path, key_pair) -> None:
    path = _bundle(tmp_path, source, key_pair, include_raw=True)
    fingerprint = verify_bundle(path.read_bytes()).report[
        "signer_mldsa65_fingerprint"
    ]
    verification = verify_bundle(
        path.read_bytes(), pinned_fingerprint=fingerprint
    )
    assert verification.code == RESULT_OK
    assert verification.report["signer_pinned"] is True


def test_bundle_never_contains_private_keys(
    source: Path,
    tmp_path: Path,
    keystore: VaultKeystore,
    key_pair,
) -> None:
    path = _bundle(tmp_path, source, key_pair, include_raw=True)
    blob = path.read_bytes()
    document = json.loads(keystore.path.read_text(encoding="utf-8"))
    for ciphertext in (
        document["kem"]["ciphertext_b64"],
        document["signing"]["ciphertext_b64"],
    ):
        assert ciphertext.encode("ascii") not in blob
    for field in (b"mlkem_private_b64", b"p256_private_der_b64", b"mldsa65_private_b64"):
        assert field not in blob


def test_reports_are_byte_identical(source: Path, tmp_path: Path, key_pair) -> None:
    path = _bundle(tmp_path, source, key_pair, include_raw=True)
    first = verify_bundle(path.read_bytes())
    second = verify_bundle(path.read_bytes())
    assert first.report == second.report
    assert format_json_report(first.report) == format_json_report(second.report)
    assert format_text_report(first.report) == format_text_report(second.report)


def test_verification_does_not_open_sockets(
    source: Path,
    tmp_path: Path,
    key_pair,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _bundle(tmp_path, source, key_pair, include_raw=True)
    blob = path.read_bytes()

    def _forbidden(*args, **kwargs):
        raise AssertionError("bundle verification must not open a socket")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    assert verify_bundle(blob).code == RESULT_OK


def test_malformed_bundle(tmp_path: Path) -> None:
    assert verify_bundle(b"not a tar").code == RESULT_MALFORMED
    assert verify_bundle(build_tar([ArchiveEntry("x.txt", b"x")])).code == RESULT_MALFORMED
