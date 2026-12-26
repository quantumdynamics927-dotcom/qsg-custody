"""File and folder custody: v3 round trips, determinism, and safe extraction."""

from __future__ import annotations

import io
import json
import os
import tarfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qsg_custody.cli_qsg import app
from qsg_custody.crypto import HybridDecryptor, VaultKeystore
from qsg_custody.files import (
    DIR_MAGIC,
    CustodyPathError,
    ArchiveEntry,
    build_tar,
    extract_directory,
    is_directory_payload,
)

PASSPHRASE = b"file custody test passphrase"
FAST_PBKDF2 = 100_000


@pytest.fixture(scope="module")
def keystore(tmp_path_factory: pytest.TempPathFactory) -> VaultKeystore:
    path = tmp_path_factory.mktemp("files-keystore") / "keystore.json"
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
def passphrase_file(tmp_path: Path) -> Path:
    path = tmp_path / "passphrase.txt"
    path.write_text(PASSPHRASE.decode("utf-8") + "\n", encoding="utf-8")
    return path


@pytest.fixture()
def run_cli(keystore: VaultKeystore):
    runner = CliRunner()

    def run(args: list[str], expected: int = 0):
        result = runner.invoke(app, args)
        assert result.exit_code == expected, (
            args,
            result.output,
            result.exception,
        )
        return result

    return run


def _encrypt_file(run_cli, keystore: VaultKeystore, path: Path) -> Path:
    run_cli(["encrypt", str(path), "--keystore", str(keystore.path), "--json"])
    suffix = ".dir.enc.json" if path.is_dir() else ".enc.json"
    artifact = path.with_name(path.name + suffix)
    assert artifact.is_file()
    return artifact


def _decrypt(run_cli, keystore: VaultKeystore, passphrase_file: Path, *args, expected: int = 0):
    return run_cli(
        [
            "decrypt",
            *args,
            "--keystore",
            str(keystore.path),
            "--passphrase-file",
            str(passphrase_file),
        ],
        expected=expected,
    )


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("payload.bin", bytes(range(256)) * 4),
        ("empty.bin", b""),
        ("notes.txt", "texto con ñ y 漢字\n".encode("utf-8")),
    ],
)
def test_file_round_trip(
    tmp_path: Path,
    keystore: VaultKeystore,
    passphrase_file: Path,
    run_cli,
    name: str,
    data: bytes,
) -> None:
    source = tmp_path / name
    source.write_bytes(data)
    artifact = _encrypt_file(run_cli, keystore, source)

    document = json.loads(artifact.read_text(encoding="utf-8"))
    assert document["format_version"] == 3
    assert document["crypto_suite"] == "P256-MLKEM768-AES256KW-AES256GCM"

    output = tmp_path / "roundtrip.bin"
    _decrypt(
        run_cli,
        keystore,
        passphrase_file,
        str(artifact),
        "--output",
        str(output),
        "--json",
    )
    assert output.read_bytes() == data


def test_folder_round_trip_with_unicode_and_empty_file(
    tmp_path: Path,
    keystore: VaultKeystore,
    passphrase_file: Path,
    run_cli,
) -> None:
    root = tmp_path / "tree"
    (root / "sub" / "nested").mkdir(parents=True)
    (root / "sub" / "nested" / "ñandú.txt").write_text("hola", encoding="utf-8")
    (root / "sub" / "bin.dat").write_bytes(b"\x00\x01\x02")
    (root / "empty.dat").write_bytes(b"")

    artifact = _encrypt_file(run_cli, keystore, root)
    assert artifact.name == "tree.dir.enc.json"

    destination = tmp_path / "extracted"
    result = _decrypt(
        run_cli,
        keystore,
        passphrase_file,
        str(artifact),
        "--output",
        str(destination),
        "--json",
    )
    payload = json.loads(result.output)
    assert payload["kind"] == "directory"
    assert (destination / "sub" / "nested" / "ñandú.txt").read_text(
        encoding="utf-8"
    ) == "hola"
    assert (destination / "sub" / "bin.dat").read_bytes() == b"\x00\x01\x02"
    assert (destination / "empty.dat").read_bytes() == b""
    assert not (destination / "tree").exists()


def test_directory_tar_is_deterministic(
    tmp_path: Path,
    keystore: VaultKeystore,
    key_pair,
    run_cli,
) -> None:
    root = tmp_path / "stable"
    (root / "b").mkdir(parents=True)
    (root / "a.txt").write_text("alpha", encoding="utf-8")
    (root / "b" / "c.txt").write_text("gamma", encoding="utf-8")

    first = tmp_path / "first.enc.json"
    second = tmp_path / "second.enc.json"
    run_cli(
        ["encrypt", str(root), "-o", str(first), "--keystore", str(keystore.path)]
    )
    os.utime(root / "a.txt", (1_000_000, 1_000_000))
    run_cli(
        ["encrypt", str(root), "-o", str(second), "--keystore", str(keystore.path)]
    )

    plaintext_one = HybridDecryptor.load_artifact(first).decrypt(key_pair)
    plaintext_two = HybridDecryptor.load_artifact(second).decrypt(key_pair)
    assert plaintext_one == plaintext_two
    assert plaintext_one.startswith(DIR_MAGIC)
    assert is_directory_payload(plaintext_one)

    # The tar is also stable across extraction and re-extraction.
    destination = tmp_path / "out"
    extract_directory(plaintext_one, destination)
    assert (destination / "a.txt").read_text(encoding="utf-8") == "alpha"
    assert (destination / "b" / "c.txt").read_text(encoding="utf-8") == "gamma"


def test_encrypt_root_mode_is_unchanged(
    tmp_path: Path,
    keystore: VaultKeystore,
    passphrase_file: Path,
    run_cli,
) -> None:
    root = tmp_path / "vault"
    ledger = root / "evidence_ledger" / "hardware_evidence_ledger_v2.json"
    ledger.parent.mkdir(parents=True)
    ledger.write_text('{"ledger": "payload"}', encoding="utf-8")

    output_dir = tmp_path / "ledger-out"
    run_cli(
        [
            "encrypt",
            "--root",
            str(root),
            "--output-dir",
            str(output_dir),
            "--keystore",
            str(keystore.path),
        ]
    )
    artifact = output_dir / "hardware_evidence_ledger_v2.enc.json"
    decrypted = tmp_path / "ledger.json"
    _decrypt(
        run_cli,
        keystore,
        passphrase_file,
        str(artifact),
        "--output",
        str(decrypted),
    )
    assert decrypted.read_text(encoding="utf-8") == '{"ledger": "payload"}'
    document = json.loads(artifact.read_text(encoding="utf-8"))
    assert document["format_version"] == 3


def test_positional_path_and_root_conflict(
    tmp_path: Path,
    keystore: VaultKeystore,
    run_cli,
) -> None:
    source = tmp_path / "one.txt"
    source.write_text("x", encoding="utf-8")
    result = run_cli(
        [
            "encrypt",
            str(source),
            "--root",
            str(tmp_path / "other"),
            "--keystore",
            str(keystore.path),
        ],
        expected=1,
    )
    assert "cannot be combined with --root" in result.output
    assert not (tmp_path / "one.txt.enc.json").exists()


def test_symlink_in_source_tree_is_rejected(
    tmp_path: Path,
    keystore: VaultKeystore,
    run_cli,
) -> None:
    root = tmp_path / "linked"
    root.mkdir()
    (root / "real.txt").write_text("data", encoding="utf-8")
    os.symlink(root / "real.txt", root / "alias.txt")

    result = run_cli(
        ["encrypt", str(root), "--keystore", str(keystore.path)],
        expected=1,
    )
    assert "symbolic links" in result.output


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="mkfifo is not available")
def test_special_file_is_rejected(
    tmp_path: Path,
    keystore: VaultKeystore,
    run_cli,
) -> None:
    root = tmp_path / "special"
    root.mkdir()
    (root / "ok.txt").write_text("data", encoding="utf-8")
    os.mkfifo(root / "pipe")

    result = run_cli(
        ["encrypt", str(root), "--keystore", str(keystore.path)],
        expected=1,
    )
    assert "unsupported file type" in result.output


def test_empty_directory_is_rejected(
    tmp_path: Path,
    keystore: VaultKeystore,
    run_cli,
) -> None:
    root = tmp_path / "empty"
    root.mkdir()
    result = run_cli(
        ["encrypt", str(root), "--keystore", str(keystore.path)],
        expected=1,
    )
    assert "no files" in result.output


@pytest.mark.parametrize(
    "entry",
    [
        ArchiveEntry("../evil.txt", b"escape"),
        ArchiveEntry("/absolute.txt", b"absolute"),
    ],
)
def test_safe_extraction_rejects_escaping_names(
    tmp_path: Path,
    entry: ArchiveEntry,
) -> None:
    payload = DIR_MAGIC + build_tar([entry])
    destination = tmp_path / "dest"
    with pytest.raises(CustodyPathError):
        extract_directory(payload, destination)
    assert not (tmp_path / "evil.txt").exists()


def test_safe_extraction_rejects_symlink_member(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(
        fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT
    ) as archive:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        info.size = 0
        archive.addfile(info)
    payload = DIR_MAGIC + buffer.getvalue()

    with pytest.raises(CustodyPathError):
        extract_directory(payload, tmp_path / "dest")


def test_decrypt_of_malicious_folder_artifact_writes_nothing_outside(
    tmp_path: Path,
    keystore: VaultKeystore,
    passphrase_file: Path,
    run_cli,
) -> None:
    from qsg_custody.crypto import HybridEncryptedArtifact

    artifact = HybridEncryptedArtifact.encrypt(
        DIR_MAGIC + build_tar([ArchiveEntry("../escape.txt", b"nope")]),
        keystore.public_keys,
        pinned_fingerprint=keystore.pinned_fingerprint,
    )
    artifact_path = tmp_path / "evil.dir.enc.json"
    artifact_path.write_text(
        json.dumps(artifact.to_dict(), indent=2) + "\n", encoding="utf-8"
    )

    destination = tmp_path / "dest"
    _decrypt(
        run_cli,
        keystore,
        passphrase_file,
        str(artifact_path),
        "--output",
        str(destination),
        expected=1,
    )
    assert not (tmp_path / "escape.txt").exists()


def test_extraction_refuses_non_empty_output_without_force(
    tmp_path: Path,
    keystore: VaultKeystore,
    passphrase_file: Path,
    run_cli,
) -> None:
    root = tmp_path / "folder"
    root.mkdir()
    (root / "data.txt").write_text("value", encoding="utf-8")
    artifact = _encrypt_file(run_cli, keystore, root)
    destination = tmp_path / "dest"
    destination.mkdir()
    (destination / "existing.txt").write_text("keep", encoding="utf-8")

    failed = _decrypt(
        run_cli,
        keystore,
        passphrase_file,
        str(artifact),
        "--output",
        str(destination),
        expected=1,
    )
    assert "not empty" in failed.output

    _decrypt(
        run_cli,
        keystore,
        passphrase_file,
        str(artifact),
        "--output",
        str(destination),
        "--force",
    )
    assert (destination / "data.txt").read_text(encoding="utf-8") == "value"
    assert (destination / "existing.txt").read_text(encoding="utf-8") == "keep"
