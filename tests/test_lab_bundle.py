"""Scientific lab bundles: format, determinism, mutations, and CLI wiring."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qsg_custody.bundle import (
    RESULT_MALFORMED,
    RESULT_OK,
    RESULT_SIGNATURE_INVALID,
    RESULT_SIGNER_MISMATCH,
    RESULT_UNEXPECTED_FILE,
    RESULT_UNKNOWN_SUITE,
    RESULT_UNSUPPORTED_VERSION,
)
from qsg_custody.cli_qsg import app
from qsg_custody.crypto import (
    MLDSA_CONTEXT_LEDGER_V1,
    LedgerSignatureError,
    VaultKeystore,
    canonicalize,
    loads_strict,
    sign_head,
    verify_head,
)
from qsg_custody.crypto.ledger_signing import head_from_dict
from qsg_custody.files import (
    ArchiveEntry,
    CustodyPathError,
    build_tar,
    read_tar,
)
from qsg_custody.lab import (
    LAB_BUNDLE_FORMAT_VERSION,
    LAB_DOMAIN_SCHEMA,
    LAB_MLDSA_CONTEXT,
    LAB_PROFILE,
    LAB_SCOPE,
    RESULT_DOMAIN_MISMATCH,
    RESULT_NON_CANONICAL,
    RESULT_UNKNOWN_PROFILE,
    LabBundleError,
    create_lab_bundle,
    is_lab_bundle,
    verify_lab_bundle,
)

PASSPHRASE = b"lab profile test passphrase"
FAST_PBKDF2 = 100_000
FIXED_TIME = "2026-01-01T00:00:00Z"

FASTA = (
    b">reference-1 sample=alpha\n"
    b"ACGTACGTACGTACGTACGTACGTACGTACGT\n"
    b">reference-2 sample=beta\n"
    b"TTTTGGGGCCCCAAAATTTTGGGGCCCCAAAA\n"
)
CSV = (
    b"mz,intensity,charge\n"
    b"100,250,1\n"
    b"200,125,1\n"
    b"300,60,2\n"
)
RESULTS = json.dumps(
    {
        "method": "synthetic-simulation",
        "iterations": 1000,
        "seed": 7,
        "peaks": [
            {"mz_milli": 100000, "intensity": 250},
            {"mz_milli": 200000, "intensity": 125},
        ],
    },
    sort_keys=True,
).encode("utf-8")


@pytest.fixture(scope="module")
def keystore(tmp_path_factory: pytest.TempPathFactory) -> VaultKeystore:
    path = tmp_path_factory.mktemp("lab-keystore") / "keystore.json"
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
    root = tmp_path / "lab-data"
    (root / "spectra").mkdir(parents=True)
    (root / "reference.fasta").write_bytes(FASTA)
    (root / "spectra" / "peaks.csv").write_bytes(CSV)
    (root / "spectra" / "results.json").write_bytes(RESULTS)
    (root / "notes.txt").write_text("operator note, not parsed\n", encoding="utf-8")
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


def _create(
    tmp_path: Path,
    source: Path,
    key_pair,
    *,
    name: str = "lab.qsgevidence",
    **kwargs,
) -> tuple[Path, object]:
    out = tmp_path / name
    creation = create_lab_bundle(
        source,
        out,
        key_pair=key_pair,
        signed_at_utc=FIXED_TIME,
        **kwargs,
    )
    return out, creation


def test_lab_bundle_is_ok_and_declares_scope(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, creation = _create(
        tmp_path,
        source,
        key_pair,
        bundle_metadata={
            "instrument": "sim-alpha",
            "temperature_milli_kelvin": 298150,
        },
        file_metadata={
            "reference.fasta": {"sample_id": "S-1", "replicate": 1},
            "spectra/peaks.csv": {"replicate": 2},
        },
    )
    verification = verify_lab_bundle(path.read_bytes())
    assert verification.code == RESULT_OK
    assert verification.exit_code == 0
    assert verification.report["profile"] == LAB_PROFILE
    assert verification.report["domain_schema"] == LAB_DOMAIN_SCHEMA
    assert verification.report["scope"] == LAB_SCOPE
    assert verification.report["evidence_status"] == "COMPLETE"
    assert verification.report["files_verified"] == 4
    assert verification.report["tree_size"] == 5
    assert verification.report["bundle_metadata"] == {
        "instrument": "sim-alpha",
        "temperature_milli_kelvin": 298150,
    }
    assert creation.profile == LAB_PROFILE
    assert creation.domain_schema == LAB_DOMAIN_SCHEMA
    assert creation.artifact_count == 4
    assert creation.tree_size == 5
    assert creation.merkle_root_sha256 == verification.report[
        "merkle_root_sha256"
    ]


def test_is_lab_bundle_detects_profile(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    blob = path.read_bytes()
    assert is_lab_bundle(blob) is True
    assert is_lab_bundle(b"not a tar") is False


def test_lab_media_types_and_raw_members(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    manifest = loads_strict(files["manifest.json"])
    media = {
        artifact["path"]: artifact["media_type"]
        for artifact in manifest["artifacts"]
    }
    assert media == {
        "notes.txt": "application/octet-stream",
        "reference.fasta": "text/x-fasta",
        "spectra/peaks.csv": "text/csv",
        "spectra/results.json": "application/json",
    }
    for relative in media:
        assert f"raw/{relative}" in files
    assert not any(name.startswith("sealed/") for name in files)


def test_lab_manifest_is_float_free_jcs(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    manifest = loads_strict(files["manifest.json"])
    assert manifest["bundle_format_version"] == LAB_BUNDLE_FORMAT_VERSION
    assert manifest["domain_schema"] == LAB_DOMAIN_SCHEMA
    assert canonicalize(manifest) == files["manifest.json"]

    def walk(value) -> None:
        assert not isinstance(value, float)
        if isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(manifest)


def test_lab_rejects_float_metadata(
    source: Path, tmp_path: Path, key_pair
) -> None:
    out = tmp_path / "float.qsgevidence"
    with pytest.raises(LabBundleError, match="floats are forbidden"):
        create_lab_bundle(
            source,
            out,
            key_pair=key_pair,
            bundle_metadata={"ratio": 0.5},  # type: ignore[dict-item]
            signed_at_utc=FIXED_TIME,
        )
    with pytest.raises(LabBundleError, match="floats are forbidden"):
        create_lab_bundle(
            source,
            out,
            key_pair=key_pair,
            file_metadata={"reference.fasta": {"ratio": 1.5}},  # type: ignore[dict-item]
            signed_at_utc=FIXED_TIME,
        )


def test_lab_rejects_unknown_file_metadata(
    source: Path, tmp_path: Path, key_pair
) -> None:
    with pytest.raises(LabBundleError, match="unknown artifact"):
        create_lab_bundle(
            source,
            tmp_path / "unknown.qsgevidence",
            key_pair=key_pair,
            file_metadata={"missing.fasta": {"sample_id": "S-1"}},
            signed_at_utc=FIXED_TIME,
        )


def test_lab_deterministic_root_across_input_orders(
    tmp_path: Path, key_pair
) -> None:
    payloads = {
        "reference.fasta": FASTA,
        "spectra/peaks.csv": CSV,
        "spectra/results.json": RESULTS,
        "notes.txt": b"operator note, not parsed\n",
    }
    first = tmp_path / "first"
    second = tmp_path / "second"
    for name in (
        "reference.fasta",
        "spectra/peaks.csv",
        "spectra/results.json",
        "notes.txt",
    ):
        target = first / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payloads[name])
    for name in (
        "notes.txt",
        "spectra/results.json",
        "spectra/peaks.csv",
        "reference.fasta",
    ):
        target = second / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payloads[name])

    bundle_metadata_a = {
        "instrument": "sim-alpha",
        "temperature_milli_kelvin": 298150,
        "batch": "B-07",
    }
    bundle_metadata_b = {
        "batch": "B-07",
        "temperature_milli_kelvin": 298150,
        "instrument": "sim-alpha",
    }
    file_metadata_a = {
        "reference.fasta": {"sample_id": "S-1", "replicate": 1},
        "spectra/peaks.csv": {"replicate": 2},
    }
    file_metadata_b = {
        "spectra/peaks.csv": {"replicate": 2},
        "reference.fasta": {"replicate": 1, "sample_id": "S-1"},
    }

    first_path, first_creation = _create(
        tmp_path,
        first,
        key_pair,
        name="first.qsgevidence",
        bundle_metadata=bundle_metadata_a,
        file_metadata=file_metadata_a,
    )
    second_path, second_creation = _create(
        tmp_path,
        second,
        key_pair,
        name="second.qsgevidence",
        bundle_metadata=bundle_metadata_b,
        file_metadata=file_metadata_b,
    )
    assert (
        first_creation.merkle_root_sha256
        == second_creation.merkle_root_sha256
    )
    first_files = _members(first_path.read_bytes())
    second_files = _members(second_path.read_bytes())
    assert canonicalize(loads_strict(first_files["manifest.json"])) == (
        canonicalize(loads_strict(second_files["manifest.json"]))
    )
    for name in first_files:
        if name == "head.sig":
            continue
        assert first_files[name] == second_files[name], name
    assert verify_lab_bundle(first_path.read_bytes()).code == RESULT_OK
    assert verify_lab_bundle(second_path.read_bytes()).code == RESULT_OK


def test_lab_every_one_bit_mutation_is_detected(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    assert files
    detected = 0
    for name in sorted(files):
        mutated = dict(files)
        data = bytearray(files[name])
        assert data
        data[len(data) // 2] ^= 0x01
        mutated[name] = bytes(data)
        verification = verify_lab_bundle(_rebuild(mutated))
        assert verification.code != RESULT_OK, name
        detected += 1
    assert detected == len(files)
    print(f"LAB_MUTATIONS_DETECTED={detected}/{len(files)}")


def test_lab_manifest_metadata_tamper_is_detected(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(
        tmp_path,
        source,
        key_pair,
        bundle_metadata={"instrument": "sim-alpha"},
        file_metadata={"reference.fasta": {"sample_id": "S-1"}},
    )
    files = _members(path.read_bytes())
    manifest = loads_strict(files["manifest.json"])
    manifest["context_leaf"]["bundle_metadata"]["instrument"] = "sim-beta"
    manifest["artifacts"][0]["metadata"]["sample_id"] = "S-2"
    files["manifest.json"] = canonicalize(manifest)
    verification = verify_lab_bundle(_rebuild(files))
    assert verification.code != RESULT_OK


def test_lab_non_canonical_manifest_is_detected(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    manifest = loads_strict(files["manifest.json"])
    files["manifest.json"] = json.dumps(manifest, indent=2).encode("utf-8")
    assert verify_lab_bundle(_rebuild(files)).code == RESULT_NON_CANONICAL


def test_lab_non_canonical_proofs_are_detected(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    proofs = loads_strict(files["proofs.json"])
    files["proofs.json"] = json.dumps(proofs, indent=2).encode("utf-8")
    assert verify_lab_bundle(_rebuild(files)).code == RESULT_NON_CANONICAL


def test_lab_schema_and_profile_are_enforced(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    base_files = _members(path.read_bytes())

    manifest = loads_strict(base_files["manifest.json"])
    manifest["domain_schema"] = "qsg-custody/lab-evidence/v999"
    files = dict(base_files)
    files["manifest.json"] = canonicalize(manifest)
    assert verify_lab_bundle(_rebuild(files)).code == RESULT_DOMAIN_MISMATCH

    manifest = loads_strict(base_files["manifest.json"])
    manifest["profile"] = "OTHER_PROFILE"
    files = dict(base_files)
    files["manifest.json"] = canonicalize(manifest)
    assert verify_lab_bundle(_rebuild(files)).code == RESULT_UNKNOWN_PROFILE

    manifest = loads_strict(base_files["manifest.json"])
    manifest["crypto_suite"] = "ROT13"
    files = dict(base_files)
    files["manifest.json"] = canonicalize(manifest)
    assert verify_lab_bundle(_rebuild(files)).code == RESULT_UNKNOWN_SUITE

    manifest = loads_strict(base_files["manifest.json"])
    manifest["bundle_format_version"] = 99
    files = dict(base_files)
    files["manifest.json"] = canonicalize(manifest)
    assert verify_lab_bundle(_rebuild(files)).code == RESULT_UNSUPPORTED_VERSION


def test_lab_pinned_fingerprint(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, creation = _create(tmp_path, source, key_pair)
    blob = path.read_bytes()
    assert verify_lab_bundle(
        blob, pinned_fingerprint=creation.signer_mldsa65_fingerprint
    ).code == RESULT_OK
    assert verify_lab_bundle(
        blob, pinned_fingerprint="00" * 32
    ).code == RESULT_SIGNER_MISMATCH


def test_lab_head_signature_is_domain_separated(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, creation = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    head = head_from_dict(loads_strict(files["head.json"]))
    public_key = key_pair.public_keys.mldsa65
    fingerprint = creation.signer_mldsa65_fingerprint

    assert LAB_MLDSA_CONTEXT == LAB_DOMAIN_SCHEMA.encode("ascii")
    assert LAB_MLDSA_CONTEXT != MLDSA_CONTEXT_LEDGER_V1
    assert verify_head(
        head,
        files["head.sig"],
        public_key,
        pinned_fingerprint=fingerprint,
        context=LAB_MLDSA_CONTEXT,
    ) is True
    with pytest.raises(LedgerSignatureError):
        verify_head(
            head,
            files["head.sig"],
            public_key,
            pinned_fingerprint=fingerprint,
            context=MLDSA_CONTEXT_LEDGER_V1,
        )

    ledger_context_signature = sign_head(
        head,
        key_pair,
        pinned_fingerprint=fingerprint,
        context=MLDSA_CONTEXT_LEDGER_V1,
    )
    replaced = dict(files)
    replaced["head.sig"] = ledger_context_signature
    assert verify_lab_bundle(_rebuild(replaced)).code == (
        RESULT_SIGNATURE_INVALID
    )


def test_lab_cli_pinned_fingerprint(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, creation = _create(tmp_path, source, key_pair)
    runner = CliRunner()
    matched = runner.invoke(
        app,
        [
            "bundle",
            "verify",
            str(path),
            "--report",
            "json",
            "--pinned-fingerprint",
            creation.signer_mldsa65_fingerprint,
        ],
    )
    assert matched.exit_code == 0, matched.output
    matched_report = json.loads(matched.output)
    assert matched_report["result"] == RESULT_OK
    assert matched_report["signer_pinned"] is True
    assert matched_report["signer_pin_status"] == "external_pin_matched"

    wrong = runner.invoke(
        app,
        [
            "bundle",
            "verify",
            str(path),
            "--report",
            "json",
            "--pinned-fingerprint",
            "00" * 32,
        ],
    )
    assert wrong.exit_code == 1, wrong.output
    wrong_report = json.loads(wrong.output)
    assert wrong_report["result"] == RESULT_SIGNER_MISMATCH
    assert wrong_report["signer_pin_status"] == "external_pin_mismatch"


def test_lab_rejects_extra_member(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    files["unexpected.bin"] = b"surprise"
    assert verify_lab_bundle(_rebuild(files)).code == RESULT_UNEXPECTED_FILE


def test_lab_rejects_duplicate_members(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    entries = [
        ArchiveEntry(name, data) for name, data in files.items()
    ]
    entries.append(ArchiveEntry(entries[0].name, entries[0].data))
    assert verify_lab_bundle(build_tar(entries)).code == RESULT_MALFORMED


@pytest.mark.parametrize(
    "bad_name",
    ["../escape.bin", "raw/../../escape.bin", "a\\b.bin"],
)
def test_lab_rejects_path_traversal_member(
    source: Path, tmp_path: Path, key_pair, bad_name: str
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    entries = [
        ArchiveEntry(name, data) for name, data in files.items()
    ]
    entries.append(ArchiveEntry(bad_name, b"x"))
    assert verify_lab_bundle(build_tar(entries)).code == RESULT_MALFORMED


def test_lab_rejects_manifest_path_traversal(
    source: Path, tmp_path: Path, key_pair
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    files = _members(path.read_bytes())
    manifest = loads_strict(files["manifest.json"])
    manifest["artifacts"][0]["path"] = "../escape.bin"
    files["manifest.json"] = canonicalize(manifest)
    assert verify_lab_bundle(_rebuild(files)).code == RESULT_MALFORMED


def test_lab_verification_does_not_open_sockets(
    source: Path,
    tmp_path: Path,
    key_pair,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path, _ = _create(tmp_path, source, key_pair)
    blob = path.read_bytes()

    def _forbidden(*args, **kwargs):
        raise AssertionError("lab verification must not open a socket")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)
    assert verify_lab_bundle(blob).code == RESULT_OK


def test_lab_rejects_empty_directory(
    tmp_path: Path, key_pair
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(
        (CustodyPathError, LabBundleError), match="no files|at least one artifact"
    ):
        create_lab_bundle(
            empty,
            tmp_path / "empty.qsgevidence",
            key_pair=key_pair,
        )


def test_lab_cli_create_and_verify(
    source: Path,
    tmp_path: Path,
    keystore: VaultKeystore,
    key_pair,
) -> None:
    passphrase = tmp_path / "passphrase.txt"
    passphrase.write_text(PASSPHRASE.decode("utf-8") + "\n", encoding="utf-8")
    metadata_file = tmp_path / "metadata.json"
    metadata_file.write_text(
        json.dumps(
            {
                "bundle": {
                    "instrument": "sim-alpha",
                    "temperature_milli_kelvin": 298150,
                },
                "files": {
                    "reference.fasta": {"sample_id": "S-1"},
                    "spectra/peaks.csv": {"replicate": 2},
                },
            }
        ),
        encoding="utf-8",
    )
    runner = CliRunner()
    out = tmp_path / "cli-lab.qsgevidence"
    created = runner.invoke(
        app,
        [
            "bundle",
            "lab",
            str(source),
            "--out",
            str(out),
            "--keystore",
            str(keystore.path),
            "--passphrase-file",
            str(passphrase),
            "--metadata-file",
            str(metadata_file),
            "--metadata",
            "operator=qa",
            "--signed-at-utc",
            FIXED_TIME,
            "--json",
        ],
    )
    assert created.exit_code == 0, created.output
    payload = json.loads(created.output)
    assert payload["profile"] == LAB_PROFILE
    assert payload["domain_schema"] == LAB_DOMAIN_SCHEMA
    assert payload["artifact_count"] == 4
    assert payload["scope"] == LAB_SCOPE

    verified = runner.invoke(
        app,
        ["bundle", "verify", str(out), "--report", "json"],
    )
    assert verified.exit_code == 0, verified.output
    report = json.loads(verified.output)
    assert report["result"] == RESULT_OK
    assert report["profile"] == LAB_PROFILE
    assert report["scope"] == LAB_SCOPE
    assert report["bundle_metadata"] == {
        "instrument": "sim-alpha",
        "operator": "qa",
        "temperature_milli_kelvin": 298150,
    }

    text_report = runner.invoke(
        app,
        ["bundle", "verify", str(out), "--report", "text"],
    )
    assert text_report.exit_code == 0, text_report.output
    assert "PROFILE: LAB_SCIENTIFIC_V1" in text_report.output
    assert f"DOMAIN_SCHEMA: {LAB_DOMAIN_SCHEMA}" in text_report.output
    assert f"SCOPE: {LAB_SCOPE}" in text_report.output


def test_lab_cli_rejects_float_metadata_file(
    source: Path,
    tmp_path: Path,
    keystore: VaultKeystore,
) -> None:
    passphrase = tmp_path / "passphrase.txt"
    passphrase.write_text(PASSPHRASE.decode("utf-8") + "\n", encoding="utf-8")
    metadata_file = tmp_path / "float-metadata.json"
    metadata_file.write_text(
        '{"bundle": {"ratio": 0.5}}', encoding="utf-8"
    )
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "bundle",
            "lab",
            str(source),
            "--out",
            str(tmp_path / "float.qsgevidence"),
            "--keystore",
            str(keystore.path),
            "--passphrase-file",
            str(passphrase),
            "--metadata-file",
            str(metadata_file),
        ],
    )
    assert result.exit_code == 1
    assert "floats are forbidden" in result.output


def test_lab_docs_cover_pinning_and_limits() -> None:
    repo = Path(__file__).resolve().parents[1]
    readme = (repo / "README.md").read_text(encoding="utf-8")
    lab_doc = (repo / "docs" / "LAB_PROFILE.md").read_text(encoding="utf-8")
    for text in (readme, lab_doc):
        lowered = text.lower()
        assert "--pinned-fingerprint" in text
        assert "fasta" in lowered and "fastq" in lowered
        assert "gdpr" in lowered and "rgpd" in lowered
        assert "beta" in lowered
        assert "audit" in lowered
        assert "time" in lowered
        assert "witness" in lowered or "anchor" in lowered
