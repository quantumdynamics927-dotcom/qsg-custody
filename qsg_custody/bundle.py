"""Verifiable offline evidence bundles (``.qsgevidence``).

A bundle is a deterministic tar that carries:

* ``manifest.json`` -- JCS manifest with the leaf list and result metadata;
* ``head.json`` -- the existing ML-DSA-65 ``LedgerHead`` (JCS bytes);
* ``head.sig`` -- detached ML-DSA-65 signature over ``head.json``;
* ``public_key.json`` -- the signer's ML-DSA-65 public key, never private keys;
* ``proofs.json`` -- one RFC 9162 inclusion proof per leaf;
* ``sealed/<path>.enc.json`` -- each original file sealed with the v3 envelope;
* ``raw/<path>`` -- the originals, only with ``--include-raw``.

Verification is fully offline: it never opens a socket, never reads a keystore,
and never needs a passphrase. It proves that the recorded files are included in
a Merkle tree and unchanged relative to a signed head. It does not prove that
the data is true, nor when it existed without an external anchor.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import mldsa

from .crypto import (
    V3_SUITE_ID,
    HybridEncryptedArtifact,
    VaultKeyPair,
    build_ledger_head,
    canonicalize,
    inclusion_proof,
    loads_strict,
    merkle_root,
    mldsa65_fingerprint,
    sign_head,
    verify_head,
    verify_inclusion,
)
from .crypto.ledger_signing import head_from_dict, head_hash
from .files import (
    ArchiveEntry,
    CustodyPathError,
    build_tar,
    collect_path_entries,
    read_tar,
    sha256_hex,
    validate_relative_name,
)

BUNDLE_FORMAT_VERSION = 1
BUNDLE_EXTENSION = ".qsgevidence"
BUNDLE_SUITE_ID = V3_SUITE_ID

EVIDENCE_COMPLETE = "COMPLETE"
EVIDENCE_INCOMPLETE = "INCOMPLETE_MISSING_RAW_FILES"

RESULT_OK = "OK"
RESULT_INCOMPLETE = EVIDENCE_INCOMPLETE
RESULT_MALFORMED = "MALFORMED_BUNDLE"
RESULT_UNKNOWN_SUITE = "UNKNOWN_SUITE"
RESULT_UNSUPPORTED_VERSION = "UNSUPPORTED_BUNDLE_VERSION"
RESULT_SIGNATURE_INVALID = "SIGNATURE_INVALID"
RESULT_HEAD_MISMATCH = "HEAD_MISMATCH"
RESULT_INCLUSION_FAIL = "INCLUSION_FAIL"
RESULT_ROOT_MISMATCH = "ROOT_MISMATCH"
RESULT_TAMPERED_FILE = "TAMPERED_FILE"
RESULT_MISSING_FILE = "MISSING_FILE"
RESULT_UNEXPECTED_FILE = "UNEXPECTED_FILE"
RESULT_SIGNER_MISMATCH = "SIGNER_MISMATCH"

RESULT_CODES = (
    RESULT_OK,
    RESULT_INCOMPLETE,
    RESULT_MALFORMED,
    RESULT_UNKNOWN_SUITE,
    RESULT_UNSUPPORTED_VERSION,
    RESULT_SIGNATURE_INVALID,
    RESULT_HEAD_MISMATCH,
    RESULT_INCLUSION_FAIL,
    RESULT_ROOT_MISMATCH,
    RESULT_TAMPERED_FILE,
    RESULT_MISSING_FILE,
    RESULT_UNEXPECTED_FILE,
    RESULT_SIGNER_MISMATCH,
)

LEAF_FIELDS = (
    "index",
    "path",
    "plaintext_sha256",
    "plaintext_size",
    "sealed_sha256",
)

MANIFEST_FIELDS = (
    "bundle_format_version",
    "crypto_suite",
    "log_id",
    "tree_size",
    "merkle_root_sha256",
    "head_sha256",
    "signer_mldsa65_fingerprint",
    "leaves",
    "raw_included",
    "evidence_status",
    "missing_raw",
)

FIXED_MEMBERS = (
    "manifest.json",
    "head.json",
    "head.sig",
    "public_key.json",
    "proofs.json",
)


class BundleError(ValueError):
    """Raised when a bundle cannot be created or read."""


@dataclass(frozen=True)
class BundleCreation:
    """Summary of a created bundle."""

    path: Path
    tree_size: int
    merkle_root_sha256: str
    head_sha256: str
    signer_mldsa65_fingerprint: str
    evidence_status: str
    raw_included: bool
    missing_raw: tuple[str, ...]


@dataclass(frozen=True)
class BundleVerification:
    """Stable result code plus a deterministic report."""

    code: str
    report: dict[str, Any]

    @property
    def exit_code(self) -> int:
        if self.code == RESULT_OK:
            return 0
        if self.code == RESULT_INCOMPLETE:
            return 2
        return 1


def _source_files(source: Path) -> list[tuple[str, bytes]]:
    source = Path(source)
    if source.is_symlink():
        raise CustodyPathError(f"symbolic links are not supported: {source.name}")
    if not source.exists():
        raise CustodyPathError(f"path does not exist: {source}")
    if source.is_file():
        return [(source.name, source.read_bytes())]
    if not source.is_dir():
        raise CustodyPathError(f"unsupported file type: {source}")

    entries = collect_path_entries(source)
    files: list[tuple[str, bytes]] = []
    for entry in entries:
        if entry.is_dir:
            continue
        try:
            files.append((entry.relative_path, entry.path.read_bytes()))
        except OSError as exc:
            raise CustodyPathError(
                f"cannot read file: {entry.relative_path}"
            ) from exc
    if not files:
        raise CustodyPathError(f"directory has no files to bundle: {source.name}")
    return files


def create_bundle(
    source: Path,
    output: Path,
    *,
    key_pair: VaultKeyPair,
    include_raw: bool = False,
    log_id: str = "qsg-custody",
    monotonic_counter: int = 1,
    signed_at_utc: str | int | None = None,
) -> BundleCreation:
    """Create a ``.qsgevidence`` bundle from a file or folder.

    The bundle is sealed with the v3 envelope and its head is signed with the
    keystore's ML-DSA-65 key. Only public material is written to the bundle.
    """
    public_keys = key_pair.public_keys
    fingerprint = mldsa65_fingerprint(public_keys)
    files = _source_files(source)
    if not files:
        raise BundleError("a bundle must contain at least one file")

    leaves: list[dict[str, Any]] = []
    archive_entries: list[ArchiveEntry] = []
    raw_entries: list[ArchiveEntry] = []
    for index, (relative_path, plaintext) in enumerate(files):
        artifact = HybridEncryptedArtifact.encrypt(
            plaintext,
            public_keys,
            pinned_fingerprint=public_keys.key_id,
        )
        sealed_bytes = (
            json.dumps(artifact.to_dict(), indent=2) + "\n"
        ).encode("utf-8")
        leaf = {
            "index": index,
            "path": relative_path,
            "plaintext_sha256": sha256_hex(plaintext),
            "plaintext_size": len(plaintext),
            "sealed_sha256": sha256_hex(sealed_bytes),
        }
        leaves.append(leaf)
        archive_entries.append(
            ArchiveEntry(f"sealed/{relative_path}.enc.json", sealed_bytes)
        )
        if include_raw:
            raw_entries.append(ArchiveEntry(f"raw/{relative_path}", plaintext))

    leaf_bytes = [canonicalize(leaf) for leaf in leaves]
    evidence_status = (
        EVIDENCE_COMPLETE if include_raw else EVIDENCE_INCOMPLETE
    )
    missing_raw = [] if include_raw else [leaf["path"] for leaf in leaves]

    head = build_ledger_head(
        leaf_bytes,
        log_id=log_id,
        monotonic_counter=monotonic_counter,
        key_id=key_pair.key_id,
        evidence_status=evidence_status,
        signed_at_utc=signed_at_utc,
    )
    signature = sign_head(
        head,
        key_pair,
        pinned_fingerprint=fingerprint,
    )
    proofs = [inclusion_proof(leaf_bytes, index) for index in range(len(leaf_bytes))]

    public_key_document = {
        "mldsa65_b64": base64.b64encode(
            public_keys.mldsa65.public_bytes_raw()
        ).decode("ascii"),
        "mldsa65_sha256": fingerprint,
    }
    manifest = {
        "bundle_format_version": BUNDLE_FORMAT_VERSION,
        "crypto_suite": BUNDLE_SUITE_ID,
        "log_id": log_id,
        "tree_size": head.tree_size,
        "merkle_root_sha256": head.merkle_root_sha256,
        "head_sha256": head_hash(head),
        "signer_mldsa65_fingerprint": fingerprint,
        "leaves": leaves,
        "raw_included": include_raw,
        "evidence_status": evidence_status,
        "missing_raw": missing_raw,
    }

    entries = [
        ArchiveEntry("manifest.json", canonicalize(manifest)),
        ArchiveEntry("head.json", head.canonical_bytes()),
        ArchiveEntry("head.sig", signature),
        ArchiveEntry("public_key.json", canonicalize(public_key_document)),
        ArchiveEntry(
            "proofs.json",
            canonicalize(
                [[sibling.hex() for sibling in proof] for proof in proofs]
            ),
        ),
        *archive_entries,
        *raw_entries,
    ]
    entries.sort(key=lambda entry: entry.name)
    bundle_bytes = build_tar(entries)

    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(bundle_bytes)

    return BundleCreation(
        path=output,
        tree_size=head.tree_size,
        merkle_root_sha256=head.merkle_root_sha256,
        head_sha256=manifest["head_sha256"],
        signer_mldsa65_fingerprint=fingerprint,
        evidence_status=evidence_status,
        raw_included=include_raw,
        missing_raw=tuple(missing_raw),
    )


def _empty_report() -> dict[str, Any]:
    return {
        "result": None,
        "bundle_format_version": None,
        "crypto_suite": None,
        "log_id": None,
        "tree_size": None,
        "merkle_root_sha256": None,
        "head_sha256": None,
        "signer_mldsa65_fingerprint": None,
        "signer_pinned": False,
        "signer_pin_status": "not_pinned",
        "evidence_status": None,
        "raw_included": None,
        "missing_raw": [],
        "files_verified": 0,
    }


def _finish(code: str, report: dict[str, Any]) -> BundleVerification:
    final = dict(report)
    final["result"] = code
    return BundleVerification(code=code, report=final)


def _is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_leaves(leaves: Any) -> list[dict[str, Any]]:
    if not isinstance(leaves, list) or not leaves:
        raise BundleError("manifest leaves must be a non-empty list")
    parsed: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, leaf in enumerate(leaves):
        if not isinstance(leaf, dict) or set(leaf) != set(LEAF_FIELDS):
            raise BundleError("manifest leaf has unexpected fields")
        if leaf["index"] != index or not _is_int(leaf["index"]):
            raise BundleError("manifest leaf index is not sequential")
        path = leaf["path"]
        if not isinstance(path, str):
            raise BundleError("manifest leaf path must be a string")
        validate_relative_name(path)
        if path in seen:
            raise BundleError("manifest contains a duplicate path")
        seen.add(path)
        if not _is_hex64(leaf["plaintext_sha256"]):
            raise BundleError("plaintext_sha256 must be a SHA-256 hex digest")
        if not _is_hex64(leaf["sealed_sha256"]):
            raise BundleError("sealed_sha256 must be a SHA-256 hex digest")
        if not _is_int(leaf["plaintext_size"]) or leaf["plaintext_size"] < 0:
            raise BundleError("plaintext_size must be a non-negative integer")
        parsed.append(leaf)
    return parsed


def _parse_proofs(raw: bytes, tree_size: int) -> list[list[bytes]]:
    try:
        document = loads_strict(raw)
    except ValueError as exc:
        raise BundleError("proofs.json is not valid JCS JSON") from exc
    if not isinstance(document, list) or len(document) != tree_size:
        raise BundleError("proofs.json must hold one proof per leaf")
    proofs: list[list[bytes]] = []
    for proof in document:
        if not isinstance(proof, list):
            raise BundleError("each inclusion proof must be a list")
        siblings: list[bytes] = []
        for item in proof:
            if not _is_hex64(item):
                raise BundleError("inclusion proof items must be SHA-256 hex")
            siblings.append(bytes.fromhex(item))
        proofs.append(siblings)
    return proofs


def verify_bundle(
    bundle_bytes: bytes,
    *,
    pinned_fingerprint: str | None = None,
) -> BundleVerification:
    """Verify a bundle offline and return a stable code and report."""
    report = _empty_report()

    try:
        members = read_tar(bundle_bytes)
    except CustodyPathError:
        return _finish(RESULT_MALFORMED, report)
    if any(member.data is None for member in members):
        return _finish(RESULT_UNEXPECTED_FILE, report)
    files = {
        member.name: member.data
        for member in members
        if member.data is not None
    }

    if "manifest.json" not in files:
        return _finish(RESULT_MALFORMED, report)
    try:
        manifest = loads_strict(files["manifest.json"])
    except (ValueError, TypeError):
        return _finish(RESULT_MALFORMED, report)
    if not isinstance(manifest, Mapping) or set(manifest) != set(MANIFEST_FIELDS):
        return _finish(RESULT_MALFORMED, report)

    version = manifest["bundle_format_version"]
    report["bundle_format_version"] = version if _is_int(version) else None
    if not _is_int(version) or version != BUNDLE_FORMAT_VERSION:
        return _finish(RESULT_UNSUPPORTED_VERSION, report)

    suite = manifest["crypto_suite"]
    report["crypto_suite"] = suite if isinstance(suite, str) else None
    if suite != BUNDLE_SUITE_ID:
        return _finish(RESULT_UNKNOWN_SUITE, report)

    if (
        not isinstance(manifest["log_id"], str)
        or not manifest["log_id"]
        or not _is_int(manifest["tree_size"])
        or manifest["tree_size"] < 0
        or not _is_hex64(manifest["merkle_root_sha256"])
        or not _is_hex64(manifest["head_sha256"])
        or not _is_hex64(manifest["signer_mldsa65_fingerprint"])
        or not isinstance(manifest["raw_included"], bool)
        or manifest["evidence_status"] not in (EVIDENCE_COMPLETE, EVIDENCE_INCOMPLETE)
        or not isinstance(manifest["missing_raw"], list)
        or any(not isinstance(item, str) for item in manifest["missing_raw"])
    ):
        return _finish(RESULT_MALFORMED, report)

    try:
        leaves = _parse_leaves(manifest["leaves"])
    except (BundleError, CustodyPathError):
        return _finish(RESULT_MALFORMED, report)

    report["log_id"] = manifest["log_id"]
    report["tree_size"] = manifest["tree_size"]
    report["merkle_root_sha256"] = manifest["merkle_root_sha256"]
    report["head_sha256"] = manifest["head_sha256"]
    report["signer_mldsa65_fingerprint"] = manifest["signer_mldsa65_fingerprint"]
    report["raw_included"] = manifest["raw_included"]
    report["missing_raw"] = list(manifest["missing_raw"])
    report["files_verified"] = len(leaves)

    expected = set(FIXED_MEMBERS)
    for leaf in leaves:
        expected.add(f"sealed/{leaf['path']}.enc.json")
        if manifest["raw_included"]:
            expected.add(f"raw/{leaf['path']}")
    names = set(files)
    if names - expected:
        return _finish(RESULT_UNEXPECTED_FILE, report)
    if expected - names:
        return _finish(RESULT_MISSING_FILE, report)

    try:
        public_key_document = loads_strict(files["public_key.json"])
        if (
            not isinstance(public_key_document, Mapping)
            or set(public_key_document) != {"mldsa65_b64", "mldsa65_sha256"}
            or not isinstance(public_key_document["mldsa65_b64"], str)
            or not _is_hex64(public_key_document["mldsa65_sha256"])
        ):
            raise BundleError("public_key.json is malformed")
        public_raw = base64.b64decode(
            public_key_document["mldsa65_b64"], validate=True
        )
        public_key = mldsa.MLDSA65PublicKey.from_public_bytes(public_raw)
    except (BundleError, binascii.Error, ValueError):
        return _finish(RESULT_MALFORMED, report)
    public_fingerprint = sha256_hex(public_raw)
    if not hmac.compare_digest(
        public_fingerprint, public_key_document["mldsa65_sha256"]
    ):
        return _finish(RESULT_MALFORMED, report)
    if not hmac.compare_digest(
        public_fingerprint, manifest["signer_mldsa65_fingerprint"]
    ):
        return _finish(RESULT_SIGNATURE_INVALID, report)

    try:
        head = head_from_dict(loads_strict(files["head.json"]))
    except (ValueError, TypeError):
        return _finish(RESULT_MALFORMED, report)
    if (
        not hmac.compare_digest(
            sha256_hex(files["head.json"]), manifest["head_sha256"]
        )
        or not hmac.compare_digest(head_hash(head), manifest["head_sha256"])
        or head.log_id != manifest["log_id"]
        or head.tree_size != manifest["tree_size"]
        or head.merkle_root_sha256 != manifest["merkle_root_sha256"]
        or head.evidence_status != manifest["evidence_status"]
        or head.tree_size != len(leaves)
    ):
        return _finish(RESULT_HEAD_MISMATCH, report)

    if pinned_fingerprint is not None:
        report["signer_pinned"] = True
        if not hmac.compare_digest(
            pinned_fingerprint.lower(), manifest["signer_mldsa65_fingerprint"]
        ):
            report["signer_pin_status"] = "external_pin_mismatch"
            return _finish(RESULT_SIGNER_MISMATCH, report)
        report["signer_pin_status"] = "external_pin_matched"
    try:
        verify_head(
            head,
            files["head.sig"],
            public_key,
            pinned_fingerprint=manifest["signer_mldsa65_fingerprint"],
        )
    except Exception:
        return _finish(RESULT_SIGNATURE_INVALID, report)

    try:
        proofs = _parse_proofs(files["proofs.json"], head.tree_size)
    except (BundleError, ValueError):
        return _finish(RESULT_MALFORMED, report)

    leaf_bytes = [
        canonicalize({field: leaf[field] for field in LEAF_FIELDS})
        for leaf in leaves
    ]
    root = bytes.fromhex(head.merkle_root_sha256)
    if not hmac.compare_digest(merkle_root(leaf_bytes), root):
        return _finish(RESULT_ROOT_MISMATCH, report)

    for index, proof in enumerate(proofs):
        if not verify_inclusion(
            leaf_bytes[index],
            index,
            head.tree_size,
            root,
            proof,
        ):
            return _finish(RESULT_INCLUSION_FAIL, report)

    missing_raw: list[str] = []
    for leaf in leaves:
        sealed = files[f"sealed/{leaf['path']}.enc.json"]
        if not hmac.compare_digest(sha256_hex(sealed), leaf["sealed_sha256"]):
            return _finish(RESULT_TAMPERED_FILE, report)
        raw_name = f"raw/{leaf['path']}"
        if raw_name in files:
            raw = files[raw_name]
            if (
                len(raw) != leaf["plaintext_size"]
                or not hmac.compare_digest(
                    sha256_hex(raw), leaf["plaintext_sha256"]
                )
            ):
                return _finish(RESULT_TAMPERED_FILE, report)
        else:
            missing_raw.append(leaf["path"])

    computed_status = (
        EVIDENCE_COMPLETE if not missing_raw else EVIDENCE_INCOMPLETE
    )
    if (
        manifest["missing_raw"] != missing_raw
        or manifest["evidence_status"] != computed_status
        or manifest["raw_included"] != (not missing_raw)
    ):
        return _finish(RESULT_HEAD_MISMATCH, report)

    report["evidence_status"] = computed_status
    report["missing_raw"] = missing_raw
    report["files_verified"] = len(leaves)
    if computed_status == EVIDENCE_COMPLETE:
        return _finish(RESULT_OK, report)
    return _finish(RESULT_INCOMPLETE, report)


def format_json_report(report: Mapping[str, Any]) -> bytes:
    """Return the report as canonical JCS bytes plus a newline."""
    return canonicalize(dict(report)) + b"\n"


def format_text_report(report: Mapping[str, Any]) -> str:
    """Return a fixed-order text report with no local or machine details."""
    missing = list(report.get("missing_raw") or [])
    lines = [
        f"RESULT: {report.get('result')}",
        f"BUNDLE_FORMAT_VERSION: {_show(report.get('bundle_format_version'))}",
    ]
    if report.get("profile") is not None:
        lines.append(f"PROFILE: {_show(report.get('profile'))}")
    if report.get("domain_schema") is not None:
        lines.append(f"DOMAIN_SCHEMA: {_show(report.get('domain_schema'))}")
    lines.extend(
        [
            f"CRYPTO_SUITE: {_show(report.get('crypto_suite'))}",
            f"LOG_ID: {_show(report.get('log_id'))}",
            f"TREE_SIZE: {_show(report.get('tree_size'))}",
            f"MERKLE_ROOT_SHA256: {_show(report.get('merkle_root_sha256'))}",
            f"HEAD_SHA256: {_show(report.get('head_sha256'))}",
            "SIGNER_MLDSA65_FINGERPRINT: "
            f"{_show(report.get('signer_mldsa65_fingerprint'))}",
            f"SIGNER_PINNED: {str(bool(report.get('signer_pinned'))).lower()}",
            "SIGNER_PIN_STATUS: "
            + (
                "matched the external pin"
                if report.get("signer_pinned")
                else "signer not fixed from an external channel"
            ),
            f"EVIDENCE_STATUS: {_show(report.get('evidence_status'))}",
            f"RAW_INCLUDED: {_show(report.get('raw_included'))}",
            f"MISSING_RAW: {len(missing)}",
            f"FILES_VERIFIED: {_show(report.get('files_verified'))}",
        ]
    )
    if missing:
        lines.append("MISSING_RAW_PATHS: " + ",".join(sorted(missing)))
    if report.get("scope") is not None:
        lines.append(f"SCOPE: {_show(report.get('scope'))}")
    return "\n".join(lines) + "\n"


def _show(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return str(value).lower()
    return str(value)


__all__ = [
    "BUNDLE_EXTENSION",
    "BUNDLE_FORMAT_VERSION",
    "BundleCreation",
    "BundleError",
    "BundleVerification",
    "EVIDENCE_COMPLETE",
    "EVIDENCE_INCOMPLETE",
    "RESULT_CODES",
    "create_bundle",
    "format_json_report",
    "format_text_report",
    "verify_bundle",
]
