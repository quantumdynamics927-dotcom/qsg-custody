"""Deterministic scientific lab evidence bundles (``bundle lab``).

The lab profile packages local scientific artifacts (for example FASTA files,
spectrum CSV, or simulation JSON) into a portable ``.qsgevidence`` archive. It
reuses the custody primitives already implemented in this package:

* RFC 8785 JCS canonicalization with floats rejected;
* RFC 9162 Merkle leaves, inclusion proofs, and tree roots;
* detached ML-DSA-65 signatures over the tree head, using an ML-DSA context
  equal to ``LAB_DOMAIN_SCHEMA`` (``qsg-custody/lab-evidence/v1``) so lab heads
  cannot be replayed as standard ledger heads or vice versa.

The profile is deliberately small and content-agnostic. It records the raw
artifact bytes and their SHA-256 digests, then binds the whole manifest into the
signed Merkle tree with an explicit context leaf. It does not parse FASTA, CSV,
or JSON payloads, does not model any physical process, and therefore adds no
scientific interpretation.

What verification proves: the recorded artifacts are included in the signed
Merkle tree, are byte-for-byte unchanged, and the manifest metadata is bound to
that same signed tree. Verification is fully offline and needs no keystore,
passphrase, or network.

What verification does **not** prove: that the data is scientifically true,
that the acquisition method is valid, that the measurement is accurate, or that
any external body certified, accredited, or timestamped the bundle. It seals
integrity and offline traceability only.

Determinism: artifacts are ordered by relative POSIX path, the manifest is JCS
encoded without floats, and the Merkle leaves contain only the artifact path,
media type, raw size, raw SHA-256 digest, and caller metadata (integers or exact
strings). A fixed set of files and metadata therefore yields the same Merkle
root regardless of file creation order or metadata insertion order.
"""

from __future__ import annotations

import base64
import binascii
import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.hazmat.primitives.asymmetric import mldsa

from .bundle import (
    BundleError,
    BundleVerification,
    EVIDENCE_COMPLETE,
    FIXED_MEMBERS,
    RESULT_HEAD_MISMATCH,
    RESULT_INCLUSION_FAIL,
    RESULT_MALFORMED,
    RESULT_MISSING_FILE,
    RESULT_OK,
    RESULT_ROOT_MISMATCH,
    RESULT_SIGNATURE_INVALID,
    RESULT_SIGNER_MISMATCH,
    RESULT_TAMPERED_FILE,
    RESULT_UNEXPECTED_FILE,
    RESULT_UNKNOWN_SUITE,
    RESULT_UNSUPPORTED_VERSION,
    _source_files,
)
from .crypto import (
    MAX_SAFE_INTEGER,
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
    read_tar,
    sha256_hex,
    validate_relative_name,
)

LAB_PROFILE = "LAB_SCIENTIFIC_V1"
LAB_DOMAIN_SCHEMA = "qsg-custody/lab-evidence/v1"
LAB_MLDSA_CONTEXT = LAB_DOMAIN_SCHEMA.encode("ascii")
LAB_CRYPTO_SUITE = "ML-DSA-65-RFC9162-SHA256"
LAB_BUNDLE_FORMAT_VERSION = 2
LAB_BUNDLE_EXTENSION = ".qsgevidence"
LAB_SCOPE = "integrity_and_offline_traceability_only"

LAB_CONTEXT_FIELDS = (
    "index",
    "kind",
    "profile",
    "domain_schema",
    "crypto_suite",
    "bundle_metadata",
)

LAB_ARTIFACT_FIELDS = (
    "index",
    "kind",
    "path",
    "media_type",
    "raw_sha256",
    "raw_size",
    "metadata",
)

LAB_MANIFEST_FIELDS = (
    "bundle_format_version",
    "profile",
    "domain_schema",
    "crypto_suite",
    "log_id",
    "tree_size",
    "merkle_root_sha256",
    "head_sha256",
    "signer_mldsa65_fingerprint",
    "context_leaf",
    "artifacts",
    "evidence_status",
    "raw_included",
    "missing_raw",
)

RESULT_UNKNOWN_PROFILE = "UNKNOWN_PROFILE"
RESULT_DOMAIN_MISMATCH = "DOMAIN_SCHEMA_MISMATCH"
RESULT_NON_CANONICAL = "NON_CANONICAL_JSON"

LAB_RESULT_CODES = (
    RESULT_OK,
    RESULT_MALFORMED,
    RESULT_UNSUPPORTED_VERSION,
    RESULT_UNKNOWN_PROFILE,
    RESULT_DOMAIN_MISMATCH,
    RESULT_UNKNOWN_SUITE,
    RESULT_SIGNATURE_INVALID,
    RESULT_HEAD_MISMATCH,
    RESULT_ROOT_MISMATCH,
    RESULT_INCLUSION_FAIL,
    RESULT_TAMPERED_FILE,
    RESULT_MISSING_FILE,
    RESULT_UNEXPECTED_FILE,
    RESULT_SIGNER_MISMATCH,
    RESULT_NON_CANONICAL,
)

_MEDIA_TYPES = {
    ".fasta": "text/x-fasta",
    ".fa": "text/x-fasta",
    ".fna": "text/x-fasta",
    ".ffn": "text/x-fasta",
    ".faa": "text/x-fasta",
    ".frn": "text/x-fasta",
    ".fastq": "text/x-fastq",
    ".fq": "text/x-fastq",
    ".csv": "text/csv",
    ".tsv": "text/tab-separated-values",
    ".json": "application/json",
}


class LabBundleError(BundleError):
    """Raised when a lab bundle cannot be created or parsed."""


class _NonCanonicalError(LabBundleError):
    """Raised when a fixed JSON member is valid but not canonical JCS."""


@dataclass(frozen=True)
class LabBundleCreation:
    """Summary of a created scientific lab bundle."""

    path: Path
    tree_size: int
    artifact_count: int
    merkle_root_sha256: str
    head_sha256: str
    signer_mldsa65_fingerprint: str
    evidence_status: str
    profile: str
    domain_schema: str


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _media_type(path: str) -> str:
    """Return a deterministic, extension-based media type for ``path``."""
    suffix = PurePosixPath(path).suffix.lower()
    return _MEDIA_TYPES.get(suffix, "application/octet-stream")


def _validate_metadata(value: Any, *, field: str) -> dict[str, int | str]:
    """Normalize a flat metadata mapping to exact integers or strings."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise LabBundleError(f"{field} must be a JSON object")
    normalized: dict[str, int | str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not key:
            raise LabBundleError(f"{field} keys must be non-empty strings")
        if isinstance(item, bool) or not isinstance(item, (int, str)):
            raise LabBundleError(
                f"{field}[{key!r}] must be an integer or an exact string; "
                "floats are forbidden"
            )
        if isinstance(item, int) and abs(item) > MAX_SAFE_INTEGER:
            raise LabBundleError(
                f"{field}[{key!r}] exceeds the I-JSON safe integer range"
            )
        normalized[key] = item
    return normalized


def _normalize_file_metadata(
    value: Any,
    paths: list[str],
) -> dict[str, dict[str, int | str]]:
    if value is None:
        return {path: {} for path in paths}
    if not isinstance(value, Mapping):
        raise LabBundleError("file metadata must be a JSON object")
    known = set(paths)
    for key in value:
        if not isinstance(key, str):
            raise LabBundleError("file metadata keys must be artifact paths")
    unknown = sorted(set(value) - known)
    if unknown:
        raise LabBundleError(
            "file metadata references unknown artifact path(s): "
            + ", ".join(repr(path) for path in unknown)
        )
    return {
        path: _validate_metadata(
            value.get(path), field=f"file metadata for {path!r}"
        )
        for path in paths
    }


def _build_records(
    files: list[tuple[str, bytes]],
    bundle_metadata: Any,
    file_metadata: Any,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    paths = [path for path, _ in files]
    metadata_by_path = _normalize_file_metadata(file_metadata, paths)
    context_leaf: dict[str, Any] = {
        "index": 0,
        "kind": "lab-context",
        "profile": LAB_PROFILE,
        "domain_schema": LAB_DOMAIN_SCHEMA,
        "crypto_suite": LAB_CRYPTO_SUITE,
        "bundle_metadata": _validate_metadata(
            bundle_metadata, field="bundle metadata"
        ),
    }
    artifacts: list[dict[str, Any]] = []
    for offset, (path, data) in enumerate(files):
        artifacts.append(
            {
                "index": offset + 1,
                "kind": "artifact",
                "path": path,
                "media_type": _media_type(path),
                "raw_sha256": sha256_hex(data),
                "raw_size": len(data),
                "metadata": metadata_by_path[path],
            }
        )
    return context_leaf, artifacts


def create_lab_bundle(
    source: Path,
    output: Path,
    *,
    key_pair: VaultKeyPair,
    bundle_metadata: Mapping[str, int | str] | None = None,
    file_metadata: Mapping[str, Mapping[str, int | str]] | None = None,
    log_id: str = "qsg-custody-lab",
    monotonic_counter: int = 1,
    signed_at_utc: str | int | None = None,
) -> LabBundleCreation:
    """Create a deterministic ``.qsgevidence`` lab bundle.

    Args:
        source: File or folder to package. Folders are walked deterministically.
        output: Destination bundle path.
        key_pair: Unlocked custody key pair; only public material is written.
        bundle_metadata: Optional flat mapping of integers or exact strings.
        file_metadata: Optional mapping of relative artifact path to metadata.
        log_id: Signed head log identifier.
        monotonic_counter: Non-negative signed head counter.
        signed_at_utc: Fixed RFC 3339 timestamp or integer for reproducibility;
            defaults to the current UTC time.

    The raw artifact bytes are always included under ``raw/`` so offline
    verification can recompute every hash. Floats anywhere in metadata are
    rejected. The returned Merkle root is deterministic for a fixed set of
    files and metadata.
    """
    if not isinstance(log_id, str) or not log_id:
        raise LabBundleError("log_id must be a non-empty string")
    if not _is_int(monotonic_counter) or monotonic_counter < 1:
        raise LabBundleError("monotonic_counter must be a positive integer")

    public_keys = key_pair.public_keys
    fingerprint = mldsa65_fingerprint(public_keys)
    files = _source_files(Path(source))
    if not files:
        raise LabBundleError("a lab bundle must contain at least one artifact")
    files.sort(key=lambda item: item[0])

    context_leaf, artifacts = _build_records(
        files, bundle_metadata, file_metadata
    )
    leaves = [context_leaf, *artifacts]
    leaf_bytes = [canonicalize(leaf) for leaf in leaves]

    head = build_ledger_head(
        leaf_bytes,
        log_id=log_id,
        monotonic_counter=monotonic_counter,
        key_id=key_pair.key_id,
        evidence_status=EVIDENCE_COMPLETE,
        signed_at_utc=signed_at_utc,
    )
    signature = sign_head(
        head,
        key_pair,
        pinned_fingerprint=fingerprint,
        context=LAB_MLDSA_CONTEXT,
    )
    proofs = [
        inclusion_proof(leaf_bytes, index)
        for index in range(len(leaf_bytes))
    ]

    public_key_document = {
        "mldsa65_b64": base64.b64encode(
            public_keys.mldsa65.public_bytes_raw()
        ).decode("ascii"),
        "mldsa65_sha256": fingerprint,
    }
    manifest = {
        "bundle_format_version": LAB_BUNDLE_FORMAT_VERSION,
        "profile": LAB_PROFILE,
        "domain_schema": LAB_DOMAIN_SCHEMA,
        "crypto_suite": LAB_CRYPTO_SUITE,
        "log_id": log_id,
        "tree_size": head.tree_size,
        "merkle_root_sha256": head.merkle_root_sha256,
        "head_sha256": head_hash(head),
        "signer_mldsa65_fingerprint": fingerprint,
        "context_leaf": context_leaf,
        "artifacts": artifacts,
        "evidence_status": EVIDENCE_COMPLETE,
        "raw_included": True,
        "missing_raw": [],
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
        *[
            ArchiveEntry(f"raw/{path}", data)
            for path, data in files
        ],
    ]
    entries.sort(key=lambda entry: entry.name)
    bundle_bytes = build_tar(entries)

    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(bundle_bytes)

    return LabBundleCreation(
        path=output,
        tree_size=head.tree_size,
        artifact_count=len(artifacts),
        merkle_root_sha256=head.merkle_root_sha256,
        head_sha256=manifest["head_sha256"],
        signer_mldsa65_fingerprint=fingerprint,
        evidence_status=EVIDENCE_COMPLETE,
        profile=LAB_PROFILE,
        domain_schema=LAB_DOMAIN_SCHEMA,
    )


def is_lab_bundle(bundle_bytes: bytes) -> bool:
    """Return True when ``bundle_bytes`` declares the lab bundle format."""
    try:
        members = read_tar(bundle_bytes)
        files = {
            member.name: member.data
            for member in members
            if member.data is not None
        }
        if "manifest.json" not in files:
            return False
        manifest = loads_strict(files["manifest.json"])
    except (CustodyPathError, ValueError, TypeError):
        return False
    return (
        isinstance(manifest, Mapping)
        and manifest.get("bundle_format_version")
        == LAB_BUNDLE_FORMAT_VERSION
    )


def _empty_report() -> dict[str, Any]:
    return {
        "result": None,
        "bundle_format_version": None,
        "profile": None,
        "domain_schema": None,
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
        "artifacts_verified": 0,
        "bundle_metadata": {},
        "scope": LAB_SCOPE,
    }


def _finish(code: str, report: dict[str, Any]) -> BundleVerification:
    final = dict(report)
    final["result"] = code
    return BundleVerification(code=code, report=final)


def _parse_context(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != set(LAB_CONTEXT_FIELDS):
        raise LabBundleError("manifest context_leaf has unexpected fields")
    if not _is_int(value["index"]) or value["index"] != 0:
        raise LabBundleError("manifest context_leaf index must be 0")
    if value["kind"] != "lab-context":
        raise LabBundleError("manifest context_leaf kind is invalid")
    if value["profile"] != LAB_PROFILE:
        raise LabBundleError("manifest context_leaf profile is invalid")
    if value["domain_schema"] != LAB_DOMAIN_SCHEMA:
        raise LabBundleError("manifest context_leaf domain_schema is invalid")
    if value["crypto_suite"] != LAB_CRYPTO_SUITE:
        raise LabBundleError("manifest context_leaf crypto_suite is invalid")
    metadata = _validate_metadata(
        value["bundle_metadata"], field="bundle metadata"
    )
    return {
        "index": 0,
        "kind": "lab-context",
        "profile": LAB_PROFILE,
        "domain_schema": LAB_DOMAIN_SCHEMA,
        "crypto_suite": LAB_CRYPTO_SUITE,
        "bundle_metadata": metadata,
    }


def _parse_artifacts(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise LabBundleError("manifest artifacts must be a non-empty list")
    parsed: list[dict[str, Any]] = []
    seen: set[str] = set()
    for offset, record in enumerate(value):
        if (
            not isinstance(record, Mapping)
            or set(record) != set(LAB_ARTIFACT_FIELDS)
        ):
            raise LabBundleError("manifest artifact has unexpected fields")
        index = record["index"]
        if not _is_int(index) or index != offset + 1:
            raise LabBundleError("manifest artifact index is not sequential")
        if record["kind"] != "artifact":
            raise LabBundleError("manifest artifact kind is invalid")
        path = record["path"]
        if not isinstance(path, str):
            raise LabBundleError("manifest artifact path must be a string")
        validate_relative_name(path)
        if path in seen:
            raise LabBundleError("manifest contains a duplicate artifact path")
        seen.add(path)
        media_type = record["media_type"]
        if not isinstance(media_type, str) or not media_type:
            raise LabBundleError("manifest artifact media_type is invalid")
        if not _is_hex64(record["raw_sha256"]):
            raise LabBundleError("artifact raw_sha256 must be a SHA-256 hex")
        if not _is_int(record["raw_size"]) or record["raw_size"] < 0:
            raise LabBundleError("artifact raw_size must be a non-negative int")
        metadata = _validate_metadata(
            record["metadata"], field=f"artifact metadata for {path!r}"
        )
        parsed.append(
            {
                "index": offset + 1,
                "kind": "artifact",
                "path": path,
                "media_type": media_type,
                "raw_sha256": record["raw_sha256"],
                "raw_size": record["raw_size"],
                "metadata": metadata,
            }
        )
    return parsed


def _parse_proofs(raw: bytes, tree_size: int) -> list[list[bytes]]:
    try:
        document = loads_strict(raw)
    except ValueError as exc:
        raise LabBundleError("proofs.json is not valid JCS JSON") from exc
    if canonicalize(document) != raw:
        raise _NonCanonicalError("proofs.json is not canonical JCS")
    if not isinstance(document, list) or len(document) != tree_size:
        raise LabBundleError("proofs.json must hold one proof per leaf")
    proofs: list[list[bytes]] = []
    for proof in document:
        if not isinstance(proof, list):
            raise LabBundleError("each inclusion proof must be a list")
        siblings: list[bytes] = []
        for item in proof:
            if not _is_hex64(item):
                raise LabBundleError(
                    "inclusion proof items must be SHA-256 hex"
                )
            siblings.append(bytes.fromhex(item))
        proofs.append(siblings)
    return proofs


def verify_lab_bundle(
    bundle_bytes: bytes,
    *,
    pinned_fingerprint: str | None = None,
) -> BundleVerification:
    """Verify a lab bundle offline; no keystore, passphrase, or network.

    The returned report has the same stable ``result``/``exit_code`` shape as
    :func:`qsg_custody.bundle.verify_bundle`, plus ``profile``,
    ``domain_schema``, ``bundle_metadata``, and ``scope`` fields. ``scope`` is
    always ``integrity_and_offline_traceability_only``: a successful result is
    not a claim of scientific truth or external certification.
    """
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
    if (
        not isinstance(manifest, Mapping)
        or set(manifest) != set(LAB_MANIFEST_FIELDS)
    ):
        return _finish(RESULT_MALFORMED, report)
    if canonicalize(dict(manifest)) != files["manifest.json"]:
        return _finish(RESULT_NON_CANONICAL, report)

    version = manifest["bundle_format_version"]
    report["bundle_format_version"] = version if _is_int(version) else None
    if not _is_int(version) or version != LAB_BUNDLE_FORMAT_VERSION:
        return _finish(RESULT_UNSUPPORTED_VERSION, report)

    profile = manifest["profile"]
    report["profile"] = profile if isinstance(profile, str) else None
    if profile != LAB_PROFILE:
        return _finish(RESULT_UNKNOWN_PROFILE, report)

    domain_schema = manifest["domain_schema"]
    report["domain_schema"] = (
        domain_schema if isinstance(domain_schema, str) else None
    )
    if domain_schema != LAB_DOMAIN_SCHEMA:
        return _finish(RESULT_DOMAIN_MISMATCH, report)

    suite = manifest["crypto_suite"]
    report["crypto_suite"] = suite if isinstance(suite, str) else None
    if suite != LAB_CRYPTO_SUITE:
        return _finish(RESULT_UNKNOWN_SUITE, report)

    if (
        not isinstance(manifest["log_id"], str)
        or not manifest["log_id"]
        or not _is_int(manifest["tree_size"])
        or manifest["tree_size"] < 2
        or not _is_hex64(manifest["merkle_root_sha256"])
        or not _is_hex64(manifest["head_sha256"])
        or not _is_hex64(manifest["signer_mldsa65_fingerprint"])
        or manifest["raw_included"] is not True
        or manifest["evidence_status"] != EVIDENCE_COMPLETE
        or manifest["missing_raw"] != []
    ):
        return _finish(RESULT_MALFORMED, report)

    try:
        context_leaf = _parse_context(manifest["context_leaf"])
        artifacts = _parse_artifacts(manifest["artifacts"])
    except (LabBundleError, CustodyPathError):
        return _finish(RESULT_MALFORMED, report)
    if manifest["tree_size"] != len(artifacts) + 1:
        return _finish(RESULT_HEAD_MISMATCH, report)

    report["log_id"] = manifest["log_id"]
    report["tree_size"] = manifest["tree_size"]
    report["merkle_root_sha256"] = manifest["merkle_root_sha256"]
    report["head_sha256"] = manifest["head_sha256"]
    report["signer_mldsa65_fingerprint"] = manifest[
        "signer_mldsa65_fingerprint"
    ]
    report["raw_included"] = True
    report["missing_raw"] = []
    report["files_verified"] = len(artifacts)
    report["artifacts_verified"] = len(artifacts)
    report["bundle_metadata"] = context_leaf["bundle_metadata"]

    expected = set(FIXED_MEMBERS)
    for artifact in artifacts:
        expected.add(f"raw/{artifact['path']}")
    names = set(files)
    if names - expected:
        return _finish(RESULT_UNEXPECTED_FILE, report)
    if expected - names:
        return _finish(RESULT_MISSING_FILE, report)

    try:
        public_key_document = loads_strict(files["public_key.json"])
    except (ValueError, TypeError):
        return _finish(RESULT_MALFORMED, report)
    if canonicalize(public_key_document) != files["public_key.json"]:
        return _finish(RESULT_NON_CANONICAL, report)
    if (
        not isinstance(public_key_document, Mapping)
        or set(public_key_document) != {"mldsa65_b64", "mldsa65_sha256"}
        or not isinstance(public_key_document["mldsa65_b64"], str)
        or not _is_hex64(public_key_document["mldsa65_sha256"])
    ):
        return _finish(RESULT_MALFORMED, report)
    try:
        public_raw = base64.b64decode(
            public_key_document["mldsa65_b64"], validate=True
        )
        public_key = mldsa.MLDSA65PublicKey.from_public_bytes(public_raw)
    except (binascii.Error, ValueError):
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
        or not hmac.compare_digest(
            head_hash(head), manifest["head_sha256"]
        )
        or head.log_id != manifest["log_id"]
        or head.tree_size != manifest["tree_size"]
        or head.merkle_root_sha256 != manifest["merkle_root_sha256"]
        or head.evidence_status != manifest["evidence_status"]
        or head.tree_size != len(artifacts) + 1
    ):
        return _finish(RESULT_HEAD_MISMATCH, report)

    if pinned_fingerprint is not None:
        report["signer_pinned"] = True
        if not hmac.compare_digest(
            pinned_fingerprint.lower(),
            manifest["signer_mldsa65_fingerprint"],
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
            context=LAB_MLDSA_CONTEXT,
        )
    except Exception:
        return _finish(RESULT_SIGNATURE_INVALID, report)

    try:
        proofs = _parse_proofs(files["proofs.json"], head.tree_size)
    except _NonCanonicalError:
        return _finish(RESULT_NON_CANONICAL, report)
    except (LabBundleError, ValueError):
        return _finish(RESULT_MALFORMED, report)

    leaf_bytes = [canonicalize(context_leaf)] + [
        canonicalize(artifact) for artifact in artifacts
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

    for artifact in artifacts:
        raw = files[f"raw/{artifact['path']}"]
        if (
            len(raw) != artifact["raw_size"]
            or not hmac.compare_digest(
                sha256_hex(raw), artifact["raw_sha256"]
            )
        ):
            return _finish(RESULT_TAMPERED_FILE, report)

    report["evidence_status"] = EVIDENCE_COMPLETE
    report["missing_raw"] = []
    report["files_verified"] = len(artifacts)
    report["artifacts_verified"] = len(artifacts)
    return _finish(RESULT_OK, report)


__all__ = [
    "LAB_ARTIFACT_FIELDS",
    "LAB_BUNDLE_EXTENSION",
    "LAB_BUNDLE_FORMAT_VERSION",
    "LAB_CONTEXT_FIELDS",
    "LAB_CRYPTO_SUITE",
    "LAB_DOMAIN_SCHEMA",
    "LAB_MANIFEST_FIELDS",
    "LAB_MLDSA_CONTEXT",
    "LAB_PROFILE",
    "LAB_RESULT_CODES",
    "LAB_SCOPE",
    "LabBundleCreation",
    "LabBundleError",
    "RESULT_DOMAIN_MISMATCH",
    "RESULT_NON_CANONICAL",
    "RESULT_UNKNOWN_PROFILE",
    "create_lab_bundle",
    "is_lab_bundle",
    "verify_lab_bundle",
]
