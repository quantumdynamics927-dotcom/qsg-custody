"""Command-line interface for offline evidence bundles."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel

from .bundle import (
    BundleError,
    create_bundle,
    format_json_report,
    format_text_report,
    verify_bundle,
)
from .cli_crypto import _read_passphrase
from .crypto import (
    MAX_SAFE_INTEGER,
    KeystoreError,
    VaultKeystore,
    default_keystore_path,
    loads_strict,
)
from .files import CustodyPathError
from .lab import (
    LAB_SCOPE,
    create_lab_bundle,
    is_lab_bundle,
    verify_lab_bundle,
)
from .output import emit_json_document

bundle_app = typer.Typer(help="Create and verify offline evidence bundles.")
console = Console()

_INTEGER_TEXT = re.compile(r"^-?(0|[1-9][0-9]*)$")


def _parse_metadata_value(text: str) -> int | str:
    """Parse a CLI metadata value as an integer or an exact string."""
    if _INTEGER_TEXT.fullmatch(text):
        value = int(text)
        if abs(value) > MAX_SAFE_INTEGER:
            raise BundleError(
                "metadata integer exceeds the I-JSON safe range"
            )
        return value
    return text


def _parse_metadata_options(
    items: list[str] | None,
) -> dict[str, int | str]:
    parsed: dict[str, int | str] = {}
    for item in items or []:
        key, separator, value = item.partition("=")
        if not separator or not key:
            raise BundleError("--metadata must use KEY=VALUE")
        if key in parsed:
            raise BundleError(f"duplicate --metadata key: {key!r}")
        parsed[key] = _parse_metadata_value(value)
    return parsed


def _read_metadata_file(path: Path) -> tuple[dict, dict]:
    """Read bundle/file metadata from JSON, rejecting floats via loads_strict."""
    try:
        document = loads_strict(path.read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise BundleError(f"cannot read metadata file: {exc}") from exc
    if not isinstance(document, Mapping):
        raise BundleError("metadata file must contain a JSON object")
    if "bundle" in document or "files" in document:
        unknown = set(document) - {"bundle", "files"}
        if unknown:
            raise BundleError(
                "metadata file has unexpected top-level keys: "
                + ", ".join(sorted(str(key) for key in unknown))
            )
        bundle = document.get("bundle", {})
        files = document.get("files", {})
    else:
        bundle = document
        files = {}
    if not isinstance(bundle, Mapping):
        raise BundleError("metadata file 'bundle' must be an object")
    if not isinstance(files, Mapping):
        raise BundleError("metadata file 'files' must be an object")
    return dict(bundle), dict(files)


def _collect_lab_metadata(
    items: list[str] | None,
    metadata_file: Path | None,
) -> tuple[dict, dict]:
    bundle: dict = {}
    files: dict = {}
    if metadata_file is not None:
        bundle, files = _read_metadata_file(metadata_file)
    for key, value in _parse_metadata_options(items).items():
        if key in bundle:
            raise BundleError(
                f"metadata key {key!r} is set both in --metadata-file "
                "and --metadata"
            )
        bundle[key] = value
    return bundle, files


@bundle_app.command("create")
def bundle_create_command(
    path: Path = typer.Argument(..., help="File or folder to include."),
    out: Path = typer.Option(
        ...,
        "--out",
        help="Output .qsgevidence bundle path.",
    ),
    keystore_path: Path | None = typer.Option(
        None,
        "--keystore",
        help="Path to the v3 keystore JSON (default: ~/.qsg-custody/keystore.json).",
    ),
    passphrase_env: str | None = typer.Option(
        None,
        "--passphrase-env",
        help=(
            "Explicitly read the passphrase from this environment variable. "
            "By default the CLI prompts with getpass."
        ),
    ),
    passphrase_file: Path | None = typer.Option(
        None,
        "--passphrase-file",
        help="Read the passphrase from a file (trailing CR/LF stripped).",
    ),
    include_raw: bool = typer.Option(
        False,
        "--include-raw",
        help="Also include the original files in clear under raw/.",
    ),
    log_id: str = typer.Option("qsg-custody", "--log-id"),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Emit structured JSON instead of Rich output.",
    ),
) -> None:
    """Create a verifiable offline bundle from a file or folder.

    Signing needs the passphrase; verification does not.
    """
    store_path = keystore_path or default_keystore_path()
    if not store_path.exists():
        console.print(f"[red]Error:[/red] Keystore not found: {store_path}")
        raise typer.Exit(code=1)
    passphrase = _read_passphrase(
        passphrase_env,
        passphrase_file=passphrase_file,
        confirm=False,
    )
    try:
        store = VaultKeystore.load(store_path)
        key_pair = store.unlock(passphrase)
        creation = create_bundle(
            path,
            out,
            key_pair=key_pair,
            include_raw=include_raw,
            log_id=log_id,
        )
    except (BundleError, CustodyPathError, KeystoreError, OSError, ValueError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from None

    payload = {
        "bundle_path": str(creation.path),
        "tree_size": creation.tree_size,
        "merkle_root_sha256": creation.merkle_root_sha256,
        "head_sha256": creation.head_sha256,
        "signer_mldsa65_fingerprint": creation.signer_mldsa65_fingerprint,
        "evidence_status": creation.evidence_status,
        "raw_included": creation.raw_included,
        "missing_raw": list(creation.missing_raw),
    }
    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"Bundle: {creation.path}\n"
            f"Files: {creation.tree_size}\n"
            f"Root: {creation.merkle_root_sha256}\n"
            f"Head: {creation.head_sha256}\n"
            f"Signer: {creation.signer_mldsa65_fingerprint}\n"
            f"Evidence: {creation.evidence_status}",
            title="QSG Custody Evidence Bundle Created",
        )
    )
    if not include_raw:
        console.print(
            "\n[yellow]No raw originals were included; the bundle proves "
            "inclusion and integrity but is INCOMPLETE_MISSING_RAW_FILES.[/yellow]"
        )


@bundle_app.command("lab")
def bundle_lab_command(
    path: Path = typer.Argument(
        ...,
        help="File or folder of scientific artifacts (FASTA, CSV, JSON, ...).",
    ),
    out: Path = typer.Option(
        ...,
        "--out",
        help="Output .qsgevidence lab bundle path.",
    ),
    keystore_path: Path | None = typer.Option(
        None,
        "--keystore",
        help="Path to the v3 keystore JSON (default: ~/.qsg-custody/keystore.json).",
    ),
    passphrase_env: str | None = typer.Option(
        None,
        "--passphrase-env",
        help=(
            "Explicitly read the passphrase from this environment variable. "
            "By default the CLI prompts with getpass."
        ),
    ),
    passphrase_file: Path | None = typer.Option(
        None,
        "--passphrase-file",
        help="Read the passphrase from a file (trailing CR/LF stripped).",
    ),
    log_id: str = typer.Option("qsg-custody-lab", "--log-id"),
    monotonic_counter: int = typer.Option(1, "--counter", min=1),
    signed_at_utc: str | None = typer.Option(
        None,
        "--signed-at-utc",
        help=(
            "Fixed RFC 3339 timestamp for reproducible heads. "
            "Defaults to the current UTC time."
        ),
    ),
    metadata: list[str] | None = typer.Option(
        None,
        "--metadata",
        help=(
            "Bundle metadata KEY=VALUE. Values are integers or exact strings; "
            "repeat the option for multiple keys."
        ),
    ),
    metadata_file: Path | None = typer.Option(
        None,
        "--metadata-file",
        help=(
            "JSON metadata object with optional 'bundle' and 'files' "
            "sections; floats are rejected."
        ),
    ),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Emit structured JSON instead of Rich output.",
    ),
) -> None:
    """Create a deterministic scientific lab evidence bundle.

    Raw artifacts are always included. The manifest is canonical JCS without
    floats, and the Merkle root is identical for the same files and metadata
    regardless of input order. This seals integrity and offline traceability
    only: it does not validate scientific truth or provide certification.
    """
    store_path = keystore_path or default_keystore_path()
    if not store_path.exists():
        console.print(f"[red]Error:[/red] Keystore not found: {store_path}")
        raise typer.Exit(code=1)
    passphrase = _read_passphrase(
        passphrase_env,
        passphrase_file=passphrase_file,
        confirm=False,
    )
    try:
        bundle_metadata, file_metadata = _collect_lab_metadata(
            metadata, metadata_file
        )
        store = VaultKeystore.load(store_path)
        key_pair = store.unlock(passphrase)
        creation = create_lab_bundle(
            path,
            out,
            key_pair=key_pair,
            bundle_metadata=bundle_metadata,
            file_metadata=file_metadata,
            log_id=log_id,
            monotonic_counter=monotonic_counter,
            signed_at_utc=signed_at_utc,
        )
    except (BundleError, CustodyPathError, KeystoreError, OSError, ValueError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from None

    payload = {
        "bundle_path": str(creation.path),
        "profile": creation.profile,
        "domain_schema": creation.domain_schema,
        "tree_size": creation.tree_size,
        "artifact_count": creation.artifact_count,
        "merkle_root_sha256": creation.merkle_root_sha256,
        "head_sha256": creation.head_sha256,
        "signer_mldsa65_fingerprint": creation.signer_mldsa65_fingerprint,
        "evidence_status": creation.evidence_status,
        "scope": LAB_SCOPE,
    }
    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"Bundle: {creation.path}\n"
            f"Profile: {creation.profile}\n"
            f"Domain schema: {creation.domain_schema}\n"
            f"Artifacts: {creation.artifact_count}\n"
            f"Leaves: {creation.tree_size}\n"
            f"Root: {creation.merkle_root_sha256}\n"
            f"Head: {creation.head_sha256}\n"
            f"Signer: {creation.signer_mldsa65_fingerprint}\n"
            f"Evidence: {creation.evidence_status}",
            title="QSG Custody Lab Evidence Bundle Created",
        )
    )
    console.print(
        "\n[dim]This bundle seals integrity and offline traceability only; "
        "it does not certify scientific truth or provide external "
        "certification.[/dim]"
    )


@bundle_app.command("verify")
def bundle_verify_command(
    path: Path = typer.Argument(..., help="Bundle path (.qsgevidence)."),
    report_format: str = typer.Option(
        "text",
        "--report",
        help="Report format: text (default) or json.",
    ),
    pinned_fingerprint: str | None = typer.Option(
        None,
        "--pinned-fingerprint",
        help=(
            "Externally pinned ML-DSA-65 fingerprint of the signer. Without a "
            "pin, the embedded key proves integrity only, not signer identity."
        ),
    ),
    report_out: Path | None = typer.Option(
        None,
        "--report-out",
        help="Write the report to this path instead of stdout.",
    ),
) -> None:
    """Verify a bundle offline; needs no keystore, passphrase, or network.

    Use ``--pinned-fingerprint`` to check the signer against an independently
    obtained ML-DSA-65 fingerprint. Without a pin, the embedded public key
    proves internal integrity only, not the identity of the signer.
    """
    if report_format not in ("text", "json"):
        console.print("[red]Error:[/red] --report must be text or json")
        raise typer.Exit(code=1)
    if not path.is_file():
        console.print(f"[red]Error:[/red] Bundle not found: {path}")
        raise typer.Exit(code=1)
    try:
        bundle_bytes = path.read_bytes()
    except OSError as exc:
        console.print(f"[red]Error:[/red] Cannot read bundle: {exc}")
        raise typer.Exit(code=1) from None

    verification = (
        verify_lab_bundle(
            bundle_bytes,
            pinned_fingerprint=pinned_fingerprint,
        )
        if is_lab_bundle(bundle_bytes)
        else verify_bundle(
            bundle_bytes,
            pinned_fingerprint=pinned_fingerprint,
        )
    )
    if report_format == "json":
        rendered: bytes = format_json_report(verification.report)
    else:
        rendered = format_text_report(verification.report).encode("utf-8")

    if report_out is not None:
        report_out.parent.mkdir(parents=True, exist_ok=True)
        report_out.write_bytes(rendered)
    else:
        typer.echo(rendered.decode("utf-8"), nl=False)

    raise typer.Exit(code=verification.exit_code)
