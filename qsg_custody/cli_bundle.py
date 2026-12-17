"""Command-line interface for offline evidence bundles."""

from __future__ import annotations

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
from .crypto import KeystoreError, VaultKeystore, default_keystore_path
from .files import CustodyPathError
from .output import emit_json_document

bundle_app = typer.Typer(help="Create and verify offline evidence bundles.")
console = Console()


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
        help="Externally pinned ML-DSA-65 fingerprint of the signer.",
    ),
    report_out: Path | None = typer.Option(
        None,
        "--report-out",
        help="Write the report to this path instead of stdout.",
    ),
) -> None:
    """Verify a bundle offline; needs no keystore, passphrase, or network."""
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

    verification = verify_bundle(
        bundle_bytes,
        pinned_fingerprint=pinned_fingerprint,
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
