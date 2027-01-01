"""Public QSG Custody CLI.

Only custody commands are registered here: keystore, encrypt, decrypt, sign,
verify, bundle, and doctor. Research commands live in ``qsg_custody.cli``.
"""

from __future__ import annotations

import json
from importlib.metadata import version as _pkg_version
from pathlib import Path

import cryptography
import typer
from rich.console import Console
from rich.panel import Panel

from .cli_bundle import bundle_app
from .cli_crypto import (
    _read_passphrase,
    decrypt_ledger_command,
    encrypt_ledger_command,
    keystore_app,
)
from .crypto import (
    ExternalAnchor,
    VaultKeystore,
    build_ledger_head,
    canonicalize_signed,
    consistency_proof,
    default_keystore_path,
    load_head,
    loads_strict,
    mldsa65_fingerprint,
    openssl_version_text,
    sign_head,
    verify_head,
    verify_pqc_capabilities,
    write_detached,
)
from .output import emit_json_document
from .receipts import verify_receipt

app = typer.Typer(
    help="QSG Custody: encryption and detached ledger signing.",
    no_args_is_help=True,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"qsg-custody {_pkg_version('qsg-custody')}")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        None,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """QSG Custody command group."""


def _read_json_object(path: Path, label: str) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read {label}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be a JSON object")
    return data


def _read_consistency_proof(path: Path) -> list[bytes]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read consistency proof: {exc}") from exc
    if not isinstance(data, list) or any(not isinstance(item, str) for item in data):
        raise ValueError("consistency proof must be a JSON array of hex strings")
    try:
        return [bytes.fromhex(item) for item in data]
    except ValueError as exc:
        raise ValueError("consistency proof contains invalid hex") from exc


app.add_typer(keystore_app, name="keystore")
app.add_typer(bundle_app, name="bundle")
app.command("encrypt")(encrypt_ledger_command)
app.command("decrypt")(decrypt_ledger_command)


@app.command("sign")
def sign_command(
    input_path: Path = typer.Argument(..., help="JSON array of canonical log entries."),
    head_path: Path = typer.Option(
        Path("ledger_head.json"), "--head", help="Detached head output path."
    ),
    signature_path: Path = typer.Option(
        Path("ledger_head.sig"), "--sig", help="Detached signature output path."
    ),
    keystore_path: Path | None = typer.Option(
        None, "--keystore", help="Keystore path."
    ),
    passphrase_env: str | None = typer.Option(
        None,
        "--passphrase-env",
        help="Explicitly read the passphrase from this env var; default is getpass.",
    ),
    passphrase_file: Path | None = typer.Option(
        None, "--passphrase-file", help="Read the passphrase from a file."
    ),
    log_id: str = typer.Option("qsg-custody", "--log-id"),
    monotonic_counter: int = typer.Option(1, "--counter", min=1),
    evidence_status: str = typer.Option("UNKNOWN", "--evidence-status"),
    anchor_path: Path | None = typer.Option(
        None, "--anchor", help="External anchor file to update."
    ),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Sign a detached ML-DSA-65 tree head over a JSON array of log entries."""
    try:
        data = loads_strict(input_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        console.print(f"[red]Error:[/red] Cannot read input: {exc}")
        raise typer.Exit(code=1) from None
    if not isinstance(data, list):
        console.print("[red]Error:[/red] input must be a JSON array")
        raise typer.Exit(code=1)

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
        entries = [canonicalize_signed(item) for item in data]
        anchor = ExternalAnchor(anchor_path) if anchor_path is not None else None
        previous = anchor.load() if anchor is not None else None
        head = build_ledger_head(
            entries,
            log_id=log_id,
            monotonic_counter=monotonic_counter,
            key_id=store.key_id,
            evidence_status=evidence_status,
            prev_head_sha256=previous.head_sha256 if previous else None,
        )
        signature = sign_head(
            head,
            key_pair,
            pinned_fingerprint=store.mldsa65_fingerprint,
        )
        write_detached(head, signature, head_path, signature_path)
        if anchor is not None:
            proof = (
                consistency_proof(entries, previous.tree_size)
                if previous is not None and head.tree_size > previous.tree_size
                else []
            )
            anchor.commit(head, consistency_proof=proof)
    except Exception as exc:
        console.print(f"[red]Signing failed:[/red] {exc}")
        raise typer.Exit(code=1) from None

    if not evidence_status.upper().startswith("COMPLETE"):
        console.print(
            "[yellow]WARNING:[/yellow] this signature proves internal log "
            "integrity only; it is not complete public audit evidence."
        )
    payload = {
        "head_path": str(head_path),
        "signature_path": str(signature_path),
        "tree_size": head.tree_size,
        "merkle_root_sha256": head.merkle_root_sha256,
        "key_id": head.key_id,
        "evidence_status": head.evidence_status,
    }
    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"Head: {head_path}\n"
            f"Signature: {signature_path}\n"
            f"Tree size: {head.tree_size}\n"
            f"Root: {head.merkle_root_sha256}\n"
            f"Evidence: {head.evidence_status}",
            title="QSG Custody Head Signed",
        )
    )


@app.command("verify")
def verify_command(
    head_path: Path = typer.Argument(..., help="Detached head JSON path."),
    signature_path: Path = typer.Argument(..., help="Detached signature path."),
    keystore_path: Path | None = typer.Option(
        None, "--keystore", help="Keystore path."
    ),
    pinned_fingerprint: str | None = typer.Option(
        None,
        "--pinned-fingerprint",
        help="Externally pinned ML-DSA fingerprint (defaults to keystore; head.key_id is never trusted).",
    ),
    anchor_path: Path | None = typer.Option(
        None, "--anchor", help="External anchor to check for rollback."
    ),
    previous_head_path: Path | None = typer.Option(
        None, "--previous-head", help="Previous signed head for chain continuity."
    ),
    consistency_proof_path: Path | None = typer.Option(
        None,
        "--consistency-proof",
        help="JSON array of hex hashes for RFC 9162 consistency.",
    ),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Verify a detached ML-DSA-65 tree head and optional anchor."""
    store_path = keystore_path or default_keystore_path()
    if not store_path.exists():
        console.print(f"[red]Error:[/red] Keystore not found: {store_path}")
        raise typer.Exit(code=1)
    try:
        store = VaultKeystore.load(store_path)
        head = load_head(head_path)
        previous = (
            load_head(previous_head_path) if previous_head_path is not None else None
        )
        signature = signature_path.read_bytes()
        pin = pinned_fingerprint or store.mldsa65_fingerprint
        verify_head(
            head,
            signature,
            store.public_keys.mldsa65,
            pinned_fingerprint=pin,
            previous_head=previous,
        )
        if anchor_path is not None:
            proof = (
                _read_consistency_proof(consistency_proof_path)
                if consistency_proof_path is not None
                else None
            )
            anchor = ExternalAnchor(anchor_path)
            if not anchor.matches(head):
                anchor.check(head, consistency_proof=proof)
    except Exception as exc:
        console.print(f"[red]Verification failed:[/red] {exc}")
        raise typer.Exit(code=1) from None

    payload = {
        "verified": True,
        "tree_size": head.tree_size,
        "merkle_root_sha256": head.merkle_root_sha256,
        "evidence_status": head.evidence_status,
        "mldsa65_fingerprint": mldsa65_fingerprint(store.public_keys),
    }
    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"Head: {head_path}\n"
            f"Tree size: {head.tree_size}\n"
            f"Root: {head.merkle_root_sha256}\n"
            f"Evidence: {head.evidence_status}\n"
            "Signature: valid",
            title="QSG Custody Head Verified",
        )
    )


@app.command("verify-receipt")
def verify_receipt_command(
    receipt_path: Path = typer.Argument(..., help="QSG-RECEIPT-v1 receipt JSON."),
    pubkeys_path: Path = typer.Option(
        ...,
        "--pubkeys",
        help="Published keyset JSON with the ML-DSA-65 and Ed25519 public keys.",
    ),
    reveal_path: Path | None = typer.Option(
        None,
        "--reveal",
        help="Optional reveal JSON (salt and payload bytes) to recompute the commitment.",
    ),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Verify a QSG-RECEIPT-v1 receipt offline (exit 0 valid, 1 invalid)."""
    try:
        receipt = _read_json_object(receipt_path, "receipt")
        pubkeys = _read_json_object(pubkeys_path, "pubkeys")
        reveal = (
            _read_json_object(reveal_path, "reveal")
            if reveal_path is not None
            else None
        )
    except ValueError as exc:
        console.print(f"[red]Invalid receipt:[/red] {exc}")
        raise typer.Exit(code=1) from None

    ok, reason = verify_receipt(receipt, reveal, pubkeys)
    payload = {
        "valid": ok,
        "reason": reason,
        "key_id": receipt.get("key_id"),
        "request_id": receipt.get("request_id"),
        "revealed": reveal is not None,
        "receipt": str(receipt_path),
    }
    if json_out:
        typer.echo(emit_json_document(payload))
    elif ok:
        commitment_status = (
            "recomputed from reveal" if reveal is not None else "authenticated only"
        )
        console.print(
            Panel.fit(
                f"Receipt: {receipt_path}\n"
                f"Key ID: {payload['key_id']}\n"
                f"Request: {payload['request_id']}\n"
                f"Commitment: {commitment_status}\n"
                "Signatures: ML-DSA-65 valid, Ed25519 valid",
                title="QSG Custody Receipt Verified",
            )
        )
    else:
        console.print(
            Panel.fit(
                f"Receipt: {receipt_path}\n"
                f"Key ID: {payload['key_id']}\n"
                f"Reason: {reason}",
                title="QSG Custody Receipt Rejected",
            )
        )

    if not ok:
        raise typer.Exit(code=1)


@app.command("doctor")
def doctor_command(
    keystore_path: Path | None = typer.Option(
        None, "--keystore", help="Keystore path."
    ),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Check PQC backend and custody keystore status."""
    payload: dict[str, object] = {
        "cryptography_version": cryptography.__version__,
        "openssl": openssl_version_text(),
        "pqc_primitives": "unknown",
        "keystore_present": False,
    }
    try:
        verify_pqc_capabilities()
        payload["pqc_primitives"] = "ok"
    except Exception as exc:
        payload["pqc_primitives"] = f"failed: {exc}"
    store_path = keystore_path or default_keystore_path()
    if store_path.exists():
        try:
            store = VaultKeystore.load(store_path)
            payload["keystore_present"] = True
            payload["key_id"] = store.key_id
            payload["mldsa65_fingerprint"] = mldsa65_fingerprint(store.public_keys)
        except Exception as exc:
            payload["keystore_error"] = str(exc)

    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"cryptography: {payload['cryptography_version']}\n"
            f"OpenSSL: {payload['openssl']}\n"
            f"PQC primitives: {payload['pqc_primitives']}\n"
            f"Keystore: {'present' if payload['keystore_present'] else 'missing'}",
            title="QSG Custody Doctor",
        )
    )
    if payload["pqc_primitives"] != "ok":
        raise typer.Exit(code=1)
