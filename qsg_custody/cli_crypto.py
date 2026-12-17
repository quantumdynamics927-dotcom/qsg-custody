"""Crypto and keystore CLI commands for QSG Custody.

This module keeps the encryption/decryption commands out of the large
``cli.py`` while preserving the public top-level command names. It is
registered by ``qsg_custody.cli``.
"""

from __future__ import annotations

import getpass
import json
import os
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel

from .crypto import (
    HybridDecryptor,
    KeystoreError,
    UnsupportedCryptoSuiteError,
    VaultDecryptor,
    VaultEncryptor,
    VaultKeystore,
    default_keystore_path,
    mldsa65_fingerprint,
    public_key_fingerprints,
)
from .files import (
    CustodyPathError,
    default_extract_path,
    encrypt_path,
    extract_directory,
    is_directory_payload,
)
from .output import emit_json_document

console = Console()


def _read_passphrase(
    env_var: str | None = None,
    *,
    passphrase_file: Path | None = None,
    confirm: bool,
) -> bytes:
    """Read a passphrase from a file, an explicit env var, or getpass.

    The environment variable is never read unless the caller explicitly names
    it. The passphrase value is never printed or logged.
    """
    if passphrase_file is not None:
        try:
            file_value = passphrase_file.read_bytes().rstrip(b"\r\n")
        except OSError as exc:
            raise typer.BadParameter(
                f"Could not read passphrase file: {passphrase_file}"
            ) from exc
        if not file_value:
            raise typer.BadParameter("Passphrase file is empty")
        return file_value

    if env_var is not None:
        env_value = os.environ.get(env_var)
        if not env_value:
            raise typer.BadParameter(
                "Requested passphrase environment variable is not set; "
                "unset --passphrase-env to use a prompt"
            )
        return env_value.encode("utf-8")

    try:
        first = getpass.getpass("Vault passphrase: ")
    except (EOFError, OSError) as exc:
        raise typer.BadParameter(
            "Passphrase required. Use an interactive terminal, --passphrase-file, "
            "or an explicit --passphrase-env."
        ) from exc
    if not first:
        raise typer.BadParameter("Passphrase must not be empty")
    if confirm:
        second = getpass.getpass("Confirm vault passphrase: ")
        if first != second:
            raise typer.BadParameter("Passphrases do not match")
    return first.encode("utf-8")


keystore_app = typer.Typer(help="Manage the QSG Custody keystore.")


@keystore_app.command("init")
def keystore_init_command(
    keystore_path: Path = typer.Option(
        default_keystore_path(),
        "--keystore",
        "-k",
        help="Keystore output path (default: ~/.qsg-custody/keystore.json).",
    ),
    kdf: str = typer.Option(
        "pbkdf2",
        "--kdf",
        help="Passphrase KDF: pbkdf2 (default) or argon2id.",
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
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite an existing keystore.",
    ),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Emit structured JSON instead of Rich output.",
    ),
) -> None:
    """Create a passphrase-protected ML-KEM-768 + P-256 keystore.

    There is no passphrase recovery. If you lose it, encrypted data cannot be recovered.
    """
    passphrase = _read_passphrase(
        passphrase_env,
        passphrase_file=passphrase_file,
        confirm=True,
    )
    try:
        store = VaultKeystore.create(
            keystore_path,
            passphrase,
            kdf=kdf,
            overwrite=force,
        )
    except (KeystoreError, UnsupportedCryptoSuiteError, OSError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from None

    payload = {
        "keystore_path": str(store.path),
        "key_id": store.key_id,
        "kdf": store.kdf.get("algorithm"),
        "kdf_hash": store.kdf.get("hash"),
        "kdf_iterations": store.kdf.get("iterations"),
        "format_version": 1,
    }
    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"Keystore: {store.path}\n"
            f"Key ID: {store.key_id}\n"
            f"KDF: {store.kdf.get('algorithm')}",
            title="QSG Custody Keystore Created",
        )
    )
    console.print(
        "\n[green]The passphrase is not stored or printed. Keep the keystore "
        "file private.[/green]"
    )


@keystore_app.command("info")
def keystore_info_command(
    keystore_path: Path = typer.Option(
        default_keystore_path(),
        "--keystore",
        "-k",
        help="Keystore path (default: ~/.qsg-custody/keystore.json).",
    ),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Show key_id, KDF parameters, and public-key fingerprints without a passphrase."""
    try:
        store = VaultKeystore.load(keystore_path)
    except (KeystoreError, OSError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from None

    mlkem_fp, p256_fp = public_key_fingerprints(store.public_keys)
    payload = {
        "keystore_path": str(store.path),
        "key_id": store.key_id,
        "kdf": store.kdf.get("algorithm"),
        "kdf_hash": store.kdf.get("hash"),
        "kdf_iterations": store.kdf.get("iterations"),
        "kdf_memory_cost_kib": store.kdf.get("memory_cost_kib"),
        "kdf_lanes": store.kdf.get("lanes"),
        "mlkem768_fingerprint": mlkem_fp,
        "p256_fingerprint": p256_fp,
        "mldsa65_fingerprint": mldsa65_fingerprint(store.public_keys),
    }
    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"Keystore: {store.path}\n"
            f"Key ID: {store.key_id}\n"
            f"KDF: {payload['kdf']} ({payload['kdf_hash'] or 'memory-hard'})\n"
            f"ML-KEM-768: {mlkem_fp}\n"
            f"P-256: {p256_fp}\n"
            f"ML-DSA-65: {payload['mldsa65_fingerprint']}",
            title="QSG Custody Keystore",
        )
    )


@keystore_app.command("change-passphrase")
def keystore_change_passphrase_command(
    keystore_path: Path = typer.Option(
        default_keystore_path(),
        "--keystore",
        "-k",
        help="Keystore path (default: ~/.qsg-custody/keystore.json).",
    ),
    old_passphrase_env: str | None = typer.Option(
        None,
        "--old-passphrase-env",
        help="Explicitly read the current passphrase from this env var.",
    ),
    old_passphrase_file: Path | None = typer.Option(
        None,
        "--old-passphrase-file",
        help="Read the current passphrase from a file.",
    ),
    new_passphrase_env: str | None = typer.Option(
        None,
        "--new-passphrase-env",
        help="Explicitly read the new passphrase from this env var.",
    ),
    new_passphrase_file: Path | None = typer.Option(
        None,
        "--new-passphrase-file",
        help="Read the new passphrase from a file.",
    ),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Re-encrypt the private bundle under a new passphrase.

    There is no passphrase recovery. If you lose it, encrypted data cannot be recovered.
    """
    old_passphrase = _read_passphrase(
        old_passphrase_env,
        passphrase_file=old_passphrase_file,
        confirm=False,
    )
    new_passphrase = _read_passphrase(
        new_passphrase_env,
        passphrase_file=new_passphrase_file,
        confirm=True,
    )
    try:
        store = VaultKeystore.load(keystore_path)
        store = store.change_passphrase(old_passphrase, new_passphrase)
    except (KeystoreError, OSError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from None

    payload = {"keystore_path": str(store.path), "key_id": store.key_id}
    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"Keystore: {store.path}\nKey ID: {store.key_id}\n"
            "Passphrase changed. The passphrase was not printed.",
            title="QSG Custody Keystore Updated",
        )
    )


def encrypt_ledger_command(
    path: Path | None = typer.Argument(
        None,
        help=(
            "File or folder to encrypt into a v3 artifact. Omit it to encrypt "
            "the evidence ledger under --root."
        ),
    ),
    root: Path = typer.Option(
        Path("."),
        "--root",
        help="Custody root directory for the ledger mode.",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "--output-dir",
        "-o",
        help=(
            "Output path for a file/folder artifact, or output directory for "
            "the ledger mode."
        ),
    ),
    keystore_path: Path | None = typer.Option(
        None,
        "--keystore",
        help="Path to the v3 keystore JSON (default: ~/.qsg-custody/keystore.json).",
    ),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Emit structured JSON instead of Rich output.",
    ),
) -> None:
    """Encrypt a file, a folder, or the evidence ledger.

    A file or folder is sealed with the v3 Composite ML-KEM-24 envelope. A
    folder is packed as a deterministic tar behind the ``QSG-CUSTODY-DIR-V1``
    header and sealed as a single artifact.
    """
    store_path = keystore_path or default_keystore_path()
    if not store_path.exists():
        console.print(
            f"[red]Error:[/red] Keystore not found: {store_path}. "
            "Run `qsg-custody keystore init` first."
        )
        raise typer.Exit(code=1)

    try:
        keystore = VaultKeystore.load(store_path)
    except (KeystoreError, OSError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from None

    if path is not None:
        if root != Path("."):
            console.print(
                "[red]Error:[/red] a positional path cannot be combined with "
                "--root (leave --root unset to encrypt a file or folder)"
            )
            raise typer.Exit(code=1)
        try:
            enc_path, artifact, kind = encrypt_path(
                path,
                keystore.public_keys,
                pinned_fingerprint=keystore.pinned_fingerprint,
                output_path=output,
            )
        except (CustodyPathError, OSError, ValueError) as exc:
            console.print(f"[red]Error:[/red] {exc}")
            raise typer.Exit(code=1) from None

        payload = {
            "encrypted_path": str(enc_path),
            "source": str(path),
            "kind": kind,
            "keystore_path": str(store_path),
            "key_id": artifact.key_id,
            "crypto_suite": artifact.crypto_suite,
            "format_version": artifact.format_version,
        }
        if json_out:
            typer.echo(emit_json_document(payload))
            return
        console.print(
            Panel.fit(
                f"Source: {path}\n"
                f"Kind: {kind}\n"
                f"Suite: {artifact.crypto_suite}\n"
                f"Format: v{artifact.format_version}\n"
                f"Key ID: {artifact.key_id}\n"
                f"Encrypted: {enc_path}\n"
                f"Keystore: {store_path}",
                title="QSG Custody Encrypted",
            )
        )
        console.print(
            "\n[green]Only the public half of the keystore was used; no "
            "passphrase was needed.[/green]"
        )
        return

    try:
        encryptor = VaultEncryptor(root.resolve())
        enc_path, artifact = encryptor.encrypt_evidence_ledger_hybrid(
            keystore.public_keys,
            pinned_fingerprint=keystore.pinned_fingerprint,
        )
    except FileNotFoundError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=1) from None

    if output:
        output.mkdir(parents=True, exist_ok=True)
        final_enc_path = output / enc_path.name
        enc_path.replace(final_enc_path)
        enc_path = final_enc_path

    payload = {
        "encrypted_path": str(enc_path),
        "keystore_path": str(store_path),
        "key_id": artifact.key_id,
        "crypto_suite": artifact.crypto_suite,
        "format_version": artifact.format_version,
    }
    if json_out:
        typer.echo(emit_json_document(payload))
        return
    console.print(
        Panel.fit(
            f"Suite: {artifact.crypto_suite}\n"
            f"Format: v{artifact.format_version}\n"
            f"Key ID: {artifact.key_id}\n"
            f"Encrypted: {enc_path}\n"
            f"Keystore: {store_path}",
            title="QSG Custody Ledger Encrypted",
        )
    )
    console.print(
        "\n[green]Private keys are passphrase-protected in the keystore "
        "(PBKDF2-SHA256 by default); no plaintext AES key was written.[/green]"
    )


def decrypt_ledger_command(
    encrypted_path: Path = typer.Argument(
        ...,
        help="Path to the encrypted ledger file (.enc.json).",
    ),
    secret_key_path: Path | None = typer.Argument(
        None,
        help=(
            "Legacy v2 AES key file (.bin). Omit for v3 artifacts, which use "
            "--keystore and a passphrase."
        ),
    ),
    output_path: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output path for decrypted ledger.",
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
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite a non-empty extraction directory.",
    ),
    allow_v2_reads: bool = typer.Option(
        False,
        "--allow-v2-reads",
        help=(
            "Explicitly allow legacy v2 reads. Disabled by default; a failed v3 "
            "artifact never falls back to v2."
        ),
    ),
    json_out: bool = typer.Option(
        False,
        "--json",
        help="Emit structured JSON instead of Rich output.",
    ),
) -> None:
    """Decrypt a v3 artifact, or a v2 artifact when explicitly allowed."""
    if not encrypted_path.exists():
        console.print(f"[red]Error:[/red] Encrypted file not found: {encrypted_path}")
        raise typer.Exit(code=1)

    try:
        document = json.loads(encrypted_path.read_text(encoding="utf-8"))
    except Exception as exc:
        console.print(f"[red]Error:[/red] Not a valid custody artifact: {exc}")
        raise typer.Exit(code=1) from None

    format_version = document.get("format_version")
    if format_version == 3:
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
            key_pair = VaultKeystore.load(store_path).unlock(passphrase)
            artifact = HybridDecryptor.load_artifact(encrypted_path)
            plaintext = artifact.decrypt(key_pair)
            if is_directory_payload(plaintext):
                destination = output_path or default_extract_path(encrypted_path)
                result_path = extract_directory(
                    plaintext,
                    destination,
                    force=force,
                )
                result_kind = "directory"
            else:
                if output_path is None:
                    stem = encrypted_path.stem
                    if stem.endswith(".enc"):
                        stem = stem[:-4]
                    result_path = encrypted_path.parent / stem
                else:
                    result_path = output_path
                result_path.write_bytes(plaintext)
                result_kind = "file"
        except Exception as exc:
            console.print(f"[red]Decryption failed:[/red] {exc}")
            raise typer.Exit(code=1) from None
    elif format_version is None or format_version == 2:
        if not allow_v2_reads:
            console.print(
                "[red]Error:[/red] legacy v2 artifact blocked; "
                "pass --allow-v2-reads for explicit migration"
            )
            raise typer.Exit(code=1)
        if secret_key_path is None:
            console.print(
                "[red]Error:[/red] legacy v2 artifacts require an AES key file"
            )
            raise typer.Exit(code=1)
        if not secret_key_path.exists():
            console.print(f"[red]Error:[/red] AES key not found: {secret_key_path}")
            raise typer.Exit(code=1)
        try:
            result_path = VaultDecryptor().decrypt_file(
                encrypted_path,
                secret_key_path.read_bytes(),
                output_path,
                allow_v2_reads=True,
            )
            result_kind = "file"
        except Exception as exc:
            console.print(f"[red]Decryption failed:[/red] {exc}")
            raise typer.Exit(code=1) from None
    else:
        console.print(
            f"[red]Error:[/red] unsupported format_version: {format_version!r}"
        )
        raise typer.Exit(code=1)

    if json_out:
        typer.echo(
            emit_json_document(
                {
                    "decrypted_path": str(result_path),
                    "source": str(encrypted_path),
                    "kind": result_kind,
                    "crypto_suite": document.get("crypto_suite"),
                }
            )
        )
        return
    console.print(
        Panel.fit(
            f"Source: {encrypted_path}\n"
            f"Format: v{format_version}\n"
            f"Kind: {result_kind}\n"
            f"Decrypted: {result_path}",
            title="QSG Custody Decrypted",
        )
    )
