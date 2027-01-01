"""Fixed vectors for ``QSG-RECEIPT-v1`` receipt verification.

The vectors in ``tests/vectors/receipts-v1`` are the ten receipts, ten reveals
and the public keyset produced by the receipt proof of concept in the QSG
repository (``scripts/receipts-poc``, commit 8d4c2f0). They are copied
verbatim; nothing here regenerates or re-signs them.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from typer.testing import CliRunner

from qsg_custody.cli_qsg import app
from qsg_custody.receipts import keyset_id, verify_receipt

VECTORS = Path(__file__).resolve().parent / "vectors" / "receipts-v1"
PUBKEYS_PATH = VECTORS / "pubkeys.json"
RECEIPT_PATHS = sorted(VECTORS.glob("receipt-*.json"))
CONTROLS = (
    "tampered_payload_bit",
    "tampered_salt_bit",
    "tampered_field_or_signature_bit",
    "fresh_keypair",
    "missing_signature",
)


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _reveal_path(receipt_path: Path) -> Path:
    return receipt_path.with_name(receipt_path.name.replace("receipt-", "reveal-"))


PUBKEYS = _load(PUBKEYS_PATH)
CASES = [(path, _load(path), _load(_reveal_path(path))) for path in RECEIPT_PATHS]


def _flip_bit(blob: bytes, rng: random.Random) -> bytes:
    index = rng.randrange(len(blob))
    mutated = bytearray(blob)
    mutated[index] ^= 1 << rng.randrange(8)
    return bytes(mutated)


def test_vectors_are_complete() -> None:
    assert len(RECEIPT_PATHS) == 10
    assert all(_reveal_path(path).exists() for path in RECEIPT_PATHS)
    assert PUBKEYS["key_id"] == keyset_id(
        bytes.fromhex(PUBKEYS["mldsa65_public"]),
        bytes.fromhex(PUBKEYS["ed25519_public"]),
    ).hex()


@pytest.mark.parametrize("case", CASES, ids=[path.stem for path, _, _ in CASES])
def test_every_receipt_verifies_with_its_reveal(case: tuple[Path, dict, dict]) -> None:
    _, receipt, reveal = case
    ok, reason = verify_receipt(receipt, reveal, PUBKEYS)
    assert (ok, reason) == (True, "valid")


@pytest.mark.parametrize("case", CASES, ids=[path.stem for path, _, _ in CASES])
def test_every_receipt_verifies_without_reveal(case: tuple[Path, dict, dict]) -> None:
    _, receipt, _ = case
    ok, reason = verify_receipt(receipt, None, PUBKEYS)
    assert (ok, reason) == (True, "valid")


@pytest.mark.parametrize("control", CONTROLS)
def test_negative_controls_reject_all_ten_attempts(control: str) -> None:
    rng = random.Random(f"qsg-receipts-v1:{control}")
    signed_fields = ("commitment", "request_id", "timestamp", "n_bytes", "key_id")
    rejected = 0

    for _ in range(10):
        _, receipt, reveal = rng.choice(CASES)

        if control == "tampered_payload_bit":
            mutated_reveal = dict(
                reveal, bytes=_flip_bit(bytes.fromhex(reveal["bytes"]), rng).hex()
            )
            ok, _ = verify_receipt(receipt, mutated_reveal, PUBKEYS)
        elif control == "tampered_salt_bit":
            mutated_reveal = dict(
                reveal, salt=_flip_bit(bytes.fromhex(reveal["salt"]), rng).hex()
            )
            ok, _ = verify_receipt(receipt, mutated_reveal, PUBKEYS)
        elif control == "tampered_field_or_signature_bit":
            mutated = dict(receipt)
            target = rng.choice(signed_fields + ("sig_mldsa65", "sig_ed25519"))
            if target == "n_bytes":
                mutated[target] = int(receipt[target]) ^ 1
            elif target in ("sig_mldsa65", "sig_ed25519", "key_id", "commitment"):
                mutated[target] = _flip_bit(bytes.fromhex(receipt[target]), rng).hex()
            else:
                mutated[target] = _flip_bit(
                    receipt[target].encode("ascii"), rng
                ).decode("latin-1")
            ok, _ = verify_receipt(mutated, reveal, PUBKEYS)
        elif control == "fresh_keypair":
            fresh_mldsa = MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
            fresh_ed = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
            fresh_pubkeys = {
                "mldsa65_public": fresh_mldsa.hex(),
                "ed25519_public": fresh_ed.hex(),
            }
            rebound = dict(receipt, key_id=keyset_id(fresh_mldsa, fresh_ed).hex())
            ok, _ = verify_receipt(rebound, reveal, fresh_pubkeys)
        else:  # missing_signature
            dropped = rng.choice(("sig_mldsa65", "sig_ed25519"))
            partial = {key: value for key, value in receipt.items() if key != dropped}
            ok, _ = verify_receipt(partial, reveal, PUBKEYS)

        rejected += 0 if ok else 1

    assert rejected == 10, f"{control} accepted {10 - rejected}/10 tampered receipts"


def test_single_signature_is_rejected() -> None:
    _, receipt, reveal = CASES[0]
    for dropped in ("sig_mldsa65", "sig_ed25519"):
        partial = {key: value for key, value in receipt.items() if key != dropped}
        ok, reason = verify_receipt(partial, reveal, PUBKEYS)
        assert ok is False
        assert "both signatures are required" in reason


def test_cli_accepts_a_valid_receipt() -> None:
    receipt_path, _, _ = CASES[0]
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "verify-receipt",
            str(receipt_path),
            "--pubkeys",
            str(PUBKEYS_PATH),
            "--reveal",
            str(_reveal_path(receipt_path)),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Receipt Verified" in result.output


def test_cli_rejects_a_tampered_commitment(tmp_path: Path) -> None:
    receipt_path, receipt, reveal = CASES[1]
    tampered = dict(
        receipt,
        commitment=_flip_bit(bytes.fromhex(receipt["commitment"]), random.Random(7)).hex(),
    )
    tampered_path = tmp_path / receipt_path.name
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "verify-receipt",
            str(tampered_path),
            "--pubkeys",
            str(PUBKEYS_PATH),
            "--reveal",
            str(_reveal_path(receipt_path)),
            "--json",
        ],
    )
    assert result.exit_code == 1, result.output
    report = json.loads(result.output)
    assert report["valid"] is False
    assert report["reason"] == "commitment does not match the reveal"


def test_cli_reports_a_missing_file_as_invalid(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "verify-receipt",
            str(tmp_path / "absent.json"),
            "--pubkeys",
            str(PUBKEYS_PATH),
        ],
    )
    assert result.exit_code == 1
    assert "Invalid receipt" in result.output
