"""pqcrypto is optional: receipts verify without it, checkpoints explain the extra.

The lazy import must surface one actionable message instead of an ImportError
from inside verification, and ML-DSA receipt verification must keep working
when the SLH-DSA backend is absent.
"""

from __future__ import annotations

import importlib

import pytest
import receipts_v2_support as support

from qsg_custody.receipts_v2 import verify_checkpoint, verify_receipt_v2
from qsg_custody.receipts_v2.algorithms import SLH_DSA_INSTALL_HINT, require_slh_dsa

EXPECTED_HINT = (
    "SLH-DSA checkpoint verification needs: "
    "pip install 'qsg-custody[checkpoints]'"
)


def _hide_pqcrypto(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every ``pqcrypto`` import fail, as in a base install."""
    real_import = importlib.import_module

    def fake_import(name: str, package: str | None = None):
        if name == "pqcrypto" or name.startswith("pqcrypto."):
            raise ImportError("No module named 'pqcrypto'")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", fake_import)


def _tree() -> list[dict]:
    return [
        support.receipt_document(
            key="sig1",
            request_id=f"req-optional-{index}",
            timestamp=f"2027-01-02T00:0{index}:00Z",
            payload=bytes([index]) * (8 + index),
            salt=bytes([0x70 + index]) * 16,
        )
        for index in range(3)
    ]


def test_install_hint_is_exact() -> None:
    assert SLH_DSA_INSTALL_HINT == EXPECTED_HINT


def test_require_slh_dsa_raises_the_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    _hide_pqcrypto(monkeypatch)
    with pytest.raises(ImportError) as raised:
        require_slh_dsa("slh_dsa_sha2_256s")
    assert str(raised.value) == EXPECTED_HINT


def test_receipt_verifies_without_pqcrypto(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = bytes(range(32))
    salt = bytes(range(0x40, 0x50))
    document = support.receipt_document(
        key="sig1",
        request_id="req-no-pqcrypto",
        timestamp="2027-01-02T00:00:00Z",
        payload=payload,
        salt=salt,
    )
    _hide_pqcrypto(monkeypatch)
    ok, reason = verify_receipt_v2(
        document,
        {"salt": salt.hex(), "bytes": payload.hex()},
        support.KEY_SET,
        now=support.NOW,
    )
    assert ok is True, reason


@support.needs_pqcrypto
def test_checkpoint_verification_explains_the_missing_backend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Build the fixture while pqcrypto is available, then remove it.
    tree = _tree()
    checkpoint = support.checkpoint_document(tree)
    keyset = support.checkpoint_key_set()
    _hide_pqcrypto(monkeypatch)
    ok, reason = verify_checkpoint(checkpoint, keyset, now=support.NOW)
    assert ok is False
    assert reason == EXPECTED_HINT


@pytest.mark.skipif(support.HAS_PQCRYPTO, reason="the checkpoints extra is installed")
def test_committed_checkpoint_returns_the_hint_without_pqcrypto() -> None:
    # A base install still has a committed checkpoint vector to check against:
    # verifying it must fail closed with the one actionable message.
    entry = support.VECTORS["checkpoints"][0]
    ok, reason = verify_checkpoint(entry["document"], support.KEY_SET, now=support.NOW)
    assert ok is False
    assert reason == EXPECTED_HINT


@support.needs_pqcrypto
def test_backend_is_available_outside_the_hidden_test() -> None:
    # Guards the monkeypatch above: a later test still sees a working import.
    assert require_slh_dsa("slh_dsa_sha2_256s") is not None
