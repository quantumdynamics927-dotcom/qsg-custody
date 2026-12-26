"""Detached ML-DSA-65 ledger heads with RFC 9162 Merkle roots.

A tree head is canonicalized with the float-free JCS profile, signed with
ML-DSA-65 using the custody ledger context, and stored as a detached ``.sig``.
Heads form a hash chain via ``prev_head_sha256``. An ``ExternalAnchor`` stores
the last accepted head and requires an RFC 9162 consistency proof when the tree
grows, rejecting rollback, replay, forked history, and chain breaks.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import mldsa

from qsg_custody.crypto.jcs import canonicalize_signed, loads_strict
from qsg_custody.crypto.keystore import VaultKeyPair, mldsa65_fingerprint
from qsg_custody.crypto.merkle import merkle_root, verify_consistency
from qsg_custody.crypto.suite import (
    MLDSA_CONTEXT_LEDGER_V1,
    verify_pqc_capabilities,
)
from qsg_custody.crypto.vector_guard import (
    reject_test_only_fingerprint,
    reject_test_only_seed,
)

HEAD_DOMAIN_LABEL = "qsg-custody/ledger-head/v1"
HEAD_SUITE = "ML-DSA-65"
HEX64 = re.compile(r"^[a-f0-9]{64}$")


class LedgerSignatureError(ValueError):
    """Raised when a ledger head signature or anchor check fails."""


class RollbackError(LedgerSignatureError):
    """Raised when a head would roll back or fork the external anchor."""


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and HEX64.fullmatch(value) is not None


def _validate_context(context: bytes) -> None:
    if not isinstance(context, bytes):
        raise LedgerSignatureError("ML-DSA context must be bytes")
    if len(context) > 255:
        raise LedgerSignatureError("ML-DSA context must be at most 255 bytes")


def _validate_timestamp(value: Any) -> None:
    if isinstance(value, bool):
        raise LedgerSignatureError("signed_at_utc cannot be a boolean")
    if isinstance(value, int):
        return
    if isinstance(value, float):
        raise LedgerSignatureError("signed_at_utc cannot be a float")
    if not isinstance(value, str) or "T" not in value:
        raise LedgerSignatureError(
            "signed_at_utc must be an RFC 3339 string or an integer"
        )
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise LedgerSignatureError("signed_at_utc is not RFC 3339") from exc


@dataclass(frozen=True)
class LedgerHead:
    """Signed manifest for one ledger tree state."""

    log_id: str
    ledger_format_version: int
    tree_size: int
    merkle_root_sha256: str
    monotonic_counter: int
    signed_at_utc: str | int
    key_id: str
    evidence_status: str
    prev_head_sha256: str | None = None
    domain_label: str = HEAD_DOMAIN_LABEL
    suite: str = HEAD_SUITE

    def __post_init__(self) -> None:
        if not self.log_id:
            raise LedgerSignatureError("log_id must not be empty")
        if not isinstance(self.ledger_format_version, int):
            raise LedgerSignatureError("ledger_format_version must be an integer")
        if not isinstance(self.tree_size, int) or self.tree_size < 0:
            raise LedgerSignatureError("tree_size must be a non-negative integer")
        if not isinstance(self.monotonic_counter, int) or self.monotonic_counter < 0:
            raise LedgerSignatureError(
                "monotonic_counter must be a non-negative integer"
            )
        if not _is_hex64(self.merkle_root_sha256):
            raise LedgerSignatureError("merkle_root_sha256 must be a SHA-256 hex")
        if not _is_hex64(self.key_id):
            raise LedgerSignatureError("key_id must be a SHA-256 hex")
        if not self.evidence_status:
            raise LedgerSignatureError("evidence_status must not be empty")
        if self.prev_head_sha256 is not None and not _is_hex64(self.prev_head_sha256):
            raise LedgerSignatureError("prev_head_sha256 must be a SHA-256 hex or null")
        if self.domain_label != HEAD_DOMAIN_LABEL:
            raise LedgerSignatureError("unsupported ledger head domain")
        if self.suite != HEAD_SUITE:
            raise LedgerSignatureError("unsupported ledger head suite")
        _validate_timestamp(self.signed_at_utc)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain_label": self.domain_label,
            "log_id": self.log_id,
            "ledger_format_version": self.ledger_format_version,
            "tree_size": self.tree_size,
            "merkle_root_sha256": self.merkle_root_sha256,
            "monotonic_counter": self.monotonic_counter,
            "signed_at_utc": self.signed_at_utc,
            "key_id": self.key_id,
            "suite": self.suite,
            "evidence_status": self.evidence_status,
            "prev_head_sha256": self.prev_head_sha256,
        }

    def canonical_bytes(self) -> bytes:
        return canonicalize_signed(self.to_dict())


def head_hash(head: LedgerHead) -> str:
    """SHA-256 of the canonical JCS bytes of a head."""
    return hashlib.sha256(head.canonical_bytes()).hexdigest()


def build_ledger_head(
    entries: Sequence[bytes],
    *,
    log_id: str,
    monotonic_counter: int,
    key_id: str,
    evidence_status: str,
    ledger_format_version: int = 3,
    signed_at_utc: str | int | None = None,
    prev_head_sha256: str | None = None,
) -> LedgerHead:
    """Build a head over already-canonical entry bytes.

    Each Merkle leaf is ``SHA256(b"\\x00" + entry_bytes)``; callers must pass
    ``JCS(entry)`` bytes.
    """
    return LedgerHead(
        log_id=log_id,
        ledger_format_version=ledger_format_version,
        tree_size=len(entries),
        merkle_root_sha256=merkle_root(entries).hex(),
        monotonic_counter=monotonic_counter,
        signed_at_utc=(
            datetime.now(UTC).isoformat() if signed_at_utc is None else signed_at_utc
        ),
        key_id=key_id,
        evidence_status=evidence_status,
        prev_head_sha256=prev_head_sha256,
    )


def sign_head(
    head: LedgerHead,
    key_pair: VaultKeyPair,
    *,
    pinned_fingerprint: str,
    context: bytes = MLDSA_CONTEXT_LEDGER_V1,
) -> bytes:
    """Sign a head with ML-DSA-65 after checking the pinned public fingerprint.

    ``context`` is the ML-DSA domain-separation string. It defaults to the
    standard ledger context; callers implementing a separate profile can pass a
    distinct context to prevent cross-profile signature replay.
    """
    _validate_context(context)
    verify_pqc_capabilities()
    reject_test_only_seed(key_pair.mldsa65.private_bytes_raw())
    reject_test_only_fingerprint(pinned_fingerprint)
    actual = mldsa65_fingerprint(key_pair.public_keys)
    if not hmac.compare_digest(pinned_fingerprint, actual):
        raise LedgerSignatureError(
            "ML-DSA public key does not match the pinned profile"
        )
    return key_pair.mldsa65.sign(
        head.canonical_bytes(),
        context=context,
    )


def verify_head(
    head: LedgerHead,
    signature: bytes,
    public_key: mldsa.MLDSA65PublicKey,
    *,
    pinned_fingerprint: str,
    previous_head: LedgerHead | None = None,
    context: bytes = MLDSA_CONTEXT_LEDGER_V1,
) -> bool:
    """Verify a detached head against an externally pinned public key.

    ``head.key_id`` is never used to select a key. If ``previous_head`` is
    supplied, the ``prev_head_sha256`` link is verified; a non-genesis head
    requires it. ``context`` must match the ML-DSA context used by the signer.
    """
    _validate_context(context)
    verify_pqc_capabilities()
    reject_test_only_fingerprint(pinned_fingerprint)
    actual = hashlib.sha256(public_key.public_bytes_raw()).hexdigest()
    reject_test_only_fingerprint(actual)
    if not hmac.compare_digest(pinned_fingerprint, actual):
        raise LedgerSignatureError(
            "ML-DSA public key does not match the pinned profile"
        )

    if previous_head is not None:
        expected_prev = head_hash(previous_head)
        if head.prev_head_sha256 is None or not hmac.compare_digest(
            head.prev_head_sha256, expected_prev
        ):
            raise LedgerSignatureError(
                "prev_head_sha256 does not match the previous head"
            )
        if head.tree_size < previous_head.tree_size:
            raise LedgerSignatureError("head tree_size cannot decrease")
    elif head.prev_head_sha256 is not None:
        raise LedgerSignatureError(
            "previous head is required to verify a non-genesis head"
        )

    try:
        public_key.verify(
            signature,
            head.canonical_bytes(),
            context=context,
        )
    except Exception as exc:
        raise LedgerSignatureError("ledger head signature is invalid") from exc
    return True


def head_from_dict(data: Any) -> LedgerHead:
    """Build a :class:`LedgerHead` from an already-parsed JSON object."""
    if not isinstance(data, Mapping):
        raise LedgerSignatureError("ledger head must be a JSON object")
    try:
        return LedgerHead(
            log_id=str(data["log_id"]),
            ledger_format_version=int(data["ledger_format_version"]),
            tree_size=int(data["tree_size"]),
            merkle_root_sha256=str(data["merkle_root_sha256"]),
            monotonic_counter=int(data["monotonic_counter"]),
            signed_at_utc=data["signed_at_utc"],
            key_id=str(data["key_id"]),
            evidence_status=str(data["evidence_status"]),
            prev_head_sha256=data.get("prev_head_sha256"),
            domain_label=str(data["domain_label"]),
            suite=str(data["suite"]),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise LedgerSignatureError("ledger head is malformed") from exc


def load_head(path: Path) -> LedgerHead:
    try:
        data = loads_strict(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LedgerSignatureError(f"Could not read ledger head: {path}") from exc
    return head_from_dict(data)


def write_detached(
    head: LedgerHead,
    signature: bytes,
    head_path: Path,
    signature_path: Path,
) -> None:
    """Write the head JSON and detached binary signature atomically enough."""
    head_path.parent.mkdir(parents=True, exist_ok=True)
    head_path.write_text(
        json.dumps(head.to_dict(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    signature_path.write_bytes(signature)
    for path in (head_path, signature_path):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


@dataclass(frozen=True)
class AnchorState:
    log_id: str
    ledger_format_version: int
    tree_size: int
    monotonic_counter: int
    merkle_root_sha256: str
    head_sha256: str


class ExternalAnchor:
    """Replicable anti-rollback anchor for the latest accepted head.

    The anchor file must live outside the ledger directory and outside the
    signer's control (for example a published Git tag, a third-party mailbox,
    or OpenTimestamps). It is written after a new head is accepted and before
    that head is published. Signing must read the anchor from that independent
    medium. The result is tamper-evident given an independent anchor, not
    tamper-proof.
    """

    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> AnchorState | None:
        if not self.path.exists():
            return None
        try:
            data = loads_strict(self.path.read_text(encoding="utf-8"))
            return AnchorState(
                log_id=str(data["log_id"]),
                ledger_format_version=int(data["ledger_format_version"]),
                tree_size=int(data["tree_size"]),
                monotonic_counter=int(data["monotonic_counter"]),
                merkle_root_sha256=str(data["merkle_root_sha256"]),
                head_sha256=str(data["head_sha256"]),
            )
        except (OSError, KeyError, TypeError, ValueError) as exc:
            raise LedgerSignatureError("external anchor is malformed") from exc

    def matches(self, head: LedgerHead) -> bool:
        """Return True when the head is exactly the anchored head."""
        current = self.load()
        return current is not None and hmac.compare_digest(
            current.head_sha256, head_hash(head)
        )

    def check(
        self,
        head: LedgerHead,
        *,
        consistency_proof: Sequence[bytes] | None = None,
    ) -> None:
        """Reject rollback, replay, forked history, or a missing chain link."""
        current = self.load()
        if current is None:
            if head.prev_head_sha256 is not None:
                raise RollbackError("genesis head must not have prev_head_sha256")
            return
        if head.log_id != current.log_id:
            raise RollbackError("ledger log_id does not match the external anchor")
        if head.ledger_format_version != current.ledger_format_version:
            raise RollbackError("ledger format version does not match the anchor")
        if head.tree_size < current.tree_size:
            raise RollbackError("tree_size would decrease (rollback)")
        if head.monotonic_counter <= current.monotonic_counter:
            raise RollbackError("monotonic_counter would not increase (replay)")
        if head.prev_head_sha256 is None or not hmac.compare_digest(
            head.prev_head_sha256, current.head_sha256
        ):
            raise RollbackError("prev_head_sha256 does not match the anchored head")
        if consistency_proof is None:
            raise LedgerSignatureError(
                "consistency proof is required for every new head"
            )
        if head.tree_size == current.tree_size:
            if head.merkle_root_sha256 != current.merkle_root_sha256:
                raise RollbackError("same tree_size but different Merkle root")
        if not verify_consistency(
            current.tree_size,
            head.tree_size,
            bytes.fromhex(current.merkle_root_sha256),
            bytes.fromhex(head.merkle_root_sha256),
            consistency_proof,
        ):
            raise RollbackError("consistency proof is invalid (forked history)")

    def commit(
        self,
        head: LedgerHead,
        *,
        consistency_proof: Sequence[bytes] | None = None,
    ) -> None:
        """Persist the accepted head as the new anchor."""
        self.check(head, consistency_proof=consistency_proof)
        state = AnchorState(
            log_id=head.log_id,
            ledger_format_version=head.ledger_format_version,
            tree_size=head.tree_size,
            monotonic_counter=head.monotonic_counter,
            merkle_root_sha256=head.merkle_root_sha256,
            head_sha256=head_hash(head),
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = self.path.with_name(self.path.name + ".tmp")
        with open(temp_path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(state.__dict__, indent=2, sort_keys=True) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        temp_path.replace(self.path)
