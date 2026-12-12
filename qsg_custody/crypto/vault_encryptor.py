"""
AES-256-GCM encryption for QSG Custody.

This module provides the legacy AES-256-GCM artifact format and its
compatibility helpers. The v3 hybrid suite is implemented in
``qsg_custody.crypto.hybrid``. The previous ``Kyber768`` wrapper was
removed because it derived its wrapping key from the public seed and therefore
did not provide asymmetric security.

The v3 suite identifier ``P256-MLKEM768-AES256KW-AES256GCM`` is implemented in
``qsg_custody.crypto.hybrid``. This module still writes and reads the
legacy AES-256-GCM artifact format; v3 artifacts are recognised and rejected
with ``NotImplementedError`` so callers use the hybrid reader.

Security model:
1. A fresh 256-bit key is generated with ``os.urandom(32)``.
2. A unique 96-bit nonce is generated with ``os.urandom(12)`` per artifact.
3. AES-256-GCM encrypts and authenticates the payload.
4. Artifact metadata (algorithm, id, creation time, version) is bound as AAD,
   so tampering with those fields makes decryption fail.

Usage:
    from qsg_custody.crypto import VaultEncryptor, VaultDecryptor

    encryptor = VaultEncryptor(vault_path=Path("."))
    enc_path, key = encryptor.encrypt_evidence_ledger()

    decryptor = VaultDecryptor()
    plaintext = decryptor.decrypt_file(enc_path, key)
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from qsg_custody.crypto.hybrid import (
    HybridDecryptor,
    HybridEncryptedArtifact,
    HybridEncryptor,
)
from qsg_custody.crypto.keystore import (
    VaultKeyPair,
    VaultKeystore,
    VaultPublicKeys,
    default_keystore_path,
)
from qsg_custody.crypto.suite import (
    LEGACY_SUITE_ID,
    detect_suite,
)

logger = logging.getLogger(__name__)

# =============================================================================
# Constants
# =============================================================================

ALGORITHM_AES_256_GCM = "AES-256-GCM"
KEY_SIZE = 32  # 256 bits
NONCE_SIZE = 12  # 96 bits, recommended for GCM
ARTIFACT_VERSION = "2.0"


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class EncryptedArtifact:
    """Container for an AES-256-GCM encrypted artifact with authenticated metadata."""

    ciphertext: bytes
    nonce: bytes
    algorithm: str = ALGORITHM_AES_256_GCM
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    artifact_id: str = field(default_factory=lambda: uuid4().hex)
    version: str = ARTIFACT_VERSION

    @property
    def crypto_suite(self) -> str:
        """Return the active crypto suite identifier.

        This is intentionally not serialized by :meth:`to_dict`; the active
        on-disk format remains the legacy AES-256-GCM artifact.
        """
        return LEGACY_SUITE_ID

    def aad(self) -> bytes:
        """Return the canonical associated data bound to this artifact."""
        payload = {
            "algorithm": self.algorithm,
            "artifact_id": self.artifact_id,
            "created_at": self.created_at,
            "version": self.version,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "ciphertext": self.ciphertext.hex(),
            "nonce": self.nonce.hex(),
            "algorithm": self.algorithm,
            "artifact_id": self.artifact_id,
            "created_at": self.created_at,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptedArtifact:
        """Create an artifact from a dictionary, rejecting unknown algorithms.

        Legacy artifacts without ``crypto_suite``/``format_version`` fields are
        accepted unchanged. A v3 suite is recognised and rejected with
        ``NotImplementedError`` so it is never silently misread as legacy; use
        :class:`~qsg_custody.crypto.hybrid.HybridDecryptor` instead.
        """
        suite = detect_suite(data)
        if suite.suite_id != LEGACY_SUITE_ID:
            raise NotImplementedError(
                f"Crypto suite {suite.suite_id!r} uses artifact format "
                f"v{suite.format_version}; use HybridDecryptor. This legacy "
                "reader supports only AES-256-GCM artifacts."
            )

        algorithm = data.get("algorithm")
        if algorithm != ALGORITHM_AES_256_GCM:
            raise ValueError(
                f"Unsupported encrypted artifact algorithm: {algorithm!r}. "
                f"Expected {ALGORITHM_AES_256_GCM!r}."
            )

        return cls(
            ciphertext=bytes.fromhex(data["ciphertext"]),
            nonce=bytes.fromhex(data["nonce"]),
            algorithm=algorithm,
            created_at=data["created_at"],
            artifact_id=data["artifact_id"],
            version=data.get("version", ARTIFACT_VERSION),
        )


# =============================================================================
# AES-GCM Encryption
# =============================================================================


class AESGCMEncryptor:
    """AES-256-GCM authenticated encryption wrapper."""

    @staticmethod
    def encrypt(
        key: bytes,
        plaintext: bytes,
        nonce: bytes | None = None,
        aad: bytes | None = None,
    ) -> bytes:
        """Encrypt plaintext with AES-256-GCM.

        Args:
            key: 32-byte encryption key.
            plaintext: Data to encrypt.
            nonce: Optional 12-byte nonce (generated if not provided).
            aad: Optional associated authenticated data.

        Returns:
            Ciphertext with authentication tag (nonce is stored separately).
        """
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise ImportError(
                "cryptography package required. Install with: pip install cryptography"
            ) from exc

        AESGCMEncryptor._validate_key(key)

        if nonce is None:
            nonce = os.urandom(NONCE_SIZE)
        elif len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes, got {len(nonce)}")

        aesgcm = AESGCM(key)
        return aesgcm.encrypt(nonce, plaintext, aad)

    @staticmethod
    def decrypt(
        key: bytes,
        ciphertext: bytes,
        nonce: bytes,
        aad: bytes | None = None,
    ) -> bytes:
        """Decrypt and authenticate AES-256-GCM ciphertext.

        Raises:
            ValueError: if the key/nonce shape is wrong or authentication fails.
        """
        try:
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise ImportError(
                "cryptography package required. Install with: pip install cryptography"
            ) from exc

        AESGCMEncryptor._validate_key(key)

        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes, got {len(nonce)}")

        aesgcm = AESGCM(key)
        try:
            return aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise ValueError(
                "AES-GCM authentication failed: wrong key, corrupted ciphertext, "
                "or tampered metadata/AAD."
            ) from exc

    @staticmethod
    def _validate_key(key: bytes) -> None:
        if len(key) != KEY_SIZE:
            raise ValueError(f"Key must be {KEY_SIZE} bytes, got {len(key)}")


# =============================================================================
# Vault Encryptor
# =============================================================================


class VaultEncryptor:
    """Encrypts QSG Custody vault artifacts using AES-256-GCM.

    This is symmetric authenticated encryption. It does not provide
    post-quantum key establishment; AES-256-GCM itself is considered resistant
    to known quantum attacks. The caller is responsible for protecting the
    returned key.

    Usage:
        encryptor = VaultEncryptor(vault_path=Path("."))
        enc_path, key = encryptor.encrypt_evidence_ledger()
    """

    def __init__(self, vault_path: Path):
        self.vault_path = Path(vault_path)

    def encrypt_file(
        self,
        input_path: Path,
        output_path: Path | None = None,
        key: bytes | None = None,
        *,
        allow_v2_write: bool = False,
    ) -> tuple[Path, bytes]:
        """Encrypt a file using the legacy AES-256-GCM format.

        Args:
            input_path: Path to the file to encrypt.
            output_path: Optional output path (default: ``input.enc.json``).
            key: Optional 32-byte key. A fresh key is generated if omitted.
            allow_v2_write: Explicit opt-in for legacy v2 writes. Production
                callers must use the v3 hybrid writer instead.

        Returns:
            Tuple of ``(output_path, key)``.
        """
        if not allow_v2_write:
            raise ValueError(
                "v2 writes are disabled; use the v3 hybrid writer "
                "(encrypt_file_hybrid)"
            )
        if key is None:
            key = os.urandom(KEY_SIZE)
        else:
            AESGCMEncryptor._validate_key(key)

        plaintext = input_path.read_bytes()
        nonce = os.urandom(NONCE_SIZE)
        artifact = EncryptedArtifact(ciphertext=b"", nonce=nonce)
        artifact.ciphertext = AESGCMEncryptor.encrypt(
            key, plaintext, nonce, artifact.aad()
        )

        if output_path is None:
            output_path = input_path.with_suffix(".enc.json")

        with open(output_path, "w", encoding="utf-8") as handle:
            json.dump(artifact.to_dict(), handle, indent=2)

        logger.info("Encrypted %s -> %s", input_path, output_path)
        return output_path, key

    def encrypt_evidence_ledger(
        self,
        *,
        allow_v2_write: bool = False,
    ) -> tuple[Path, bytes]:
        """Encrypt the hardware evidence ledger in the legacy v2 format.

        Returns:
            Tuple of ``(encrypted_path, key)``.
        """
        ledger_path = (
            self.vault_path / "evidence_ledger" / "hardware_evidence_ledger_v2.json"
        )

        if not ledger_path.exists():
            raise FileNotFoundError(f"Evidence ledger not found: {ledger_path}")

        return self.encrypt_file(
            ledger_path,
            allow_v2_write=allow_v2_write,
        )

    def encrypt_file_hybrid(
        self,
        input_path: Path,
        public_keys: VaultPublicKeys,
        output_path: Path | None = None,
        *,
        pinned_fingerprint: str,
    ) -> tuple[Path, HybridEncryptedArtifact]:
        """Encrypt a file with the v3 hybrid envelope.

        Args:
            input_path: File to encrypt.
            public_keys: Vault public keys loaded from the keystore.
            output_path: Optional output path (default: ``input.enc.json``).
            pinned_fingerprint: Expected public-key fingerprint. Encryption is
                refused if it does not match the supplied keys.

        Returns:
            Tuple of ``(output_path, artifact)``.
        """
        enc_path, artifact = HybridEncryptor.encrypt_file(
            input_path,
            public_keys,
            pinned_fingerprint=pinned_fingerprint,
            output_path=output_path,
        )
        logger.info("Encrypted %s -> %s (v3 hybrid)", input_path, enc_path)
        return enc_path, artifact

    def encrypt_evidence_ledger_hybrid(
        self,
        public_keys: VaultPublicKeys,
        *,
        pinned_fingerprint: str,
    ) -> tuple[Path, HybridEncryptedArtifact]:
        """Encrypt the hardware evidence ledger with the v3 hybrid envelope."""
        ledger_path = (
            self.vault_path / "evidence_ledger" / "hardware_evidence_ledger_v2.json"
        )
        if not ledger_path.exists():
            raise FileNotFoundError(f"Evidence ledger not found: {ledger_path}")
        return self.encrypt_file_hybrid(
            ledger_path,
            public_keys,
            pinned_fingerprint=pinned_fingerprint,
        )

    def encrypt_directory(
        self,
        input_dir: Path,
        output_dir: Path | None = None,
        pattern: str = "*.json",
        key: bytes | None = None,
        *,
        allow_v2_write: bool = False,
    ) -> list[tuple[Path, bytes]]:
        """Encrypt all matching files in a directory with one legacy key.

        Args:
            input_dir: Directory to encrypt.
            output_dir: Optional output directory.
            pattern: Glob pattern for files to encrypt.
            key: Optional 32-byte key. A fresh key is generated if omitted.
            allow_v2_write: Explicit opt-in for legacy v2 writes.

        Returns:
            List of ``(output_path, key)`` tuples.
        """
        results: list[tuple[Path, bytes]] = []
        shared_key = key if key is not None else os.urandom(KEY_SIZE)

        for input_path in input_dir.glob(pattern):
            output_path = None
            if output_dir:
                output_path = output_dir / f"{input_path.name}.enc.json"

            enc_path, used_key = self.encrypt_file(
                input_path,
                output_path,
                key=shared_key,
                allow_v2_write=allow_v2_write,
            )
            results.append((enc_path, used_key))

        return results


class VaultDecryptor:
    """Decrypts legacy QSG Custody v2 artifacts written by VaultEncryptor."""

    def decrypt_file(
        self,
        input_path: Path,
        key: bytes,
        output_path: Path | None = None,
        *,
        allow_v2_reads: bool = False,
    ) -> Path:
        """Decrypt a legacy v2 AES-256-GCM file.

        Args:
            input_path: Path to the encrypted artifact.
            key: 32-byte AES key.
            output_path: Optional output path.
            allow_v2_reads: Explicit opt-in for legacy v2 reads. Disabled by
                default so a malformed v3 artifact can never fall back to v2.

        Returns:
            Path to the decrypted file.
        """
        if not allow_v2_reads:
            raise ValueError(
                "v2 reads are disabled; pass allow_v2_reads=True only for "
                "explicit legacy migration"
            )
        logger.warning("AUDIT: reading legacy v2 artifact %s", input_path)
        with open(input_path, encoding="utf-8") as handle:
            artifact_data = json.load(handle)

        artifact = EncryptedArtifact.from_dict(artifact_data)
        plaintext = AESGCMEncryptor.decrypt(
            key, artifact.ciphertext, artifact.nonce, artifact.aad()
        )

        if output_path is None:
            stem = input_path.stem
            if stem.endswith(".enc"):
                stem = stem[:-4]
            output_path = input_path.parent / stem

        output_path.write_bytes(plaintext)

        logger.info("Decrypted %s -> %s", input_path, output_path)
        return output_path

    def decrypt_hybrid_file(
        self,
        input_path: Path,
        key_pair: VaultKeyPair,
        output_path: Path | None = None,
    ) -> Path:
        """Decrypt a v3 hybrid artifact with an unlocked key pair."""
        result = HybridDecryptor.decrypt_file(input_path, key_pair, output_path)
        logger.info("Decrypted %s -> %s (v3 hybrid)", input_path, result)
        return result


# =============================================================================
# CLI Integration
# =============================================================================


def encrypt_ledger_cli(
    vault_path: str,
    output_dir: str | None = None,
    *,
    keystore_path: str | Path | None = None,
    passphrase: str | bytes | None = None,
) -> None:
    """Encrypt the evidence ledger with the v3 hybrid envelope.

    The keystore is created on first use if ``passphrase`` is supplied. It is
    written outside the repository by default and never stores the AES key in
    plaintext next to the ciphertext.
    """
    encryptor = VaultEncryptor(Path(vault_path))
    store_path = Path(keystore_path) if keystore_path else default_keystore_path()

    if store_path.exists():
        keystore = VaultKeystore.load(store_path)
    else:
        if passphrase is None:
            raise ValueError(
                "passphrase is required to create a new keystore at " f"{store_path}"
            )
        keystore = VaultKeystore.create(store_path, passphrase)

    enc_path, artifact = encryptor.encrypt_evidence_ledger_hybrid(
        keystore.public_keys,
        pinned_fingerprint=keystore.pinned_fingerprint,
    )

    if output_dir:
        output_path = Path(output_dir) / enc_path.name
        output_path.parent.mkdir(parents=True, exist_ok=True)
        enc_path.replace(output_path)
        enc_path = output_path

    print(f"Encrypted: {enc_path}")
    print(f"Keystore: {store_path}")
    print(f"Key ID: {artifact.key_id}")
    print(f"Suite: {artifact.crypto_suite}")


def decrypt_ledger_cli(
    vault_path: str,
    enc_path: str,
    sk_path: str | None = None,
    output_path: str | None = None,
    *,
    keystore_path: str | Path | None = None,
    passphrase: str | bytes | None = None,
    allow_v2_reads: bool = False,
) -> None:
    """Decrypt a v3 hybrid ledger, or a v2 artifact when explicitly allowed."""
    artifact_path = Path(enc_path)
    document = json.loads(artifact_path.read_text(encoding="utf-8"))
    destination = Path(output_path) if output_path else None
    format_version = document.get("format_version")

    if format_version == 3:
        if passphrase is None:
            raise ValueError("passphrase is required to decrypt a v3 artifact")
        store_path = Path(keystore_path) if keystore_path else default_keystore_path()
        key_pair = VaultKeystore.load(store_path).unlock(passphrase)
        result_path = HybridDecryptor.decrypt_file(artifact_path, key_pair, destination)
    elif format_version is None or format_version == 2:
        if not allow_v2_reads:
            raise ValueError(
                "legacy v2 artifact blocked; pass allow_v2_reads=True only for "
                "explicit migration"
            )
        logger.warning("AUDIT: reading legacy v2 artifact %s", artifact_path)
        if sk_path is None:
            raise ValueError("legacy v2 artifacts require an AES key file")
        key = Path(sk_path).read_bytes()
        result_path = VaultDecryptor().decrypt_file(
            artifact_path,
            key,
            destination,
            allow_v2_reads=True,
        )
    else:
        raise ValueError(f"unsupported artifact format_version: {format_version!r}")

    print(f"Decrypted: {result_path}")
