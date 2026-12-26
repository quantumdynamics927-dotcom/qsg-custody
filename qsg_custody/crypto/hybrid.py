"""QSG Custody v3 hybrid envelope: Composite ML-KEM-24.

Construction:

1. A fresh 32-byte DEK encrypts the payload with AES-256-GCM and a random
   96-bit nonce.
2. ML-KEM-768 encapsulates a shared secret to the recipient's ML-KEM key.
3. An ephemeral P-256 key performs ECDH with the recipient's P-256 key.
4. The composite secret is::

       SHA3-256(ss_mlkem || ss_ecdh || eph_p256_pub || recip_p256_pub ||
                b"MLKEM768-P256")

5. HKDF-SHA256 derives the KEK from that composite secret, a random salt, and a
   canonical header encoding. AES-256-KW (RFC 3394) wraps the DEK.

The P-256 keys use the fixed SEC1 **uncompressed** encoding (65 bytes, prefix
0x04). Compressed 33-byte points are rejected.

This module implements ML-KEM-768 (FIPS 203) + ECDH P-256. Regulatory
validation is out of scope.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeGuard
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import (
    InvalidUnwrap,
    aes_key_unwrap,
    aes_key_wrap,
)

from qsg_custody.crypto.keystore import VaultKeyPair, VaultPublicKeys
from qsg_custody.crypto.suite import (
    V3_FORMAT_VERSION,
    V3_SUITE_ID,
    verify_pqc_capabilities,
)

logger = logging.getLogger(__name__)

DEK_SIZE = 32
KDF_SALT_SIZE = 32
GCM_NONCE_SIZE = 12
CT_MLKEM_LENGTH = 1088
P256_UNCOMPRESSED_LENGTH = 65
WRAPPED_DEK_LENGTH = 40

KEK_DOMAIN = b"qsg-custody/v3/kek"
COMPOSITE_LABEL = b"MLKEM768-P256"
AAD_MAGIC = b"QSG-CUSTODY-V3"
ALGORITHM_IDS = (
    b"ML-KEM-768",
    b"ECDH-P256",
    b"HKDF-SHA256",
    b"AES-256-KW",
    b"AES-256-GCM",
)

HEX_SHA256_LENGTH = 64


class HybridArtifactError(ValueError):
    """Raised when a v3 artifact is malformed or cannot be decrypted."""


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise HybridArtifactError(f"{field_name} must be a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HybridArtifactError(f"{field_name} is not valid base64") from exc


def _is_sha256_hex(value: Any) -> TypeGuard[str]:
    if not isinstance(value, str) or len(value) != HEX_SHA256_LENGTH:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _lp(data: bytes, width: int) -> bytes:
    """Length-prefix ``data`` with a fixed-width big-endian length."""
    if len(data) >= 1 << (8 * width):
        raise HybridArtifactError("canonical field is too large")
    return len(data).to_bytes(width, "big") + data


def _zero(buffer: bytearray) -> None:
    """Best-effort zeroization of a mutable buffer."""
    for i in range(len(buffer)):
        buffer[i] = 0


def recipient_public_bytes(public_keys: VaultPublicKeys) -> tuple[bytes, bytes]:
    """Return canonical public bytes: ML-KEM raw and P-256 uncompressed."""
    mlkem_raw = public_keys.mlkem.public_bytes_raw()
    p256_raw = public_keys.p256.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    if len(mlkem_raw) != 1184:
        raise HybridArtifactError("recipient ML-KEM public key must be 1184 bytes")
    if len(p256_raw) != P256_UNCOMPRESSED_LENGTH or p256_raw[0] != 0x04:
        raise HybridArtifactError(
            "recipient P-256 public key must be a 65-byte uncompressed SEC1 point"
        )
    return mlkem_raw, p256_raw


def public_key_fingerprints(public_keys: VaultPublicKeys) -> tuple[str, str]:
    """Return SHA-256 fingerprints of the recipient ML-KEM and P-256 keys."""
    mlkem_raw, p256_raw = recipient_public_bytes(public_keys)
    return (
        hashlib.sha256(mlkem_raw).hexdigest(),
        hashlib.sha256(p256_raw).hexdigest(),
    )


def composite_shared_secret(
    ss_mlkem: bytes,
    ss_ecdh: bytes,
    eph_p256_pub: bytes,
    recip_p256_pub: bytes,
) -> bytes:
    """Composite ML-KEM-24 secret from the two shared secrets and key material."""
    if len(ss_mlkem) != 32 or len(ss_ecdh) != 32:
        raise HybridArtifactError("shared secrets must be 32 bytes")
    if len(eph_p256_pub) != P256_UNCOMPRESSED_LENGTH:
        raise HybridArtifactError("ephemeral P-256 public key must be 65 bytes")
    if len(recip_p256_pub) != P256_UNCOMPRESSED_LENGTH:
        raise HybridArtifactError("recipient P-256 public key must be 65 bytes")
    return hashlib.sha3_256(
        ss_mlkem + ss_ecdh + eph_p256_pub + recip_p256_pub + COMPOSITE_LABEL
    ).digest()


def kek_info(
    *,
    ct_mlkem: bytes,
    eph_p256_pub: bytes,
    recip_p256_pub: bytes,
    recip_mlkem_sha256: str,
    key_id: str,
) -> bytes:
    """Canonical HKDF ``info`` for the v3 KEK.

    Every variable-length field is length-prefixed; binary public-key
    fingerprints are fixed at 32 bytes.
    """
    if not _is_sha256_hex(recip_mlkem_sha256):
        raise HybridArtifactError("recipient ML-KEM fingerprint must be SHA-256")
    return b"".join(
        [
            _lp(KEK_DOMAIN, 2),
            V3_FORMAT_VERSION.to_bytes(2, "big"),
            _lp(V3_SUITE_ID.encode("ascii"), 2),
            _lp(ct_mlkem, 4),
            _lp(eph_p256_pub, 4),
            _lp(recip_p256_pub, 4),
            bytes.fromhex(recip_mlkem_sha256),
            _lp(key_id.encode("ascii"), 2),
        ]
    )


def canonical_header_aad(
    *,
    key_id: str,
    kdf_salt: bytes,
    gcm_nonce: bytes,
    wrapped_dek: bytes,
    recip_mlkem_sha256: str,
    recip_p256_sha256: str,
) -> bytes:
    """Canonical v3 header bytes authenticated as AES-GCM AAD."""
    if not _is_sha256_hex(recip_mlkem_sha256):
        raise HybridArtifactError("recipient ML-KEM fingerprint must be SHA-256")
    if not _is_sha256_hex(recip_p256_sha256):
        raise HybridArtifactError("recipient P-256 fingerprint must be SHA-256")
    return b"".join(
        [
            _lp(AAD_MAGIC, 2),
            V3_FORMAT_VERSION.to_bytes(2, "big"),
            _lp(V3_SUITE_ID.encode("ascii"), 2),
            *[_lp(algorithm, 2) for algorithm in ALGORITHM_IDS],
            _lp(kdf_salt, 4),
            _lp(gcm_nonce, 4),
            _lp(key_id.encode("ascii"), 2),
            bytes.fromhex(recip_mlkem_sha256),
            bytes.fromhex(recip_p256_sha256),
            _lp(wrapped_dek, 4),
        ]
    )


def derive_kek(ss_composite: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=info,
    ).derive(ss_composite)


@dataclass
class HybridEncryptedArtifact:
    """A v3 Composite ML-KEM-24 artifact."""

    key_id: str
    kdf_salt: bytes
    ct_mlkem: bytes
    epk_p256: bytes
    recip_mlkem_sha256: str
    recip_p256_sha256: str
    wrapped_dek: bytes
    content_nonce: bytes
    ciphertext: bytes
    artifact_id: str = field(default_factory=lambda: uuid4().hex)
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    format_version: int = V3_FORMAT_VERSION
    crypto_suite: str = V3_SUITE_ID

    def aad(self) -> bytes:
        """Return the canonical authenticated v3 header."""
        return canonical_header_aad(
            key_id=self.key_id,
            kdf_salt=self.kdf_salt,
            gcm_nonce=self.content_nonce,
            wrapped_dek=self.wrapped_dek,
            recip_mlkem_sha256=self.recip_mlkem_sha256,
            recip_p256_sha256=self.recip_p256_sha256,
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "format_version": self.format_version,
            "crypto_suite": self.crypto_suite,
            "artifact_id": self.artifact_id,
            "created_at": self.created_at,
            "key_id": self.key_id,
            "kdf_salt_b64": _b64e(self.kdf_salt),
            "ct_mlkem_b64": _b64e(self.ct_mlkem),
            "epk_p256_b64": _b64e(self.epk_p256),
            "recip_mlkem_sha256": self.recip_mlkem_sha256,
            "recip_p256_sha256": self.recip_p256_sha256,
            "wrapped_dek_b64": _b64e(self.wrapped_dek),
            "content_nonce_b64": _b64e(self.content_nonce),
            "ciphertext_b64": _b64e(self.ciphertext),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HybridEncryptedArtifact:
        """Parse and strictly validate a v3 artifact dictionary."""
        if data.get("format_version") != V3_FORMAT_VERSION:
            raise HybridArtifactError("format_version must be 3")
        if data.get("crypto_suite") != V3_SUITE_ID:
            raise HybridArtifactError(f"crypto_suite must be {V3_SUITE_ID!r}")

        artifact_id = data.get("artifact_id")
        created_at = data.get("created_at")
        key_id = data.get("key_id")
        recip_mlkem_sha256 = data.get("recip_mlkem_sha256")
        recip_p256_sha256 = data.get("recip_p256_sha256")
        if not isinstance(artifact_id, str) or not artifact_id:
            raise HybridArtifactError("artifact_id must be a non-empty string")
        if not isinstance(created_at, str) or not created_at:
            raise HybridArtifactError("created_at must be a non-empty string")
        if not _is_sha256_hex(key_id):
            raise HybridArtifactError("key_id must be a SHA-256 hex digest")
        if not _is_sha256_hex(recip_mlkem_sha256):
            raise HybridArtifactError("recip_mlkem_sha256 must be a SHA-256 hex digest")
        if not _is_sha256_hex(recip_p256_sha256):
            raise HybridArtifactError("recip_p256_sha256 must be a SHA-256 hex digest")

        kdf_salt = _b64d(data.get("kdf_salt_b64"), "kdf_salt_b64")
        ct_mlkem = _b64d(data.get("ct_mlkem_b64"), "ct_mlkem_b64")
        epk_p256 = _b64d(data.get("epk_p256_b64"), "epk_p256_b64")
        wrapped_dek = _b64d(data.get("wrapped_dek_b64"), "wrapped_dek_b64")
        content_nonce = _b64d(data.get("content_nonce_b64"), "content_nonce_b64")
        ciphertext = _b64d(data.get("ciphertext_b64"), "ciphertext_b64")

        if len(kdf_salt) != KDF_SALT_SIZE:
            raise HybridArtifactError("kdf_salt must be 32 bytes")
        if len(ct_mlkem) != CT_MLKEM_LENGTH:
            raise HybridArtifactError("ct_mlkem must be 1088 bytes")
        if len(epk_p256) != P256_UNCOMPRESSED_LENGTH or epk_p256[0] != 0x04:
            raise HybridArtifactError(
                "epk_p256 must be a 65-byte uncompressed SEC1 point"
            )
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), epk_p256)
        except ValueError as exc:
            raise HybridArtifactError("epk_p256 is not a valid P-256 point") from exc
        if len(wrapped_dek) != WRAPPED_DEK_LENGTH:
            raise HybridArtifactError("wrapped_dek must be 40 bytes")
        if len(content_nonce) != GCM_NONCE_SIZE:
            raise HybridArtifactError("content_nonce must be 12 bytes")
        if not ciphertext:
            raise HybridArtifactError("ciphertext must not be empty")

        return cls(
            key_id=key_id,
            kdf_salt=kdf_salt,
            ct_mlkem=ct_mlkem,
            epk_p256=epk_p256,
            recip_mlkem_sha256=recip_mlkem_sha256,
            recip_p256_sha256=recip_p256_sha256,
            wrapped_dek=wrapped_dek,
            content_nonce=content_nonce,
            ciphertext=ciphertext,
            artifact_id=artifact_id,
            created_at=created_at,
        )

    @classmethod
    def encrypt(
        cls,
        plaintext: bytes,
        public_keys: VaultPublicKeys,
        *,
        pinned_fingerprint: str,
        artifact_id: str | None = None,
        created_at: str | None = None,
    ) -> HybridEncryptedArtifact:
        """Encrypt ``plaintext`` to the pinned recipient public keys."""
        verify_pqc_capabilities()
        if not isinstance(pinned_fingerprint, str) or not hmac.compare_digest(
            pinned_fingerprint, public_keys.key_id
        ):
            raise HybridArtifactError(
                "public key does not match the pinned fingerprint"
            )

        dek = bytearray(os.urandom(DEK_SIZE))
        kek = bytearray()
        try:
            content_nonce = os.urandom(GCM_NONCE_SIZE)

            ss_mlkem, ct_mlkem = public_keys.mlkem.encapsulate()
            ephemeral_private = ec.generate_private_key(ec.SECP256R1())
            epk_p256 = ephemeral_private.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
            ss_ecdh = ephemeral_private.exchange(ec.ECDH(), public_keys.p256)

            recip_mlkem_pub, recip_p256_pub = recipient_public_bytes(public_keys)
            recip_mlkem_sha256 = hashlib.sha256(recip_mlkem_pub).hexdigest()
            recip_p256_sha256 = hashlib.sha256(recip_p256_pub).hexdigest()

            ss_composite = composite_shared_secret(
                ss_mlkem,
                ss_ecdh,
                epk_p256,
                recip_p256_pub,
            )
            kdf_salt = os.urandom(KDF_SALT_SIZE)
            info = kek_info(
                ct_mlkem=ct_mlkem,
                eph_p256_pub=epk_p256,
                recip_p256_pub=recip_p256_pub,
                recip_mlkem_sha256=recip_mlkem_sha256,
                key_id=public_keys.key_id,
            )
            kek = bytearray(derive_kek(ss_composite, kdf_salt, info))
            wrapped_dek = aes_key_wrap(bytes(kek), bytes(dek))

            artifact = cls(
                key_id=public_keys.key_id,
                kdf_salt=kdf_salt,
                ct_mlkem=ct_mlkem,
                epk_p256=epk_p256,
                recip_mlkem_sha256=recip_mlkem_sha256,
                recip_p256_sha256=recip_p256_sha256,
                wrapped_dek=wrapped_dek,
                content_nonce=content_nonce,
                ciphertext=b"",
                artifact_id=artifact_id or uuid4().hex,
                created_at=created_at or datetime.now(UTC).isoformat(),
            )
            artifact.ciphertext = AESGCM(bytes(dek)).encrypt(
                content_nonce, plaintext, artifact.aad()
            )
            return artifact
        finally:
            _zero(dek)
            _zero(kek)

    def decrypt(self, key_pair: VaultKeyPair) -> bytes:
        """Decrypt the artifact or raise a single generic v3 decryption error."""
        verify_pqc_capabilities()
        dek = bytearray()
        kek = bytearray()
        try:
            if not hmac.compare_digest(key_pair.key_id, self.key_id):
                raise HybridArtifactError("key id mismatch")
            recip_mlkem_pub, recip_p256_pub = recipient_public_bytes(
                key_pair.public_keys
            )
            if not hmac.compare_digest(
                hashlib.sha256(recip_mlkem_pub).hexdigest(),
                self.recip_mlkem_sha256,
            ):
                raise HybridArtifactError("recipient ML-KEM key mismatch")
            if not hmac.compare_digest(
                hashlib.sha256(recip_p256_pub).hexdigest(),
                self.recip_p256_sha256,
            ):
                raise HybridArtifactError("recipient P-256 key mismatch")

            try:
                ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP256R1(), self.epk_p256
                )
            except ValueError as exc:
                raise HybridArtifactError("invalid ephemeral P-256 key") from exc

            ss_mlkem = key_pair.mlkem.decapsulate(self.ct_mlkem)
            ss_ecdh = key_pair.p256.exchange(ec.ECDH(), ephemeral_public)
            ss_composite = composite_shared_secret(
                ss_mlkem,
                ss_ecdh,
                self.epk_p256,
                recip_p256_pub,
            )
            info = kek_info(
                ct_mlkem=self.ct_mlkem,
                eph_p256_pub=self.epk_p256,
                recip_p256_pub=recip_p256_pub,
                recip_mlkem_sha256=self.recip_mlkem_sha256,
                key_id=self.key_id,
            )
            kek = bytearray(derive_kek(ss_composite, self.kdf_salt, info))
            try:
                dek = bytearray(aes_key_unwrap(bytes(kek), self.wrapped_dek))
            except InvalidUnwrap as exc:
                raise HybridArtifactError("wrapped DEK rejected") from exc
            return AESGCM(bytes(dek)).decrypt(
                self.content_nonce, self.ciphertext, self.aad()
            )
        except Exception as exc:
            raise HybridArtifactError("v3 artifact decryption failed") from exc
        finally:
            _zero(dek)
            _zero(kek)


class HybridEncryptor:
    """File-level v3 encryption helper."""

    @staticmethod
    def encrypt_file(
        input_path: Path,
        public_keys: VaultPublicKeys,
        *,
        pinned_fingerprint: str,
        output_path: Path | None = None,
    ) -> tuple[Path, HybridEncryptedArtifact]:
        """Encrypt a file and write the v3 JSON artifact."""
        artifact = HybridEncryptedArtifact.encrypt(
            input_path.read_bytes(),
            public_keys,
            pinned_fingerprint=pinned_fingerprint,
        )
        if output_path is None:
            output_path = input_path.with_suffix(".enc.json")
        output_path.write_text(
            json.dumps(artifact.to_dict(), indent=2) + "\n",
            encoding="utf-8",
        )
        return output_path, artifact


class HybridDecryptor:
    """File-level v3 decryption helper."""

    @staticmethod
    def load_artifact(input_path: Path) -> HybridEncryptedArtifact:
        """Load and validate a v3 artifact from disk."""
        try:
            data = json.loads(input_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise HybridArtifactError(f"Could not read artifact: {input_path}") from exc
        if not isinstance(data, Mapping):
            raise HybridArtifactError("artifact must be a JSON object")
        return HybridEncryptedArtifact.from_dict(data)

    @staticmethod
    def decrypt_file(
        input_path: Path,
        key_pair: VaultKeyPair,
        output_path: Path | None = None,
    ) -> Path:
        """Decrypt a v3 artifact file."""
        artifact = HybridDecryptor.load_artifact(input_path)
        plaintext = artifact.decrypt(key_pair)
        if output_path is None:
            stem = input_path.stem
            if stem.endswith(".enc"):
                stem = stem[:-4]
            output_path = input_path.parent / stem
        output_path.write_bytes(plaintext)
        return output_path


def is_hybrid_artifact(data: Mapping[str, Any]) -> bool:
    """Return True when ``data`` declares the v3 hybrid format."""
    return (
        data.get("format_version") == V3_FORMAT_VERSION
        and data.get("crypto_suite") == V3_SUITE_ID
    )
