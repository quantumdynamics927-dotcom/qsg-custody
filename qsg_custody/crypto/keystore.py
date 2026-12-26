"""Passphrase-protected keystore for the v3 hybrid vault.

The keystore holds two private keys:

* ML-KEM-768 (FIPS 203) for key encapsulation;
* ECDH P-256 for the classical half of the hybrid.

Private keys are serialized, encrypted with AES-256-GCM, and written to disk.
By default the AES key is derived from the passphrase with PBKDF2-HMAC-SHA256
(NIST SP 800-132, 600,000 iterations). Argon2id remains available as an
explicit optional mode (RFC 9106) for callers that prefer memory-hard KDFs.
The public keys, key id, KDF parameters, salt, and nonce are stored in clear so
encryption can run without the passphrase.

This module implements ML-KEM-768 (FIPS 203) + ECDH P-256. Regulatory
validation is out of scope.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from qsg_custody.crypto.suite import verify_pqc_capabilities
from qsg_custody.crypto.vector_guard import (
    reject_test_only_fingerprint,
    reject_test_only_seed,
)

KEYSTORE_FORMAT_VERSION = 2
KEYSTORE_ALGORITHM = "AES-256-GCM"
LEGACY_KEYSTORE_ALGORITHMS = frozenset({"Argon2id+AES-256-GCM"})
KEYSTORE_KDF_LENGTH = 32
KEYSTORE_SALT_SIZE = 16
KEYSTORE_NONCE_SIZE = 12

KDF_PBKDF2 = "PBKDF2"
KDF_ARGON2ID = "Argon2id"
KEYSTORE_KDF_HASH = "SHA256"
DEFAULT_KEYSTORE_KDF = "pbkdf2"
DEFAULT_PBKDF2_ITERATIONS = 600_000
MIN_PBKDF2_ITERATIONS = 100_000
MAX_PBKDF2_ITERATIONS = 10_000_000

DEFAULT_ARGON2_MEMORY_COST = 65536  # KiB (64 MiB)
DEFAULT_ARGON2_ITERATIONS = 3
DEFAULT_ARGON2_LANES = 4
MIN_ARGON2_MEMORY_COST = 8192
MAX_ARGON2_MEMORY_COST = 1048576  # 1 GiB, to bound unlock cost
MIN_ARGON2_ITERATIONS = 1
MAX_ARGON2_ITERATIONS = 32
MIN_ARGON2_LANES = 1
MAX_ARGON2_LANES = 64


class KeystoreError(ValueError):
    """Raised when a keystore is malformed, tampered with, or cannot be unlocked."""


def default_keystore_path() -> Path:
    """Return the default keystore path outside the repository."""
    return Path.home() / ".qsg-custody" / "keystore.json"


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: str, field: str) -> bytes:
    if not isinstance(value, str):
        raise KeystoreError(f"{field} must be a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise KeystoreError(f"{field} is not valid base64") from exc


def _passphrase_bytes(passphrase: str | bytes) -> bytes:
    if isinstance(passphrase, bytes):
        if not passphrase:
            raise KeystoreError("passphrase must not be empty")
        return passphrase
    if not isinstance(passphrase, str) or not passphrase:
        raise KeystoreError("passphrase must be a non-empty string or bytes")
    return passphrase.encode("utf-8")


def _public_key_bytes(public_keys: VaultPublicKeys) -> tuple[bytes, bytes]:
    mlkem_raw = public_keys.mlkem.public_bytes_raw()
    p256_raw = public_keys.p256.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    if len(mlkem_raw) != 1184:
        raise KeystoreError("ML-KEM-768 public key must be 1184 bytes")
    if len(p256_raw) != 65 or p256_raw[0] != 0x04:
        raise KeystoreError("P-256 public key must be a 65-byte uncompressed point")
    return mlkem_raw, p256_raw


def public_key_fingerprints(public_keys: VaultPublicKeys) -> tuple[str, str]:
    """Return SHA-256 fingerprints of the ML-KEM and P-256 public keys."""
    mlkem_raw, p256_raw = _public_key_bytes(public_keys)
    return (
        hashlib.sha256(mlkem_raw).hexdigest(),
        hashlib.sha256(p256_raw).hexdigest(),
    )


def _zero(buffer: bytearray) -> None:
    """Best-effort zeroization of a mutable buffer."""
    for i in range(len(buffer)):
        buffer[i] = 0


def mldsa65_fingerprint(public_keys: VaultPublicKeys) -> str:
    """Return the SHA-256 fingerprint of the ML-DSA-65 public key."""
    return hashlib.sha256(public_keys.mldsa65.public_bytes_raw()).hexdigest()


def compute_key_id(public_keys: VaultPublicKeys) -> str:
    """Derive a stable key id from the two public keys."""
    mlkem_raw, p256_raw = _public_key_bytes(public_keys)
    return hashlib.sha256(mlkem_raw + p256_raw).hexdigest()


@dataclass(frozen=True)
class VaultPublicKeys:
    """Public half of a vault key pair."""

    key_id: str
    mlkem: mlkem.MLKEM768PublicKey
    p256: ec.EllipticCurvePublicKey
    mldsa65: mldsa.MLDSA65PublicKey


@dataclass(frozen=True)
class VaultKeyPair:
    """Unlocked private half of a vault key pair."""

    key_id: str
    mlkem: mlkem.MLKEM768PrivateKey
    p256: ec.EllipticCurvePrivateKey
    mldsa65: mldsa.MLDSA65PrivateKey

    @property
    def public_keys(self) -> VaultPublicKeys:
        """Return the corresponding public keys."""
        public = VaultPublicKeys(
            key_id=self.key_id,
            mlkem=self.mlkem.public_key(),
            p256=self.p256.public_key(),
            mldsa65=self.mldsa65.public_key(),
        )
        if compute_key_id(public) != self.key_id:
            raise KeystoreError("private keys do not match the stored key_id")
        return public


def _serialize_public_keys(public_keys: VaultPublicKeys) -> dict[str, str]:
    mlkem_raw, p256_raw = _public_key_bytes(public_keys)
    return {
        "mlkem768_b64": _b64e(mlkem_raw),
        "p256_uncompressed_b64": _b64e(p256_raw),
        "mldsa65_b64": _b64e(public_keys.mldsa65.public_bytes_raw()),
    }


def _deserialize_public_keys(data: Mapping[str, Any]) -> VaultPublicKeys:
    mlkem_raw = _b64d(str(data.get("mlkem768_b64", "")), "public_keys.mlkem768_b64")
    p256_value = data.get("p256_uncompressed_b64") or data.get("p256_compressed_b64")
    p256_raw = _b64d(str(p256_value or ""), "public_keys.p256_uncompressed_b64")
    mldsa_raw = _b64d(str(data.get("mldsa65_b64", "")), "public_keys.mldsa65_b64")
    try:
        mlkem_public = mlkem.MLKEM768PublicKey.from_public_bytes(mlkem_raw)
        p256_public = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), p256_raw
        )
        mldsa_public = mldsa.MLDSA65PublicKey.from_public_bytes(mldsa_raw)
    except ValueError as exc:
        raise KeystoreError("invalid public key material in keystore") from exc
    reject_test_only_fingerprint(hashlib.sha256(mldsa_raw).hexdigest())

    public = VaultPublicKeys(
        key_id="",
        mlkem=mlkem_public,
        p256=p256_public,
        mldsa65=mldsa_public,
    )
    return VaultPublicKeys(
        key_id=compute_key_id(public),
        mlkem=mlkem_public,
        p256=p256_public,
        mldsa65=mldsa_public,
    )


def _purpose_key(master_key: bytes, purpose: str) -> bytes:
    """Derive a per-purpose AEAD key from the passphrase-derived master key."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEYSTORE_KDF_LENGTH,
        salt=None,
        info=b"qsg-custody/key-encryption/" + purpose.encode("ascii"),
    ).derive(master_key)


def _bundle_aad(
    *,
    purpose: str,
    purpose_algorithm: str,
    key_id: str,
    kdf: Mapping[str, Any],
    public_keys: Mapping[str, str],
) -> bytes:
    payload = {
        "keystore_version": KEYSTORE_FORMAT_VERSION,
        "content_algorithm": KEYSTORE_ALGORITHM,
        "kdf_algorithm": kdf.get("algorithm"),
        "purpose": purpose,
        "purpose_algorithm": purpose_algorithm,
        "key_id": key_id,
        "kdf": dict(kdf),
        "public_keys": dict(public_keys),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _build_kem_bundle(key_pair: VaultKeyPair) -> bytearray:
    public_keys = key_pair.public_keys
    mlkem_raw = public_keys.mlkem.public_bytes_raw()
    p256_raw = public_keys.p256.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return bytearray(
        json.dumps(
            {
                "mlkem_private_b64": _b64e(key_pair.mlkem.private_bytes_raw()),
                "p256_private_der_b64": _b64e(
                    key_pair.p256.private_bytes(
                        serialization.Encoding.DER,
                        serialization.PrivateFormat.PKCS8,
                        serialization.NoEncryption(),
                    )
                ),
                "mlkem_public_sha256": hashlib.sha256(mlkem_raw).hexdigest(),
                "p256_public_sha256": hashlib.sha256(p256_raw).hexdigest(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )


def _build_signing_bundle(key_pair: VaultKeyPair) -> bytearray:
    reject_test_only_seed(key_pair.mldsa65.private_bytes_raw())
    mldsa_raw = key_pair.public_keys.mldsa65.public_bytes_raw()
    return bytearray(
        json.dumps(
            {
                "mldsa65_private_b64": _b64e(key_pair.mldsa65.private_bytes_raw()),
                "mldsa65_public_sha256": hashlib.sha256(mldsa_raw).hexdigest(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )


def _validate_pbkdf2_params(
    *,
    iterations: int,
    length: int = KEYSTORE_KDF_LENGTH,
    salt: bytes | None = None,
) -> None:
    if length != KEYSTORE_KDF_LENGTH:
        raise KeystoreError("PBKDF2 output length must be 32 bytes")
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise KeystoreError(
            f"PBKDF2 iterations must be at least {MIN_PBKDF2_ITERATIONS}"
        )
    if iterations > MAX_PBKDF2_ITERATIONS:
        raise KeystoreError(
            f"PBKDF2 iterations must be at most {MAX_PBKDF2_ITERATIONS}"
        )
    if salt is not None and len(salt) < 8:
        raise KeystoreError("PBKDF2 salt must be at least 8 bytes")


def _validate_argon2_params(
    *,
    memory_cost: int,
    iterations: int,
    lanes: int,
    length: int = KEYSTORE_KDF_LENGTH,
    salt: bytes | None = None,
) -> None:
    if length != KEYSTORE_KDF_LENGTH:
        raise KeystoreError("Argon2id output length must be 32 bytes")
    if memory_cost < MIN_ARGON2_MEMORY_COST:
        raise KeystoreError(
            f"Argon2id memory_cost must be at least {MIN_ARGON2_MEMORY_COST} KiB"
        )
    if memory_cost > MAX_ARGON2_MEMORY_COST:
        raise KeystoreError(
            f"Argon2id memory_cost must be at most {MAX_ARGON2_MEMORY_COST} KiB"
        )
    if iterations < MIN_ARGON2_ITERATIONS:
        raise KeystoreError("Argon2id iterations must be at least 1")
    if iterations > MAX_ARGON2_ITERATIONS:
        raise KeystoreError(
            f"Argon2id iterations must be at most {MAX_ARGON2_ITERATIONS}"
        )
    if lanes < MIN_ARGON2_LANES:
        raise KeystoreError("Argon2id lanes must be at least 1")
    if lanes > MAX_ARGON2_LANES:
        raise KeystoreError(f"Argon2id lanes must be at most {MAX_ARGON2_LANES}")
    if salt is not None and len(salt) < 8:
        raise KeystoreError("Argon2id salt must be at least 8 bytes")


def _validate_kdf_document(kdf: Mapping[str, Any]) -> None:
    """Validate the stored KDF parameters before deriving a key."""
    algorithm = kdf.get("algorithm")
    try:
        length = int(kdf["length"])
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreError("kdf.length is required") from exc
    if algorithm == KDF_PBKDF2:
        if kdf.get("hash") != KEYSTORE_KDF_HASH:
            raise KeystoreError(f"PBKDF2 keystore must use {KEYSTORE_KDF_HASH}")
        try:
            iterations = int(kdf["iterations"])
        except (KeyError, TypeError, ValueError) as exc:
            raise KeystoreError("PBKDF2 iterations are required") from exc
        _validate_pbkdf2_params(iterations=iterations, length=length)
        return
    if algorithm == KDF_ARGON2ID:
        try:
            memory_cost = int(kdf["memory_cost_kib"])
            iterations = int(kdf["iterations"])
            lanes = int(kdf["lanes"])
        except (KeyError, TypeError, ValueError) as exc:
            raise KeystoreError("Argon2id parameters are incomplete") from exc
        _validate_argon2_params(
            memory_cost=memory_cost,
            iterations=iterations,
            lanes=lanes,
            length=length,
        )
        return
    raise KeystoreError(f"unsupported keystore KDF: {algorithm!r}")


def _derive_key(
    passphrase: str | bytes,
    salt: bytes,
    kdf: Mapping[str, Any],
) -> bytes:
    _validate_kdf_document(kdf)
    passphrase_buffer = bytearray(_passphrase_bytes(passphrase))
    try:
        if kdf.get("algorithm") == KDF_PBKDF2:
            return PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=KEYSTORE_KDF_LENGTH,
                salt=salt,
                iterations=int(kdf["iterations"]),
            ).derive(bytes(passphrase_buffer))
        return Argon2id(
            salt=salt,
            length=KEYSTORE_KDF_LENGTH,
            iterations=int(kdf["iterations"]),
            lanes=int(kdf["lanes"]),
            memory_cost=int(kdf["memory_cost_kib"]),
        ).derive(bytes(passphrase_buffer))
    finally:
        _zero(passphrase_buffer)


@dataclass(frozen=True)
class VaultKeystore:
    """On-disk keystore metadata and encrypted private-key bundle."""

    path: Path
    algorithm: str
    key_id: str
    public_keys: VaultPublicKeys
    kdf: dict[str, Any]
    kem_nonce: bytes
    kem_ciphertext: bytes
    signing_nonce: bytes
    signing_ciphertext: bytes
    created_at: str

    @property
    def pinned_fingerprint(self) -> str:
        """Return the stable fingerprint that callers must pin before encrypting."""
        return self.key_id

    @property
    def mldsa65_public_key_b64(self) -> str:
        """Return the ML-DSA-65 public key in base64."""
        return _b64e(self.public_keys.mldsa65.public_bytes_raw())

    @property
    def mldsa65_fingerprint(self) -> str:
        """Return the ML-DSA-65 public-key fingerprint to pin for signing."""
        return mldsa65_fingerprint(self.public_keys)

    @classmethod
    def create(
        cls,
        path: Path | str,
        passphrase: str | bytes,
        *,
        kdf: str = DEFAULT_KEYSTORE_KDF,
        pbkdf2_iterations: int = DEFAULT_PBKDF2_ITERATIONS,
        memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
        iterations: int = DEFAULT_ARGON2_ITERATIONS,
        lanes: int = DEFAULT_ARGON2_LANES,
        overwrite: bool = False,
    ) -> VaultKeystore:
        """Generate a key pair and write an encrypted keystore.

        Args:
            path: Keystore output path.
            passphrase: Passphrase used to encrypt the private-key bundle.
            kdf: ``"pbkdf2"`` (default, NIST SP 800-132) or ``"argon2id"``
                (optional RFC 9106 mode).
            pbkdf2_iterations: PBKDF2-SHA256 iteration count.
            memory_cost: Argon2id memory cost in KiB (only for ``argon2id``).
            iterations: Argon2id time cost (only for ``argon2id``).
            lanes: Argon2id parallelism (only for ``argon2id``).
            overwrite: Replace an existing keystore.

        Raises:
            FileExistsError: If ``path`` exists and ``overwrite`` is false.
            KeystoreError: If KDF parameters are invalid.
        """
        keystore_path = Path(path)
        if keystore_path.exists() and not overwrite:
            raise FileExistsError(f"Keystore already exists: {keystore_path}")
        verify_pqc_capabilities()

        salt = os.urandom(KEYSTORE_SALT_SIZE)
        nonce_kem = os.urandom(KEYSTORE_NONCE_SIZE)
        nonce_signing = os.urandom(KEYSTORE_NONCE_SIZE)
        kdf_mode = kdf.lower()
        if kdf_mode == "pbkdf2":
            _validate_pbkdf2_params(iterations=pbkdf2_iterations)
            kdf_document: dict[str, Any] = {
                "algorithm": KDF_PBKDF2,
                "hash": KEYSTORE_KDF_HASH,
                "salt_b64": _b64e(salt),
                "length": KEYSTORE_KDF_LENGTH,
                "iterations": pbkdf2_iterations,
            }
        elif kdf_mode == "argon2id":
            _validate_argon2_params(
                memory_cost=memory_cost,
                iterations=iterations,
                lanes=lanes,
            )
            kdf_document = {
                "algorithm": KDF_ARGON2ID,
                "salt_b64": _b64e(salt),
                "length": KEYSTORE_KDF_LENGTH,
                "iterations": iterations,
                "lanes": lanes,
                "memory_cost_kib": memory_cost,
            }
        else:
            raise KeystoreError("kdf must be 'pbkdf2' or 'argon2id'")

        mlkem_private = mlkem.MLKEM768PrivateKey.generate()
        p256_private = ec.generate_private_key(ec.SECP256R1())
        mldsa_private = mldsa.MLDSA65PrivateKey.generate()
        reject_test_only_seed(mldsa_private.private_bytes_raw())
        public_keys = VaultPublicKeys(
            key_id="",
            mlkem=mlkem_private.public_key(),
            p256=p256_private.public_key(),
            mldsa65=mldsa_private.public_key(),
        )
        key_id = compute_key_id(public_keys)
        public_keys = VaultPublicKeys(
            key_id=key_id,
            mlkem=public_keys.mlkem,
            p256=public_keys.p256,
            mldsa65=public_keys.mldsa65,
        )

        key_pair = VaultKeyPair(
            key_id=key_id,
            mlkem=mlkem_private,
            p256=p256_private,
            mldsa65=mldsa_private,
        )
        kem_bundle = _build_kem_bundle(key_pair)
        signing_bundle = _build_signing_bundle(key_pair)
        public_payload = _serialize_public_keys(public_keys)
        kem_aad = _bundle_aad(
            purpose="kem",
            purpose_algorithm="ML-KEM-768+ECDH-P256",
            key_id=key_id,
            kdf=kdf_document,
            public_keys=public_payload,
        )
        signing_aad = _bundle_aad(
            purpose="signing",
            purpose_algorithm="ML-DSA-65",
            key_id=key_id,
            kdf=kdf_document,
            public_keys=public_payload,
        )
        master = bytearray(_derive_key(passphrase, salt, kdf_document))
        kem_key = bytearray(_purpose_key(bytes(master), "kem"))
        signing_key = bytearray(_purpose_key(bytes(master), "signing"))
        try:
            ciphertext_kem = AESGCM(bytes(kem_key)).encrypt(
                nonce_kem, bytes(kem_bundle), kem_aad
            )
            ciphertext_signing = AESGCM(bytes(signing_key)).encrypt(
                nonce_signing, bytes(signing_bundle), signing_aad
            )
        finally:
            _zero(master)
            _zero(kem_key)
            _zero(signing_key)
            _zero(kem_bundle)
            _zero(signing_bundle)

        document = {
            "format_version": KEYSTORE_FORMAT_VERSION,
            "algorithm": KEYSTORE_ALGORITHM,
            "key_id": key_id,
            "created_at": datetime.now(UTC).isoformat(),
            "kdf": kdf_document,
            "kem": {
                "nonce_b64": _b64e(nonce_kem),
                "ciphertext_b64": _b64e(ciphertext_kem),
            },
            "signing": {
                "nonce_b64": _b64e(nonce_signing),
                "ciphertext_b64": _b64e(ciphertext_signing),
            },
            "public_keys": public_payload,
        }

        keystore_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        keystore_path.write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        try:
            os.chmod(keystore_path, 0o600)
        except OSError:
            # Best effort on filesystems without POSIX modes.
            pass
        return cls.load(keystore_path)

    @classmethod
    def load(cls, path: Path | str) -> VaultKeystore:
        """Load keystore metadata without decrypting the private keys."""
        keystore_path = Path(path)
        try:
            document = json.loads(keystore_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise KeystoreError(f"Could not read keystore: {keystore_path}") from exc
        if not isinstance(document, dict):
            raise KeystoreError("keystore must be a JSON object")
        version = document.get("format_version")
        if version != KEYSTORE_FORMAT_VERSION:
            if version == 1:
                raise KeystoreError(
                    "keystore format 1 is unsupported; re-encrypt it one-way "
                    "into format 2 (format 1 is never written again)"
                )
            raise KeystoreError("unsupported keystore format_version")
        algorithm = document.get("algorithm")
        if algorithm not in {KEYSTORE_ALGORITHM, *LEGACY_KEYSTORE_ALGORITHMS}:
            raise KeystoreError("unsupported keystore algorithm")

        key_id = document.get("key_id")
        if not isinstance(key_id, str) or not key_id:
            raise KeystoreError("keystore.key_id must be a non-empty string")

        kdf = document.get("kdf")
        if not isinstance(kdf, dict):
            raise KeystoreError("keystore.kdf must be an object")
        try:
            salt = _b64d(str(kdf["salt_b64"]), "kdf.salt_b64")
        except KeyError as exc:
            raise KeystoreError("keystore.kdf is missing salt_b64") from exc
        _validate_kdf_document(kdf)
        if len(salt) < 8:
            raise KeystoreError("keystore salt must be at least 8 bytes")

        public_data = document.get("public_keys")
        if not isinstance(public_data, dict):
            raise KeystoreError("keystore.public_keys must be an object")
        public_keys = _deserialize_public_keys(public_data)
        if compute_key_id(public_keys) != key_id:
            raise KeystoreError("keystore key_id does not match its public keys")

        kem_blob = document.get("kem")
        signing_blob = document.get("signing")
        if not isinstance(kem_blob, dict) or not isinstance(signing_blob, dict):
            raise KeystoreError("keystore must contain kem and signing blobs")
        kem_nonce = _b64d(str(kem_blob.get("nonce_b64", "")), "kem.nonce_b64")
        kem_ciphertext = _b64d(
            str(kem_blob.get("ciphertext_b64", "")), "kem.ciphertext_b64"
        )
        signing_nonce = _b64d(
            str(signing_blob.get("nonce_b64", "")), "signing.nonce_b64"
        )
        signing_ciphertext = _b64d(
            str(signing_blob.get("ciphertext_b64", "")), "signing.ciphertext_b64"
        )
        for label, value in (
            ("kem.nonce", kem_nonce),
            ("signing.nonce", signing_nonce),
        ):
            if len(value) != KEYSTORE_NONCE_SIZE:
                raise KeystoreError(f"keystore {label} must be 12 bytes")
        if not kem_ciphertext or not signing_ciphertext:
            raise KeystoreError("keystore blobs must not be empty")

        created_at = document.get("created_at")
        if not isinstance(created_at, str) or not created_at:
            raise KeystoreError("keystore.created_at must be a non-empty string")

        return cls(
            path=keystore_path,
            algorithm=str(algorithm),
            key_id=key_id,
            public_keys=VaultPublicKeys(
                key_id=key_id,
                mlkem=public_keys.mlkem,
                p256=public_keys.p256,
                mldsa65=public_keys.mldsa65,
            ),
            kdf=kdf,
            kem_nonce=kem_nonce,
            kem_ciphertext=kem_ciphertext,
            signing_nonce=signing_nonce,
            signing_ciphertext=signing_ciphertext,
            created_at=created_at,
        )

    def unlock(self, passphrase: str | bytes) -> VaultKeyPair:
        """Decrypt and return the private key pair.

        Raises:
            KeystoreError: If the passphrase is wrong or the keystore was tampered with.
        """
        verify_pqc_capabilities()
        kdf = self.kdf
        salt = _b64d(str(kdf["salt_b64"]), "kdf.salt_b64")
        master = bytearray(_derive_key(passphrase, salt, kdf))
        kem_key = bytearray(_purpose_key(bytes(master), "kem"))
        signing_key = bytearray(_purpose_key(bytes(master), "signing"))
        public_payload = _serialize_public_keys(self.public_keys)
        kem_aad = _bundle_aad(
            purpose="kem",
            purpose_algorithm="ML-KEM-768+ECDH-P256",
            key_id=self.key_id,
            kdf=kdf,
            public_keys=public_payload,
        )
        signing_aad = _bundle_aad(
            purpose="signing",
            purpose_algorithm="ML-DSA-65",
            key_id=self.key_id,
            kdf=kdf,
            public_keys=public_payload,
        )
        kem_plaintext = bytearray()
        signing_plaintext = bytearray()
        try:
            try:
                kem_plaintext = bytearray(
                    AESGCM(bytes(kem_key)).decrypt(
                        self.kem_nonce, self.kem_ciphertext, kem_aad
                    )
                )
                signing_plaintext = bytearray(
                    AESGCM(bytes(signing_key)).decrypt(
                        self.signing_nonce, self.signing_ciphertext, signing_aad
                    )
                )
            except InvalidTag as exc:
                raise KeystoreError("invalid passphrase or corrupted keystore") from exc
            try:
                kem_bundle = json.loads(bytes(kem_plaintext))
                signing_bundle = json.loads(bytes(signing_plaintext))
                mlkem_private = mlkem.MLKEM768PrivateKey.from_seed_bytes(
                    _b64d(str(kem_bundle["mlkem_private_b64"]), "mlkem_private_b64")
                )
                p256_private = serialization.load_der_private_key(
                    _b64d(
                        str(kem_bundle["p256_private_der_b64"]),
                        "p256_private_der_b64",
                    ),
                    password=None,
                )
                mldsa_private = mldsa.MLDSA65PrivateKey.from_seed_bytes(
                    _b64d(
                        str(signing_bundle["mldsa65_private_b64"]),
                        "mldsa65_private_b64",
                    )
                )
                bundle_mlkem_fp = str(kem_bundle["mlkem_public_sha256"])
                bundle_p256_fp = str(kem_bundle["p256_public_sha256"])
                bundle_mldsa_fp = str(signing_bundle["mldsa65_public_sha256"])
            except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
                raise KeystoreError("keystore private bundle is malformed") from exc
        finally:
            _zero(master)
            _zero(kem_key)
            _zero(signing_key)
            _zero(kem_plaintext)
            _zero(signing_plaintext)
        if not isinstance(p256_private, ec.EllipticCurvePrivateKey):
            raise KeystoreError("keystore P-256 private key has the wrong type")

        mlkem_pub_raw = mlkem_private.public_key().public_bytes_raw()
        p256_pub_raw = p256_private.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        mldsa_pub_raw = mldsa_private.public_key().public_bytes_raw()
        actual_mlkem_fp = hashlib.sha256(mlkem_pub_raw).hexdigest()
        actual_p256_fp = hashlib.sha256(p256_pub_raw).hexdigest()
        actual_mldsa_fp = hashlib.sha256(mldsa_pub_raw).hexdigest()
        reject_test_only_fingerprint(actual_mldsa_fp)
        if not hmac.compare_digest(bundle_mlkem_fp, actual_mlkem_fp):
            raise KeystoreError("unlocked ML-KEM key does not match its fingerprint")
        if not hmac.compare_digest(bundle_p256_fp, actual_p256_fp):
            raise KeystoreError("unlocked P-256 key does not match its fingerprint")
        if not hmac.compare_digest(bundle_mldsa_fp, actual_mldsa_fp):
            raise KeystoreError("unlocked ML-DSA key does not match its fingerprint")

        clear_mlkem_fp, clear_p256_fp = public_key_fingerprints(self.public_keys)
        if not hmac.compare_digest(clear_mlkem_fp, actual_mlkem_fp):
            raise KeystoreError("keystore public ML-KEM key does not match the bundle")
        if not hmac.compare_digest(clear_p256_fp, actual_p256_fp):
            raise KeystoreError("keystore public P-256 key does not match the bundle")
        if not hmac.compare_digest(
            mldsa65_fingerprint(self.public_keys), actual_mldsa_fp
        ):
            raise KeystoreError("keystore public ML-DSA key does not match the bundle")

        key_pair = VaultKeyPair(
            key_id=self.key_id,
            mlkem=mlkem_private,
            p256=p256_private,
            mldsa65=mldsa_private,
        )
        if not hmac.compare_digest(compute_key_id(key_pair.public_keys), self.key_id):
            raise KeystoreError("unlocked private keys do not match the keystore")
        return key_pair

    def change_passphrase(
        self,
        old_passphrase: str | bytes,
        new_passphrase: str | bytes,
    ) -> VaultKeystore:
        """Re-encrypt the private bundle under a new passphrase.

        The key material and key_id are unchanged. The current KDF mode and
        parameters are preserved with a fresh salt and nonce.
        """
        key_pair = self.unlock(old_passphrase)
        public_keys = key_pair.public_keys
        public_payload = _serialize_public_keys(public_keys)

        salt = os.urandom(KEYSTORE_SALT_SIZE)
        nonce_kem = os.urandom(KEYSTORE_NONCE_SIZE)
        nonce_signing = os.urandom(KEYSTORE_NONCE_SIZE)
        if self.kdf.get("algorithm") == KDF_PBKDF2:
            kdf_document: dict[str, Any] = {
                "algorithm": KDF_PBKDF2,
                "hash": KEYSTORE_KDF_HASH,
                "salt_b64": _b64e(salt),
                "length": KEYSTORE_KDF_LENGTH,
                "iterations": int(self.kdf["iterations"]),
            }
        elif self.kdf.get("algorithm") == KDF_ARGON2ID:
            kdf_document = {
                "algorithm": KDF_ARGON2ID,
                "salt_b64": _b64e(salt),
                "length": KEYSTORE_KDF_LENGTH,
                "iterations": int(self.kdf["iterations"]),
                "lanes": int(self.kdf["lanes"]),
                "memory_cost_kib": int(self.kdf["memory_cost_kib"]),
            }
        else:
            raise KeystoreError("unsupported keystore KDF")

        kem_bundle = _build_kem_bundle(key_pair)
        signing_bundle = _build_signing_bundle(key_pair)
        kem_aad = _bundle_aad(
            purpose="kem",
            purpose_algorithm="ML-KEM-768+ECDH-P256",
            key_id=self.key_id,
            kdf=kdf_document,
            public_keys=public_payload,
        )
        signing_aad = _bundle_aad(
            purpose="signing",
            purpose_algorithm="ML-DSA-65",
            key_id=self.key_id,
            kdf=kdf_document,
            public_keys=public_payload,
        )
        master = bytearray(_derive_key(new_passphrase, salt, kdf_document))
        kem_key = bytearray(_purpose_key(bytes(master), "kem"))
        signing_key = bytearray(_purpose_key(bytes(master), "signing"))
        try:
            ciphertext_kem = AESGCM(bytes(kem_key)).encrypt(
                nonce_kem, bytes(kem_bundle), kem_aad
            )
            ciphertext_signing = AESGCM(bytes(signing_key)).encrypt(
                nonce_signing, bytes(signing_bundle), signing_aad
            )
        finally:
            _zero(master)
            _zero(kem_key)
            _zero(signing_key)
            _zero(kem_bundle)
            _zero(signing_bundle)

        document = {
            "format_version": KEYSTORE_FORMAT_VERSION,
            "algorithm": self.algorithm,
            "key_id": self.key_id,
            "created_at": datetime.now(UTC).isoformat(),
            "kdf": kdf_document,
            "kem": {
                "nonce_b64": _b64e(nonce_kem),
                "ciphertext_b64": _b64e(ciphertext_kem),
            },
            "signing": {
                "nonce_b64": _b64e(nonce_signing),
                "ciphertext_b64": _b64e(ciphertext_signing),
            },
            "public_keys": public_payload,
        }
        temp_path = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        fd = os.open(
            temp_path,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
            0o600,
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            # Prove the new passphrase decrypts the candidate before replacing.
            candidate = self.load(temp_path)
            if candidate.unlock(new_passphrase).key_id != self.key_id:
                raise KeystoreError("candidate keystore verification failed")
            os.replace(temp_path, self.path)
            try:
                dir_fd = os.open(self.path.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                # Directory fsync is not supported on every platform.
                pass
        except Exception:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise
        return self.load(self.path)
