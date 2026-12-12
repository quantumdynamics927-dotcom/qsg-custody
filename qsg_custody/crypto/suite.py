"""Crypto-suite identifiers for the vault.

The legacy suite is AES-256-GCM without key establishment. The v3 suite is the
hybrid envelope implemented in ``qsg_custody.crypto.hybrid``::

    P256-MLKEM768-AES256KW-AES256GCM

P-256 is chosen over X25519 so the key-establishment half can stay inside a
FIPS-aligned profile: ML-KEM-768 (FIPS 203) combined with ECDH P-256
(SP 800-56A), HKDF-SHA256 (SP 800-56C), AES-256-KW for the DEK wrap (RFC 3394),
and AES-256-GCM for the payload (FIPS 197 / SP 800-38D).
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

LEGACY_FORMAT_VERSION = 2
V3_FORMAT_VERSION = 3  # frozen custody format

LEGACY_SUITE_ID = "AES-256-GCM"
V3_SUITE_ID = "P256-MLKEM768-AES256KW-AES256GCM"
MLDSA_CONTEXT_LEDGER_V1 = b"qsg-custody-ledger/v1"

_PQC_LOCK = threading.Lock()
_PQC_STATE = "unverified"
_PQC_ERROR: Exception | None = None

SuiteStatus = Literal["active", "reserved"]


class UnsupportedCryptoSuiteError(ValueError):
    """Raised when an artifact names an unknown or inconsistent crypto suite."""


@dataclass(frozen=True)
class CryptoSuite:
    """Metadata for one artifact crypto suite.

    Attributes:
        suite_id: Stable identifier stored in ``crypto_suite``.
        format_version: Artifact format version that carries this suite.
        status: ``active`` for an implemented suite, ``reserved`` for future work.
        kem: Key-establishment description, or ``None`` for symmetric-only.
        kdf: Key-derivation description.
        key_wrap: DEK wrapping algorithm.
        content_cipher: Payload cipher.
        fips_alignment: Standards the suite is intended to align with.
    """

    suite_id: str
    format_version: int
    status: SuiteStatus
    kem: str | None
    kdf: str | None
    key_wrap: str | None
    content_cipher: str
    fips_alignment: str


LEGACY_SUITE = CryptoSuite(
    suite_id=LEGACY_SUITE_ID,
    format_version=LEGACY_FORMAT_VERSION,
    status="active",
    kem=None,
    kdf=None,
    key_wrap=None,
    content_cipher="AES-256-GCM",
    fips_alignment="AES-256-GCM (FIPS 197 / SP 800-38D); no key establishment",
)

V3_SUITE = CryptoSuite(
    suite_id=V3_SUITE_ID,
    format_version=V3_FORMAT_VERSION,
    status="active",
    kem="ML-KEM-768 + ECDH P-256",
    kdf="HKDF-SHA256",
    key_wrap="AES-256-KW",
    content_cipher="AES-256-GCM",
    fips_alignment=(
        "ML-KEM-768 (FIPS 203), ECDH P-256 (SP 800-56A), "
        "HKDF-SHA256 (SP 800-56C), AES-256-KW (RFC 3394), "
        "AES-256-GCM (FIPS 197 / SP 800-38D)"
    ),
)

# Backward-compatible alias from the Phase 1 reservation.
RESERVED_V3_SUITE = V3_SUITE

SUITES: dict[str, CryptoSuite] = {
    LEGACY_SUITE.suite_id: LEGACY_SUITE,
    V3_SUITE.suite_id: V3_SUITE,
}


def get_suite(suite_id: str) -> CryptoSuite:
    """Return the suite registered under ``suite_id``.

    Raises:
        UnsupportedCryptoSuiteError: If the identifier is unknown.
    """
    try:
        return SUITES[suite_id]
    except KeyError as exc:
        known = ", ".join(sorted(SUITES))
        raise UnsupportedCryptoSuiteError(
            f"Unsupported crypto suite {suite_id!r}. Known suites: {known}."
        ) from exc


def _load_mlkem_module() -> Any:
    from cryptography.hazmat.primitives.asymmetric import mlkem

    return mlkem


def _load_mldsa_module() -> Any:
    from cryptography.hazmat.primitives.asymmetric import mldsa

    return mldsa


def openssl_version_text() -> str:
    """Return the OpenSSL version text of the loaded cryptography backend."""
    from cryptography.hazmat.backends.openssl.backend import backend

    return backend.openssl_version_text()


def _verify_kdf_capability() -> None:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    salt = b"qsg-custody-kdf-selftest"
    first = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=1000,
    ).derive(b"selftest")
    second = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=1000,
    ).derive(b"selftest")
    if first != second:
        raise RuntimeError("PBKDF2-SHA256 self-test was not deterministic")


def verify_pqc_capabilities() -> None:
    """Fail closed unless ML-KEM-768, ML-DSA-65, and the KDF work.

    The check is lazy and runs at most once per process. The first real crypto
    operation (keystore create/unlock, hybrid encrypt/decrypt, or an explicit
    call) triggers it. A failure is cached and re-raised; no classical fallback
    is attempted.

    Raises:
        UnsupportedCryptoSuiteError: If any primitive or the KDF is missing or
            broken.
    """
    global _PQC_STATE, _PQC_ERROR

    if _PQC_STATE == "verified":
        return

    with _PQC_LOCK:
        if _PQC_STATE == "verified":
            return
        if _PQC_STATE == "failed":
            raise UnsupportedCryptoSuiteError(
                "ML-KEM-768, ML-DSA-65, and the configured KDF require "
                "cryptography>=51.0.1 with OpenSSL 4.x; the loaded backend is "
                "missing working primitives"
            ) from _PQC_ERROR

        try:
            version = openssl_version_text()
            logging.getLogger(__name__).info("OpenSSL backend: %s", version)

            mlkem = _load_mlkem_module()
            mldsa = _load_mldsa_module()

            kem_private = mlkem.MLKEM768PrivateKey.generate()
            shared_secret, ciphertext = kem_private.public_key().encapsulate()
            if kem_private.decapsulate(ciphertext) != shared_secret:
                raise RuntimeError(
                    "ML-KEM-768 self-test returned a wrong shared secret"
                )

            signing_key = mldsa.MLDSA65PrivateKey.generate()
            message = b"qsg-custody-pqc-selftest"
            context = MLDSA_CONTEXT_LEDGER_V1
            signature = signing_key.sign(message, context=context)
            signing_key.public_key().verify(signature, message, context=context)

            _verify_kdf_capability()
        except Exception as exc:
            _PQC_STATE = "failed"
            _PQC_ERROR = exc
            raise UnsupportedCryptoSuiteError(
                "ML-KEM-768, ML-DSA-65, and the configured KDF require "
                "cryptography>=51.0.1 with OpenSSL 4.x; the loaded backend is "
                "missing working primitives"
            ) from exc
        _PQC_STATE = "verified"


def _reset_pqc_capabilities_for_tests() -> None:
    """Reset the lazy verification state (tests only)."""
    global _PQC_STATE, _PQC_ERROR
    with _PQC_LOCK:
        _PQC_STATE = "unverified"
        _PQC_ERROR = None


# Backward-compatible name from the Phase 2 hardening pass.
ensure_pqc_primitives = verify_pqc_capabilities


def detect_suite(artifact: Mapping[str, Any]) -> CryptoSuite:
    """Detect the suite declared by an artifact mapping.

    Artifacts written before v3 have no ``crypto_suite`` or
    ``format_version`` fields; they are treated as the active legacy suite.
    The v3 suite is returned as active; unknown suites raise.

    Raises:
        UnsupportedCryptoSuiteError: If the suite is unknown or the format
            version disagrees with the suite.
    """
    suite_id = artifact.get("crypto_suite")
    format_version = artifact.get("format_version")

    if suite_id is None:
        if format_version is None or format_version == LEGACY_FORMAT_VERSION:
            return LEGACY_SUITE
        raise UnsupportedCryptoSuiteError(
            f"format_version={format_version!r} requires an explicit crypto_suite"
        )

    if not isinstance(suite_id, str):
        raise UnsupportedCryptoSuiteError(
            f"crypto_suite must be a string, got {type(suite_id).__name__}"
        )

    suite = get_suite(suite_id)
    if format_version is not None and format_version != suite.format_version:
        raise UnsupportedCryptoSuiteError(
            f"format_version={format_version!r} does not match suite "
            f"{suite.suite_id!r} (expected {suite.format_version})"
        )
    return suite
