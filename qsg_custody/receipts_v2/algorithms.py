"""Thin, failure-safe wrappers over the two signature algorithm families.

The verifier must never raise on hostile input, so every backend error is
translated into ``(False, reason)`` here and nowhere else.

Backends:

* ML-DSA (FIPS 204) and Ed25519 verification use ``cryptography``, which is
  already a dependency of this package.
* SLH-DSA (FIPS 205) is not exposed by ``cryptography`` 51.x, so verification
  uses ``pqcrypto`` (PQClean bindings) pinned to 1.0.0. It is imported lazily so
  a deployment that never verifies a checkpoint never loads it.

Neither backend is FIPS 140-3 validated as shipped here; the code implements the
FIPS 204/205 algorithms.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PublicKey,
    MLDSA87PublicKey,
)

from .encoding import lp

__all__ = [
    "KEY_ID_BYTES",
    "legacy_key_id",
    "lp_key_id",
    "verify_ed25519",
    "verify_ml_dsa",
    "verify_slh_dsa",
]

KEY_ID_BYTES: Final = 16

_ML_DSA_TYPES: Final = {
    "ML-DSA-65": MLDSA65PublicKey,
    "ML-DSA-87": MLDSA87PublicKey,
}

_SLH_DSA_VARIANTS: Final = {
    "SLH-DSA-SHA2-256s": "slh_dsa_sha2_256s",
    "SLH-DSA-SHA2-256f": "slh_dsa_sha2_256f",
}


def lp_key_id(suite_id: str, public_keys: Sequence[bytes]) -> bytes:
    """``SHA3-256(LP(suite_id) || LP(pk_1) || ... || LP(pk_n))[:16]``."""
    material = lp(suite_id.encode("utf-8"))
    for public_key in public_keys:
        material += lp(bytes(public_key))
    return hashlib.sha3_256(material).digest()[:KEY_ID_BYTES]


def legacy_key_id(public_keys: Sequence[bytes]) -> bytes:
    """The v1 rule: ``SHA3-256(pk_1 || ... || pk_n)[:16]``."""
    return hashlib.sha3_256(b"".join(bytes(key) for key in public_keys)).digest()[
        :KEY_ID_BYTES
    ]


def verify_ml_dsa(
    algorithm: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    context: bytes,
) -> tuple[bool, str]:
    key_type = _ML_DSA_TYPES.get(algorithm)
    if key_type is None:
        return False, f"unsupported ML-DSA variant {algorithm!r}"
    try:
        key = key_type.from_public_bytes(public_key)
    except Exception:  # noqa: BLE001 - a malformed key is a rejection
        return False, f"{algorithm} public key unusable"
    try:
        key.verify(signature, message, context)
    except InvalidSignature:
        return False, f"{algorithm} signature invalid"
    except Exception:  # noqa: BLE001 - never let a backend error escape
        return False, f"{algorithm} signature invalid"
    return True, "valid"


def verify_ed25519(
    public_key: bytes,
    message: bytes,
    signature: bytes,
) -> tuple[bool, str]:
    try:
        key = Ed25519PublicKey.from_public_bytes(public_key)
    except Exception:  # noqa: BLE001 - a malformed key is a rejection
        return False, "Ed25519 public key unusable"
    try:
        key.verify(signature, message)
    except InvalidSignature:
        return False, "Ed25519 signature invalid"
    except Exception:  # noqa: BLE001 - never let a backend error escape
        return False, "Ed25519 signature invalid"
    return True, "valid"


def verify_slh_dsa(
    algorithm: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    context: bytes,
) -> tuple[bool, str]:
    module_name = _SLH_DSA_VARIANTS.get(algorithm)
    if module_name is None:
        return False, f"unsupported SLH-DSA variant {algorithm!r}"
    try:
        import importlib

        module = importlib.import_module(f"pqcrypto.sign.{module_name}")
    except ImportError:
        return False, "SLH-DSA backend (pqcrypto) is not installed"
    try:
        module.verify(bytes(public_key), bytes(message), bytes(signature), bytes(context))
    except Exception:  # noqa: BLE001 - InvalidSignatureError or backend error
        return False, f"{algorithm} signature invalid"
    return True, "valid"
