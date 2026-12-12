"""Reject the published Phase 3 test-only vector in production paths."""

from __future__ import annotations

import hmac

TEST_ONLY_MLDSA_SEED_HEX = "42" * 32
TEST_ONLY_MLDSA_PUBKEY_SHA256 = (
    "2f40048b7202cf1d33e0af88f0695e076d00fea5be3d201d667021afe09c23c1"
)


class ForbiddenTestVectorError(ValueError):
    """Raised when the published test-only key material is used."""


def reject_test_only_seed(seed: bytes) -> None:
    if hmac.compare_digest(seed.hex(), TEST_ONLY_MLDSA_SEED_HEX):
        raise ForbiddenTestVectorError(
            "the published Phase 3 test vector key is TEST-ONLY and forbidden"
        )


def reject_test_only_fingerprint(fingerprint: str) -> None:
    if hmac.compare_digest(fingerprint.lower(), TEST_ONLY_MLDSA_PUBKEY_SHA256):
        raise ForbiddenTestVectorError(
            "the published Phase 3 test vector fingerprint is TEST-ONLY and forbidden"
        )
