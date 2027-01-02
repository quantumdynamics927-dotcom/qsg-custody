"""S-LEGACY-V1: ML-DSA-65 plus Ed25519, verify only.

This is the suite of the live ``QSG-RECEIPT-v1`` receipt. Its status is
``legacy-verify-only``: the module exposes no signing helper, the verifier
refuses it for any v2 artifact, and its purpose list is limited to v1 receipts
and the transition statement the old key signs.

The legacy key keeps its published identifier. ``key_id`` for this suite is the
v1 rule ``SHA3-256(pk_1 || pk_2)[:16]``, so a key set built from the published
keys still yields ``533ec8c71e7c0269e96daea18ff36644``; it is recomputed on
every verification exactly like the v2 rule.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..algorithms import legacy_key_id, verify_ed25519, verify_ml_dsa
from ..registry import SuiteDefinition, register_suite

DEFINITION = SuiteDefinition(
    suite_id="S-LEGACY-V1",
    algorithms=("ML-DSA-65", "Ed25519"),
    status="legacy-verify-only",
    purposes=("receipt-v1", "transition"),
    contexts={
        "receipt-v1": "QSG-RECEIPT-v1",
        "transition": "QSG-TRANSITION-v1",
    },
    description="ML-DSA-65 + Ed25519 v1 receipts; verification only",
    legacy_verify_only=True,
)


class LegacyV1Suite:
    """Verify-only suite for v1 receipts and the transition statement."""

    definition = DEFINITION

    def compute_key_id(self, public_keys: Sequence[bytes]) -> bytes:
        return legacy_key_id(public_keys)

    def verify(
        self,
        purpose: str,
        message: bytes,
        signatures: Mapping[str, bytes],
        public_keys: Sequence[bytes],
    ) -> tuple[bool, str]:
        if purpose not in DEFINITION.purposes:
            return False, f"S-LEGACY-V1 cannot sign {purpose!r}"
        if set(signatures) != set(DEFINITION.algorithms):
            return False, "S-LEGACY-V1 requires both ML-DSA-65 and Ed25519 signatures"
        if len(public_keys) != len(DEFINITION.algorithms):
            return False, "S-LEGACY-V1 requires two public keys"
        context = DEFINITION.context_for(purpose)
        ok, reason = verify_ml_dsa(
            "ML-DSA-65", public_keys[0], message, signatures["ML-DSA-65"], context
        )
        if not ok:
            return False, reason
        return verify_ed25519(public_keys[1], message, signatures["Ed25519"])


SUITE = LegacyV1Suite()
register_suite(SUITE)
