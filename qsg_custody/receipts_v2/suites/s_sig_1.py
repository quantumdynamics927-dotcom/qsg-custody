"""S-SIG-1: ML-DSA-87 for receipts and responses.

One post-quantum signature, no classical component. The FIPS 204 context string
separates the two purposes: a signature made with ``QSG-RECEIPT-v2`` must not
verify as a ``QSG-RESPONSE-v2`` signature, and vice versa.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..algorithms import lp_key_id, verify_ml_dsa
from ..registry import SuiteDefinition, register_suite

DEFINITION = SuiteDefinition(
    suite_id="S-SIG-1",
    algorithms=("ML-DSA-87",),
    status="active",
    purposes=("receipt", "response", "transition"),
    contexts={
        "receipt": "QSG-RECEIPT-v2",
        "response": "QSG-RESPONSE-v2",
        "transition": "QSG-TRANSITION-v1",
    },
    description="ML-DSA-87 (FIPS 204) for receipts and responses",
)


class Mldsa87Suite:
    """The suite object registered under ``S-SIG-1``."""

    definition = DEFINITION

    def compute_key_id(self, public_keys: Sequence[bytes]) -> bytes:
        return lp_key_id(DEFINITION.suite_id, public_keys)

    def verify(
        self,
        purpose: str,
        message: bytes,
        signatures: Mapping[str, bytes],
        public_keys: Sequence[bytes],
    ) -> tuple[bool, str]:
        if purpose not in DEFINITION.purposes:
            return False, f"S-SIG-1 cannot sign {purpose!r}"
        if set(signatures) != set(DEFINITION.algorithms):
            return False, "S-SIG-1 requires exactly one ML-DSA-87 signature"
        if len(public_keys) != 1:
            return False, "S-SIG-1 requires exactly one public key"
        return verify_ml_dsa(
            "ML-DSA-87",
            public_keys[0],
            message,
            signatures["ML-DSA-87"],
            DEFINITION.context_for(purpose),
        )


SUITE = Mldsa87Suite()
register_suite(SUITE)
