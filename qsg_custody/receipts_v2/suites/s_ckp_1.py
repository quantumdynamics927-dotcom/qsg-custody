"""S-CKP-1: ML-DSA-87 plus SLH-DSA-SHA2-256s for hourly checkpoints.

256s has small signatures and slow signing, which fits a checkpoint that is
produced once an hour and verified often. Both signatures are required and both
use the same FIPS 204/205 context string, ``QSG-CHECKPOINT-v2``.

The parameter set is a suite identity, not a per-message choice: a checkpoint
signed as ``S-CKP-1`` cannot be verified as ``S-CKP-1F`` because the suite id is
part of the signed message and selects the registered algorithms.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..algorithms import lp_key_id, verify_ml_dsa, verify_slh_dsa
from ..registry import SuiteDefinition, register_suite

CHECKPOINT_CONTEXT = "QSG-CHECKPOINT-v2"


def checkpoint_definition(suite_id: str, slh_algorithm: str) -> SuiteDefinition:
    """Build the definition shared by the checkpoint suite modules."""
    return SuiteDefinition(
        suite_id=suite_id,
        algorithms=("ML-DSA-87", slh_algorithm),
        status="active",
        purposes=("checkpoint",),
        contexts={"checkpoint": CHECKPOINT_CONTEXT},
        description=f"ML-DSA-87 + {slh_algorithm} for hourly checkpoints",
    )


class CheckpointSuite:
    """One ML-DSA-87 + SLH-DSA checkpoint suite."""

    def __init__(self, definition: SuiteDefinition) -> None:
        self.definition = definition

    def compute_key_id(self, public_keys: Sequence[bytes]) -> bytes:
        return lp_key_id(self.definition.suite_id, public_keys)

    def verify(
        self,
        purpose: str,
        message: bytes,
        signatures: Mapping[str, bytes],
        public_keys: Sequence[bytes],
    ) -> tuple[bool, str]:
        definition = self.definition
        if purpose not in definition.purposes:
            return False, f"{definition.suite_id} cannot sign {purpose!r}"
        if set(signatures) != set(definition.algorithms):
            return False, (
                f"{definition.suite_id} requires exactly "
                f"{' and '.join(definition.algorithms)} signatures"
            )
        if len(public_keys) != len(definition.algorithms):
            return False, f"{definition.suite_id} requires {len(definition.algorithms)} public keys"
        context = definition.context_for(purpose)

        ok, reason = verify_ml_dsa(
            "ML-DSA-87", public_keys[0], message, signatures["ML-DSA-87"], context
        )
        if not ok:
            return False, reason
        slh_algorithm = definition.algorithms[1]
        return verify_slh_dsa(
            slh_algorithm,
            public_keys[1],
            message,
            signatures[slh_algorithm],
            context,
        )


SUITE = CheckpointSuite(checkpoint_definition("S-CKP-1", "SLH-DSA-SHA2-256s"))
DEFINITION = SUITE.definition

register_suite(SUITE)
