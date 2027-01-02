"""S-CKP-1F: ML-DSA-87 plus SLH-DSA-SHA2-256f for hourly checkpoints.

Registered so the checkpoint profile can be selected by measurement (256f signs
much faster and produces a much larger signature). It is not selected by any
default: :data:`qsg_custody.receipts_v2.checkpoint.DEFAULT_CHECKPOINT_SUITE`
stays ``S-CKP-1`` unless a caller names this suite explicitly.
"""

from __future__ import annotations

from ..registry import register_suite
from .s_ckp_1 import CheckpointSuite, checkpoint_definition

SUITE = CheckpointSuite(checkpoint_definition("S-CKP-1F", "SLH-DSA-SHA2-256f"))
DEFINITION = SUITE.definition

register_suite(SUITE)
