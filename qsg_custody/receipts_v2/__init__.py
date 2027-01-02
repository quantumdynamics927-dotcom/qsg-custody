"""Receipt v2, checkpoints, transition statement, suite registry, policy.

The v1 receipt path (``qsg_custody.receipts``) is unchanged: this package adds
the PQ-only v2 format. Verification never raises for hostile input; every
rejection is ``(False, reason)``.
"""

from __future__ import annotations

from . import suites  # noqa: F401 - importing registers every built-in suite
from .checkpoint import (
    DEFAULT_CHECKPOINT_SUITE,
    FIRST_PREVIOUS_CHECKPOINT,
    build_checkpoint_message,
    checkpoint_hash,
    verify_checkpoint,
    verify_checkpoint_inclusion,
)
from .encoding import EncodingError, is_canonical_timestamp, parse_timestamp
from .keys import KeyEntry, KeySet, KeySetError
from .merkle import inclusion_proof, merkle_root, verify_inclusion
from .policy import load_policy, sign_allowed, verify_allowed
from .receipt import (
    MAX_FUTURE_SKEW,
    build_signed_message,
    compute_commitment,
    verify_receipt_v2,
)
from .registry import (
    SuiteDefinition,
    SuiteRegistryError,
    get_suite,
    register_suite,
    registered_suite_ids,
)
from .strictjson import (
    MAX_DOCUMENT_BYTES,
    MAX_DOCUMENT_DEPTH,
    StrictJSONError,
    loads_bounded,
    loads_strict,
)
from .transition import (
    CUTOFF_ENV,
    build_transition_message,
    cutoff_from_env,
    verify_transition,
    verify_v1_with_cutoff,
)

__all__ = [
    "CUTOFF_ENV",
    "DEFAULT_CHECKPOINT_SUITE",
    "FIRST_PREVIOUS_CHECKPOINT",
    "MAX_DOCUMENT_BYTES",
    "MAX_DOCUMENT_DEPTH",
    "MAX_FUTURE_SKEW",
    "EncodingError",
    "KeyEntry",
    "KeySet",
    "KeySetError",
    "StrictJSONError",
    "SuiteDefinition",
    "SuiteRegistryError",
    "build_checkpoint_message",
    "build_signed_message",
    "build_transition_message",
    "checkpoint_hash",
    "compute_commitment",
    "cutoff_from_env",
    "get_suite",
    "inclusion_proof",
    "is_canonical_timestamp",
    "load_policy",
    "loads_bounded",
    "loads_strict",
    "merkle_root",
    "parse_timestamp",
    "register_suite",
    "registered_suite_ids",
    "sign_allowed",
    "verify_allowed",
    "verify_checkpoint",
    "verify_checkpoint_inclusion",
    "verify_inclusion",
    "verify_receipt_v2",
    "verify_transition",
    "verify_v1_with_cutoff",
]
