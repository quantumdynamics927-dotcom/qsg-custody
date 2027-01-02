"""Algorithm-transition policy, loaded from ``data/policy.json``.

The dates are data, not code: this module only compares them. The table follows
NIST's "Cryptographic Algorithm Transitions" project
(https://csrc.nist.gov/projects/crypto-transitions):

* Ed25519, P-256 and X25519: disallowed for signing after 2027-12-31, while
  verification of data already protected under them stays allowed.
* RSA and P-384: deprecated after 2028-12-31.
* Quantum-vulnerable algorithms: disallowed after 2032-12-31.

Signing fails closed: an algorithm with no policy entry is not allowed to sign.
Nothing here changes verification of an existing artifact; it reports what a
signer and an auditor should do on a given date.
"""

from __future__ import annotations

import json
from datetime import date
from functools import lru_cache
from importlib.resources import files
from typing import Any

__all__ = [
    "PolicyError",
    "algorithm_policy",
    "deprecated_after",
    "load_policy",
    "sign_allowed",
    "verify_allowed",
]


class PolicyError(ValueError):
    """Raised when the policy table is unusable."""


@lru_cache(maxsize=1)
def load_policy() -> dict[str, Any]:
    """Load and validate ``data/policy.json`` (cached)."""
    resource = files("qsg_custody.receipts_v2").joinpath("data/policy.json")
    try:
        document = json.loads(resource.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PolicyError(f"policy.json is unreadable: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("algorithms"), dict):
        raise PolicyError("policy.json must carry an 'algorithms' object")
    for name, entry in document["algorithms"].items():
        if not isinstance(entry, dict):
            raise PolicyError(f"policy entry {name!r} must be an object")
        for field in ("sign_allowed_until", "deprecated_after"):
            value = entry.get(field)
            if value is not None:
                try:
                    date.fromisoformat(value)
                except (TypeError, ValueError) as exc:
                    raise PolicyError(f"{name}.{field} is not an ISO date") from exc
    return document


def algorithm_policy(algorithm: str) -> dict[str, Any] | None:
    return load_policy()["algorithms"].get(algorithm)


def _quantum_vulnerable_cutoff() -> date:
    value = load_policy().get("quantum_vulnerable_disallowed_after")
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError) as exc:
        raise PolicyError("quantum_vulnerable_disallowed_after is not an ISO date") from exc


def deprecated_after(algorithm: str) -> date | None:
    entry = algorithm_policy(algorithm)
    if entry is None or entry.get("deprecated_after") is None:
        return None
    return date.fromisoformat(entry["deprecated_after"])


def sign_allowed(algorithm: str, on: date) -> bool:
    """Whether ``algorithm`` may sign on ``on``; unknown algorithms cannot."""
    entry = algorithm_policy(algorithm)
    if entry is None:
        return False
    if entry.get("sign_allowed_until") is not None and on > date.fromisoformat(
        entry["sign_allowed_until"]
    ):
        return False
    if entry.get("deprecated_after") is not None and on > date.fromisoformat(
        entry["deprecated_after"]
    ):
        return False
    return not (entry.get("quantum_vulnerable") and on > _quantum_vulnerable_cutoff())


def verify_allowed(algorithm: str, on: date) -> bool:
    """Whether data protected by ``algorithm`` may still be verified on ``on``.

    Verification of already-protected data survives the signing cutoff; only the
    quantum-vulnerable deadline ends it.
    """
    entry = algorithm_policy(algorithm)
    if entry is None:
        return False
    return not (entry.get("quantum_vulnerable") and on > _quantum_vulnerable_cutoff())
