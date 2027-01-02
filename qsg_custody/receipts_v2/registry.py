"""Suite registry: the one place verification decides which algorithms to trust.

A suite is a module object satisfying :class:`Suite`. It is registered by
import, from code only. Receipt data, a user-supplied key set, ``suites.json``
and the transition statement can never add an algorithm: they can only name a
suite this registry already knows.

Adding a suite is one module plus one registry entry (a line in
``qsg_custody.receipts_v2.suites.__init__``). A future hybrid suite
(``P-384 + ML-KEM-1024`` / ``ML-DSA-87 + ECDSA P-384``) is the intended use of
this hook and is deliberately not implemented here.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

__all__ = [
    "SUITE_STATUSES",
    "Suite",
    "SuiteDefinition",
    "SuiteRegistryError",
    "get_suite",
    "register_suite",
    "registered_suite_ids",
    "registered_suites",
    "reset_registry_for_tests",
]

SUITE_STATUSES: Final = ("active", "retiring", "legacy-verify-only", "revoked")
_PURPOSES: Final = ("receipt", "response", "checkpoint", "transition", "receipt-v1")


class SuiteRegistryError(ValueError):
    """Raised when a suite cannot be registered or looked up."""


@dataclass(frozen=True)
class SuiteDefinition:
    """Static metadata for one suite.

    ``algorithms`` is the algorithm order used both for ``key_id`` computation
    and for the public-key/signature maps, so an entry can never bind a key to
    the wrong half of a hybrid pair.
    """

    suite_id: str
    algorithms: tuple[str, ...]
    status: str
    purposes: tuple[str, ...]
    contexts: Mapping[str, str]
    description: str = ""
    legacy_verify_only: bool = False

    def __post_init__(self) -> None:
        if not self.suite_id:
            raise SuiteRegistryError("suite_id must not be empty")
        if not self.algorithms:
            raise SuiteRegistryError(f"{self.suite_id}: at least one algorithm is required")
        if len(set(self.algorithms)) != len(self.algorithms):
            raise SuiteRegistryError(f"{self.suite_id}: duplicate algorithm")
        if self.status not in SUITE_STATUSES:
            raise SuiteRegistryError(f"{self.suite_id}: unknown status {self.status!r}")
        for purpose in self.purposes:
            if purpose not in _PURPOSES:
                raise SuiteRegistryError(f"{self.suite_id}: unknown purpose {purpose!r}")
        for purpose in self.purposes:
            if purpose not in self.contexts:
                raise SuiteRegistryError(
                    f"{self.suite_id}: missing context for purpose {purpose!r}"
                )
        if self.legacy_verify_only and self.status != "legacy-verify-only":
            raise SuiteRegistryError(
                f"{self.suite_id}: legacy_verify_only requires status legacy-verify-only"
            )

    def context_for(self, purpose: str) -> bytes:
        try:
            return self.contexts[purpose].encode("ascii")
        except KeyError as exc:
            raise SuiteRegistryError(
                f"{self.suite_id} has no context for purpose {purpose!r}"
            ) from exc

    @property
    def algorithm_label(self) -> str:
        """Human-facing label, e.g. ``ML-DSA-87`` or ``ML-DSA-65+Ed25519``."""
        return "+".join(self.algorithms)


class Suite(Protocol):
    """What a suite module must provide.

    ``compute_key_id`` derives the identifier from the public keys in
    ``definition.algorithms`` order; the verifier always recomputes it.
    ``verify`` returns ``(False, reason)`` instead of raising for bad input.
    """

    definition: SuiteDefinition

    def compute_key_id(self, public_keys: Sequence[bytes]) -> bytes: ...

    def verify(
        self,
        purpose: str,
        message: bytes,
        signatures: Mapping[str, bytes],
        public_keys: Sequence[bytes],
    ) -> tuple[bool, str]: ...


_REGISTRY: dict[str, Suite] = {}


def register_suite(suite: Suite) -> Suite:
    """Register ``suite`` by its ``definition.suite_id``.

    Re-registering the same module object is a no-op so imports stay idempotent;
    a different object under an existing id is a programming error.
    """
    definition = suite.definition
    if not isinstance(definition, SuiteDefinition):
        raise SuiteRegistryError("suite.definition must be a SuiteDefinition")
    existing = _REGISTRY.get(definition.suite_id)
    if existing is not None and existing is not suite:
        raise SuiteRegistryError(f"suite {definition.suite_id!r} is already registered")
    _REGISTRY[definition.suite_id] = suite
    return suite


def get_suite(suite_id: str) -> Suite:
    try:
        return _REGISTRY[suite_id]
    except KeyError as exc:
        known = ", ".join(sorted(_REGISTRY)) or "none"
        raise SuiteRegistryError(f"unknown suite {suite_id!r}; registered: {known}") from exc


def registered_suites() -> dict[str, Suite]:
    return dict(_REGISTRY)


def registered_suite_ids() -> tuple[str, ...]:
    return tuple(sorted(_REGISTRY))


def reset_registry_for_tests() -> None:
    """Drop every registration. Only tests that re-import the suite modules use this."""
    _REGISTRY.clear()
