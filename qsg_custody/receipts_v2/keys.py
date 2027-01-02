"""Public-key material for receipts v2: one key, one suite, explicit lifecycle.

A key entry binds a ``key_id`` to exactly one suite and to the public keys of
that suite in the suite's algorithm order. The verifier never selects an
algorithm from a receipt: it looks the key up, recomputes the identifier from
the key material, and rejects any document whose ``key_id`` does not match that
recomputation.

``key_id`` for the v2 suites is the first 16 bytes of::

    SHA3-256(LP(suite_id) || LP(pk_1) || ... || LP(pk_n))

The legacy suite keeps its v1 identifier (``SHA3-256(pk_1 || ... || pk_n)``
truncated to 16 bytes) so the published key
``533ec8c71e7c0269e96daea18ff36644`` keeps its meaning; the rule is per suite,
in the suite module, and is still recomputed on every verification.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .encoding import (
    EncodingError,
    decode_hex,
    encode_hex,
    is_canonical_timestamp,
    parse_timestamp,
)
from .registry import Suite, SuiteRegistryError, get_suite

__all__ = [
    "KEY_ID_BYTES",
    "KEY_STATUSES",
    "KeyEntry",
    "KeySet",
    "KeySetError",
]

KEY_ID_BYTES = 16
KEY_STATUSES = ("active", "retiring", "legacy-verify-only", "revoked")


class KeySetError(ValueError):
    """Raised when a key set cannot be interpreted."""


@dataclass(frozen=True)
class KeyEntry:
    """One public key bound to one suite."""

    key_id: bytes
    suite_id: str
    public_keys: tuple[bytes, ...]
    status: str
    not_before: datetime | None
    not_after: datetime | None
    successor: bytes | None

    @property
    def suite(self) -> Suite:
        return get_suite(self.suite_id)

    def within_validity(self, at: datetime) -> bool:
        if self.not_before is not None and at < self.not_before:
            return False
        return not (self.not_after is not None and at > self.not_after)

    def usages_allowed(self, purpose: str) -> bool:
        """Whether this entry may be used for ``purpose`` in its current status."""
        if self.status == "revoked":
            return False
        if self.status == "legacy-verify-only":
            # A legacy key may still verify its own v1 receipts and the
            # transition statement; it may never sign anything new.
            return purpose in ("receipt-v1", "transition")
        if self.status not in ("active", "retiring"):
            return False
        return purpose in self.suite.definition.purposes

    def recomputed_key_id(self) -> bytes:
        return self.suite.compute_key_id(self.public_keys)


class KeySet:
    """An immutable, validated collection of :class:`KeyEntry` objects."""

    __slots__ = ("_keys",)

    def __init__(self, keys: Iterable[KeyEntry]) -> None:
        table: dict[bytes, KeyEntry] = {}
        for entry in keys:
            if entry.key_id in table:
                raise KeySetError(f"duplicate key_id {encode_hex(entry.key_id)}")
            table[entry.key_id] = entry
        self._keys = table

    def __iter__(self):
        return iter(self._keys.values())

    def __len__(self) -> int:
        return len(self._keys)

    def get(self, key_id: bytes) -> KeyEntry | None:
        return self._keys.get(key_id)

    def require(self, key_id: bytes) -> KeyEntry:
        entry = self._keys.get(key_id)
        if entry is None:
            raise KeySetError(f"unknown key_id {encode_hex(key_id)}")
        return entry

    def with_entries(self, entries: Iterable[KeyEntry]) -> KeySet:
        return KeySet([*self._keys.values(), *entries])

    def mismatched_entries(self) -> tuple[KeyEntry, ...]:
        """Entries whose stored ``key_id`` differs from the recomputed one."""
        return tuple(entry for entry in self._keys.values() if entry.recomputed_key_id() != entry.key_id)

    @classmethod
    def from_json(cls, data: Any) -> KeySet:
        """Build a key set from the published JSON document.

        Shape::

            {"schema": 1, "keys": [{"key_id": "<32 hex>", "suite": "S-SIG-1",
              "status": "active", "not_before": "...Z"|null, "not_after": null,
              "successor": null, "public_keys": {"ML-DSA-87": "<hex>"}}]}
        """
        if not isinstance(data, dict):
            raise KeySetError("key set must be a JSON object")
        keys = data.get("keys")
        if not isinstance(keys, list) or not keys:
            raise KeySetError("key set must carry a non-empty 'keys' array")
        entries = [_entry_from_json(item) for item in keys]
        return cls(entries)


def _optional_timestamp(value: Any, name: str) -> datetime | None:
    if value is None:
        return None
    if not is_canonical_timestamp(value):
        raise KeySetError(f"{name} is not in YYYY-MM-DDTHH:MM:SSZ form")
    return parse_timestamp(value)


def _entry_from_json(item: Any) -> KeyEntry:
    if not isinstance(item, dict):
        raise KeySetError("each key entry must be a JSON object")
    for name in ("key_id", "suite", "status", "public_keys"):
        if name not in item:
            raise KeySetError(f"key entry is missing {name!r}")
    suite_id = item["suite"]
    if not isinstance(suite_id, str):
        raise KeySetError("key entry suite must be a string")
    try:
        suite = get_suite(suite_id)
    except SuiteRegistryError as exc:
        raise KeySetError(str(exc)) from exc
    definition = suite.definition

    status = item["status"]
    if status not in KEY_STATUSES:
        raise KeySetError(f"unknown key status {status!r}")

    try:
        key_id = decode_hex(item["key_id"], "key_id")
    except EncodingError as exc:
        raise KeySetError(str(exc)) from exc
    if len(key_id) != KEY_ID_BYTES:
        raise KeySetError(f"key_id must be {KEY_ID_BYTES} bytes")

    raw_keys = item["public_keys"]
    if not isinstance(raw_keys, Mapping):
        raise KeySetError("public_keys must be a JSON object")
    if set(raw_keys) != set(definition.algorithms):
        raise KeySetError(
            f"public_keys must name exactly {list(definition.algorithms)} for {suite_id}"
        )
    public_keys: list[bytes] = []
    for algorithm in definition.algorithms:
        try:
            public_keys.append(decode_hex(raw_keys[algorithm], algorithm))
        except EncodingError as exc:
            raise KeySetError(str(exc)) from exc

    successor_raw = item.get("successor")
    successor = None
    if successor_raw is not None:
        try:
            successor = decode_hex(successor_raw, "successor")
        except EncodingError as exc:
            raise KeySetError(str(exc)) from exc
        if len(successor) != KEY_ID_BYTES:
            raise KeySetError(f"successor must be {KEY_ID_BYTES} bytes")

    return KeyEntry(
        key_id=key_id,
        suite_id=definition.suite_id,
        public_keys=tuple(public_keys),
        status=status,
        not_before=_optional_timestamp(item.get("not_before"), "not_before"),
        not_after=_optional_timestamp(item.get("not_after"), "not_after"),
        successor=successor,
    )
