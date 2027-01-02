"""Byte encoding primitives shared by every receipts-v2 artifact.

Every field of a signed message is a byte string preceded by its own 4-byte
big-endian length (``LP``). Nothing here parses JSON: the strict parser lives
in :mod:`qsg_custody.receipts_v2.strictjson`.

The canonical timestamp format is exactly ``YYYY-MM-DDTHH:MM:SSZ``: UTC, no
fractional seconds, no numeric offset, no lowercase ``t``/``z``. Anything else
is rejected before a signature is ever checked, so two verifiers can never
disagree about which instant a receipt names.
"""

from __future__ import annotations

import re
import struct
from datetime import UTC, datetime
from typing import Final

__all__ = [
    "TIMESTAMP_FORMAT",
    "TIMESTAMP_RE",
    "EncodingError",
    "decode_hex",
    "encode_hex",
    "is_canonical_timestamp",
    "lp",
    "lp_text",
    "parse_timestamp",
    "uint32be",
    "uint64be",
]

TIMESTAMP_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
TIMESTAMP_RE: Final = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")
_CANONICAL_HEX_RE: Final = re.compile(r"\A[0-9a-f]*\Z")
_UINT64_MAX: Final = (1 << 64) - 1
_UINT32_MAX: Final = (1 << 32) - 1


class EncodingError(ValueError):
    """Raised when a value cannot be encoded or decoded unambiguously."""


def lp(data: bytes) -> bytes:
    """Return ``data`` prefixed with its 4-byte big-endian length."""
    if not isinstance(data, bytes):
        raise EncodingError("length-prefixed fields must be bytes")
    if len(data) > _UINT32_MAX:
        raise EncodingError("length-prefixed field exceeds 2**32-1 bytes")
    return struct.pack(">I", len(data)) + data


def lp_text(value: str) -> bytes:
    """Return the UTF-8 encoding of ``value`` with its length prefix."""
    if not isinstance(value, str):
        raise EncodingError("text fields must be strings")
    return lp(value.encode("utf-8"))


def uint32be(value: int) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int):
        raise EncodingError("uint32 fields must be integers")
    if not 0 <= value <= _UINT32_MAX:
        raise EncodingError("uint32 field is out of range")
    return struct.pack(">I", value)


def uint64be(value: int) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int):
        raise EncodingError("uint64 fields must be integers")
    if not 0 <= value <= _UINT64_MAX:
        raise EncodingError("uint64 field is out of range")
    return struct.pack(">Q", value)


def is_canonical_timestamp(value: object) -> bool:
    """True when ``value`` is exactly ``YYYY-MM-DDTHH:MM:SSZ`` and a real instant."""
    if not isinstance(value, str) or not TIMESTAMP_RE.match(value):
        return False
    try:
        parse_timestamp(value)
    except EncodingError:
        return False
    return True


def parse_timestamp(value: str) -> datetime:
    """Parse a canonical timestamp into an aware UTC datetime."""
    if not isinstance(value, str) or not TIMESTAMP_RE.match(value):
        raise EncodingError("timestamp is not in YYYY-MM-DDTHH:MM:SSZ form")
    try:
        return datetime.strptime(value, TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError as exc:
        raise EncodingError("timestamp is not a real instant") from exc


def format_timestamp(value: datetime) -> str:
    """Format an aware datetime in the canonical form (seconds, UTC)."""
    if value.tzinfo is None:
        raise EncodingError("timestamp must be timezone-aware")
    return value.astimezone(UTC).strftime(TIMESTAMP_FORMAT)


def encode_hex(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise EncodingError("hex values must be bytes")
    return data.hex()


def decode_hex(value: object, name: str) -> bytes:
    """Decode canonical lowercase hex, then re-encode and compare.

    Hex is the only encoding on the wire for keys, hashes and signatures. The
    check is deliberately stricter than "does it parse": ``bytes.fromhex``
    silently accepts ASCII whitespace, and uppercase digits spell the same
    bytes two ways. Both are rejected here, as is any base64/base64url
    spelling, so two verifiers can never accept two strings for one value.
    """
    if not isinstance(value, str):
        raise EncodingError(f"{name} must be a hex string")
    if len(value) % 2 != 0:
        raise EncodingError(f"{name} must have an even number of hex digits")
    if _CANONICAL_HEX_RE.match(value) is None:
        raise EncodingError(f"{name} is not canonical lowercase hex")
    decoded = bytes.fromhex(value)
    if encode_hex(decoded) != value:
        raise EncodingError(f"{name} is not canonical lowercase hex")
    return decoded
