"""Strict JSON parsing for receipts-v2 documents.

This re-exports the parser the package already uses for signed payloads
(:func:`qsg_custody.crypto.jcs.loads_strict`): duplicate keys, floats,
non-finite constants and out-of-range integers are all rejected. Parsing a
document twice must never yield two different values for one key.

:func:`loads_bounded` is the verifier's document entry point. It enforces a
256 KiB size cap before any parsing, then a 32-level nesting cap with a linear
pre-scan, and only then defers to ``loads_strict``. The pre-scan matters:
``json`` raises ``RecursionError`` on hostile nesting, which would escape the
verifier's "never raise" contract.

The input is always strict UTF-8: a non-UTF-8 byte sequence, an unpaired
surrogate or a leading UTF-8 BOM is a :class:`StrictJSONError`, never a bare
``UnicodeDecodeError`` or a second accepted spelling of the same document.
"""

from __future__ import annotations

from typing import Any, Final

from qsg_custody.crypto.jcs import JcsError, loads_strict

StrictJSONError = JcsError

__all__ = [
    "MAX_DOCUMENT_BYTES",
    "MAX_DOCUMENT_DEPTH",
    "StrictJSONError",
    "loads_bounded",
    "loads_strict",
]

#: Largest receipt or checkpoint document the verifier accepts.
MAX_DOCUMENT_BYTES: Final = 256 * 1024
#: Deepest JSON nesting the verifier accepts.
MAX_DOCUMENT_DEPTH: Final = 32

_QUOTE = 0x22
_BACKSLASH = 0x5C
_OPEN_BRACE = 0x7B
_OPEN_BRACKET = 0x5B
_CLOSE_BRACE = 0x7D
_CLOSE_BRACKET = 0x5D


def _nesting_exceeds(document: str | bytes, max_depth: int) -> bool:
    """True when ``document`` nests objects/arrays deeper than ``max_depth``.

    A linear, iterative scan: it does not build a tree and cannot recurse.
    Brackets inside strings are ignored, and an escaped character never ends a
    string. For ``bytes`` the ASCII structural bytes are unambiguous because
    every byte of a multi-byte UTF-8 sequence is >= 0x80.
    """
    in_string = False
    escaped = False
    depth = 0
    for unit in document:
        code = unit if isinstance(unit, int) else ord(unit)
        if in_string:
            if escaped:
                escaped = False
            elif code == _BACKSLASH:
                escaped = True
            elif code == _QUOTE:
                in_string = False
            continue
        if code == _QUOTE:
            in_string = True
        elif code == _OPEN_BRACE or code == _OPEN_BRACKET:
            depth += 1
            if depth > max_depth:
                return True
        elif (code == _CLOSE_BRACE or code == _CLOSE_BRACKET) and depth > 0:
            depth -= 1
    return False


def loads_bounded(
    data: str | bytes,
    *,
    max_bytes: int = MAX_DOCUMENT_BYTES,
    max_depth: int = MAX_DOCUMENT_DEPTH,
) -> Any:
    """Parse a verifier document after enforcing the size and nesting caps.

    The size check runs first. For text input a cheap character-count check
    rejects the huge case before UTF-8 encoding: one character is never fewer
    than one byte, so a longer character count is already too large. The
    document is then decoded as strict UTF-8 (a BOM or an unpaired surrogate is
    rejected), so every failure below is a :class:`StrictJSONError`.
    """
    if isinstance(data, str):
        if len(data) > max_bytes:
            raise StrictJSONError(f"document exceeds {max_bytes} bytes")
        try:
            raw = data.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise StrictJSONError("document is not valid UTF-8 text") from exc
    elif isinstance(data, bytes):
        raw = data
    else:
        raise StrictJSONError("document must be text or bytes")
    if len(raw) > max_bytes:
        raise StrictJSONError(f"document exceeds {max_bytes} bytes")
    if _nesting_exceeds(raw, max_depth):
        raise StrictJSONError(f"JSON nesting exceeds {max_depth} levels")
    return loads_strict(raw)
