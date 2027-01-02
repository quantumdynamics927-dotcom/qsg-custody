"""RFC 8785 JSON Canonicalization Scheme (JCS) with a float-free signing mode.

Signed custody payloads must not contain floats. ``canonicalize`` rejects
``float``, ``NaN``, and ``Infinity`` by default. ``allow_floats=True`` exists
only so the RFC 8785 Appendix B number vectors can be exercised.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1


class JcsError(ValueError):
    """Raised when a value cannot be canonicalized under the signing policy."""


def _encode_string(value: str) -> str:
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise JcsError("JCS does not permit unpaired UTF-16 surrogates")
    return json.dumps(value, ensure_ascii=False)


def _format_float(value: float) -> str:
    """Format a finite float using ECMAScript Number.prototype.toString rules."""
    if math.isnan(value) or math.isinf(value):
        raise JcsError("NaN and Infinity are not permitted in JCS")
    if value == 0:
        return "0"

    sign = "-" if value < 0 else ""
    text = repr(abs(value))
    if "e" in text or "E" in text:
        mantissa, exponent_text = re.split("[eE]", text)
        exponent = int(exponent_text)
    else:
        mantissa, exponent = text, 0

    if "." in mantissa:
        integer_part, fraction_part = mantissa.split(".")
        digits = integer_part + fraction_part
        decimal_position = len(integer_part) + exponent
    else:
        digits = mantissa
        decimal_position = len(digits) + exponent

    leading_zeros = len(digits) - len(digits.lstrip("0"))
    digits = digits.lstrip("0") or "0"
    decimal_position -= leading_zeros
    digits = digits.rstrip("0") or "0"
    length = len(digits)

    if length <= decimal_position <= 21:
        return sign + digits + "0" * (decimal_position - length)
    if 0 < decimal_position <= 21:
        return sign + digits[:decimal_position] + "." + digits[decimal_position:]
    if -6 < decimal_position <= 0:
        return sign + "0." + "0" * (-decimal_position) + digits

    scientific_exponent = decimal_position - 1
    mantissa_out = digits if length == 1 else digits[0] + "." + digits[1:]
    exponent_sign = "+" if scientific_exponent >= 0 else ""
    return f"{sign}{mantissa_out}e{exponent_sign}{scientific_exponent}"


def _encode_number(value: int | float, allow_floats: bool) -> str:
    if isinstance(value, bool):
        raise JcsError("bool is not a number")
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise JcsError("integer exceeds the I-JSON safe range")
        return str(value)
    if isinstance(value, float):
        if not allow_floats:
            raise JcsError(
                "floats are forbidden in signed JCS payloads; use ints or "
                "normalized decimal strings"
            )
        return _format_float(value)
    raise JcsError(f"unsupported numeric type: {type(value).__name__}")


def _canonicalize(value: Any, allow_floats: bool) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _encode_string(value)
    if isinstance(value, (int, float)):
        return _encode_number(value, allow_floats)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonicalize(item, allow_floats) for item in value) + "]"
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise JcsError("JCS object keys must be strings")
        items = []
        for key in sorted(value, key=lambda item: item.encode("utf-16-be")):
            items.append(
                _encode_string(key) + ":" + _canonicalize(value[key], allow_floats)
            )
        return "{" + ",".join(items) + "}"
    raise JcsError(f"unsupported JCS type: {type(value).__name__}")


def canonicalize(value: Any, *, allow_floats: bool = False) -> bytes:
    """Return RFC 8785 canonical UTF-8 bytes.

    Args:
        value: JSON-compatible value.
        allow_floats: Test-only escape hatch for RFC 8785 Appendix B numeric
            vectors. Signed custody payloads must leave this ``False``.
    """
    return _canonicalize(value, allow_floats).encode("utf-8")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise JcsError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def _parse_int_strict(text: str) -> int:
    value = int(text)
    if abs(value) > MAX_SAFE_INTEGER:
        raise JcsError("integer exceeds the I-JSON safe range")
    return value


def _reject_float(text: str) -> float:
    raise JcsError("floats are forbidden in signed JCS payloads")


def _reject_constant(text: str) -> Any:
    raise JcsError(f"{text} is forbidden in signed JCS payloads")


def _decode_document(data: str | bytes) -> str:
    """Decode a JSON document as strict UTF-8 text, rejecting a leading BOM.

    ``json.loads`` on ``bytes`` auto-detects UTF-8/16/32 with BOM handling, so a
    non-UTF-8 document could slip through, and a ``UnicodeDecodeError`` would
    escape as a bare ``ValueError``. Decoding here keeps one encoding (UTF-8),
    rejects a BOM, and normalises every decode failure to :class:`JcsError`.
    """
    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise JcsError("document is not valid UTF-8") from exc
    elif isinstance(data, str):
        text = data
        try:
            text.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise JcsError("document is not valid UTF-8 text") from exc
    else:
        raise JcsError("document must be text or bytes")
    if text.startswith("\ufeff"):
        raise JcsError("document begins with a UTF-8 BOM")
    return text


def loads_strict(data: str | bytes) -> Any:
    """Parse JSON for signing, rejecting duplicate keys and unsafe numbers.

    The document is decoded as strict UTF-8 first; a non-UTF-8 byte sequence, an
    unpaired surrogate or a leading BOM raises :class:`JcsError`, so a caller
    that catches this one type always fails closed.
    """
    text = _decode_document(data)
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_int=_parse_int_strict,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except JcsError:
        raise
    except RecursionError as exc:
        raise JcsError("JSON nesting is too deep") from exc
    except ValueError as exc:
        raise JcsError(str(exc)) from exc


def canonicalize_signed(value: Any) -> bytes:
    """Canonicalize a signed payload; floats/NaN/Infinity are rejected."""
    return canonicalize(value, allow_floats=False)
