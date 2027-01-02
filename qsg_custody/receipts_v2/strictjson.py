"""Strict JSON parsing for receipts-v2 documents.

This re-exports the parser the package already uses for signed payloads
(:func:`qsg_custody.crypto.jcs.loads_strict`): duplicate keys, floats,
non-finite constants and out-of-range integers are all rejected. Parsing a
document twice must never yield two different values for one key.
"""

from __future__ import annotations

from qsg_custody.crypto.jcs import JcsError, loads_strict

StrictJSONError = JcsError

__all__ = ["StrictJSONError", "loads_strict"]
