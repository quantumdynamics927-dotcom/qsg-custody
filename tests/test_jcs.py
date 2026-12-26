"""RFC 8785 JCS tests, including Appendix B vectors."""

from __future__ import annotations

import json
import struct

import pytest

from qsg_custody.crypto.jcs import (
    MAX_SAFE_INTEGER,
    JcsError,
    canonicalize,
    canonicalize_signed,
    loads_strict,
)

NUMBER_VECTORS = {
    "0000000000000000": "0",
    "8000000000000000": "0",
    "0000000000000001": "5e-324",
    "8000000000000001": "-5e-324",
    "7fefffffffffffff": "1.7976931348623157e+308",
    "ffefffffffffffff": "-1.7976931348623157e+308",
    "4340000000000000": "9007199254740992",
    "c340000000000000": "-9007199254740992",
    "4430000000000000": "295147905179352830000",
    "44b52d02c7e14af5": "9.999999999999997e+22",
    "44b52d02c7e14af6": "1e+23",
    "44b52d02c7e14af7": "1.0000000000000001e+23",
    "444b1ae4d6e2ef4e": "999999999999999700000",
    "444b1ae4d6e2ef4f": "999999999999999900000",
    "444b1ae4d6e2ef50": "1e+21",
    "3eb0c6f7a0b5ed8c": "9.999999999999997e-7",
    "3eb0c6f7a0b5ed8d": "0.000001",
    "41b3de4355555553": "333333333.3333332",
    "41b3de4355555554": "333333333.33333325",
    "41b3de4355555555": "333333333.3333333",
    "41b3de4355555556": "333333333.3333334",
    "41b3de4355555557": "333333333.33333343",
    "becbf647612f3696": "-0.0000033333333333333333",
    "43143ff3c1cb0959": "1424953923781206.2",
}


@pytest.mark.parametrize("ieee_hex,expected", NUMBER_VECTORS.items())
def test_rfc8785_appendix_b_numbers(ieee_hex: str, expected: str) -> None:
    value = struct.unpack(">d", bytes.fromhex(ieee_hex))[0]
    assert canonicalize(value, allow_floats=True) == expected.encode()


def test_rfc8785_appendix_b_string_and_literals() -> None:
    value = json.loads(
        '{"numbers":[333333333.33333329,1E30,4.50,2e-3,'
        "0.000000000000000000000000001],"
        '"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",'
        '"literals":[null,true,false]}'
    )
    assert canonicalize(value, allow_floats=True).decode() == (
        '{"literals":[null,true,false],'
        '"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )


def test_rfc8785_property_order() -> None:
    value = json.loads(
        '{"\\u20ac":"Euro Sign","\\r":"Carriage Return",'
        '"\\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One",'
        '"\\ud83d\\ude00":"Emoji: Grinning Face","\\u0080":"Control",'
        '"\\u00f6":"Latin Small Letter O With Diaeresis"}'
    )
    ordered = json.loads(canonicalize(value).decode())
    assert list(ordered) == [
        "\r",
        "1",
        "\x80",
        "ö",
        "€",
        "😀",
        "דּ",
    ]


@pytest.mark.parametrize("value", [1.0, float("nan"), float("inf"), -float("inf")])
def test_floats_are_rejected_for_signed_payloads(value: float) -> None:
    with pytest.raises(JcsError):
        canonicalize_signed({"value": value})


def test_nested_float_is_rejected() -> None:
    with pytest.raises(JcsError, match="floats are forbidden"):
        canonicalize_signed({"entries": [{"ratio": 0.5}]})


def test_decimal_strings_are_allowed() -> None:
    payload = {"counts": [1, 2], "ratio": "0.500000", "nil": None}
    assert canonicalize_signed(payload) == (
        b'{"counts":[1,2],"nil":null,"ratio":"0.500000"}'
    )


def test_strict_parser_rejects_duplicate_keys() -> None:
    with pytest.raises(JcsError, match="duplicate"):
        loads_strict('{"a": 1, "a": 2}')


def test_strict_parser_rejects_unsafe_integers() -> None:
    with pytest.raises(JcsError, match="safe range"):
        loads_strict('{"n": 9007199254740992}')
    assert loads_strict(json.dumps({"n": MAX_SAFE_INTEGER}))["n"] == MAX_SAFE_INTEGER


def test_strict_parser_rejects_nan_and_infinity() -> None:
    for text in ('{"n": NaN}', '{"n": Infinity}', '{"n": -Infinity}'):
        with pytest.raises(JcsError):
            loads_strict(text)


def test_canonicalize_rejects_unsafe_integer() -> None:
    with pytest.raises(JcsError, match="safe range"):
        canonicalize_signed({"n": 9007199254740992})
