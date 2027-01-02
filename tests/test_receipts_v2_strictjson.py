"""Strict JSON parsing: duplicate keys are rejected before verification.

A document that reuses a key can mean two different things to two readers. The
parser shared by the v1 and v2 verifiers rejects it, and the CLI path uses that
parser, so the rejection is real and not only theoretical.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qsg_custody.cli_qsg import app
from qsg_custody.receipts_v2.strictjson import (
    StrictJSONError,
    loads_bounded,
    loads_strict,
)

RUNNER = CliRunner()


@pytest.mark.parametrize(
    "text",
    [
        '{"a":1,"a":2}',
        '{"a":1,"b":{"c":2,"c":3}}',
        '{"signatures":{"ML-DSA-87":"00","ML-DSA-87":"11"}}',
        '{"outer":[{"x":1,"x":2}]}',
    ],
)
def test_duplicate_keys_are_rejected(text: str) -> None:
    with pytest.raises(StrictJSONError):
        loads_strict(text)


@pytest.mark.parametrize(
    "text",
    [
        '{"a":NaN}',
        '{"a":Infinity}',
        '{"a":-Infinity}',
        '{"a":1.5}',
        '{"a":9007199254740993}',
        '{"a":1} trailing',
        '{"a":',
    ],
)
def test_malformed_and_unsafe_documents_are_rejected(text: str) -> None:
    with pytest.raises(ValueError):
        loads_strict(text)


def test_plain_json_loads_would_keep_the_last_value() -> None:
    # Documented reason for the strict parser: the standard library accepts it.
    assert json.loads('{"a":1,"a":2}') == {"a": 2}


@pytest.mark.parametrize(
    "data",
    [
        b'{"v":"\xff"}',  # invalid UTF-8 start byte
        b'{"a":"\xed\xa0\x80"}',  # CESU-8 encoding of a lone surrogate
        b'{"a":"\xe2\x82"}',  # truncated multibyte sequence
        b'{"a":"\xc0\xaf"}',  # overlong encoding of "/"
        b'\xff\xfe{\x00}\x00',  # UTF-16 LE with a BOM
    ],
    ids=["invalid-start-byte", "lone-surrogate", "truncated", "overlong", "utf-16"],
)
def test_non_utf8_input_is_a_strict_json_error(data: bytes) -> None:
    with pytest.raises(StrictJSONError, match="UTF-8"):
        loads_bounded(data)


def test_unpaired_surrogate_in_text_is_a_strict_json_error() -> None:
    with pytest.raises(StrictJSONError, match="UTF-8"):
        loads_bounded('{"a":"\ud800"}')


@pytest.mark.parametrize("text", ['{"a":1}', '{"a":"\u00e9"}'])
def test_a_leading_bom_is_rejected_for_bytes_and_text(text: str) -> None:
    with pytest.raises(StrictJSONError, match="BOM"):
        loads_bounded(b"\xef\xbb\xbf" + text.encode("utf-8"))
    with pytest.raises(StrictJSONError, match="BOM"):
        loads_bounded("\ufeff" + text)
    with pytest.raises(StrictJSONError, match="BOM"):
        loads_strict("\ufeff" + text)


def test_random_bytes_only_raise_strict_json_error() -> None:
    rng = random.Random(1337)
    for _ in range(2000):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(64)))
        try:
            loads_bounded(blob)
        except StrictJSONError:
            continue
        # Any other exception type escapes here and fails the test.


def test_cli_verify_receipt_rejects_duplicate_keys(tmp_path: Path) -> None:
    vectors = Path(__file__).resolve().parent / "vectors" / "receipts-v1"
    receipt = json.loads((vectors / "receipt-01.json").read_text(encoding="utf-8"))
    duplicated = dict(receipt, timestamp=receipt["timestamp"])
    text = json.dumps(duplicated)
    text = text.replace("}", f',"timestamp":{json.dumps(receipt["timestamp"])}}}', 1)
    path = tmp_path / "receipt-duplicate.json"
    path.write_text(text, encoding="utf-8")

    result = RUNNER.invoke(
        app,
        [
            "verify-receipt",
            str(path),
            "--pubkeys",
            str(vectors / "pubkeys.json"),
            "--reveal",
            str(vectors / "reveal-01.json"),
            "--json",
        ],
    )
    assert result.exit_code == 1
    assert "duplicate" in result.stdout.lower()
