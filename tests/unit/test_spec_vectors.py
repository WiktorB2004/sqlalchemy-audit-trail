"""The published vectors of ``docs/spec/canonical.md``.

They are copies of the golden fixtures, and the encoder and hashes still
give them. A change to either side, or to the code, fails here.
"""

from __future__ import annotations

import json
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from audit_trail.integrity._block import (
    activity_leaf_row,
    block_hash,
    transaction_leaf_row,
)
from audit_trail.integrity._canonical import CanonicalEncodingError, canonical
from audit_trail.integrity._commit import commitment, leaf_hash
from audit_trail.integrity._merkle import merkle_root

ROOT = Path(__file__).parent.parent.parent
PUBLISHED = ROOT / "docs" / "spec" / "vectors"
FIXTURES = ROOT / "tests" / "fixtures" / "integrity" / "vectors"
FILES = (
    "canonical.json",
    "numbers.json",
    "commitments.json",
    "leaves.json",
    "blocks.json",
)


def published(name: str) -> Any:
    return json.loads((PUBLISHED / name).read_text(encoding="utf-8"))


def test_published_files_are_the_fixtures() -> None:
    assert sorted(p.name for p in PUBLISHED.iterdir()) == sorted(FILES)
    for name in FILES:
        assert (PUBLISHED / name).read_bytes() == (FIXTURES / name).read_bytes(), name


def test_the_spec_links_every_file() -> None:
    spec = (ROOT / "docs" / "spec" / "canonical.md").read_text(encoding="utf-8")
    for name in FILES:
        assert f"(vectors/{name})" in spec


def test_canonical() -> None:
    vectors = published("canonical.json")
    for case in vectors["encode"]:
        assert canonical(json.loads(case["input"])) == case["canonical"].encode()
    for case in vectors["refuse"]:
        with pytest.raises(CanonicalEncodingError):
            canonical(json.loads(case["input"]))


def test_numbers_read_exactly() -> None:
    for case in published("numbers.json")["encode"]:
        value = json.loads(case["input"], parse_float=Decimal)
        assert canonical(value) == case["canonical"].encode(), case["name"]


def test_numbers_cover_lossy_parsing() -> None:
    cases = published("numbers.json")["encode"]
    inputs = [json.loads(c["input"], parse_float=Decimal) for c in cases]
    numbers = [v for v in inputs if isinstance(v, int | Decimal)]
    # Integers a binary64 double cannot hold, both signs.
    assert any(isinstance(v, int) and v > 2**53 for v in numbers)
    assert any(isinstance(v, int) and v < -(2**53) for v in numbers)
    # Decimals with more significant digits than a double keeps.
    assert any(
        isinstance(v, Decimal) and len(v.normalize().as_tuple().digits) > 17
        for v in numbers
    )
    # Negative zeros, and numbers from 1e16 up, where shortest-text
    # printers switch to an exponent.
    assert any(c["input"].startswith("-0") and c["canonical"] == "0" for c in cases)
    assert any(v >= Decimal("1e16") for v in numbers)
    assert any(v >= Decimal("1e21") for v in numbers)


def test_commitments() -> None:
    for case in published("commitments.json"):
        value = json.loads(case["value"])
        assert canonical(value) == case["canonical"].encode()
        salt = bytes.fromhex(case["salt"])
        assert commitment(case["group"], salt, value).hex() == case["commitment"]


def _stored(row: dict[str, Any]) -> dict[str, Any]:
    typed = dict(row)
    for name in ("issued_at", "created_at"):
        if name in typed:
            typed[name] = datetime.fromisoformat(typed[name])
    for name in ("request_id", "correlation_id"):
        if typed.get(name) is not None:
            typed[name] = UUID(typed[name])
    return typed


def test_leaves() -> None:
    builders = {"transaction": transaction_leaf_row, "activity": activity_leaf_row}
    for case in published("leaves.json"):
        row = json.loads(case["row"])
        if "table" in case:
            row = builders[case["table"]](_stored(row))
        assert canonical(row) == case["canonical"].encode()
        assert leaf_hash(row).hex() == case["leaf"]


def test_merkle_roots() -> None:
    for case in published("blocks.json")["merkle"]:
        leaves = [bytes.fromhex(leaf) for leaf in case["leaves"]]
        assert leaves == [leaf_hash({"n": n}) for n in range(len(leaves))]
        assert merkle_root(leaves).hex() == case["root"]


def test_blocks() -> None:
    for case in published("blocks.json")["blocks"]:
        body = case["body"].encode()
        assert canonical(json.loads(body)) == body
        prev = bytes.fromhex(case["prev_hash"])
        assert block_hash(prev, body).hex() == case["block_hash"]
