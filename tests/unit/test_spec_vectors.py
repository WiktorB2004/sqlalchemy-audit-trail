"""The published vectors of ``docs/spec/canonical.md``.

``canonical.json``, ``commitments.json``, ``leaves.json`` and ``blocks.json``
are copies of the golden fixtures, which the encoding and block tests run; a
change to either copy fails here. The other files exist only under
``docs/spec/vectors/`` and are run here, read with the package's exact reader.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Iterator
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from audit_trail.integrity._canonical import (
    CanonicalEncodingError,
    canonical,
    loads_exact,
)
from audit_trail.integrity._journal import ErasureJournal

ROOT = Path(__file__).parent.parent.parent
PUBLISHED = ROOT / "docs" / "spec" / "vectors"
FIXTURES = ROOT / "tests" / "fixtures" / "integrity" / "vectors"
COPIES = ("canonical.json", "commitments.json", "leaves.json", "blocks.json")
SPEC_ONLY = ("numbers.json", "limits.json", "journals.json")
FILES = COPIES + SPEC_ONLY


def published(name: str) -> Any:
    return json.loads((PUBLISHED / name).read_text(encoding="utf-8"))


@pytest.fixture
def low_int_limit() -> Iterator[None]:
    # The lowest limit Python allows, as a host may set it.
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    yield
    sys.set_int_max_str_digits(previous)


def test_published_files() -> None:
    files = (p.name for p in PUBLISHED.iterdir() if p.is_file())
    assert sorted(files) == sorted(FILES)
    for name in COPIES:
        assert (PUBLISHED / name).read_bytes() == (FIXTURES / name).read_bytes(), name
    for name in SPEC_ONLY:
        assert not (FIXTURES / name).exists(), name


def test_the_spec_links_every_file() -> None:
    spec = (ROOT / "docs" / "spec" / "canonical.md").read_text(encoding="utf-8")
    for name in FILES:
        assert f"(vectors/{name})" in spec


@pytest.mark.usefixtures("low_int_limit")
def test_numbers_read_exactly() -> None:
    for case in published("numbers.json")["encode"]:
        value = loads_exact(case["input"])
        assert canonical(value) == case["canonical"].encode(), case["name"]


def test_numbers_cover_lossy_parsing() -> None:
    cases = published("numbers.json")["encode"]
    inputs = [loads_exact(c["input"]) for c in cases]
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


@pytest.mark.usefixtures("low_int_limit")
def test_limits() -> None:
    vectors = published("limits.json")
    for case in vectors["encode"]:
        value = loads_exact(case["input"])
        assert canonical(value) == case["canonical"].encode(), case["name"]
    for case in vectors["refuse"]:
        value = loads_exact(case["input"])
        with pytest.raises(CanonicalEncodingError):
            canonical(value)


def _digits(number: int | Decimal) -> int:
    """Digits of the plain text of a number, measured without the encoder."""
    text = format(Decimal(number), "f").lstrip("-")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return len(text.replace(".", ""))


def _depth(value: object) -> int:
    """The deepest level of an array or object; 0 for any other value."""
    if isinstance(value, dict):
        return 1 + max(map(_depth, value.values()), default=0)
    if isinstance(value, list):
        return 1 + max(map(_depth, value), default=0)
    return 0


def _measure(value: object) -> tuple[str, int]:
    if isinstance(value, int | Decimal):
        return "digits", _digits(value)
    return "depth", _depth(value)


@pytest.mark.usefixtures("low_int_limit")
def test_limits_sit_on_the_boundaries() -> None:
    # Measured from the inputs, so a vector that drifts off a boundary fails
    # even when it still encodes or is still refused.
    vectors = published("limits.json")
    boundary = {"digits": 4300, "depth": 256}
    seen: dict[str, set[str]] = {"digits": set(), "depth": set()}
    for case in vectors["encode"]:
        kind, measured = _measure(loads_exact(case["input"]))
        assert measured == boundary[kind], case["name"]
        seen[kind].add("encode")
    for case in vectors["refuse"]:
        kind, measured = _measure(loads_exact(case["input"]))
        assert measured == boundary[kind] + 1, case["name"]
        seen[kind].add("refuse")
    assert seen == {"digits": {"encode", "refuse"}, "depth": {"encode", "refuse"}}


def test_journals() -> None:
    cases = published("journals.json")["journals"]
    assert {json.loads(c["journal"])["v"] for c in cases} == {1, 2}
    # A version 2 journal with a row whose state a scrub erased.
    assert any(
        "state" in row["groups"]
        for c in cases
        for erasure in json.loads(c["journal"])["erasures"]
        for row in erasure["rows"]
    )
    for case in cases:
        text = case["journal"]
        version = json.loads(text)["v"]
        tag = f"sqlalchemy-audit-trail/erasure-journal/v{version}".encode()
        digest = hashlib.sha256(tag + b"\x00" + text.encode()).hexdigest()
        assert digest == case["commitment"], case["name"]
        read = ErasureJournal.from_json(text)
        assert read.version == version
        assert read.to_json() == text
        assert read.commitment.hex() == case["commitment"], case["name"]
