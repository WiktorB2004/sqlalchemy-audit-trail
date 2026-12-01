"""The published vectors of ``docs/spec/canonical.md``.

``canonical.json``, ``commitments.json``, ``leaves.json`` and ``blocks.json``
are copies of the golden fixtures, which the encoding and block tests run; a
change to either copy fails here. The other files exist only under
``docs/spec/vectors/`` and are run here.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

from audit_trail.integrity._canonical import canonical

ROOT = Path(__file__).parent.parent.parent
PUBLISHED = ROOT / "docs" / "spec" / "vectors"
FIXTURES = ROOT / "tests" / "fixtures" / "integrity" / "vectors"
COPIES = ("canonical.json", "commitments.json", "leaves.json", "blocks.json")
SPEC_ONLY = ("numbers.json",)
FILES = COPIES + SPEC_ONLY


def published(name: str) -> Any:
    return json.loads((PUBLISHED / name).read_text(encoding="utf-8"))


def test_published_files() -> None:
    assert sorted(p.name for p in PUBLISHED.iterdir()) == sorted(FILES)
    for name in COPIES:
        assert (PUBLISHED / name).read_bytes() == (FIXTURES / name).read_bytes(), name
    for name in SPEC_ONLY:
        assert not (FIXTURES / name).exists(), name


def test_the_spec_links_every_file() -> None:
    spec = (ROOT / "docs" / "spec" / "canonical.md").read_text(encoding="utf-8")
    for name in FILES:
        assert f"(vectors/{name})" in spec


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
