"""The vector bundles of ``docs/spec/bundle-v1.md``.

Each vector is verified with the options its JSON file names, and must give
the findings it expects; every finding kind a bundle verifier can report has
a vector named for it; and the files on disk are exactly what
``tests.unit.bundle_vectors`` builds, so regenerating them is byte-stable.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from audit_trail.integrity import FailureKind, NoteKind
from tests.unit.bundle_vectors import DIRECTORY, ROOT, build, expected, file_name, run

NOT_REPORTED: frozenset[FailureKind | NoteKind] = frozenset(
    {
        FailureKind.DETACHED_PARTITION,
        FailureKind.XID_REWIND,
        NoteKind.PRE_GENESIS,
        NoteKind.UNSEALED_TAIL,
    }
)
"""Kinds that need the database: a bundle verifier never reports them."""

BUNDLE_KINDS: frozenset[FailureKind | NoteKind] = (
    frozenset(FailureKind) | frozenset(NoteKind)
) - NOT_REPORTED

SPEC = ROOT / "docs" / "spec" / "bundle-v1.md"


def documents() -> list[Path]:
    return sorted(DIRECTORY.glob("*.json"))


def load(path: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return value


def ordered(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings in a fixed order: the spec does not fix the order found."""
    return sorted(findings, key=lambda f: json.dumps(f, sort_keys=True))


def kinds(document: dict[str, Any]) -> set[str]:
    wanted = document["expected"]
    return {f["kind"] for f in (*wanted["failures"], *wanted["notes"])}


@pytest.mark.parametrize("path", documents(), ids=lambda p: p.stem)
def test_a_vector_gives_the_findings_it_expects(path: Path) -> None:
    document = load(path)
    data = (DIRECTORY / document["bundle"]).read_bytes()
    found = expected(run(data, document["options"]))
    wanted = document["expected"]
    for key in ("status", "anchor", "verified_to"):
        assert found[key] == wanted[key], key
    assert ordered(found["failures"]) == ordered(wanted["failures"])
    assert ordered(found["notes"]) == ordered(wanted["notes"])


def test_every_kind_a_bundle_verifier_reports_has_a_vector() -> None:
    names = {path.stem for path in documents()}
    for kind in sorted(BUNDLE_KINDS):
        name = file_name(kind)
        assert name in names, f"no vector for {kind}"
        assert str(kind) in kinds(load(DIRECTORY / f"{name}.json")), kind


def test_no_vector_expects_a_kind_that_needs_the_database() -> None:
    for path in documents():
        assert not kinds(load(path)) & {str(k) for k in NOT_REPORTED}, path.name


def test_the_vectors_on_disk_are_the_ones_built() -> None:
    built = build()
    assert sorted(p.name for p in DIRECTORY.iterdir()) == sorted(built)
    for name, data in built.items():
        assert (DIRECTORY / name).read_bytes() == data, (
            f"{name} differs; run: uv run python -m tests.unit.bundle_vectors"
        )


def test_the_spec_lists_every_vector() -> None:
    text = SPEC.read_text(encoding="utf-8")
    for path in documents():
        assert f"`{path.stem}`" in text, path.stem
