"""The vector bundles of ``docs/spec/bundle-v1.md``.

Each vector is verified with the options its JSON file names, and must give
the findings it expects; every finding kind a bundle verifier can report has
a vector named for it; the files on disk are exactly what
``tests.unit.bundle_vectors`` builds, so regenerating them is byte-stable;
and a row record and block records of ``valid.zip`` match the spec's field
tables, checked here without the package's encoders.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

import pytest

from audit_trail.integrity import FailureKind, NoteKind
from audit_trail.integrity._bundle_verify import BundleError
from tests.unit.bundle_vectors import (
    DIRECTORY,
    ROOT,
    build,
    expected,
    file_name,
    run,
    zip_entries,
)

NOT_REPORTED: frozenset[FailureKind | NoteKind] = frozenset(
    {
        FailureKind.DETACHED_PARTITION,
        FailureKind.XID_REWIND,
        NoteKind.PRE_GENESIS,
        NoteKind.UNSEALED_TAIL,
    }
)
"""Kinds that need the live database: not expected from a conforming
bundle. (The reference reports ``XID_REWIND`` for a forged block whose
sealed horizon is above 2**64; no vector covers that.)"""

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
    if "malformed" in wanted:
        return set()
    return {f["kind"] for f in (*wanted["failures"], *wanted["notes"])}


@pytest.mark.parametrize("path", documents(), ids=lambda p: p.stem)
def test_a_vector_gives_the_findings_it_expects(path: Path) -> None:
    document = load(path)
    data = (DIRECTORY / document["bundle"]).read_bytes()
    wanted = document["expected"]
    if wanted == {"malformed": True}:
        with pytest.raises(BundleError):
            run(data, document["options"])
        return
    found = expected(run(data, document["options"]))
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
        on_disk = (DIRECTORY / name).read_bytes()
        if on_disk == data:
            continue
        # A deflated entry may compress to other bytes with another zlib.
        hint = f"{name} differs; run: uv run python -m tests.unit.bundle_vectors"
        assert name.endswith(".zip"), hint
        assert zip_entries(on_disk) == zip_entries(data), hint


def test_the_spec_lists_every_vector() -> None:
    text = SPEC.read_text(encoding="utf-8")
    section = text.split("\n## Test vectors\n", 1)[1].split("\n| Vector |", 1)[1]
    listed = set(re.findall(r"^\| `([a-z0-9-]+)` \|", section, re.MULTILINE))
    assert listed == {path.stem for path in documents()}


def entry(name: str, path: str = "valid.zip") -> bytes:
    with zipfile.ZipFile(io.BytesIO((DIRECTORY / path).read_bytes())) as archive:
        return archive.read(name)


def test_a_row_record_has_the_fields_of_the_spec() -> None:
    first = json.loads(entry("rows.jsonl").splitlines()[0])
    assert set(first) == {
        "seq",
        "table",
        "stream",
        "partition",
        "id",
        "xid",
        "leaf",
        "groups",
        "nulls",
        "salts",
        "erased",
    }
    assert (first["seq"], first["table"], first["stream"]) == (
        2,
        "transaction",
        "transaction",
    )
    assert (first["partition"], first["id"], first["xid"]) == (
        "audit_transaction_p2026_03",
        1,
        101,
    )
    assert (first["nulls"], first["erased"]) == ([], None)
    assert set(first["groups"]) == set(first["salts"]) == {"actor"}
    assert json.loads(first["groups"]["actor"]) == {
        "actor_label": "Ann",
        "remote_addr": "192.0.2.7",
    }
    leaf = json.loads(first["leaf"])
    assert (leaf["id"], leaf["xid"], leaf["path"]) == (1, 101, "/docs")
    assert "actor_label" not in leaf
    # Block 2 seals this row alone in its segment: the root is its leaf hash.
    block = json.loads(entry("blocks.jsonl").splitlines()[1])
    body = json.loads(base64.b64decode(block["body"]))
    (segment,) = [s for s in body["segments"] if s["stream"] == "transaction"]
    digest = hashlib.sha256(
        b"\x00sqlalchemy-audit-trail/leaf/v1" + first["leaf"].encode()
    ).digest()
    assert base64.b64decode(segment["root"]) == digest


def test_block_records_have_the_fields_of_the_spec() -> None:
    records = [json.loads(line) for line in entry("blocks.jsonl").splitlines()]
    assert [r["seq"] for r in records] == [1, 2, 3]
    first = records[0]
    assert set(first) == {
        "seq",
        "kind",
        "body",
        "prev_hash",
        "block_hash",
        "sealed_at",
        "signature",
        "key_id",
        "alg",
    }
    assert first["kind"] == "genesis"
    assert base64.b64decode(first["body"]) == (
        b'{"chain":"00000000-0000-4000-8000-000000000001","enforce_from":100,'
        b'"kind":"genesis","seq":1,"v":1}'
    )
    assert base64.b64decode(first["prev_hash"]) == bytes(32)
    assert first["sealed_at"] == "2026-03-01T12:01:00.000000Z"
    assert (first["alg"], first["key_id"]) == (
        "ed25519",
        "audit.example/sealer+2f29362a",
    )
    previous = bytes(32)
    for record in records:
        prev_hash = base64.b64decode(record["prev_hash"])
        assert prev_hash == previous
        previous = hashlib.sha256(
            b"sqlalchemy-audit-trail/block/v1\x00"
            + prev_hash
            + base64.b64decode(record["body"])
        ).digest()
        assert base64.b64decode(record["block_hash"]) == previous
