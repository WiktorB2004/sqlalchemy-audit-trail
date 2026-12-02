"""The ledger bundle vectors of ``docs/spec/ledger-v1.md``, and the command
line on a ledger bundle.

Each vector is verified with the options its JSON file names and must give
the findings it expects; every finding kind a ledger bundle verifier
reports has a vector named for it; the files on disk are exactly what
``tests.unit.ledger_vectors`` builds; the spec lists every vector; and the
command line checks a ledger bundle without SQLAlchemy.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import subprocess
import sys
import textwrap
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from audit_trail.integrity import verify_bundle
from audit_trail.integrity._bundle_verify import BundleError
from audit_trail.integrity._cli import main as cli_main
from audit_trail.integrity._keys import KeyVerifier
from audit_trail.ledger import LedgerFailure, LedgerNote, LedgerReport
from audit_trail.ledger._bundle_verify import kinds_not_reported
from tests.unit.ledger_vectors import (
    CHAIN,
    DIRECTORY,
    ROOT,
    TRUSTED,
    build,
    expected,
    file_name,
    run,
)

SPEC = ROOT / "docs" / "spec" / "ledger-v1.md"

BUNDLE_KINDS: frozenset[LedgerFailure | LedgerNote] = (
    frozenset(LedgerFailure) | frozenset(LedgerNote)
) - kinds_not_reported()


def documents() -> list[Path]:
    return sorted(DIRECTORY.glob("*.json"))


def load(path: Path) -> dict[str, Any]:
    value: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return value


def ordered(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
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


def test_every_kind_a_ledger_bundle_verifier_reports_has_a_vector() -> None:
    names = {path.stem for path in documents()}
    for kind in sorted(BUNDLE_KINDS):
        name = file_name(kind)
        assert name in names, f"no vector for {kind}"
        assert str(kind) in kinds(load(DIRECTORY / f"{name}.json")), kind


def test_no_vector_expects_a_kind_a_bundle_cannot_show() -> None:
    for path in documents():
        assert not kinds(load(path)) & {str(k) for k in kinds_not_reported()}


def test_the_vectors_on_disk_are_the_ones_built() -> None:
    built = build()
    assert sorted(p.name for p in DIRECTORY.iterdir()) == sorted(built)
    for name, data in built.items():
        assert (DIRECTORY / name).read_bytes() == data, (
            f"{name} differs; run: uv run python -m tests.unit.ledger_vectors"
        )


def test_the_spec_lists_every_vector() -> None:
    text = SPEC.read_text(encoding="utf-8")
    section = text.split("\n## Test vectors\n", 1)[1].split("\n| Vector |", 1)[1]
    listed = set(re.findall(r"^\| `([a-z0-9-]+)` \|", section, re.MULTILINE))
    assert listed == {path.stem for path in documents()}


def entry(name: str, path: str = "valid.zip") -> bytes:
    with zipfile.ZipFile(io.BytesIO((DIRECTORY / path).read_bytes())) as archive:
        return archive.read(name)


def test_an_entry_record_has_the_fields_of_the_spec() -> None:
    records = [json.loads(line) for line in entry("entries.jsonl").splitlines()]
    assert [r["seq"] for r in records] == [1, 2, 3, 4, 5, 6]
    second = records[1]
    assert set(second) == {
        "seq",
        "incarnation",
        "appended_at",
        "body",
        "leaf_hash",
        "payload",
    }
    assert second["appended_at"] == "2026-12-01T12:02:00.000000Z"
    body = base64.b64decode(second["body"])
    assert json.loads(body)["type"] == "note.added"
    # The leaf input, written out from the spec.
    micros = int(datetime(2026, 12, 1, 12, 2, tzinfo=UTC).timestamp()) * 10**6
    leaf_input = (
        f"sqlalchemy-audit-trail/ledger-entry/v1\n{CHAIN}\n1\n2\n{micros}\n".encode()
        + body
    )
    assert hashlib.sha256(b"\x00" + leaf_input).digest() == base64.b64decode(
        second["leaf_hash"]
    )
    (row,) = second["payload"]
    assert set(row) == {"group", "salt", "value"}
    assert base64.b64decode(row["value"]) == b'"Ann"'
    header = json.loads(entry("header.json"))
    assert (header["stream_type"], header["scope"]) == (
        "ledger",
        {"first": 1, "last": 6},
    )


def test_ledger_verify_bundle_refuses_an_audit_bundle() -> None:
    audit = ROOT / "docs" / "spec" / "vectors" / "bundle" / "valid.zip"
    from audit_trail import ledger

    with pytest.raises(BundleError, match="stream_type"):
        ledger.verify_bundle(audit, verifier=KeyVerifier(TRUSTED))


def test_an_unknown_stream_type_is_malformed() -> None:
    data = (DIRECTORY / "valid.zip").read_bytes()
    out = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data)) as source,
        zipfile.ZipFile(out, "w") as target,
    ):
        for info in source.infolist():
            content = source.read(info)
            if info.filename == "header.json":
                content = content.replace(b'"ledger"', b'"other"')
            target.writestr(info, content)
    with pytest.raises(BundleError, match="stream_type"):
        verify_bundle(io.BytesIO(out.getvalue()), verifier=KeyVerifier(TRUSTED))


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("entries.jsonl", b"[]\n", "not a JSON object"),
        ("nodes.jsonl", b'{"level":0,"index":99,"hash":"AA=="}\n', "before the scope"),
        ("checkpoints.jsonl", b'{"source":"x","seq":null,"note":""}\n', "source"),
        ("keys.json", b'{"key_ids":1,"history":null}', "key_ids"),
        ("header.json", b'{"bundle_version":2}', "version"),
    ],
)
def test_a_malformed_ledger_bundle_raises(
    name: str, content: bytes, message: str
) -> None:
    data = (DIRECTORY / "valid.zip").read_bytes()
    out = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data)) as source,
        zipfile.ZipFile(out, "w") as target,
    ):
        for info in source.infolist():
            target.writestr(
                info, content if info.filename == name else source.read(info)
            )
    with pytest.raises(BundleError, match=message):
        verify_bundle(io.BytesIO(out.getvalue()), verifier=KeyVerifier(TRUSTED))


@pytest.fixture
def keyfile(tmp_path: Path) -> Path:
    path = tmp_path / "keys.txt"
    path.write_text("\n".join(TRUSTED) + "\n", encoding="utf-8")
    return path


def test_the_cli_checks_a_ledger_bundle(
    keyfile: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    document = load(DIRECTORY / "valid.json")
    checkpoint = tmp_path / "head.note"
    checkpoint.write_text(document["options"]["checkpoints"][0], encoding="utf-8")
    bundle = str(DIRECTORY / "valid.zip")
    args = ["verify-bundle", bundle, "--keys", str(keyfile)]
    assert cli_main([*args, "--checkpoint", str(checkpoint), "--require-anchor"]) == 0
    assert "VALID (ANCHORED), verified to entry 6" in capsys.readouterr().out
    assert cli_main([*args, "--json"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["notes"] == [
        {
            "kind": "UNANCHORED_TAIL",
            "detail": printed["notes"][0]["detail"],
            "seq": 5,
            "count": 2,
        }
    ]
    failed = str(DIRECTORY / "payload-missing.zip")
    assert cli_main(["verify-bundle", failed, "--keys", str(keyfile), "--json"]) == 1
    printed = json.loads(capsys.readouterr().out)
    assert printed["failures"][0]["kind"] == "PAYLOAD_MISSING"
    assert "entry_id" in printed["failures"][0]
    assert cli_main([*args, "--system-severity", "30"]) == 2
    assert "audit bundles" in capsys.readouterr().err


def test_the_cli_requires_the_restores_checkpoint_signed(
    keyfile: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``--require-signatures`` covers the checkpoint inside
    ``ledger.restored``: signed by no trusted key, it fails, where without
    it it is noted; unsigned, it fails with trusted keys alone."""
    bundle = str(DIRECTORY / "restore-unknown-key.zip")
    args = ["verify-bundle", bundle, "--keys", str(keyfile), "--json"]
    assert cli_main(args) == 0
    noted = json.loads(capsys.readouterr().out)
    assert "UNCHECKED_SIGNATURES" in [n["kind"] for n in noted["notes"]]
    assert cli_main([*args, "--require-signatures"]) == 1
    failed = json.loads(capsys.readouterr().out)
    assert [f["kind"] for f in failed["failures"]] == ["RESTORE_MISMATCH"]
    unsigned = str(DIRECTORY / "restore-unsigned.zip")
    assert cli_main(["verify-bundle", unsigned, "--keys", str(keyfile)]) == 1


def test_the_cli_checks_a_ledger_bundle_without_sqlalchemy(keyfile: Path) -> None:
    code = textwrap.dedent(
        f"""
        import runpy, sys
        sys.modules["sqlalchemy"] = None  # importing it now raises
        sys.argv = ["audit_trail.integrity", "verify-bundle",
                    {str(DIRECTORY / "erased.zip")!r}, "--keys", {str(keyfile)!r}]
        try:
            runpy.run_module("audit_trail.integrity", run_name="__main__")
        except SystemExit as exc:
            loaded = sorted(m for m in sys.modules if m.startswith("sqlalchemy.")
                            or (m == "sqlalchemy" and sys.modules[m] is not None))
            print("loaded:", loaded)
            sys.exit(exc.code)
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "VALID_WITH_NOTES" in result.stdout
    assert "verified to entry 7" in result.stdout
    assert "loaded: []" in result.stdout


def test_the_report_is_a_ledger_report() -> None:
    report = verify_bundle(DIRECTORY / "valid.zip", verifier=KeyVerifier(TRUSTED))
    assert isinstance(report, LedgerReport)
    assert report.head.chain == CHAIN
