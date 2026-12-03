"""``data.state`` with integrity, on PostgreSQL.

The state is an optional activity group: committed only on rows that have
it, erased and stamped by ``scrub()`` only there, carried by the erasure
journal and re-applied after a restore, and exported in bundle version 2.
Rows without a state commit, scrub, journal and export as 0.7 wrote them.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, MetaData
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from audit_trail import Audited, AuditOptions, Severity, migrations
from audit_trail.diff import ERASED, object_id_for
from audit_trail.integrity import (
    BlockRange,
    Status,
    declare_fork,
    export_bundle,
    verify_bundle,
)
from audit_trail.integrity._cli import main
from audit_trail.integrity._options import Integrity
from audit_trail.integrity._seal import block_table
from audit_trail.integrity._verify import NoteKind
from tests.db.listener_support import Env, make_env
from tests.db.test_integrity_erasures import (
    ANN,
    KEYS,
    SEALER,
    backup,
    export,
    journal_of,
    reapply,
    restore,
    run,
    seal,
)

pytestmark = pytest.mark.filterwarnings("ignore:Did not recognize type 'xid8'")

SCRUB_GROUPS = {"label", "changes", "payload"}


@dataclass
class Models:
    Doc: Any
    Note: Any


@pytest.fixture
def models(engine: Engine, schema: str) -> Models:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Doc(Base, Audited):
        __tablename__ = "state_doc"
        id: Mapped[int] = mapped_column(primary_key=True)
        title: Mapped[str] = mapped_column(default="")
        owner: Mapped[str] = mapped_column(default="")

        __audit__ = AuditOptions(label=lambda d: d.title, record_state="always")

    class Note(Base, Audited):
        __tablename__ = "state_note"
        id: Mapped[int] = mapped_column(primary_key=True)
        title: Mapped[str] = mapped_column(default="")

        __audit__ = AuditOptions(label=lambda n: n.title)

    Base.metadata.create_all(engine)
    return Models(Doc, Note)


@pytest.fixture
def env(engine: Engine, schema: str, models: Models) -> Iterator[Env]:
    """Integrity on, the chain started, a document with a state and a note
    without one written and sealed."""
    built = make_env(
        engine, schema, severities=Severity, integrity=Integrity(), allow_scrub=True
    )
    with engine.begin() as conn:
        migrations.write_genesis(conn, built.trail.tables, signer=SEALER)
    with built.trail.context(ANN), built.factory() as session:
        session.add(models.Doc(id=1, title="Private", owner="ann@example.com"))
        session.add(models.Note(id=1, title="Private note"))
        session.commit()
        doc = session.get(models.Doc, 1)
        assert doc is not None
        doc.title = "Still private"
        session.commit()
    seal(built)
    yield built
    built.trail.dispose()


def rows_of(env: Env, object_type: str) -> list[Any]:
    return [
        r
        for r in env.activities()
        if r["object_type"] == object_type and r["verb"].startswith("entity.")
    ]


def scrub(env: Env, models: Models, model: str) -> None:
    cls = getattr(models, model)
    env.trail.scrub(model, object_id_for(cls, 1), reason="legal_request")


def scrub_payloads(env: Env) -> list[dict[str, Any]]:
    return [
        r["data"]["payload"] for r in env.activities() if r["verb"] == "audit.scrubbed"
    ]


def state_erased(env: Env) -> bool:
    docs = rows_of(env, "Doc")
    assert docs
    return all(set(r["data"]["state"].values()) == {ERASED} for r in docs)


def test_a_state_is_committed_only_where_it_is(env: Env) -> None:
    docs, notes = rows_of(env, "Doc"), rows_of(env, "Note")
    assert len(docs) == 2
    for row in docs:
        assert row["data"]["state"]["owner"] == "ann@example.com"
        assert "state" in row["seal_commitments"]
        assert "state" in row["seal_salts"]
    for row in notes:
        assert "state" not in row["data"]
        assert "state" not in row["seal_commitments"]
    assert run(env, verifier=KEYS).failures == []


def test_scrub_erases_the_state_and_the_chain_still_verifies(
    env: Env, models: Models
) -> None:
    scrub(env, models, "Doc")
    scrub(env, models, "Note")
    seal(env)
    assert state_erased(env)
    for row in rows_of(env, "Doc"):
        assert set(row["seal_erased"]) == {*SCRUB_GROUPS, "state"}
        assert "state" not in row["seal_salts"]
        assert set(row["data"]["state"]) == {"id", "title", "owner"}
    for row in rows_of(env, "Note"):
        # Stamped as before the group existed.
        assert set(row["seal_erased"]) == SCRUB_GROUPS
    doc_record, note_record = scrub_payloads(env)
    assert doc_record["stamped_activity_rows"] == 2
    assert doc_record["stamped_state_rows"] == 2
    assert "stamped_state_rows" not in note_record
    report = run(env, verifier=KEYS)
    assert report.failures == []
    assert NoteKind.ERASED in report.kinds()


def test_a_scrub_is_not_run_again(env: Env, models: Models) -> None:
    scrub(env, models, "Doc")
    scrub(env, models, "Note")
    before = env.activities()
    result = env.trail.scrub("Doc", object_id_for(models.Doc, 1))
    assert result.activity_rows == 0
    unchanged = [r for r in env.activities() if r["verb"] != "audit.scrubbed"]
    assert unchanged == [r for r in before if r["verb"] != "audit.scrubbed"]


def test_state_erasures_survive_a_restore(env: Env, models: Models) -> None:
    last_good = export(env)
    sequences = backup(env)
    scrub(env, models, "Doc")
    scrub(env, models, "Note")
    seal(env)
    journal = journal_of(env)
    groups = {r.id: set(r.groups) for e in journal.erasures for r in e.rows}
    for row in rows_of(env, "Doc"):
        assert groups[row["id"]] == {*SCRUB_GROUPS, "state"}
    for row in rows_of(env, "Note"):
        assert groups[row["id"]] == SCRUB_GROUPS
    checkpoint = export(env, journal=journal)
    note, text = checkpoint.to_note(), journal.to_json()

    restore(env, sequences)
    assert not state_erased(env)
    with env.engine.connect() as conn:
        declare_fork(
            conn, env.trail.tables, last_good, reason="restored", signer=SEALER
        )
    result = reapply(env, text, note)
    assert result.activity_rows == 3
    assert (result.outside, result.missing, result.mismatched) == ((), (), ())
    assert state_erased(env)
    for row in rows_of(env, "Doc"):
        assert set(row["seal_erased"]) == {*SCRUB_GROUPS, "state"}
    for row in rows_of(env, "Note"):
        assert set(row["seal_erased"]) == SCRUB_GROUPS
    reapplied = [
        p for p in scrub_payloads(env) if p.get("reason") == "audit.restore_reapply"
    ]
    # One entry per original scrub: the document's two state stamps, and the
    # note's none, without the key.
    assert sorted(p.get("stamped_state_rows", 0) for p in reapplied) == [0, 2]

    seal(env)
    report = run(env, checkpoints=[last_good.to_note(), note], verifier=KEYS)
    assert report.failures == []
    again = reapply(env, text, note)
    assert again.activity_rows == 0
    assert again.already_erased == journal.rows


def test_a_journal_without_a_restore_changes_nothing(env: Env, models: Models) -> None:
    # Rows scrubbed as 0.7 scrubbed them (no state) and rows with a state.
    scrub(env, models, "Doc")
    scrub(env, models, "Note")
    seal(env)
    journal = journal_of(env)
    result = reapply(env, journal, export(env, journal=journal))
    assert result.activity_rows == 0
    assert result.already_erased == journal.rows


# -- bundles -----------------------------------------------------------------------


def head(env: Env) -> int:
    with env.engine.connect() as conn:
        seqs = conn.execute(block_table(env.trail.tables).select()).all()
    return max(int(row.seq) for row in seqs)


def bundle_version(path: Path) -> tuple[int, int]:
    with zipfile.ZipFile(path) as archive:
        header = json.loads(archive.read("header.json"))
        manifest = archive.read("manifest.note").decode().split("\n")[1]
    return header["bundle_version"], json.loads(manifest)["bundle_version"]


def test_a_bundle_with_state_is_version_2(
    env: Env, models: Models, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scrub(env, models, "Doc")
    seal(env)
    path = tmp_path / "state.zip"
    export_bundle(env.engine, env.trail.tables, path, BlockRange(1, head(env)))
    assert bundle_version(path) == (2, 2)
    report = verify_bundle(path, verifier=KEYS)
    assert report.status is Status.VALID_WITH_NOTES
    assert report.failures == []
    keys = tmp_path / "keys.txt"
    keys.write_text(f"{SEALER.vkey}\n")
    assert main(["verify-bundle", str(path), "--keys", str(keys)]) == 0
    capsys.readouterr()


def test_a_bundle_without_state_is_version_1(
    env: Env, models: Models, tmp_path: Path
) -> None:
    # A later block that seals only rows without a state.
    with env.trail.context(ANN), env.factory() as session:
        session.add(models.Note(id=2, title="Another note"))
        session.commit()
    seal(env)
    last = head(env)
    for scope, include in ((BlockRange(last, last), "both"), (None, "transaction")):
        path = tmp_path / f"{include}.zip"
        export_bundle(
            env.engine,
            env.trail.tables,
            path,
            scope or BlockRange(1, last),
            include=include,  # type: ignore[arg-type]
        )
        assert bundle_version(path) == (1, 1)
        assert verify_bundle(path, verifier=KEYS).failures == []


def test_a_bundle_in_memory_round_trips(env: Env) -> None:
    out = io.BytesIO()
    export_bundle(env.engine, env.trail.tables, out, BlockRange(1, head(env)))
    report = verify_bundle(io.BytesIO(out.getvalue()), verifier=KEYS)
    assert report.status is Status.VALID
