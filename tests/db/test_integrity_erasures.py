"""The erasure journal and its replay after a restore, on PostgreSQL.

The restore is simulated inside the test database: the audit tables, the
block table and their identity sequences are copied aside (the backup), and
later truncated and filled from the copy again (the restore). The server's
transaction ids carry on, as after a point-in-time recovery, so the
restored chain is declared a fork before the erasures are re-applied.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, MetaData, text
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from audit_trail import (
    AuditContext,
    Audited,
    AuditEvent,
    AuditOptions,
    AuditTrail,
    Severity,
    event,
    migrations,
)
from audit_trail.diff import ERASED, object_id_for
from audit_trail.integrity import (
    Checkpoint,
    JournalRefusedError,
    KeyHistory,
    KeyWindow,
    NoteError,
    UncommittedRow,
    aerasure_journal,
    aexport_checkpoint,
    areapply_erasures,
    declare_fork,
    erasure_journal,
    export_checkpoint,
    prepare_checkpoint,
    reapply_erasures,
    record_checkpoint,
)
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._checkpoint import HEADER, HEADER_V2
from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._journal import ErasureJournal, stamped_rows
from audit_trail.integrity._options import Integrity
from audit_trail.integrity._seal import block_table
from audit_trail.integrity._verify import NoteKind, VerificationReport
from audit_trail.integrity._verify_db import verify
from tests.db.listener_support import Env, make_env

pytestmark = pytest.mark.filterwarnings("ignore:Did not recognize type 'xid8'")

SEALER = Ed25519Signer.from_seed("audit.example/sealer-2026", bytes(range(32)))
STRANGER = Ed25519Signer.from_seed("audit.example/other", bytes(range(1, 33)))
KEYS = Ed25519Verifier([SEALER.vkey])

ANN = AuditContext(
    actor_type="user",
    actor_id="ann",
    actor_label="Ann",
    remote_addr="192.0.2.7",
    user_agent="Firefox",
)


class JournalEvent(AuditEvent):
    NOTED = event("journal_test.noted", Severity.INFO)


@dataclass
class Models:
    Doc: Any


@pytest.fixture
def models(engine: Engine, schema: str) -> Models:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Doc(Base, Audited):
        __tablename__ = "doc"
        id: Mapped[int] = mapped_column(primary_key=True)
        title: Mapped[str] = mapped_column(default="")

        __audit__ = AuditOptions(label=lambda doc: doc.title)

    Base.metadata.create_all(engine)
    return Models(Doc)


@pytest.fixture
def env(engine: Engine, schema: str, models: Models) -> Iterator[Env]:
    """Integrity on, the chain started, a document's history written and sealed."""
    built = make_env(
        engine,
        schema,
        events=[JournalEvent],
        severities=Severity,
        integrity=Integrity(),
        allow_scrub=True,
    )
    with engine.begin() as conn:
        migrations.write_genesis(conn, built.trail.tables, signer=SEALER)
    write_doc(built, models, 1)
    seal(built)
    yield built
    built.trail.dispose()


def write_doc(env: Env, models: Models, doc_id: int) -> None:
    with env.trail.context(ANN), env.factory() as session:
        session.add(models.Doc(id=doc_id, title="Private title"))
        session.commit()
        doc = session.get(models.Doc, doc_id)
        assert doc is not None
        doc.title = "Another private title"
        env.trail.log(session, JournalEvent.NOTED, obj=doc, payload={"note": "x"})
        session.commit()


def seal(env: Env) -> None:
    result = env.trail.maintenance.seal(signer=SEALER)
    assert result.skipped is None


def scrub_doc(env: Env, models: Models, doc_id: int = 1) -> None:
    env.trail.scrub("Doc", object_id_for(models.Doc, doc_id), reason="legal_request")
    env.trail.scrub_actor("ann", reason="legal_request")


def export(env: Env, **options: Any) -> Checkpoint:
    with env.engine.connect() as conn:
        return export_checkpoint(conn, env.trail.tables, signer=SEALER, **options)


def journal_of(env: Env, **options: Any) -> ErasureJournal:
    with env.engine.connect() as conn:
        return erasure_journal(conn, env.trail.tables, **options)


def reapply(env: Env, journal: Any, checkpoint: Any, **options: Any) -> Any:
    options.setdefault("verifier", KEYS)
    with env.engine.connect() as conn:
        return reapply_erasures(
            conn, env.trail.tables, journal, checkpoint=checkpoint, **options
        )


def run(env: Env, **options: Any) -> VerificationReport:
    return verify(env.engine, env.trail.tables, **options)


def doc_rows(env: Env) -> list[Any]:
    return [r for r in env.activities() if r["object_type"] == "Doc"]


def is_erased(env: Env) -> bool:
    docs = doc_rows(env)
    assert docs
    for row in docs:
        if row["object_label"] is not None:
            return False
        for change in (row["data"].get("changes") or {}).values():
            if any(v not in (None, ERASED) for v in change):
                return False
        if any(k in row["data"]["context"] for k in ("actor_label", "remote_addr")):
            return False
    return all(row["actor_label"] is None for row in env.transactions())


# -- backup and restore ----------------------------------------------------------


def _audit_tables(env: Env) -> list[str]:
    tables = env.trail.tables
    return [
        f'"{t.schema}"."{t.name}"'
        for t in (tables.transaction, tables.activity, block_table(tables))
    ]


Sequences = list[tuple[str, int]]


def backup(env: Env) -> Sequences:
    """Copy the audit tables aside; the values of their schema's sequences."""
    schema = env.trail.tables.activity.schema
    with env.engine.begin() as conn:
        for number, name in enumerate(_audit_tables(env)):
            conn.execute(
                text(f'CREATE TABLE "{schema}".backup_{number} AS SELECT * FROM {name}')
            )
        rows = conn.execute(
            text(
                "SELECT format('%I.%I', schemaname, sequencename), last_value "
                "FROM pg_sequences WHERE schemaname = :schema "
                "AND last_value IS NOT NULL"
            ),
            {"schema": schema},
        ).all()
    return [(str(name), int(value)) for name, value in rows]


def restore(env: Env, sequences: Sequences) -> None:
    """Replace the audit tables and their sequences with the backup."""
    schema = env.trail.tables.activity.schema
    names = _audit_tables(env)
    with env.engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {', '.join(names)}"))
        for number, name in enumerate(names):
            conn.execute(
                text(
                    f"INSERT INTO {name} OVERRIDING SYSTEM VALUE "
                    f'SELECT * FROM "{schema}".backup_{number}'
                )
            )
        for sequence, value in sequences:
            conn.execute(
                text("SELECT setval(:name, :value)"),
                {"name": sequence, "value": value},
            )


# -- the restore -----------------------------------------------------------------


def test_erasures_survive_a_restore(env: Env, models: Models) -> None:
    last_good = export(env)
    sequences = backup(env)
    scrub_doc(env, models)
    seal(env)
    assert is_erased(env)
    journal = journal_of(env)
    assert journal.erasures
    assert {r for e in journal.erasures for r in e.reasons} == {"legal_request"}
    checkpoint = export(env, journal=journal)
    assert checkpoint.text.startswith(HEADER_V2 + "\n")
    assert checkpoint.journal == journal.commitment
    note, journal_text = checkpoint.to_note(), journal.to_json()
    assert run(env, checkpoints=[note], verifier=KEYS).failures == []

    restore(env, sequences)
    assert not is_erased(env)
    with env.engine.connect() as conn:
        declare_fork(
            conn, env.trail.tables, last_good, reason="restored", signer=SEALER
        )
    result = reapply(env, journal_text, note)
    assert result.activity_rows > 0
    assert result.transaction_rows > 0
    assert (result.outside, result.missing, result.mismatched) == ((), (), ())
    assert is_erased(env)

    seal(env)
    report = run(env, checkpoints=[last_good.to_note(), note], verifier=KEYS)
    assert report.failures == []
    assert NoteKind.FORKED in report.kinds()
    reapplied = [
        r["data"]["payload"]
        for r in env.activities()
        if r["verb"] == "audit.scrubbed"
        and r["data"]["payload"].get("reason") == "audit.restore_reapply"
    ]
    assert {p["operation"] for p in reapplied} == {"scrub", "scrub_actor"}
    assert all(p["reapplies"]["reasons"] == ["legal_request"] for p in reapplied)
    # A journal taken now, for the next restore, keeps the original reasons.
    reasons = {r for e in journal_of(env).erasures for r in e.reasons}
    assert reasons == {"legal_request"}

    again = reapply(env, journal_text, note)
    assert (again.activity_rows, again.transaction_rows) == (0, 0)
    assert again.already_erased == journal.rows


def test_a_journal_without_a_restore_changes_nothing(env: Env, models: Models) -> None:
    scrub_doc(env, models)
    seal(env)
    journal = journal_of(env)
    checkpoint = export(env, journal=journal)
    result = reapply(env, journal, checkpoint)
    assert result.shared_to == checkpoint.seq
    assert (result.activity_rows, result.transaction_rows) == (0, 0)
    assert result.already_erased == journal.rows


def restore_unsealed_scrub(
    env: Env, models: Models
) -> tuple[ErasureJournal, Checkpoint]:
    """A scrub of rows not sealed yet when the journal was built, undone.

    The backup holds document 2 unsealed; the restore brings it back
    unerased, and the fork's closing seal seals it in the new incarnation.
    """
    last_good = export(env)
    write_doc(env, models, 2)
    sequences = backup(env)
    env.trail.scrub("Doc", object_id_for(models.Doc, 2), reason="retention")
    journal = journal_of(env)
    assert journal.rows
    assert all(row.seq is None for e in journal.erasures for row in e.rows)
    checkpoint = export(env, journal=journal)
    restore(env, sequences)
    with env.engine.connect() as conn:
        declare_fork(
            conn, env.trail.tables, last_good, reason="restored", signer=SEALER
        )
    return journal, checkpoint


def labels_of(env: Env, models: Models, doc_id: int) -> list[Any]:
    object_id = object_id_for(models.Doc, doc_id)
    return [r["object_label"] for r in doc_rows(env) if r["object_id"] == object_id]


def test_rows_not_sealed_in_the_shared_prefix_are_left_alone(
    env: Env, models: Models
) -> None:
    journal, checkpoint = restore_unsealed_scrub(env, models)
    result = reapply(env, journal, checkpoint)
    assert len(result.outside) == journal.rows
    assert result.unproven == ()
    assert (result.activity_rows, result.transaction_rows) == (0, 0)
    assert all(label is not None for label in labels_of(env, models, 2))


def test_include_unproven_erases_rows_outside_the_prefix(
    env: Env, models: Models
) -> None:
    journal, checkpoint = restore_unsealed_scrub(env, models)
    result = reapply(env, journal, checkpoint, include_unproven=True)
    assert len(result.unproven) == journal.rows
    assert (result.outside, result.missing, result.mismatched) == ((), (), ())
    assert result.activity_rows == journal.rows
    assert set(labels_of(env, models, 2)) == {None}
    assert all(label is not None for label in labels_of(env, models, 1))
    reapplied = [
        r["data"]["payload"]
        for r in env.activities()
        if r["verb"] == "audit.scrubbed"
        and r["data"]["payload"].get("reason") == "audit.restore_reapply"
    ]
    assert [p["reapplies"]["unproven"] for p in reapplied] == [True]
    assert reapplied[0]["reapplies"]["reasons"] == ["retention"]
    seal(env)
    report = run(env, checkpoints=[checkpoint.to_note()], verifier=KEYS)
    assert report.failures == []
    again = reapply(env, journal, checkpoint, include_unproven=True)
    assert again.unproven == ()
    assert again.already_erased == journal.rows


def test_include_unproven_leaves_a_row_whose_values_changed(
    env: Env, models: Models
) -> None:
    journal, checkpoint = restore_unsealed_scrub(env, models)
    activity = env.trail.tables.activity
    noted = next(
        r
        for r in doc_rows(env)
        if r["verb"] == JournalEvent.NOTED.value
        and r["object_id"] == object_id_for(models.Doc, 2)
    )
    with env.engine.begin() as conn:
        conn.execute(
            activity.update()
            .where(activity.c.id == noted["id"])
            .values(
                data=activity.c.data.op("||")(
                    text("""'{"payload": {"note": "y"}}'::jsonb""")
                )
            )
        )
    result = reapply(env, journal, checkpoint, include_unproven=True)
    assert [row.id for row in result.mismatched] == [noted["id"]]
    assert len(result.unproven) == journal.rows - 1
    assert {r["object_label"] for r in doc_rows(env) if r["id"] == noted["id"]} != {
        None
    }


def test_since_limits_the_journal(env: Env, models: Models) -> None:
    scrub_doc(env, models)
    seal(env)
    assert journal_of(env).erasures
    later = journal_of(env, since=datetime.now(UTC) + timedelta(days=1))
    assert later.erasures == ()
    assert [seq for seq, _ in later.blocks] == [1]
    with pytest.raises(ValueError, match="timezone-aware"):
        journal_of(env, since=datetime(2026, 1, 1))


def test_a_version_1_journal_from_0_5_0_still_verifies_and_reapplies(
    env: Env, models: Models
) -> None:
    # A journal of 0.5.0 is the version 1 form of the same scrubs, and its
    # checkpoint commits to that form.
    last_good = export(env)
    sequences = backup(env)
    scrub_doc(env, models)
    seal(env)
    old = replace(journal_of(env), version=1)
    checkpoint = export(env, journal=old)
    note, journal_text = checkpoint.to_note(), old.to_json()
    assert '"uncommitted"' not in journal_text
    assert journal_text.endswith('"v":1}')
    assert checkpoint.journal == old.commitment
    assert run(env, checkpoints=[note], verifier=KEYS).failures == []

    restore(env, sequences)
    with env.engine.connect() as conn:
        declare_fork(
            conn, env.trail.tables, last_good, reason="restored", signer=SEALER
        )
    result = reapply(env, journal_text, note, include_uncommitted=True)
    assert result.activity_rows > 0
    assert (result.outside, result.missing, result.mismatched) == ((), (), ())
    assert result.uncommitted == ()
    assert is_erased(env)
    # The version 2 journal of the same scrubs does not match the checkpoint.
    with pytest.raises(JournalRefusedError, match="another erasure journal"):
        reapply(env, replace(old, version=2), note)


# -- rows without commitments ----------------------------------------------------


@pytest.fixture
def upgraded(engine: Engine, schema: str, models: Models) -> Iterator[Env]:
    """An install upgraded to integrity, with rows written before it.

    Documents 1 and 3 were written before integrity was added, so their
    rows have no commitments and a ``NULL`` ``xid``; document 1 was edited
    since, and document 2 written, with integrity. Everything is sealed.
    """
    old = make_env(engine, schema, events=[JournalEvent], severities=Severity)
    try:
        write_doc(old, models, 1)
        write_doc(old, models, 3)
        with engine.begin() as conn:
            migrations.add_integrity(conn, old.trail.tables)
    finally:
        old.trail.dispose()
    trail = AuditTrail(
        engine,
        schema=schema,
        events=[JournalEvent],
        severities=Severity,
        integrity=Integrity(),
        allow_scrub=True,
    )
    factory = sessionmaker(engine)
    trail.install(factory)
    built = Env(engine, trail, factory)
    with engine.begin() as conn:
        migrations.write_genesis(conn, trail.tables, signer=SEALER)
    write_doc(built, models, 2)
    with trail.context(ANN), factory() as session:
        doc = session.get(models.Doc, 1)
        assert doc is not None
        doc.title = "Edited with integrity"
        session.commit()
    seal(built)
    yield built
    trail.dispose()


def uncommitted_of(journal: ErasureJournal) -> list[UncommittedRow]:
    return [row for erasure in journal.erasures for row in erasure.uncommitted]


def reapplied_payloads(env: Env) -> list[Any]:
    return [
        r["data"]["payload"]
        for r in env.activities()
        if r["verb"] == "audit.scrubbed"
        and r["data"]["payload"].get("reason") == "audit.restore_reapply"
    ]


def test_a_scrub_lists_the_rows_it_could_not_stamp(
    upgraded: Env, models: Models
) -> None:
    upgraded.trail.scrub("Doc", object_id_for(models.Doc, 3), reason="retention")
    (record,) = [r for r in upgraded.activities() if r["verb"] == "audit.scrubbed"]
    payload = record["data"]["payload"]
    old = sorted(r["id"] for r in doc_rows(upgraded) if r["xid"] is None)
    doc3 = [
        r["id"]
        for r in doc_rows(upgraded)
        if r["object_id"] == object_id_for(models.Doc, 3)
        and r["verb"] != "audit.scrubbed"
    ]
    assert payload["activity_rows"] == len(doc3) == 3
    assert payload["stamped_activity_rows"] == 0
    assert payload["uncommitted"] == {"activity": [[i, None] for i in sorted(doc3)]}
    assert set(doc3) <= set(old)

    journal = journal_of(upgraded)
    (erasure,) = journal.erasures
    assert erasure.rows == ()
    assert erasure.reasons == ("retention",)
    assert [(r.table, r.id, r.xid) for r in erasure.uncommitted] == [
        ("activity", i, None) for i in sorted(doc3)
    ]
    assert all(r.groups == ("changes", "label", "payload") for r in erasure.uncommitted)


def test_an_upgraded_install_gets_its_erasures_back_after_a_restore(
    upgraded: Env, models: Models
) -> None:
    env = upgraded
    last_good = export(env)
    sequences = backup(env)
    env.trail.scrub("Doc", object_id_for(models.Doc, 3), reason="legal_request")
    seal(env)
    assert set(labels_of(env, models, 3)) == {None}
    journal = journal_of(env)
    assert len(uncommitted_of(journal)) == journal.rows == 3
    checkpoint = export(env, journal=journal)
    note, journal_text = checkpoint.to_note(), journal.to_json()
    assert run(env, checkpoints=[note], verifier=KEYS).failures == []

    restore(env, sequences)
    assert None not in labels_of(env, models, 3)
    with env.engine.connect() as conn:
        declare_fork(
            conn, env.trail.tables, last_good, reason="restored", signer=SEALER
        )
    # Without the flag they are left alone, and listed.
    result = reapply(env, journal_text, note)
    assert sorted(r.id for r in result.outside) == sorted(
        r.id for r in uncommitted_of(journal)
    )
    assert (result.activity_rows, result.uncommitted) == (0, ())
    assert None not in labels_of(env, models, 3)

    result = reapply(env, journal_text, note, include_uncommitted=True)
    assert (result.outside, result.missing, result.mismatched) == ((), (), ())
    assert len(result.uncommitted) == result.activity_rows == 3
    assert set(labels_of(env, models, 3)) == {None}
    (payload,) = reapplied_payloads(env)
    assert payload["reapplies"]["uncommitted"] is True
    assert payload["reapplies"]["reasons"] == ["legal_request"]
    assert payload["stamped_activity_rows"] == 0
    assert len(payload["uncommitted"]["activity"]) == 3

    seal(env)
    report = run(env, checkpoints=[last_good.to_note(), note], verifier=KEYS)
    assert report.failures == []
    # A journal taken now lists them for the next restore, with the reason.
    later = journal_of(env)
    assert {(r.table, r.id) for r in uncommitted_of(later)} == {
        (r.table, r.id) for r in uncommitted_of(journal)
    }
    assert {r for e in later.erasures for r in e.reasons} == {"legal_request"}

    again = reapply(env, journal_text, note, include_uncommitted=True)
    assert (again.activity_rows, again.uncommitted) == (0, ())
    assert again.already_erased == journal.rows


def test_a_mixed_scrub_is_reapplied_whole(upgraded: Env, models: Models) -> None:
    env = upgraded
    last_good = export(env)
    sequences = backup(env)
    scrub_doc(env, models)
    seal(env)
    journal = journal_of(env)
    stamped = journal.rows - len(uncommitted_of(journal))
    tables = {(r.table, r.groups) for r in uncommitted_of(journal)}
    assert tables == {
        ("activity", ("changes", "label", "payload")),
        ("activity", ("actor",)),
        ("transaction", ("actor",)),
    }
    # Each scrub erased rows with commitments and rows without.
    assert all(e.rows and e.uncommitted for e in journal.erasures)
    checkpoint = export(env, journal=journal)
    restore(env, sequences)
    with env.engine.connect() as conn:
        declare_fork(
            conn, env.trail.tables, last_good, reason="restored", signer=SEALER
        )
    result = reapply(env, journal, checkpoint, include_uncommitted=True)
    assert (result.outside, result.missing, result.mismatched) == ((), (), ())
    assert len(result.uncommitted) == journal.rows - stamped
    assert set(labels_of(env, models, 1)) == {None}
    transactions = [t for t in env.transactions() if t["actor_id"] == "ann"]
    assert transactions
    assert all(t["actor_label"] is None for t in transactions)
    assert all(
        "actor_label" not in r["data"]["context"]
        for r in env.activities()
        if r["actor_id"] == "ann"
    )
    flags = sorted(
        bool(p["reapplies"].get("uncommitted")) for p in reapplied_payloads(env)
    )
    assert flags == [False, False, True, True]
    seal(env)
    assert run(env, checkpoints=[checkpoint.to_note()], verifier=KEYS).failures == []


def test_an_uncommitted_row_that_changed_is_left_alone(
    upgraded: Env, models: Models
) -> None:
    env = upgraded
    last_good = export(env)
    sequences = backup(env)
    env.trail.scrub("Doc", object_id_for(models.Doc, 3))
    journal = journal_of(env)
    checkpoint = export(env, journal=journal)
    restore(env, sequences)
    with env.engine.connect() as conn:
        declare_fork(
            conn, env.trail.tables, last_good, reason="restored", signer=SEALER
        )
    first, second, third = sorted(uncommitted_of(journal), key=lambda r: r.id)
    activity = env.trail.tables.activity
    with env.engine.begin() as conn:
        conn.execute(
            activity.update().where(activity.c.id == first.id).values(xid=1234)
        )
        conn.execute(activity.delete().where(activity.c.id == second.id))
    result = reapply(env, journal, checkpoint, include_uncommitted=True)
    assert result.mismatched == (first,)
    assert result.missing == (second,)
    assert (result.uncommitted, result.activity_rows) == ((third,), 1)


# -- refusals --------------------------------------------------------------------


@pytest.fixture
def scrubbed(env: Env, models: Models) -> tuple[ErasureJournal, Checkpoint]:
    scrub_doc(env, models)
    seal(env)
    journal = journal_of(env)
    return journal, export(env, journal=journal)


def test_an_untrusted_checkpoint_is_refused(
    env: Env, scrubbed: tuple[ErasureJournal, Checkpoint]
) -> None:
    journal, checkpoint = scrubbed
    unsigned = replace(checkpoint, signatures=())
    with pytest.raises(JournalRefusedError, match="not signed"):
        reapply(env, journal, unsigned)
    stranger = unsigned.signed([STRANGER])
    with pytest.raises(JournalRefusedError, match="UNKNOWN_KEY"):
        reapply(env, journal, stranger)
    with pytest.raises(JournalRefusedError, match="UNKNOWN_KEY"):
        reapply(env, journal, checkpoint, verifier=Ed25519Verifier([STRANGER.vkey]))
    retired = KeyHistory({SEALER.key_id: KeyWindow(valid_from=1, retired_at=2)})
    with pytest.raises(JournalRefusedError, match="outside a window"):
        reapply(env, journal, checkpoint, key_history=retired)
    tampered = checkpoint.to_note().replace('"seq":', '"seq": ', 1)
    with pytest.raises((JournalRefusedError, NoteError, ValueError)):
        reapply(env, journal, tampered)


def test_a_mismatched_journal_is_refused(
    env: Env, scrubbed: tuple[ErasureJournal, Checkpoint]
) -> None:
    journal, checkpoint = scrubbed
    without = replace(checkpoint, signatures=(), journal=None).signed([SEALER])
    assert without.text.startswith(HEADER + "\n")
    with pytest.raises(JournalRefusedError, match="no erasure journal"):
        reapply(env, journal, without)
    kept = journal.erasures[:1]
    named = {1} | {row.seq for erasure in kept for row in erasure.rows}
    other = replace(
        journal,
        erasures=kept,
        blocks=tuple(b for b in journal.blocks if b[0] in named),
    )
    with pytest.raises(JournalRefusedError, match="another erasure journal"):
        reapply(env, other, checkpoint)


def test_a_checkpoint_of_another_chain_is_refused(
    env: Env, scrubbed: tuple[ErasureJournal, Checkpoint]
) -> None:
    journal, checkpoint = scrubbed
    moved = replace(journal, chain="00000000-0000-4000-8000-000000000000")
    forged = replace(
        checkpoint, signatures=(), chain=moved.chain, journal=moved.commitment
    ).signed([SEALER])
    with pytest.raises(JournalRefusedError, match="another chain"):
        reapply(env, moved, forged)


def test_a_chain_that_shares_no_stated_block_is_refused(
    env: Env, scrubbed: tuple[ErasureJournal, Checkpoint]
) -> None:
    journal, checkpoint = scrubbed
    block = block_table(env.trail.tables)
    with env.engine.begin() as conn:
        conn.execute(
            block.update().values(block_hash=bytes(32)).where(block.c.seq >= 1)
        )
    with pytest.raises(JournalRefusedError, match="nothing is proven shared"):
        reapply(env, journal, checkpoint)


def test_export_refuses_a_journal_the_chain_does_not_bear_out(
    env: Env, scrubbed: tuple[ErasureJournal, Checkpoint]
) -> None:
    journal, _ = scrubbed
    seq, _digest = journal.blocks[0]
    wrong = replace(journal, blocks=((seq, bytes(32)), *journal.blocks[1:]))
    before = len(env.activities())
    with pytest.raises(ValueError, match="as the chain does not"):
        export(env, journal=wrong)
    other = replace(journal, chain="00000000-0000-4000-8000-000000000000")
    with pytest.raises(ValueError, match="another chain"):
        export(env, journal=other)
    assert len(env.activities()) == before


def test_prepare_and_record_a_checkpoint_with_a_journal(
    env: Env, scrubbed: tuple[ErasureJournal, Checkpoint]
) -> None:
    journal, _ = scrubbed
    with env.engine.connect() as conn:
        statement = prepare_checkpoint(
            conn, env.trail.tables, verify={"verifier": KEYS}, journal=journal
        )
    assert statement.journal == journal.commitment
    signed = statement.signed([SEALER])
    with env.engine.connect() as conn:
        recorded = record_checkpoint(conn, env.trail.tables, signed, verifier=KEYS)
    assert recorded.created
    note = signed.to_note()
    assert Checkpoint.from_note(note) == signed
    assert run(env, checkpoints=[note], verifier=KEYS).failures == []
    result = reapply(env, journal, note)
    assert result.already_erased == journal.rows


# -- reasons ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "reason",
    [
        "the customer asked by e-mail on Monday",
        "Legal_request",
        "",
        "x" * 65,
        "audit.restore_reapply",
        "retention\n",
    ],
)
def test_a_reason_that_is_not_a_code_is_refused(
    env: Env, models: Models, reason: str
) -> None:
    before = len(env.activities())
    with pytest.raises(ValueError, match="reason"):
        env.trail.scrub("Doc", object_id_for(models.Doc, 1), reason=reason)
    with pytest.raises(ValueError, match="reason"):
        env.trail.scrub_actor("ann", reason=reason)
    assert len(env.activities()) == before


def test_the_reason_is_stored_in_the_scrub_record(env: Env, models: Models) -> None:
    env.trail.scrub("Doc", object_id_for(models.Doc, 1), reason="retention")
    env.trail.scrub_actor("ann")
    payloads = [
        r["data"]["payload"] for r in env.activities() if r["verb"] == "audit.scrubbed"
    ]
    assert payloads[0]["reason"] == "retention"
    assert "reason" not in payloads[1]


def test_a_scrub_record_is_what_0_7_wrote(env: Env, models: Models) -> None:
    # The bytes 0.7.0 stores for this scrub: a scrub of rows without a state
    # adds no key to its record.
    env.trail.scrub("Doc", object_id_for(models.Doc, 1), reason="legal_request")
    (record,) = [r for r in env.activities() if r["verb"] == "audit.scrubbed"]
    assert canonical(record["data"]["payload"]) == (
        b'{"activity_rows":3,"include_targets":true,"object_id":"1",'
        b'"object_type":"Doc","operation":"scrub","reason":"legal_request",'
        b'"scope_ids":null,"since":null,"stamped_activity_rows":3}'
    )


# -- async -----------------------------------------------------------------------


async def test_the_async_forms(
    env: Env, models: Models, async_engine: AsyncEngine
) -> None:
    scrub_doc(env, models)
    seal(env)
    tables = env.trail.tables
    async with async_engine.connect() as conn:
        journal = await aerasure_journal(conn, tables)
        checkpoint = await aexport_checkpoint(
            conn, tables, signer=SEALER, journal=journal
        )
        result = await areapply_erasures(
            conn,
            tables,
            journal,
            checkpoint=checkpoint,
            verifier=KEYS,
            include_uncommitted=True,
        )
    assert result.already_erased == journal.rows


# -- the index -------------------------------------------------------------------


def test_the_journal_scan_uses_the_erased_index(env: Env, models: Models) -> None:
    scrub_doc(env, models)
    schema = env.trail.tables.activity.schema
    for table in (env.trail.tables.activity, env.trail.tables.transaction):
        statement = stamped_rows(table).compile(
            env.engine, compile_kwargs={"literal_binds": True}
        )
        with env.engine.begin() as conn:
            # The tables are tiny; without this a sequential scan is cheaper.
            conn.execute(text("SET LOCAL enable_seqscan = off"))
            plan = "\n".join(conn.execute(text(f"EXPLAIN {statement}")).scalars().all())
            # A partition's index of the partial index is named by PostgreSQL.
            used = set(re.findall(r"Index Scan (?:on|using) (\S+)", plan))
            definitions = (
                conn.execute(
                    text(
                        "SELECT indexdef FROM pg_indexes "
                        "WHERE schemaname = :schema AND indexname = ANY(:names)"
                    ),
                    {"schema": schema, "names": sorted(used)},
                )
                .scalars()
                .all()
            )
        assert "Seq Scan" not in plan, plan
        assert used, plan
        assert len(definitions) == len(used)
        assert all(
            d.endswith("WHERE (seal_erased IS NOT NULL)") for d in definitions
        ), definitions
