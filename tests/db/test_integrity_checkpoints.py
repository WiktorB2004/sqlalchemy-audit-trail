"""Two-phase checkpoints, key history, runs after a report, and the async
forms, on PostgreSQL."""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from typing import Any

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy import event as sa_event
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import AuditEvent, Severity, event, migrations
from audit_trail.integrity import (
    CheckpointRefusedError,
    KeyHistory,
    KeyWindow,
    NoteError,
    adeclare_fork,
    aexport_checkpoint,
    aprepare_checkpoint,
    arecord_checkpoint,
    averify,
    declare_fork,
    prepare_checkpoint,
    record_checkpoint,
)
from audit_trail.integrity._block import parse_body
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._options import Integrity
from audit_trail.integrity._seal import block_table
from audit_trail.integrity._verify import (
    Anchor,
    FailureKind,
    Finding,
    NoteKind,
    Status,
    VerificationReport,
)
from audit_trail.integrity._verify_db import verify
from tests.db.listener_support import Env, make_env

pytestmark = pytest.mark.filterwarnings("ignore:Did not recognize type 'xid8'")

SEALER = Ed25519Signer.from_seed("audit.example/sealer-2026", bytes(range(32)))
PERSON = Ed25519Signer.from_seed("audit.example/officer-2026", bytes(range(32, 64)))
KEYS = Ed25519Verifier([SEALER.vkey, PERSON.vkey])


class NoteEvent(AuditEvent):
    NOTED = event("checkpoint_test.noted", Severity.INFO)


@pytest.fixture
def env(engine: Engine, schema: str) -> Iterator[Env]:
    """Integrity on, the chain started, three rows sealed."""
    built = make_env(
        engine, schema, events=[NoteEvent], severities=Severity, integrity=Integrity()
    )
    with engine.begin() as conn:
        migrations.write_genesis(conn, built.trail.tables, signer=SEALER)
    write(built, 3)
    seal(built)
    yield built
    built.trail.dispose()


def write(env: Env, count: int) -> None:
    with env.factory() as session:
        for n in range(count):
            env.trail.log(session, NoteEvent.NOTED, payload={"n": n})
        session.commit()


def seal(env: Env) -> None:
    result = env.trail.maintenance.seal(signer=SEALER)
    assert result.skipped is None


def run(env: Env, **options: Any) -> VerificationReport:
    return verify(env.engine, env.trail.tables, **options)


def failed(report: VerificationReport) -> set[FailureKind]:
    return {FailureKind(finding.kind) for finding in report.failures}


def blocks(env: Env) -> list[Any]:
    block = block_table(env.trail.tables)
    with env.engine.connect() as conn:
        return list(conn.execute(select(block).order_by(block.c.seq)).all())


def prepare(env: Env, **options: Any) -> Checkpoint:
    with env.engine.connect() as conn:
        statement = prepare_checkpoint(conn, env.trail.tables, **options)
        assert not conn.in_transaction()
    return statement


def record(env: Env, note: Checkpoint | str, **options: Any) -> Any:
    options.setdefault("verifier", KEYS)
    with env.engine.connect() as conn:
        return record_checkpoint(conn, env.trail.tables, note, **options)


# -- prepare, sign, record -----------------------------------------------------


def test_prepare_sign_record_anchors_the_chain(env: Env) -> None:
    statement = prepare(env, verify={"verifier": KEYS})
    assert statement.signatures == ()
    assert statement.seq == blocks(env)[-1].seq
    note = statement.signed([PERSON]).to_note()
    recorded = record(env, note)
    assert recorded.created
    assert recorded.seq == statement.seq + 1
    stored = blocks(env)[-1]
    assert (stored.seq, stored.kind) == (recorded.seq, "checkpoint")
    assert parse_body(bytes(stored.body))["note"] == note
    report = run(env, checkpoints=[note], verifier=KEYS)
    assert (report.status, report.anchor) == (Status.VALID_WITH_NOTES, Anchor.ANCHORED)
    assert NoteKind.UNANCHORED_TAIL in report.kinds()


def test_the_same_note_is_recorded_once(env: Env) -> None:
    note = prepare(env, verify={}).signed([PERSON]).to_note()
    first = record(env, note)
    again = record(env, note)
    assert (again.seq, again.created) == (first.seq, False)
    assert [b.kind for b in blocks(env)].count("checkpoint") == 1
    cosigned = Checkpoint.from_note(note).signed([SEALER])
    other = record(env, cosigned)
    assert other.created
    assert other.seq == first.seq + 1


def test_extension_lines_are_signed_and_recorded(env: Env) -> None:
    statement = prepare(env, verify={}, extensions=["example/assurance: high"])
    note = statement.signed([PERSON]).to_note()
    recorded = record(env, note)
    assert recorded.checkpoint.extensions == ("example/assurance: high",)


def test_a_stored_report_prepares_its_own_head(env: Env) -> None:
    report = run(env)
    write(env, 2)
    seal(env)
    statement = prepare(env, verified=report)
    assert report.head is not None
    assert statement == report.head
    assert statement.seq < blocks(env)[-1].seq
    recorded = record(env, statement.signed([PERSON]))
    assert recorded.created


def test_a_report_with_failures_prepares_nothing(env: Env) -> None:
    activity = env.trail.tables.activity
    with env.engine.begin() as conn:
        conn.execute(activity.update().values(verb="forged.verb"))
    with pytest.raises(CheckpointRefusedError, match="ROOT_MISMATCH") as caught:
        prepare(env, verify={})
    assert caught.value.report.status is Status.FAILED
    with pytest.raises(CheckpointRefusedError):
        prepare(env, verified=caught.value.report)


def test_a_report_whose_head_was_rewritten_prepares_nothing(env: Env) -> None:
    report = run(env)
    assert report.head is not None
    block = block_table(env.trail.tables)
    with env.engine.begin() as conn:
        conn.execute(block.delete().where(block.c.seq == report.head.seq))
    with pytest.raises(CheckpointRefusedError, match="not a block of this chain"):
        prepare(env, verified=report)


def test_prepare_takes_one_source(env: Env) -> None:
    with pytest.raises(ValueError, match="either"):
        prepare(env)
    with pytest.raises(ValueError, match="either"):
        prepare(env, verify={}, verified=run(env))
    with pytest.raises(ValueError, match="no argument engine"):
        prepare(env, verify={"engine": env.engine})


def test_record_refuses_what_it_cannot_trust(env: Env) -> None:
    statement = prepare(env, verify={})
    count = len(blocks(env))
    with pytest.raises(ValueError, match="not signed"):
        record(env, statement)
    stranger = Ed25519Signer.generate("audit.example/stranger")
    with pytest.raises(NoteError, match="no signature of a known key"):
        record(env, statement.signed([stranger]))
    forged = replace(statement, xid_to=statement.xid_to + 1).signed([PERSON])
    with pytest.raises(ValueError, match="does not name block"):
        record(env, forged)
    history = KeyHistory({PERSON.key_id: KeyWindow(retired_at=statement.seq)})
    with pytest.raises(ValueError, match="outside a window"):
        record(env, statement.signed([PERSON]), key_history=history)
    assert len(blocks(env)) == count


class SlowSigner:
    """A signer that takes its time, as a person typing a PIN does; while it
    waits, a sealer runs to the end."""

    def __init__(self, signer: Ed25519Signer, env: Env) -> None:
        self._signer = signer
        self._env = env
        self.sealed_while_signing = False

    @property
    def key_id(self) -> str:
        return self._signer.key_id

    @property
    def algorithm(self) -> str:
        return self._signer.algorithm

    def sign(self, message: bytes) -> bytes:
        write(self._env, 2)
        done = threading.Event()

        def sealer() -> None:
            seal(self._env)
            done.set()

        thread = threading.Thread(target=sealer, daemon=True)
        thread.start()
        self.sealed_while_signing = done.wait(timeout=30)
        time.sleep(0.2)
        return self._signer.sign(message)


def test_signing_holds_no_lock_and_no_transaction(env: Env) -> None:
    with env.engine.connect() as conn:
        statement = prepare_checkpoint(conn, env.trail.tables, verify={})
        assert not conn.in_transaction()
        pid = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
        conn.rollback()
        with env.engine.connect() as observer:
            state = observer.execute(
                text("SELECT state FROM pg_stat_activity WHERE pid = :pid"),
                {"pid": pid},
            ).scalar_one()
            locks = observer.execute(
                text(
                    "SELECT count(*) FROM pg_locks "
                    "WHERE pid = :pid AND locktype = 'advisory'"
                ),
                {"pid": pid},
            ).scalar_one()
        assert (state, locks) == ("idle", 0)
        slow = SlowSigner(PERSON, env)
        before = len(blocks(env))
        signed = statement.signed([slow])
        assert slow.sealed_while_signing
        assert len(blocks(env)) == before + 1
        recorded = record_checkpoint(conn, env.trail.tables, signed, verifier=KEYS)
    assert recorded.created
    assert recorded.checkpoint.seq == statement.seq
    report = run(env, checkpoints=[signed], verifier=KEYS)
    assert report.anchor is Anchor.ANCHORED
    assert report.failures == []


# -- key history -------------------------------------------------------------------


def test_a_block_signed_after_its_key_retired_fails(env: Env) -> None:
    sealed_to = blocks(env)[-1].seq
    write(env, 1)
    seal(env)
    history = KeyHistory({SEALER.key_id: KeyWindow(retired_at=sealed_to + 1)})
    assert run(env, verifier=KEYS).status is Status.VALID
    report = run(env, verifier=KEYS, key_history=history)
    assert failed(report) == {FailureKind.KEY_NOT_VALID}
    assert [f.seq for f in report.failures] == [sealed_to + 1]
    compromised = KeyHistory({SEALER.key_id: KeyWindow(compromised_from=2)})
    report = run(env, verifier=KEYS, key_history=compromised)
    assert failed(report) == {FailureKind.KEY_COMPROMISED}


# -- since ----------------------------------------------------------------------


def test_since_finds_a_tamper_after_the_report(env: Env) -> None:
    earlier = run(env)
    write(env, 2)
    seal(env)
    later = run(env, since=earlier)
    assert later.status is Status.VALID
    assert later.since == earlier.verified_to
    activity = env.trail.tables.activity
    with env.engine.begin() as conn:
        newest = conn.execute(select(func.max(activity.c.id))).scalar_one()
        conn.execute(
            activity.update().where(activity.c.id == newest).values(verb="forged")
        )
    assert failed(run(env, since=earlier)) == {FailureKind.ROOT_MISMATCH}


def test_since_skips_rows_before_the_report(env: Env) -> None:
    earlier = run(env)
    activity = env.trail.tables.activity
    with env.engine.begin() as conn:
        oldest = conn.execute(select(func.min(activity.c.id))).scalar_one()
        conn.execute(
            activity.update().where(activity.c.id == oldest).values(verb="forged")
        )
    assert run(env, since=earlier).status is Status.VALID
    assert failed(run(env)) == {FailureKind.ROOT_MISMATCH}


def test_since_refuses_a_report_with_failures(env: Env) -> None:
    clean = run(env)
    failure = Finding(FailureKind.ROOT_MISMATCH, "a sealed row changed", seq=2)
    with pytest.raises(ValueError, match="has 1 failures"):
        run(env, since=replace(clean, failures=[failure]))
    with pytest.raises(ValueError, match="names no head"):
        run(env, since=replace(clean, head=None))


@contextmanager
def rows_read(engine: Engine) -> Iterator[list[int]]:
    """Count the audit rows the partition reads fetch, as ``[rows]``.

    The work a run does, not its wall time, which a loaded runner skews.
    """
    counted = [0]

    def count(_conn: Any, cursor: Any, statement: str, *_: Any) -> None:
        if statement.lstrip().upper().startswith("SELECT") and (
            "seal_commitments" in statement and " LIMIT " in statement.upper()
        ):
            counted[0] += cursor.rowcount

    sa_event.listen(engine, "after_cursor_execute", count)
    try:
        yield counted
    finally:
        sa_event.remove(engine, "after_cursor_execute", count)


def test_since_reads_only_the_rows_after_the_report(env: Env) -> None:
    write(env, 200)
    seal(env)
    earlier = run(env)
    write(env, 5)
    seal(env)
    with rows_read(env.engine) as full_rows:
        full = run(env)
    with rows_read(env.engine) as partial_rows:
        partial = run(env, since=earlier)
    assert full.status is partial.status is Status.VALID
    assert partial.since == earlier.verified_to
    # write() logs in one transaction: one transaction row, n activity rows.
    assert full_rows[0] == (1 + 3) + (1 + 200) + (1 + 5)
    assert partial_rows[0] == 1 + 5


# -- forks ----------------------------------------------------------------------


def test_a_fork_from_the_head_of_a_recorded_checkpoint(env: Env) -> None:
    statement = prepare(env, verify={})
    assert blocks(env)[statement.seq - 1].kind == "seal"
    note = statement.signed([PERSON]).to_note()
    with env.engine.connect() as conn, pytest.raises(ValueError, match="seal block"):
        declare_fork(conn, env.trail.tables, note, reason="test", signer=SEALER)
    record(env, note)
    with env.engine.connect() as conn:
        fork = declare_fork(conn, env.trail.tables, note, reason="test", signer=SEALER)
    report = run(env, verifier=KEYS)
    assert report.failures == []
    assert NoteKind.FORKED in report.kinds()
    assert report.head is not None
    assert (report.head.seq, report.head.incarnation) == (fork.seq, 2)


def test_a_head_from_before_a_fork_is_refused(env: Env) -> None:
    before = run(env)
    statement = prepare(env, verified=before)
    note = statement.signed([PERSON]).to_note()
    record(env, note)
    with env.engine.connect() as conn:
        fork = declare_fork(conn, env.trail.tables, note, reason="test", signer=SEALER)
    refused = f"block {statement.seq}, is from before the fork at block {fork.seq}"
    with pytest.raises(CheckpointRefusedError, match=refused):
        prepare(env, verified=before)
    with pytest.raises(ValueError, match=refused):
        record(env, statement.signed([SEALER]))
    # The note recorded before the fork is still found, not written again.
    assert record(env, note).created is False
    # A run from the old report starts over, and its head is after the fork.
    again = run(env, since=before)
    assert again.failures == []
    assert again.head is not None
    assert (again.head.seq, again.head.incarnation) == (fork.seq, 2)


def test_a_head_from_after_a_fork_is_recorded(env: Env) -> None:
    note = prepare(env, verify={}).signed([PERSON]).to_note()
    record(env, note)
    with env.engine.connect() as conn:
        fork = declare_fork(conn, env.trail.tables, note, reason="test", signer=SEALER)
    write(env, 2)
    seal(env)
    after = run(env)
    statement = prepare(env, verified=after)
    assert statement.incarnation == 2
    assert statement.seq > fork.seq
    recorded = record(env, statement.signed([PERSON]))
    assert recorded.created


# -- async ----------------------------------------------------------------------


async def test_the_async_forms(env: Env, async_engine: AsyncEngine) -> None:
    tables = env.trail.tables
    async with async_engine.connect() as conn:
        exported = await aexport_checkpoint(conn, tables, signer=SEALER)
        statement = await aprepare_checkpoint(conn, tables, verify={})
        assert not conn.in_transaction()
        recorded = await arecord_checkpoint(
            conn, tables, statement.signed([PERSON]), verifier=KEYS
        )
        assert recorded.created
        fork = await adeclare_fork(conn, tables, exported, reason="test", signer=SEALER)
    report = await averify(async_engine, tables, checkpoints=[exported], verifier=KEYS)
    assert report.failures == []
    assert report.head is not None
    assert report.head.seq == fork.seq
    later = await averify(async_engine, tables, since=report)
    assert later.status is not Status.FAILED


async def test_the_async_forms_refuse_a_head_from_before_a_fork(
    env: Env, async_engine: AsyncEngine
) -> None:
    tables = env.trail.tables
    before = await averify(async_engine, tables)
    async with async_engine.connect() as conn:
        statement = await aprepare_checkpoint(conn, tables, verified=before)
        exported = await aexport_checkpoint(conn, tables, signer=SEALER)
        fork = await adeclare_fork(conn, tables, exported, reason="test", signer=SEALER)
        refused = f"is from before the fork at block {fork.seq}"
        with pytest.raises(CheckpointRefusedError, match=refused):
            await aprepare_checkpoint(conn, tables, verified=before)
        with pytest.raises(ValueError, match=refused):
            await arecord_checkpoint(
                conn, tables, statement.signed([PERSON]), verifier=KEYS
            )
        after = await averify(async_engine, tables)
        fresh = await aprepare_checkpoint(conn, tables, verified=after)
        recorded = await arecord_checkpoint(
            conn, tables, fresh.signed([PERSON]), verifier=KEYS
        )
        assert recorded.created
        assert recorded.checkpoint.incarnation == 2
