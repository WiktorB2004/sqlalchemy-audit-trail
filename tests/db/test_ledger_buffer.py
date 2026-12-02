"""The ledger session buffer, ``ledger.add``, on PostgreSQL."""

from __future__ import annotations

import random
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from sqlalchemy import Engine, MetaData, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    sessionmaker,
)

from audit_trail import Audited, AuditTrail, ledger
from audit_trail.ledger import Entry, Head, LedgerTables, PendingHead, _schema
from audit_trail.ledger._append import append_many
from tests.db.listener_support import create_trail
from tests.db.test_ledger_append import check_tree

CHAIN = "box-1"
OTHER = "box-2"


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
        ledger.create_chain(conn, built, CHAIN)
        ledger.create_chain(conn, built, OTHER)
    return built


@dataclass
class Env:
    engine: Engine
    tables: LedgerTables
    trail: AuditTrail
    factory: sessionmaker[Session]
    Item: Any


@pytest.fixture
def env(engine: Engine, schema: str, tables: LedgerTables) -> Iterator[Env]:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Item(Base, Audited):
        __tablename__ = "item"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str] = mapped_column(unique=True)

    Base.metadata.create_all(engine)
    trail = create_trail(engine, schema)
    factory: sessionmaker[Session] = sessionmaker(
        engine, class_=type("AuditedSession", (Session,), {})
    )
    trail.install(factory)
    yield Env(engine, tables, trail, factory, Item)
    trail.dispose()


def note(n: int = 0) -> Entry:
    return Entry("note.added", attributes={"n": n})


def seqs(engine: Engine, tables: LedgerTables, chain: str = CHAIN) -> list[int]:
    entry = tables.entry
    with engine.connect() as conn:
        return list(
            conn.scalars(
                select(entry.c.seq).where(entry.c.chain == chain).order_by(entry.c.seq)
            )
        )


class Statements:
    """The statements an engine runs while recording."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self.statements: list[str] = []

    def __enter__(self) -> list[str]:
        event.listen(self.engine, "before_cursor_execute", self._record)
        return self.statements

    def __exit__(self, *exc: object) -> None:
        event.remove(self.engine, "before_cursor_execute", self._record)

    def _record(self, conn: Any, cursor: Any, statement: str, *args: Any) -> None:
        self.statements.append(statement)


def first_index(statements: list[str], needle: str) -> int:
    return next(i for i, s in enumerate(statements) if needle in s)


def test_entries_are_appended_at_commit_and_heads_given_after_it(env: Env) -> None:
    with env.factory() as session:
        pending = [ledger.add(session, env.tables, CHAIN, note(n)) for n in range(3)]
        assert all(p.head is None and not p.discarded for p in pending)
        seen: list[Head | None] = []

        @event.listens_for(session, "before_commit")
        def at_commit(session: Session) -> None:
            seen.extend(p.head for p in pending)

        session.flush()
        assert seqs(env.engine, env.tables) == [1]  # nothing appended by a flush
        session.commit()
    assert seen == [None, None, None]
    heads = [p.head for p in pending]
    assert [h.seq for h in heads if h is not None] == [2, 3, 4]
    assert not any(p.discarded for p in pending)
    with env.engine.connect() as conn:
        check_tree(conn, env.tables, CHAIN, {h.seq: h for h in heads if h})


def test_the_flush_and_the_row_audit_come_before_the_lock(env: Env) -> None:
    with env.factory() as session, Statements(env.engine) as statements:
        ledger.add(session, env.tables, CHAIN, note())
        session.add(env.Item(name="a"))
        session.commit()
    append = first_index(statements, "audit_ledger_append")
    assert first_index(statements, "INSERT INTO") < append
    assert first_index(statements, "audit_activity") < append
    # The ledger is the last write: the commit's own flush adds nothing.
    assert all("INSERT" not in s for s in statements[append + 1 :])
    rows = env.trail.tables.activity
    with env.engine.connect() as conn:
        assert conn.scalar(select(rows.c.verb)) == "entity.created"


def test_an_empty_buffer_runs_no_sql(env: Env) -> None:
    with env.factory() as session:
        ledger.add(session, env.tables, CHAIN, note())
        session.commit()
        with Statements(env.engine) as statements:
            session.commit()
            with session.begin():
                pass
        assert statements == []
        with Statements(env.engine) as statements:
            session.add(env.Item(name="a"))
            session.commit()
        assert all("ledger" not in s for s in statements)
    assert seqs(env.engine, env.tables) == [1, 2]


def test_a_rollback_discards_the_buffer(env: Env) -> None:
    with env.factory() as session:
        first = ledger.add(session, env.tables, CHAIN, note(1))
        session.add(env.Item(name="a"))
        session.flush()
        session.rollback()
        assert first.discarded
        assert first.head is None
        second = ledger.add(session, env.tables, CHAIN, note(2))
        session.commit()
    assert first.head is None
    assert second.head is not None
    assert second.head.seq == 2
    assert seqs(env.engine, env.tables) == [1, 2]


def test_a_rollback_after_the_append_hands_out_no_head(env: Env) -> None:
    with env.factory() as session:
        pending = ledger.add(session, env.tables, CHAIN, note())

        @event.listens_for(session, "before_commit")
        def fail(session: Session) -> None:
            raise RuntimeError("after the append")

        with pytest.raises(RuntimeError, match="after the append"):
            session.commit()
        assert pending.head is None
        session.rollback()
    assert pending.discarded
    assert pending.head is None
    assert seqs(env.engine, env.tables) == [1]


def test_closing_the_session_discards_the_buffer(env: Env) -> None:
    session = env.factory()
    pending = ledger.add(session, env.tables, CHAIN, note())
    session.close()
    assert pending.discarded
    assert seqs(env.engine, env.tables) == [1]


def test_savepoints(env: Env) -> None:
    with env.factory() as session:
        outer = ledger.add(session, env.tables, CHAIN, note(0))
        with session.begin_nested():
            kept = ledger.add(session, env.tables, CHAIN, note(1))
        assert kept.head is None  # A release is no commit.
        savepoint = session.begin_nested()
        dropped = ledger.add(session, env.tables, CHAIN, note(2))
        with session.begin_nested():
            inner = ledger.add(session, env.tables, CHAIN, note(3))
        savepoint.rollback()
        assert dropped.discarded
        assert inner.discarded
        assert not kept.discarded
        # session.commit() releases an open savepoint, then commits.
        session.begin_nested()
        last = ledger.add(session, env.tables, CHAIN, note(4))
        session.commit()
    heads = [p.head for p in (outer, kept, last)]
    assert [h.seq for h in heads if h is not None] == [2, 3, 4]
    assert dropped.head is None
    assert inner.head is None
    with env.engine.connect() as conn:
        check_tree(conn, env.tables, CHAIN, {h.seq: h for h in heads if h})


def test_committing_the_outer_transaction_through_an_open_savepoint(
    env: Env,
) -> None:
    with env.factory() as session:
        with session.begin():
            first = ledger.add(session, env.tables, CHAIN, note(0))
            session.begin_nested()
            second = ledger.add(session, env.tables, CHAIN, note(1))
            session.begin_nested()
            third = ledger.add(session, env.tables, OTHER, note(2))
        heads = [first.head, second.head, third.head]
    assert [h.seq if h else None for h in heads] == [2, 3, 2]
    assert seqs(env.engine, env.tables) == [1, 2, 3]


def test_a_savepoint_rollback_after_an_early_append(env: Env) -> None:
    # Committing a savepoint with an inner one open appends early, inside it.
    with env.factory() as session:
        outer = session.begin_nested()
        middle = session.begin_nested()
        session.begin_nested()
        early = ledger.add(session, env.tables, CHAIN, note(0))
        with Statements(env.engine) as statements:
            middle.commit()
        assert any("audit_ledger_append" in s for s in statements)
        assert early.head is None
        outer.rollback()
        assert early.discarded
        late = ledger.add(session, env.tables, CHAIN, note(1))
        session.commit()
    assert late.head is not None
    assert late.head.seq == 2
    assert early.head is None
    with env.engine.connect() as conn:
        check_tree(conn, env.tables, CHAIN, {2: late.head})


def test_two_chains_are_appended_in_name_order(env: Env) -> None:
    with env.factory() as session, Statements(env.engine) as statements:
        other = [ledger.add(session, env.tables, OTHER, note(n)) for n in range(2)]
        mine = ledger.add(session, env.tables, CHAIN, note(9))
        session.commit()
    appends = [s for s in statements if "audit_ledger_append" in s]
    assert len(appends) == 2
    assert mine.head is not None
    assert mine.head.seq == 2
    assert [p.head.seq for p in other if p.head] == [2, 3]
    with env.engine.connect() as conn:
        check_tree(conn, env.tables, CHAIN, {2: mine.head})
        check_tree(
            conn, env.tables, OTHER, {p.head.seq: p.head for p in other if p.head}
        )


def test_the_chain_lock_order_is_fixed(env: Env, monkeypatch: Any) -> None:
    order: list[str] = []

    def spy(connection: Any, tables: Any, chain: str, *args: Any, **kw: Any) -> Any:
        order.append(chain)
        return append_many(connection, tables, chain, *args, **kw)

    monkeypatch.setattr("audit_trail.ledger._buffer.append_many", spy)
    with env.factory() as session:
        ledger.add(session, env.tables, OTHER, note())
        ledger.add(session, env.tables, CHAIN, note())
        session.commit()
    assert order == [CHAIN, OTHER]


def test_concurrent_sessions_get_gapless_sequences(env: Env) -> None:
    workers, rounds = 6, 8
    start = threading.Barrier(workers)
    errors: list[BaseException] = []
    heads: list[tuple[str, Head]] = []
    lock = threading.Lock()

    def work(worker: int) -> None:
        rng = random.Random(worker)
        try:
            start.wait()
            for _ in range(rounds):
                chains = [CHAIN, OTHER]
                rng.shuffle(chains)
                with env.factory() as session:
                    pending = [
                        ledger.add(session, env.tables, chain, note(worker))
                        for chain in chains
                        for _ in range(rng.randint(1, 3))
                    ]
                    session.commit()
                with lock:
                    heads.extend((p.chain, p.head) for p in pending if p.head)
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(w,)) for w in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert not errors
    with env.engine.connect() as conn:
        for chain in (CHAIN, OTHER):
            mine = {h.seq: h for c, h in heads if c == chain}
            assert sorted(mine) == list(range(2, len(mine) + 2))
            check_tree(conn, env.tables, chain, mine)


def test_ledger_busy_aborts_the_commit(env: Env) -> None:
    with env.engine.connect() as holder:
        ledger.append(holder, env.tables, CHAIN, note())
        with env.factory() as session:
            session.add(env.Item(name="a"))
            pending = ledger.add(
                session, env.tables, CHAIN, note(), lock_timeout="100ms"
            )
            with pytest.raises(ledger.LedgerBusyError):
                session.commit()
            session.rollback()
            assert pending.discarded
        holder.rollback()
    with env.engine.connect() as conn:
        assert conn.scalar(select(env.Item.__table__.c.id)) is None
    assert seqs(env.engine, env.tables) == [1]


def test_a_constraint_error_in_the_flush_aborts_the_commit(env: Env) -> None:
    with env.factory() as session:
        session.add(env.Item(name="a"))
        session.commit()
    with env.factory() as session, Statements(env.engine) as statements:
        session.add(env.Item(name="a"))
        pending = ledger.add(session, env.tables, CHAIN, note())
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()
    assert pending.discarded
    assert all("audit_ledger_append" not in s for s in statements)
    assert seqs(env.engine, env.tables) == [1]


def test_a_duplicate_entry_id_aborts_the_commit(env: Env) -> None:
    entry = note()
    with env.factory() as session:
        ledger.add(session, env.tables, CHAIN, entry)
        session.commit()
    with env.factory() as session:
        session.add(env.Item(name="b"))
        pending = ledger.add(session, env.tables, CHAIN, entry)
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()
    assert pending.discarded
    with env.engine.connect() as conn:
        assert conn.scalar(select(env.Item.__table__.c.id)) is None


def test_add_refuses_bad_input_at_once(env: Env) -> None:
    with env.factory() as session:
        with pytest.raises(ValueError, match="chain name"):
            ledger.add(session, env.tables, "bad name!", note())
        with pytest.raises(ValueError, match="ledger"):
            ledger.add(session, env.tables, CHAIN, Entry("ledger.erased"))
        with pytest.raises(TypeError):
            ledger.add(session, env.tables, CHAIN, Entry("note.added", actor=1))  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="Session"):
            ledger.add(object(), env.tables, CHAIN, note())  # type: ignore[arg-type]
        ledger.add(session, env.tables, CHAIN, note(), lock_timeout="2s")
        ledger.add(session, env.tables, OTHER, note())
        ledger.add(session, env.tables, CHAIN, note())
        ledger.add(session, env.tables, CHAIN, note(), lock_timeout="3s")
        session.commit()
    assert seqs(env.engine, env.tables) == [1, 2, 3, 4]


def test_the_last_lock_timeout_given_for_a_chain_applies(env: Env) -> None:
    with env.engine.connect() as holder:
        ledger.append(holder, env.tables, CHAIN, note())
        with env.factory() as session:
            ledger.add(session, env.tables, CHAIN, note(), lock_timeout="1h")
            ledger.add(session, env.tables, CHAIN, note(), lock_timeout="100ms")
            ledger.add(session, env.tables, CHAIN, note())
            with pytest.raises(ledger.LedgerBusyError):
                session.commit()
            session.rollback()
        holder.rollback()
    assert seqs(env.engine, env.tables) == [1]


def test_an_unknown_chain_aborts_the_commit(env: Env) -> None:
    with env.factory() as session:
        pending = ledger.add(session, env.tables, "box-9", note())
        with pytest.raises(ValueError, match="no ledger chain"):
            session.commit()
        session.rollback()
    assert pending.discarded


def test_add_without_an_audit_trail(engine: Engine, tables: LedgerTables) -> None:
    with Session(engine) as session:
        pending = ledger.add(session, tables, CHAIN, note())
        session.commit()
    assert pending.head is not None
    assert pending.head.seq == 2
    assert "seq=2" in repr(pending)


async def test_async_session(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables
) -> None:
    factory = async_sessionmaker(async_engine)
    async with factory() as session:
        first = ledger.add(session, tables, CHAIN, note(0))
        second = ledger.add(session.sync_session, tables, CHAIN, note(1))
        assert first.head is None
        await session.commit()
        dropped = ledger.add(session, tables, CHAIN, note(2))
        await session.rollback()
        async with session.begin():
            nested = await session.begin_nested()
            gone = ledger.add(session, tables, CHAIN, note(3))
            await nested.rollback()
            last = ledger.add(session, tables, OTHER, note(4))
    pending: list[PendingHead] = [first, second, last]
    assert [p.head.seq for p in pending if p.head] == [2, 3, 2]
    assert dropped.discarded
    assert gone.discarded
    assert seqs(engine, tables) == [1, 2, 3]


async def test_async_ledger_busy(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables
) -> None:
    async with async_engine.connect() as holder:
        await ledger.aappend(holder, tables, CHAIN, note())
        async with AsyncSession(async_engine) as session:
            pending = ledger.add(session, tables, CHAIN, note(), lock_timeout="100ms")
            with pytest.raises(ledger.LedgerBusyError):
                await session.commit()
            await session.rollback()
        await holder.rollback()
    assert pending.discarded
    assert seqs(engine, tables) == [1]


def test_more_than_max_batch_entries_go_in_several_calls(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_schema, "MAX_BATCH", 3)
    with env.factory() as session:
        pending = [ledger.add(session, env.tables, CHAIN, note(n)) for n in range(7)]
        with Statements(env.engine) as statements:
            session.commit()
    # One call per three entries, in order, in the one transaction.
    assert len([s for s in statements if "audit_ledger_append(" in s]) == 3
    heads = [p.head for p in pending]
    assert [h.seq if h else None for h in heads] == list(range(2, 9))
    with env.engine.connect() as conn:
        check_tree(conn, env.tables, CHAIN, {h.seq: h for h in heads if h})
