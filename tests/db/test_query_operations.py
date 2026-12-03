"""``AuditQuery.list_operations``: entries grouped by correlation id."""

from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid5

import pytest
from sqlalchemy import Engine, MetaData, delete, insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from audit_trail import MASKED, Audited, AuditOptions
from audit_trail.context import AuditContext, context
from audit_trail.maintenance import ensure_partitions
from audit_trail.query import AuditQuery, Operation, OperationCursor, OperationPage
from audit_trail.visibility import Visibility
from tests.db.listener_support import Env, Sev, make_env

FIRST = UUID("00000000-0000-0000-0000-0000000000c1")
SECOND = UUID("00000000-0000-0000-0000-0000000000c2")


@dataclass
class Models:
    Note: Any
    Alert: Any


@pytest.fixture
def models(engine: Engine, schema: str) -> Models:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Note(Base, Audited):
        __tablename__ = "note"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str] = mapped_column(default="")

        __audit__ = AuditOptions(label=lambda note: note.name)

    class Alert(Base, Audited):
        __tablename__ = "alert"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str] = mapped_column(default="")

        __audit__ = AuditOptions(severity=Sev.HIGH, label=lambda alert: alert.name)

    Base.metadata.create_all(engine)
    return Models(Note, Alert)


@pytest.fixture
def env(engine: Engine, schema: str, models: Models) -> Env:
    return make_env(engine, schema)


def add(env: Env, *objects: object, **context: Any) -> None:
    """Commit ``objects`` in one transaction, under ``context`` if given."""
    with env.trail.context(**context), env.factory() as session:
        session.add_all(objects)
        session.commit()


def listing(env: Env, **options: Any) -> list[Operation]:
    with Session(env.engine) as session:
        return env.trail.query.list_operations(session, **options).operations


@pytest.fixture
def mixed(env: Env, models: Models) -> Env:
    """Two transactions of FIRST, then one without a correlation id."""
    add(env, models.Note(name="n1"), actor_id="u1", correlation_id=FIRST)
    add(env, models.Alert(name="a1"), actor_id="u2", correlation_id=FIRST)
    add(env, models.Note(name="n2"), models.Alert(name="a2"), actor_id="u3")
    return env


def transaction_of(env: Env, label: str) -> int:
    (found,) = [r for r in env.activities() if r["object_label"] == label]
    transaction_id: int = found["transaction_id"]
    return transaction_id


# Operations


def test_correlated_and_uncorrelated_operations(mixed: Env) -> None:
    alone, first = listing(mixed)

    assert alone.correlation_id is None
    assert alone.transaction_id == transaction_of(mixed, "n2")
    assert alone.header.id == alone.transaction_id
    assert (alone.transaction_count, alone.entry_count) == (1, 2)
    assert alone.actors == ["u3"]
    assert alone.severity == Sev.HIGH
    assert alone.first_at == alone.last_at

    assert first.correlation_id == FIRST
    assert first.transaction_id is None
    assert (first.transaction_count, first.entry_count) == (2, 2)
    assert (first.actors, first.more_actors) == (["u1", "u2"], False)
    assert first.severity == Sev.HIGH
    assert first.first_at < first.last_at
    # The first transaction's header: who started the operation.
    assert first.header.id == transaction_of(mixed, "n1")
    assert first.header.actor_id == "u1"
    assert first.header.issued_at == first.first_at
    assert first.partial is False


def test_operations_are_ordered_by_their_newest_entry(
    mixed: Env, models: Models
) -> None:
    add(mixed, models.Note(name="n3"), correlation_id=FIRST)

    operations = listing(mixed)

    assert [op.correlation_id for op in operations] == [FIRST, None]
    assert operations[0].transaction_count == 3


def test_counts_cover_the_whole_history(mixed: Env, models: Models) -> None:
    add(mixed, models.Note(name="n3"), correlation_id=FIRST)
    (newest,) = [r for r in mixed.activities() if r["object_label"] == "n3"]

    # The window and the severity match only the newest entry.
    (first,) = listing(mixed, since=newest["created_at"], severities={Sev.LOW})

    assert first.correlation_id == FIRST
    assert (first.transaction_count, first.entry_count) == (3, 3)
    assert first.severity == Sev.HIGH
    assert first.header.id == transaction_of(mixed, "n1")


def test_more_than_ten_actors(env: Env, models: Models) -> None:
    for index in range(11):
        add(
            env,
            models.Note(name=f"n{index}"),
            actor_id=f"u{index:02}",
            correlation_id=FIRST,
        )

    (operation,) = listing(env)

    assert operation.actors == [f"u{index:02}" for index in range(10)]
    assert operation.more_actors is True
    assert operation.entry_count == 11


def test_entries_without_an_actor(env: Env, models: Models) -> None:
    add(env, models.Note(name="n"))

    (operation,) = listing(env)

    assert (operation.actors, operation.more_actors) == ([], False)


def test_header_from_the_snapshot_when_the_transaction_row_is_gone(
    mixed: Env,
) -> None:
    with mixed.engine.begin() as conn:
        conn.execute(delete(mixed.trail.tables.transaction))

    alone, first = listing(mixed)

    assert first.header.from_snapshot is True
    assert first.header.id == transaction_of(mixed, "n1")
    assert first.header.correlation_id == FIRST
    assert alone.header.from_snapshot is True


def test_empty(env: Env) -> None:
    with Session(env.engine) as session:
        page = env.trail.query.list_operations(session, since=None)
        none = env.trail.query.list_operations(session, severities=set())

    assert page == OperationPage(operations=[], next_cursor=None, since=None)
    assert none.operations == []
    assert none.next_cursor is None


def test_limit_below_one(env: Env) -> None:
    with Session(env.engine) as session, pytest.raises(ValueError, match="limit"):
        env.trail.query.list_operations(session, limit=0)


# Filters


@pytest.fixture
def filtered(env: Env, models: Models) -> Env:
    add(env, models.Note(name="n1"), actor_id="u1", scope_id="s1", correlation_id=FIRST)
    add(
        env, models.Alert(name="a1"), actor_id="u2", scope_id="s2", correlation_id=FIRST
    )
    add(
        env, models.Note(name="n2"), actor_id="u2", scope_id="s2", correlation_id=SECOND
    )
    add(env, models.Alert(name="a2"), actor_id="u3")
    return env


def keys(operations: list[Operation]) -> list[UUID | int | None]:
    return [op.correlation_id or op.transaction_id for op in operations]


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({}, ["alone", SECOND, FIRST]),
        ({"actor_id": "u1"}, [FIRST]),
        ({"actor_id": "u2"}, [SECOND, FIRST]),
        ({"object_type": "Alert"}, ["alone", FIRST]),
        ({"verbs": {"entity.updated"}}, []),
        ({"scope_ids": {"s1"}}, [FIRST]),
        ({"scope_ids": {"s2"}}, [SECOND, FIRST]),
        ({"severities": {Sev.LOW}}, [SECOND, FIRST]),
        ({"severities": {Sev.HIGH}}, ["alone", FIRST]),
    ],
)
def test_filter(filtered: Env, options: dict[str, Any], expected: list[Any]) -> None:
    alone = transaction_of(filtered, "a2")

    operations = listing(filtered, **options)

    assert keys(operations) == [alone if key == "alone" else key for key in expected]
    for operation in operations:
        if operation.correlation_id == FIRST:
            assert operation.entry_count == 2


def test_object_filter(filtered: Env) -> None:
    (row,) = [r for r in filtered.activities() if r["object_label"] == "n1"]

    operations = listing(filtered, object_type="Note", object_id=row["object_id"])

    assert keys(operations) == [FIRST]


def test_until(filtered: Env) -> None:
    (row,) = [r for r in filtered.activities() if r["object_label"] == "n2"]

    # FIRST is listed for its entry before n2, with every entry counted.
    (operation,) = listing(filtered, until=row["created_at"])

    assert operation.correlation_id == FIRST
    assert operation.entry_count == 2


# Visibility


def test_operation_with_only_hidden_entries_is_not_listed(mixed: Env) -> None:
    operations = listing(mixed, visibility=Visibility(object_types={"Note"}))
    hidden = listing(mixed, visibility=Visibility(verbs={"entity.deleted"}))

    assert [op.correlation_id for op in operations] == [None, FIRST]
    assert hidden == []


def test_counts_cover_visible_entries_only(mixed: Env) -> None:
    alone, first = listing(mixed, visibility=Visibility(object_types={"Alert"}))

    # The Alert transaction is FIRST's first visible one.
    assert (first.transaction_count, first.entry_count) == (1, 1)
    assert first.actors == ["u2"]
    assert first.header.id == transaction_of(mixed, "a1")
    assert first.first_at == first.last_at
    assert (alone.entry_count, alone.severity) == (1, Sev.HIGH)

    _, low = listing(mixed, visibility=Visibility(object_types={"Note"}))
    assert (low.entry_count, low.severity, low.actors) == (1, Sev.LOW, ["u1"])


def test_hidden_header_fields_are_masked(mixed: Env) -> None:
    visibility = Visibility(
        hidden_header_fields={"actor_id", "correlation_id", "remote_addr"}
    )

    alone, first = listing(mixed, visibility=visibility)

    assert first.correlation_id is None
    assert first.transaction_id is None
    assert (first.actors, first.more_actors) == ([MASKED], False)
    assert first.header.actor_id is None
    assert first.header.correlation_id is None
    assert first.header.masked == {"actor_id", "correlation_id", "remote_addr"}
    assert alone.actors == [MASKED]
    assert alone.transaction_id is not None


def test_hidden_actor_hides_how_many_there_are(env: Env, models: Models) -> None:
    for index in range(11):
        add(
            env,
            models.Note(name=f"n{index}"),
            actor_id=f"u{index}",
            correlation_id=FIRST,
        )
    add(env, models.Note(name="nobody"))

    hidden = Visibility(hidden_header_fields={"actor_id"})
    nobody, first = listing(env, visibility=hidden)

    assert (first.actors, first.more_actors) == ([MASKED], False)
    assert (nobody.actors, nobody.more_actors) == ([], False)


def test_partial(mixed: Env, models: Models) -> None:
    add(mixed, models.Alert(name="a3"), correlation_id=SECOND)
    marking = Visibility(object_types={"Alert"}, mark_hidden=True)

    second, alone, first = listing(mixed, visibility=marking)
    unmarked = listing(mixed, visibility=Visibility(object_types={"Alert"}))

    assert (second.partial, alone.partial, first.partial) == (False, True, True)
    assert not any(op.partial for op in unmarked)


def by_scope(ctx: AuditContext) -> Visibility:
    return Visibility(scope_ids={ctx.scope_id} if ctx.scope_id else ())


def test_default_visibility_applies(filtered: Env) -> None:
    query = AuditQuery(filtered.trail.tables, list(Sev), visibility=by_scope)

    with context(scope_id="s1"), Session(filtered.engine) as session:
        (first,) = query.list_operations(session).operations
    with Session(filtered.engine) as session:
        nothing = query.list_operations(session).operations

    assert first.correlation_id == FIRST
    assert first.entry_count == 1
    assert nothing == []


# Pagination


@dataclass(frozen=True)
class Row:
    operation: str | None  # a correlation id's name; None: its own transaction
    transaction: str
    severity: int
    verb: str
    at: int  # seconds before BASE


# Rows in insertion (id) order. Transactions T1, T2 and T3 share one
# created_at, T4 and T5 another; their ids interleave. X and Y span
# February and March, Z is February only.
ROWS = [
    Row("X", "T1", Sev.HIGH, "shop.a", 0),
    Row("Y", "T2", Sev.LOW, "shop.a", 0),
    Row(None, "T3", Sev.HIGH, "shop.b", 0),
    Row("X", "T1", Sev.LOW, "shop.b", 0),
    Row("Y", "T2", Sev.HIGH, "shop.a", 0),
    Row("X", "T4", Sev.LOW, "shop.a", 1),
    Row(None, "T5", Sev.LOW, "shop.a", 1),
    Row(None, "T5", Sev.HIGH, "shop.b", 1),
    Row("Z", "T7", Sev.LOW, "shop.a", 2),
    Row("Y", "T6", Sev.HIGH, "shop.b", 2),
    Row("X", "T8", Sev.HIGH, "shop.a", 3),
    Row("Z", "T9", Sev.LOW, "shop.b", 3),
    Row(None, "T10", Sev.LOW, "shop.b", 3),
]

# One second into March: rows two seconds or more older are in February.
BASE = datetime(2026, 3, 1, 0, 0, 1, tzinfo=UTC)

NAMES = {
    "X": UUID("00000000-0000-0000-0000-0000000000aa"),
    "Y": UUID("00000000-0000-0000-0000-0000000000bb"),
    "Z": UUID("00000000-0000-0000-0000-0000000000cc"),
}


def correlation_of(row: Row) -> UUID:
    assert row.operation is not None
    return NAMES.get(row.operation) or uuid5(BASE_NAMESPACE, row.operation)


BASE_NAMESPACE = UUID("00000000-0000-0000-0000-0000000000ff")


@dataclass
class Log:
    env: Env
    names: dict[UUID | int, str]  # operation names by key
    transactions: dict[str, int]  # transaction ids by name
    rows: list[tuple[str, int, Row]]  # (operation name, id, row)


def insert_rows(env: Env, rows: list[Row], log: Log | None = None) -> Log:
    tables = env.trail.tables
    log = log or Log(env, {}, {}, [])
    with env.engine.begin() as conn:
        for row in rows:
            at = BASE - timedelta(seconds=row.at)
            correlation = None if row.operation is None else correlation_of(row)
            if row.transaction not in log.transactions:
                log.transactions[row.transaction] = conn.execute(
                    insert(tables.transaction)
                    .values(actor_type="user", issued_at=at, correlation_id=correlation)
                    .returning(tables.transaction.c.id)
                ).scalar_one()
            transaction_id = log.transactions[row.transaction]
            activity_id = conn.execute(
                insert(tables.activity)
                .values(
                    transaction_id=transaction_id,
                    verb=row.verb,
                    severity=row.severity,
                    actor_id=row.transaction,
                    correlation_id=correlation,
                    created_at=at,
                    data={"v": 1, "payload": {}},
                )
                .returning(tables.activity.c.id)
            ).scalar_one()
            name = row.operation or row.transaction
            log.names[transaction_id if correlation is None else correlation] = name
            log.rows.append((name, activity_id, row))
    return log


@pytest.fixture
def months(env: Env) -> Env:
    """The partitions of February and March 2026."""
    with env.engine.begin() as conn:
        ensure_partitions(
            conn,
            env.trail.tables,
            list(Sev),
            months_ahead=1,
            now=datetime(2026, 2, 15, tzinfo=UTC),
        )
    return env


@pytest.fixture
def log(months: Env) -> Log:
    return insert_rows(months, ROWS)


def name_of(log: Log, operation: Operation) -> str:
    if operation.correlation_id is not None:
        return log.names[operation.correlation_id]
    assert operation.transaction_id is not None
    return log.names[operation.transaction_id]


def walk(
    env: Env, limit: int, cursor: OperationCursor | None = None, **options: Any
) -> list[Operation]:
    """Every operation of the listing, following ``next_cursor``."""
    operations: list[Operation] = []
    for _ in range(100):
        with Session(env.engine) as session:
            page = env.trail.query.list_operations(
                session, cursor=cursor, limit=limit, **options
            )
        assert len(page.operations) <= limit
        operations.extend(page.operations)
        if page.next_cursor is None:
            return operations
        cursor = page.next_cursor
    raise AssertionError("the listing does not end")


def expected_order(log: Log, severities: Any = None, verbs: Any = None) -> list[str]:
    """Operation names by their newest matching row, newest first."""
    newest: dict[str, tuple[datetime, int]] = {}
    for name, activity_id, row in log.rows:
        if severities is not None and row.severity not in severities:
            continue
        if verbs is not None and row.verb not in verbs:
            continue
        position = (BASE - timedelta(seconds=row.at), activity_id)
        newest[name] = max(newest.get(name, position), position)
    return sorted(newest, key=lambda name: newest[name], reverse=True)


WALKS: list[dict[str, Any]] = [
    {},
    {"severities": {Sev.HIGH}},
    {"severities": {Sev.LOW}},
    {"verbs": {"shop.a"}},
    {"verbs": {"shop.b"}, "severities": {Sev.LOW}},
]


@pytest.mark.parametrize("limit", [1, 2, 3])
@pytest.mark.parametrize("options", WALKS)
def test_pages_have_no_gaps_or_duplicates(
    log: Log, limit: int, options: dict[str, Any]
) -> None:
    operations = walk(log.env, limit, **options)

    assert [name_of(log, op) for op in operations] == expected_order(log, **options)


def test_operation_spanning_months(log: Log) -> None:
    by_name = {name_of(log, op): op for op in walk(log.env, 2)}

    x = by_name["X"]
    assert (x.transaction_count, x.entry_count) == (3, 4)
    assert x.first_at == BASE - timedelta(seconds=3)
    assert x.last_at == BASE
    assert x.header.actor_type == "user"
    assert x.actors == ["T1", "T4", "T8"]
    assert x.severity == Sev.HIGH
    assert (by_name["T5"].entry_count, by_name["T5"].transaction_count) == (2, 1)


def random_rows(
    rng: random.Random, names: list[str], transactions: int, at: list[int]
) -> list[Row]:
    """Rows of ``transactions`` new transactions, at the times ``at``.

    A transaction belongs to one of ``names`` (a correlation id) or to none,
    and has one to three rows, which share its created_at.
    """
    rows: list[Row] = []
    for _ in range(transactions):
        transaction = f"T{rng.getrandbits(48)}"
        operation = rng.choice([*names, None])
        when = rng.choice(at)
        for _ in range(rng.randint(1, 3)):
            severity = rng.choice([Sev.LOW, Sev.HIGH])
            verb = rng.choice(["shop.a", "shop.b"])
            rows.append(Row(operation, transaction, severity, verb, when))
    rng.shuffle(rows)  # interleave the ids of the transactions
    return rows


@pytest.mark.parametrize("seed", range(12))
def test_a_walk_lists_each_operation_of_its_start_once(months: Env, seed: int) -> None:
    # Operations across February and March, with many shared created_at, a
    # walk with random filters and page sizes, and between its pages new
    # entries: on operations listed, not yet listed and new, at the newest
    # created_at of the start or later.
    rng = random.Random(seed)
    names = [f"op{seed}-{n}" for n in range(6)]
    # Seconds before BASE: 2 and more are in February.
    log = insert_rows(months, random_rows(rng, names, 25, list(range(8))))
    options = rng.choice(WALKS)
    limit = rng.randint(1, 4)
    expected = expected_order(log, **options)
    newest = min(row.at for _, _, row in log.rows)

    seen: list[str] = []
    cursor: OperationCursor | None = None
    for step in range(100):
        with Session(months.engine) as session:
            page = months.trail.query.list_operations(
                session, cursor=cursor, limit=limit, **options
            )
        seen.extend(name_of(log, op) for op in page.operations)
        if page.next_cursor is None:
            break
        cursor = page.next_cursor
        later = [newest - step, newest - step - 1]
        insert_rows(months, random_rows(rng, [*names, f"new{step}"], 3, later), log)
    else:
        raise AssertionError("the walk does not end")

    assert seen == expected
    # A new walk shows the new entries.
    assert [name_of(log, op) for op in walk(months, 10, **options)] == (
        expected_order(log, **options)
    )


# Async


async def test_async_matches_sync(
    engine: Engine, schema: str, models: Models, async_engine: AsyncEngine
) -> None:
    env = make_env(engine, schema)
    add(env, models.Note(name="n"), correlation_id=FIRST)
    add(env, models.Alert(name="a"))
    with Session(engine) as session:
        expected = env.trail.query.list_operations(session, limit=1)
        rest_expected = env.trail.query.list_operations(
            session, cursor=expected.next_cursor
        )

    async with AsyncSession(async_engine) as session:
        page = await env.trail.query.alist_operations(session, limit=1)
        rest = await env.trail.query.alist_operations(session, cursor=page.next_cursor)

    assert page == expected
    assert rest == rest_expected
    assert [op.correlation_id for op in rest.operations] == [FIRST]
