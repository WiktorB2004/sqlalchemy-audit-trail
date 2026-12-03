"""Exclusions and per-type rules of ``Visibility`` on every read, and the
default visibility of ``AuditQuery(visibility=...)``."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple
from uuid import UUID

import pytest
from sqlalchemy import Engine, event, insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.orm import Session

from audit_trail.context import AuditContext, context
from audit_trail.maintenance import ensure_partitions
from audit_trail.query import AuditQuery, Group
from audit_trail.visibility import UNRESTRICTED, TypeRule, Visibility
from tests.db.listener_support import Env, Sev, make_env

CORRELATION = UUID("00000000-0000-0000-0000-00000000000c")

# In a partition the helper creates: one second into March 2026.
BASE = datetime(2026, 3, 1, 0, 0, 1, tzinfo=UTC)


class Row(NamedTuple):
    label: str
    transaction: str
    object_type: str | None
    object_id: str | None
    verb: str
    target: str | None = None  # id of an "Invoice" target


# Every row shares the correlation id. All but "untyped" are in the history
# of invoice 1, as the object or as the target. "voided" is a verb that the
# per-type allowlists below do not list; "note" is in its transaction.
ROWS = [
    Row("created", "A", "Invoice", "1", "invoice.created"),
    Row("sent", "B", "Invoice", "1", "invoice.sent"),
    Row("voided", "C", "Invoice", "1", "invoice.voided"),
    Row("note", "C", "Note", "2", "note.created", target="1"),
    Row("payment", "D", "Payment", "3", "payment.created", target="1"),
    Row("untyped", "E", None, None, "system.ran"),
]

ALL = {row.label for row in ROWS}

CASES = {
    "none": (None, ALL),
    "exclude type": (Visibility(exclude_object_types={"Payment"}), ALL - {"payment"}),
    "exclude verb": (Visibility(exclude_verbs={"invoice.sent"}), ALL - {"sent"}),
    "type allowlist hides a new verb": (
        Visibility(
            types={"Invoice": TypeRule(verbs={"invoice.created", "invoice.sent"})}
        ),
        ALL - {"voided"},
    ),
    "type exclusion": (
        Visibility(types={"Invoice": TypeRule(exclude_verbs={"invoice.sent"})}),
        ALL - {"sent"},
    ),
    "type rule only hides more": (
        Visibility(
            verbs={"invoice.created", "note.created"},
            types={"Invoice": TypeRule(verbs={"invoice.sent"})},
        ),
        {"note"},
    ),
    "type rule with an empty allowlist": (
        Visibility(types={"Invoice": TypeRule(verbs=())}),
        ALL - {"created", "sent", "voided"},
    ),
    "rule of another type": (
        Visibility(types={"Payment": TypeRule(exclude_verbs={"invoice.sent"})}),
        ALL,
    ),
    "nothing": (Visibility.NOTHING, set()),
}


@pytest.fixture
def env(engine: Engine, schema: str) -> Env:
    env = make_env(engine, schema)
    tables = env.trail.tables
    ids: dict[str, int] = {}
    with env.engine.begin() as conn:
        ensure_partitions(
            conn,
            tables,
            list(Sev),
            months_ahead=1,
            now=datetime(2026, 2, 15, tzinfo=UTC),
        )
        for at, row in enumerate(ROWS):
            created_at = BASE - timedelta(seconds=len(ROWS) - at)
            if row.transaction not in ids:
                ids[row.transaction] = conn.execute(
                    insert(tables.transaction)
                    .values(
                        actor_type="user",
                        issued_at=created_at,
                        correlation_id=CORRELATION,
                    )
                    .returning(tables.transaction.c.id)
                ).scalar_one()
            conn.execute(
                insert(tables.activity).values(
                    transaction_id=ids[row.transaction],
                    verb=row.verb,
                    severity=Sev.LOW,
                    object_type=row.object_type,
                    object_id=row.object_id,
                    object_label=row.label,
                    target_type=None if row.target is None else "Invoice",
                    target_id=row.target,
                    actor_id="u1",
                    correlation_id=CORRELATION,
                    created_at=created_at,
                    data={"v": 1, "payload": {}},
                )
            )
    return env


def shown(groups: list[Group]) -> set[str | None]:
    assert all(group.activities for group in groups)
    return {row["object_label"] for group in groups for row in group.activities}


def visible(case: str, *, in_history: bool = False) -> set[str]:
    _, labels = CASES[case]
    if in_history:
        return labels - {"untyped"}
    return labels


@pytest.mark.parametrize("case", CASES)
def test_list_groups(env: Env, case: str) -> None:
    visibility, _ = CASES[case]
    with Session(env.engine) as session:
        page = env.trail.query.list_groups(
            session, visibility=visibility, compact=False
        )

    assert shown(page.groups) == visible(case)


def test_list_groups_hides_entries_of_a_shown_transaction(env: Env) -> None:
    visibility, _ = CASES["type allowlist hides a new verb"]
    with Session(env.engine) as session:
        page = env.trail.query.list_groups(
            session, visibility=visibility, compact=False
        )

    by_group = [
        [row["object_label"] for row in group.activities] for group in page.groups
    ]
    assert ["note"] in by_group


@pytest.mark.parametrize("case", CASES)
def test_object_history(env: Env, case: str) -> None:
    visibility, _ = CASES[case]
    with Session(env.engine) as session:
        page = env.trail.query.object_history(
            session, "Invoice", "1", visibility=visibility, compact=False
        )

    assert shown(page.groups) == visible(case, in_history=True)


@pytest.mark.parametrize("case", CASES)
def test_related(env: Env, case: str) -> None:
    visibility, _ = CASES[case]
    with Session(env.engine) as session:
        page = env.trail.query.related(
            session, CORRELATION, visibility=visibility, compact=False
        )

    assert shown(page.groups) == visible(case)


@pytest.mark.parametrize("case", CASES)
def test_list_operations(env: Env, case: str) -> None:
    visibility, _ = CASES[case]
    with Session(env.engine) as session:
        page = env.trail.query.list_operations(session, visibility=visibility)

    # Every row shares the correlation id: one operation, counting the
    # visible rows, or none when no row is visible.
    counts = [(op.correlation_id, op.entry_count) for op in page.operations]
    labels = visible(case)
    assert counts == ([(CORRELATION, len(labels))] if labels else [])


@pytest.mark.parametrize("case", CASES)
def test_get(env: Env, case: str) -> None:
    visibility, _ = CASES[case]
    with Session(env.engine) as session:
        found = {
            row["object_label"]
            for row in env.activities()
            if env.trail.query.get(
                session, row["id"], row["created_at"], visibility=visibility
            )
            is not None
        }

    assert found == visible(case)


@pytest.mark.parametrize("case", CASES)
def test_access_summary(env: Env, case: str) -> None:
    visibility, _ = CASES[case]
    with Session(env.engine) as session:
        counts = env.trail.query.access_summary(
            session, "Invoice", "1", "invoice.sent", visibility=visibility
        )

    assert [count.entries for count in counts] == (
        [1] if "sent" in visible(case) else []
    )


# The default visibility


def read_all(env: Env, query: AuditQuery, **options: Any) -> dict[str, set[str]]:
    """What each sync read shows, by the name of the read."""
    with Session(env.engine) as session:
        groups = query.list_groups(session, compact=False, **options).groups
        history = query.object_history(
            session, "Invoice", "1", compact=False, **options
        ).groups
        related = query.related(session, CORRELATION, compact=False, **options)
        found = {
            row["object_label"]
            for row in env.activities()
            if query.get(session, row["id"], row["created_at"], **options)
        }
        counts = query.access_summary(
            session, "Invoice", "1", "invoice.sent", **options
        )
    return {
        "list_groups": shown(groups),
        "object_history": shown(history),
        "related": shown(related.groups),
        "get": found,
        "access_summary": {"sent"} if counts else set(),
    }


async def aread_all(
    env: Env, query: AuditQuery, async_engine: AsyncEngine, **options: Any
) -> dict[str, set[str]]:
    """What each async read shows, by the name of the read."""
    async with AsyncSession(async_engine) as session:
        groups = (await query.alist_groups(session, compact=False, **options)).groups
        history = (
            await query.aobject_history(
                session, "Invoice", "1", compact=False, **options
            )
        ).groups
        related = await query.arelated(session, CORRELATION, compact=False, **options)
        found = {
            row["object_label"]
            for row in env.activities()
            if await query.aget(session, row["id"], row["created_at"], **options)
        }
        counts = await query.aaccess_summary(
            session, "Invoice", "1", "invoice.sent", **options
        )
    return {
        "list_groups": shown(groups),
        "object_history": shown(history),
        "related": shown(related.groups),
        "get": found,
        "access_summary": {"sent"} if counts else set(),
    }


def expected(labels: set[str]) -> dict[str, set[str]]:
    """What each read shows of ``labels``, the entries a visibility allows."""
    return {
        "list_groups": labels,
        "object_history": labels - {"untyped"},
        "related": labels,
        "get": labels,
        "access_summary": labels & {"sent"},
    }


def by_scope(ctx: AuditContext) -> Visibility:
    # Tenant "t1" may not see sent invoices; other callers see no payment.
    if ctx.scope_id == "t1":
        return Visibility(exclude_verbs={"invoice.sent"})
    return Visibility(exclude_object_types={"Payment"})


def default_query(env: Env) -> AuditQuery:
    return AuditQuery(env.trail.tables, list(Sev), visibility=by_scope)


def test_default_applies_to_every_read(env: Env) -> None:
    query = default_query(env)

    with context(scope_id="t1"):
        in_t1 = read_all(env, query)
    elsewhere = read_all(env, query)

    assert in_t1 == expected(ALL - {"sent"})
    assert elsewhere == expected(ALL - {"payment"})


async def test_default_applies_to_every_async_read(
    env: Env, async_engine: AsyncEngine
) -> None:
    query = default_query(env)

    async with context(scope_id="t1"):
        in_t1 = await aread_all(env, query, async_engine)
    elsewhere = await aread_all(env, query, async_engine)

    assert in_t1 == expected(ALL - {"sent"})
    assert elsewhere == expected(ALL - {"payment"})


def test_per_call_visibility_narrows_the_default(env: Env) -> None:
    query = default_query(env)

    with context(scope_id="t1"):
        widened = read_all(env, query, visibility=Visibility())
        narrowed = read_all(
            env, query, visibility=Visibility(exclude_object_types={"Payment"})
        )

    assert widened == expected(ALL - {"sent"})
    assert narrowed == expected(ALL - {"sent", "payment"})


async def test_unrestricted_skips_the_default(
    env: Env, async_engine: AsyncEngine
) -> None:
    query = default_query(env)

    with context(scope_id="t1"):
        shown_sync = read_all(env, query, visibility=UNRESTRICTED)
        shown_async = await aread_all(env, query, async_engine, visibility=UNRESTRICTED)

    assert shown_sync == shown_async == expected(ALL)


# Groups with hidden entries (`mark_hidden`)


def partial(groups: list[Group]) -> set[str | None]:
    """Labels shown by the groups marked partial."""
    return {
        row["object_label"]
        for group in groups
        if group.partial
        for row in group.activities
    }


HIDE_NOTE = Visibility(exclude_object_types={"Note"}, mark_hidden=True)


def test_partial_marks_groups_with_hidden_entries(env: Env) -> None:
    with Session(env.engine) as session:
        listed = env.trail.query.list_groups(session, visibility=HIDE_NOTE)
        related = env.trail.query.related(session, CORRELATION, visibility=HIDE_NOTE)

    # Transaction C shows "voided" and hides "note".
    assert partial(listed.groups) == {"voided"}
    assert partial(related.groups) == {"voided"}


def test_partial_counts_rows_hidden_by_a_null_column(env: Env) -> None:
    # An allowlist hides a row whose column is NULL: an untyped row next to
    # "sent" makes transaction B partial.
    sent = next(row for row in env.activities() if row["object_label"] == "sent")
    with env.engine.begin() as conn:
        conn.execute(
            insert(env.trail.tables.activity).values(
                transaction_id=sent["transaction_id"],
                verb="system.noted",
                severity=Sev.LOW,
                object_label="untyped note",
                created_at=sent["created_at"],
                data={"v": 1, "payload": {}},
            )
        )
    visibility = Visibility(
        object_types={"Invoice", "Note", "Payment"}, mark_hidden=True
    )

    with Session(env.engine) as session:
        page = env.trail.query.list_groups(session, visibility=visibility)

    assert partial(page.groups) == {"sent"}


def test_partial_is_off_without_mark_hidden(env: Env) -> None:
    statements: list[str] = []

    def record(*args: Any) -> None:
        statements.append(args[2])

    def read(visibility: Visibility) -> tuple[list[Group], int]:
        statements.clear()
        event.listen(env.engine, "before_cursor_execute", record)
        try:
            with Session(env.engine) as session:
                page = env.trail.query.list_groups(session, visibility=visibility)
        finally:
            event.remove(env.engine, "before_cursor_execute", record)
        return page.groups, len(statements)

    unmarked, plain = read(Visibility(exclude_object_types={"Note"}))
    marked, with_marker = read(HIDE_NOTE)

    assert not [group for group in unmarked if group.partial]
    assert partial(marked) == {"voided"}
    assert with_marker == plain + 1


@pytest.mark.parametrize(
    ("visibility", "include_children", "expected"),
    [
        # "note" targets invoice 1, so it is in scope, and hidden.
        (HIDE_NOTE, True, {"voided"}),
        # Without children "note" is out of scope: not counted as hidden.
        (HIDE_NOTE, False, set()),
        (Visibility(mark_hidden=True), False, set()),
        (Visibility(mark_hidden=True), True, set()),
    ],
    ids=["hidden child", "child out of scope", "nothing hidden", "children shown"],
)
def test_partial_in_object_history_counts_only_its_scope(
    env: Env,
    visibility: Visibility,
    include_children: bool,
    expected: set[str],
) -> None:
    with Session(env.engine) as session:
        page = env.trail.query.object_history(
            session,
            "Invoice",
            "1",
            include_children=include_children,
            visibility=visibility,
        )

    assert partial(page.groups) == expected


def test_partial_follows_a_marking_default(env: Env) -> None:
    query = AuditQuery(
        env.trail.tables, list(Sev), visibility=lambda _: Visibility(mark_hidden=True)
    )

    with Session(env.engine) as session:
        page = query.list_groups(
            session, visibility=Visibility(exclude_object_types={"Note"})
        )

    assert partial(page.groups) == {"voided"}
