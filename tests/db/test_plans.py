"""Query plans of ``list_groups`` on the sixth execution of each statement.

See ``plan_support`` for how the plans are captured.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from audit_trail.maintenance import ensure_partitions
from audit_trail.query import AuditQuery, Cursor
from audit_trail.visibility import Visibility
from tests.conftest import with_driver
from tests.db.listener_support import Sev, create_trail
from tests.db.plan_support import (
    MODES,
    asixth_execution,
    check_custom,
    explained,
    nodes,
    relations,
    require_superuser,
    sixth_execution,
)

# Two rows (LOW and HIGH) per transaction, one transaction a minute going
# back from the 20th of January to April 2026.
MONTHS = ["2026_01", "2026_02", "2026_03", "2026_04"]
PER_MONTH = 2000
CURSOR = Cursor(datetime(2026, 2, 20, tzinfo=UTC) - timedelta(minutes=100), 0)
LIMIT = 5
# A window ending at the cursor's time starts in February too.
WINDOW = timedelta(days=10)


@pytest.fixture
def query(engine: Engine, schema: str) -> AuditQuery:
    trail = create_trail(engine, schema, partitions=[])
    tables = trail.tables
    with engine.begin() as conn:
        require_superuser(conn)
        ensure_partitions(
            conn,
            tables,
            list(Sev),
            months_ahead=len(MONTHS) - 1,
            now=datetime(2026, 1, 15, tzinfo=UTC),
        )
        months = ", ".join(
            f"({index}, timestamptz '2026-{index:02d}-20 00:00+00')"
            for index in range(1, len(MONTHS) + 1)
        )
        source = f"FROM generate_series(1, {PER_MONTH}) g, (VALUES {months}) m(n, ts)"
        conn.execute(
            text(
                f'INSERT INTO "{schema}".audit_transaction (id, issued_at, actor_type) '
                "OVERRIDING SYSTEM VALUE "
                f"SELECT m.n * 100000 + g, m.ts - g * interval '1 minute', 'user' "
                + source
            )
        )
        conn.execute(
            text(
                f'INSERT INTO "{schema}".audit_activity '
                "(transaction_id, verb, severity, created_at, data) "
                "SELECT m.n * 100000 + g, 'shop.x', s.severity, "
                "m.ts - g * interval '1 minute', '{\"v\": 1, \"payload\": {}}' "
                + source
                + ", (VALUES (10), (40)) s(severity)"
            )
        )
        conn.execute(text(f'ANALYZE "{schema}".audit_activity'))
        conn.execute(text(f'ANALYZE "{schema}".audit_transaction'))
    return trail.query


def list_page(query: AuditQuery, session: Session) -> None:
    page = query.list_groups(session, severities={Sev.HIGH}, cursor=CURSOR, limit=LIMIT)
    assert len(page.groups) == LIMIT


async def alist_page(query: AuditQuery, session: AsyncSession) -> None:
    page = await query.alist_groups(
        session, severities={Sev.HIGH}, cursor=CURSOR, limit=LIMIT
    )
    assert len(page.groups) == LIMIT


def windowed_page(query: AuditQuery, session: Session, first: bool) -> None:
    # The first page anchors the default window at `until`; a later page
    # takes the bound from its cursor, whatever the query's window.
    if first:
        windowed = AuditQuery(query.tables, query.severities, default_window=WINDOW)
        page = windowed.list_groups(
            session, severities={Sev.HIGH}, until=CURSOR.created_at, limit=LIMIT
        )
    else:
        cursor = CURSOR._replace(since=CURSOR.created_at - WINDOW)
        page = query.list_groups(
            session, severities={Sev.HIGH}, cursor=cursor, limit=LIMIT
        )
    assert len(page.groups) == LIMIT


async def awindowed_page(query: AuditQuery, session: AsyncSession, first: bool) -> None:
    await session.run_sync(lambda sync: windowed_page(query, sync, first))


def plans_of(notices: list[str]) -> dict[str, dict[str, Any]]:
    """Plans of the auto_explain notices, keyed by statement kind."""
    plans: dict[str, dict[str, Any]] = {}
    for statement, plan in explained(notices):
        if "audit_transaction" in statement:
            kind = "transaction"
        elif "DISTINCT" in statement:
            kind = "boundary"
        elif "LIMIT" in statement:
            kind = "stage 1"
        else:
            kind = "stage 2"
        assert kind not in plans, statement
        plans[kind] = plan
    return plans


def check_plans(notices: list[str]) -> None:
    plans = plans_of(notices)
    assert set(plans) == {"boundary", "stage 1", "stage 2", "transaction"}
    for plan in plans.values():
        check_custom(plan)

    # Single severity: an ordered Append over the months up to the cursor,
    # stopping in the cursor's month.
    stage_one = plans["stage 1"]
    assert stage_one["Node Type"] == "Limit"
    (append,) = stage_one["Plans"]
    assert append["Node Type"] == "Append"
    assert not [node for node in nodes(stage_one) if node["Node Type"] == "Sort"]
    scans = {node["Relation Name"]: node for node in append["Plans"]}
    assert set(scans) == {"audit_activity_40_p2026_02", "audit_activity_40_p2026_01"}
    assert scans["audit_activity_40_p2026_02"]["Actual Loops"] == 1
    assert scans["audit_activity_40_p2026_01"]["Actual Loops"] == 0

    # Stage 2: the page's month only, every severity.
    assert relations(plans["stage 2"]) == {
        "audit_activity_10_p2026_02",
        "audit_activity_40_p2026_02",
    }
    assert relations(plans["transaction"]) == {"audit_transaction_p2026_02"}


def check_windowed_plans(notices: list[str], first: bool) -> None:
    plans = plans_of(notices)
    expected = {"stage 1", "stage 2", "transaction"}
    assert set(plans) == (expected if first else {"boundary", *expected})
    for plan in plans.values():
        check_custom(plan)

    # January is before the window: pruned at plan time, not merely unread.
    stage_one = plans["stage 1"]
    assert not [node for node in nodes(stage_one) if node["Node Type"] == "Sort"]
    assert relations(stage_one) == {"audit_activity_40_p2026_02"}
    assert relations(plans["stage 2"]) == {
        "audit_activity_10_p2026_02",
        "audit_activity_40_p2026_02",
    }
    assert relations(plans["transaction"]) == {"audit_transaction_p2026_02"}


@pytest.mark.parametrize("first", [True, False], ids=["first", "cursor"])
@pytest.mark.parametrize("mode", MODES)
def test_windowed_sixth_execution_psycopg(
    query: AuditQuery, database_url: str, mode: str, first: bool
) -> None:
    notices = sixth_execution(
        database_url, mode, lambda session: windowed_page(query, session, first)
    )

    check_windowed_plans(notices, first)


@pytest.mark.parametrize("mode", MODES)
def test_sixth_execution_psycopg(
    query: AuditQuery, database_url: str, mode: str
) -> None:
    notices = sixth_execution(
        database_url, mode, lambda session: list_page(query, session)
    )

    check_plans(notices)


def marked_page(query: AuditQuery, session: Session) -> None:
    visibility = Visibility(exclude_verbs={"shop.y"}, mark_hidden=True)
    page = query.list_groups(
        session,
        severities={Sev.HIGH},
        cursor=CURSOR,
        limit=LIMIT,
        visibility=visibility,
    )
    assert len(page.groups) == LIMIT
    assert not [group for group in page.groups if group.partial]


@pytest.mark.parametrize("mode", MODES)
def test_marked_sixth_execution_psycopg(
    query: AuditQuery, database_url: str, mode: str
) -> None:
    notices = sixth_execution(
        database_url, mode, lambda session: marked_page(query, session)
    )

    # The query for hidden entries reads the page's month only, like stage 2.
    (hidden,) = [
        plan for statement, plan in explained(notices) if "IS NOT true" in statement
    ]
    check_custom(hidden)
    assert relations(hidden) == {
        "audit_activity_10_p2026_02",
        "audit_activity_40_p2026_02",
    }


@pytest.fixture(params=["asyncpg", "psycopg"])
async def plan_engine(
    request: pytest.FixtureRequest, database_url: str
) -> AsyncIterator[AsyncEngine]:
    """Async engine without a pool: auto_explain must not leak to other tests."""
    engine = create_async_engine(
        with_driver(database_url, request.param), poolclass=NullPool
    )
    yield engine
    await engine.dispose()


@pytest.mark.parametrize("mode", MODES)
async def test_sixth_execution_async(
    query: AuditQuery, plan_engine: AsyncEngine, mode: str
) -> None:
    notices = await asixth_execution(
        plan_engine, mode, lambda session: alist_page(query, session)
    )

    check_plans(notices)


@pytest.mark.parametrize("first", [True, False], ids=["first", "cursor"])
@pytest.mark.parametrize("mode", MODES)
async def test_windowed_sixth_execution_async(
    query: AuditQuery, plan_engine: AsyncEngine, mode: str, first: bool
) -> None:
    notices = await asixth_execution(
        plan_engine, mode, lambda session: awindowed_page(query, session, first)
    )

    check_windowed_plans(notices, first)
