"""Query plans of ``list_operations`` on the sixth execution of each statement.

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
from audit_trail.query import AuditQuery, OperationCursor
from tests.conftest import with_driver
from tests.db.listener_support import Sev, create_trail
from tests.db.plan_support import (
    MODES,
    Explained,
    asixth_execution,
    check_custom,
    explained,
    nodes,
    relations,
    require_superuser,
    sixth_execution,
)

# Two rows (LOW and HIGH) per transaction, one transaction a minute going
# back from the 20th of January to April 2026. Every ten transactions of a
# month share a correlation id, except the fifth of each ten, which has
# none. The operation of minutes 120 to 129 has them in January and in
# February.
MONTHS = ["2026_01", "2026_02", "2026_03", "2026_04"]
PER_MONTH = 2000
CORRELATION = (
    "CASE WHEN g % 10 = 5 THEN NULL "
    "ELSE md5((CASE WHEN g / 10 = 12 AND m.n <= 2 THEN 0 ELSE m.n END) "
    "|| '-' || g / 10)::uuid END"
)
# Below the cursor in February: the operation of minutes 100 to 109, which
# has a row at the cursor and was listed before, then the transaction of
# minute 105, the operation of minutes 110 to 119, minute 115, the operation
# spanning January, and minute 125. The walk started in March: entries of
# April are newer than its first page.
CURSOR = OperationCursor(
    datetime(2026, 2, 20, tzinfo=UTC) - timedelta(minutes=100),
    0,
    (datetime(2026, 3, 20, tzinfo=UTC) - timedelta(minutes=1), 2**62),
)
LIMIT = 5

ALL = {
    f"audit_activity_{severity}_p{month}" for severity in (10, 40) for month in MONTHS
}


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
                f'INSERT INTO "{schema}".audit_transaction '
                "(id, issued_at, actor_type, correlation_id) OVERRIDING SYSTEM VALUE "
                f"SELECT m.n * 100000 + g, m.ts - g * interval '1 minute', 'user', "
                f"{CORRELATION} " + source
            )
        )
        conn.execute(
            text(
                f'INSERT INTO "{schema}".audit_activity '
                "(transaction_id, verb, severity, actor_id, correlation_id, "
                "created_at, data) "
                "SELECT m.n * 100000 + g, 'shop.x', s.severity, 'u' || g % 3, "
                f"{CORRELATION}, m.ts - g * interval '1 minute', "
                '\'{"v": 1, "payload": {}}\' '
                + source
                + ", (VALUES (10), (40)) s(severity)"
            )
        )
        conn.execute(text(f'ANALYZE "{schema}".audit_activity'))
        conn.execute(text(f'ANALYZE "{schema}".audit_transaction'))
    return trail.query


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


def list_page(query: AuditQuery, session: Session) -> None:
    page = query.list_operations(
        session, severities={Sev.HIGH}, cursor=CURSOR, limit=LIMIT
    )
    check_page(page.operations)


async def alist_page(query: AuditQuery, session: AsyncSession) -> None:
    page = await query.alist_operations(
        session, severities={Sev.HIGH}, cursor=CURSOR, limit=LIMIT
    )
    check_page(page.operations)


def check_page(operations: list[Any]) -> None:
    assert [op.correlation_id is None for op in operations] == [
        True,
        False,
        True,
        False,
        True,
    ]
    spanning = operations[3]
    assert spanning.first_at.month == 1
    assert spanning.transaction_count == 18
    assert spanning.header.issued_at == spanning.first_at


def kind_of(item: Explained) -> str:
    statement = item.statement
    by = "correlation" if "correlation_id IN" in statement else "transaction"
    if "LATERAL" in statement:
        return "listed before"
    if "audit_transaction" in statement:
        return "transaction"
    if "GROUP BY" in statement:
        return f"counts by {by}"
    if "DISTINCT" in statement:
        return "boundary"
    if "LIMIT" in statement:
        return "stage 1"
    return f"oldest by {by}"


def plans_by_kind(notices: list[str]) -> dict[str, list[dict[str, Any]]]:
    plans: dict[str, list[dict[str, Any]]] = {}
    for item in explained(notices):
        plans.setdefault(kind_of(item), []).append(item.plan)
    for plan in (plan for kind in plans.values() for plan in kind):
        check_custom(plan)
    return plans


def check_probe(plan: dict[str, Any]) -> None:
    assert relations(plan) == {
        "audit_activity_40_p2026_02",
        "audit_activity_40_p2026_03",
    }
    # One loop of the Limit per id (a single id is inlined, without a
    # Nested Loop over the VALUES).
    (limit,) = [node for node in nodes(plan) if node["Node Type"] == "Limit"]
    probes = limit["Actual Loops"]
    assert probes >= 1
    assert not [node for node in nodes(plan) if "Sort" in node["Node Type"]]
    for scan in (node for node in nodes(plan) if "Relation Name" in node):
        assert scan["Node Type"] in {"Index Scan", "Index Only Scan"}, scan
        assert "correlation_id" in scan["Index Name"], scan
        # At most one row a probe.
        assert scan["Actual Rows"] * scan["Actual Loops"] <= probes, scan


def check_plans(notices: list[str]) -> None:
    plans = plans_by_kind(notices)
    assert set(plans) == {
        "stage 1",
        "boundary",
        "listed before",
        "counts by correlation",
        "counts by transaction",
        "oldest by correlation",
        "oldest by transaction",
        "transaction",
    }

    # Stage 1: as in list_groups, ordered reads of the months up to the
    # cursor's, without a sort. A page of operations reads more rows than
    # one of transactions, so the stream is read in several batches.
    assert len(plans["stage 1"]) > 1
    for plan in plans["stage 1"]:
        assert not [node for node in nodes(plan) if "Sort" in node["Node Type"]]
        assert relations(plan) <= {
            "audit_activity_40_p2026_02",
            "audit_activity_40_p2026_01",
        }
    assert relations(plans["stage 1"][0]) == {
        "audit_activity_40_p2026_02",
        "audit_activity_40_p2026_01",
    }

    # Whether a transaction was listed before: the cursor's month.
    (boundary,) = plans["boundary"]
    assert relations(boundary) == {"audit_activity_40_p2026_02"}
    # Whether a correlation id was listed before: a probe per id, through
    # the correlation index of the months from the cursor's to as_of's,
    # which stops at the first row; not a scan of the cursor's month, which
    # holds 2000 rows.
    for plan in plans["listed before"]:
        check_probe(plan)

    # Stage 2: a correlation id's whole history, through its index in every
    # partition; a transaction's own month.
    (counts,) = plans["counts by correlation"]
    assert relations(counts) == ALL
    assert not [node for node in nodes(counts) if node["Node Type"] == "Seq Scan"]
    indexes = [node["Index Name"] for node in nodes(counts) if "Index Name" in node]
    assert indexes
    assert all("correlation_id" in name for name in indexes), indexes
    (counts,) = plans["counts by transaction"]
    assert relations(counts) == {
        "audit_activity_10_p2026_02",
        "audit_activity_40_p2026_02",
    }

    # The oldest entries and their headers: the months the operations start
    # in, January for the one spanning two months.
    (oldest,) = plans["oldest by correlation"]
    assert relations(oldest) == {
        "audit_activity_10_p2026_01",
        "audit_activity_40_p2026_01",
        "audit_activity_10_p2026_02",
        "audit_activity_40_p2026_02",
    }
    (oldest,) = plans["oldest by transaction"]
    assert relations(oldest) == {
        "audit_activity_10_p2026_02",
        "audit_activity_40_p2026_02",
    }
    (transaction,) = plans["transaction"]
    assert relations(transaction) == {
        "audit_transaction_p2026_01",
        "audit_transaction_p2026_02",
    }


@pytest.mark.parametrize("mode", MODES)
def test_sixth_execution_psycopg(
    query: AuditQuery, database_url: str, mode: str
) -> None:
    notices = sixth_execution(database_url, mode, lambda s: list_page(query, s))

    check_plans(notices)


@pytest.mark.parametrize("mode", MODES)
async def test_sixth_execution_async(
    query: AuditQuery, plan_engine: AsyncEngine, mode: str
) -> None:
    notices = await asixth_execution(plan_engine, mode, lambda s: alist_page(query, s))

    check_plans(notices)
