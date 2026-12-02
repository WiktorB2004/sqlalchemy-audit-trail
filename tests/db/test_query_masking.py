"""Field masking of ``Visibility`` on every read."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple
from uuid import UUID

import pytest
from sqlalchemy import Engine, RowMapping, delete, insert
from sqlalchemy.orm import Session

from audit_trail._compaction import ActivityRow
from audit_trail.diff import ERASED, MASKED, REDACTED
from audit_trail.maintenance import ensure_partitions
from audit_trail.query import AccessCount, Group, Page
from audit_trail.visibility import TypeRule, Visibility
from tests.db.listener_support import Env, Sev, make_env

CORRELATION = UUID("00000000-0000-0000-0000-00000000000c")
REQUEST = UUID("00000000-0000-0000-0000-00000000000d")

# In a partition the helper creates: one second into March 2026.
BASE = datetime(2026, 3, 1, 0, 0, 1, tzinfo=UTC)

CONTEXT = {
    "actor_type": "user",
    "actor_label": "Ann",
    "remote_addr": "192.0.2.7",
    "request_id": str(REQUEST),
    "meta": {"tenant": "t1", "plan": "pro"},
}


class Row(NamedTuple):
    label: str
    transaction: str
    object_type: str
    object_id: str
    verb: str
    data: dict[str, Any]
    actor_id: str = "ann"


UPDATED = "entity.updated"

ROWS = [
    # The iban changes back: compaction drops it, hidden or not.
    Row("r1", "T1", "Invoice", "1", UPDATED, {"changes": {"iban": ["A", "B"]}}),
    Row("r2", "T1", "Invoice", "1", UPDATED, {"changes": {"iban": ["B", "A"]}}),
    Row("r2b", "T1", "Invoice", "1", UPDATED, {"changes": {"amount": [1, 2]}}),
    Row(
        "r3",
        "T2",
        "Invoice",
        "2",
        UPDATED,
        {"changes": {"iban": [None, "B"], "secret": [REDACTED, ERASED]}},
    ),
    Row(
        "r4",
        "T2",
        "Invoice",
        "2",
        "invoice.sent",
        {"payload": {"iban": "B", "to": "x"}},
    ),
    Row("r5", "T2", "Payment", "3", UPDATED, {"changes": {"iban": ["A", "B"]}}),
    # Two actors on one object: never merged.
    Row("r6", "T3", "Invoice", "4", UPDATED, {"changes": {"amount": [1, 2]}}),
    Row("r7", "T3", "Invoice", "4", UPDATED, {"changes": {"amount": [2, 3]}}, "bob"),
    # Its audit_transaction row is removed: the header comes from the snapshot.
    Row("r8", "T4", "Invoice", "5", UPDATED, {"changes": {"iban": ["A", "B"]}}),
    Row("v1", "T5", "Invoice", "6", "invoice.viewed", {"payload": {}}),
    Row("v2", "T6", "Invoice", "6", "invoice.viewed", {"payload": {}}),
    Row("v3", "T7", "Invoice", "6", "invoice.viewed", {"payload": {}}, "bob"),
    # Rows that differ only in the hidden iban: merged as when nothing is hidden.
    Row("c1", "T8", "Invoice", "7", UPDATED, {"changes": {"iban": ["A", "B"]}}),
    Row("c2", "T8", "Invoice", "7", UPDATED, {"changes": {"iban": ["B", "C"]}}),
    Row("c3", "T8", "Invoice", "8", UPDATED, {"changes": {"iban": ["A", "B"]}}),
    Row("c4", "T8", "Invoice", "8", UPDATED, {"changes": {"iban": ["B", "A"]}}),
]


class Data(NamedTuple):
    env: Env
    transactions: dict[str, int]
    rows: dict[str, RowMapping]


@pytest.fixture
def data(engine: Engine, schema: str) -> Data:
    env = make_env(engine, schema)
    tables = env.trail.tables
    transactions: dict[str, int] = {}
    with env.engine.begin() as conn:
        ensure_partitions(
            conn,
            tables,
            list(Sev),
            months_ahead=1,
            now=datetime(2026, 2, 15, tzinfo=UTC),
        )
        for row in ROWS:
            if row.transaction not in transactions:
                transactions[row.transaction] = conn.execute(
                    insert(tables.transaction)
                    .values(
                        actor_type="user",
                        actor_id=row.actor_id,
                        actor_label="Ann",
                        remote_addr="192.0.2.7",
                        request_id=REQUEST,
                        correlation_id=CORRELATION,
                        meta={"tenant": "t1", "plan": "pro"},
                        issued_at=created_at(row),
                    )
                    .returning(tables.transaction.c.id)
                ).scalar_one()
            conn.execute(
                insert(tables.activity).values(
                    transaction_id=transactions[row.transaction],
                    verb=row.verb,
                    severity=Sev.LOW,
                    object_type=row.object_type,
                    object_id=row.object_id,
                    object_label=row.label,
                    actor_id=row.actor_id,
                    scope_id="t1",
                    correlation_id=CORRELATION,
                    created_at=created_at(row),
                    data={"v": 1, "context": CONTEXT, **row.data},
                )
            )
        conn.execute(
            delete(tables.transaction).where(
                tables.transaction.c.id == transactions["T4"]
            )
        )
    stored = {
        mapping["object_label"]: mapping
        for mapping in env.activities()
        if mapping["object_label"] is not None
    }
    return Data(env, transactions, stored)


def created_at(row: Row) -> datetime:
    order = sorted({r.transaction for r in ROWS})
    return BASE - timedelta(seconds=len(order) - order.index(row.transaction))


Reader = Callable[[Data, Session, Visibility | None], Page]


def list_groups(data: Data, session: Session, visibility: Visibility | None) -> Page:
    return data.env.trail.query.list_groups(session, visibility=visibility)


def object_history(data: Data, session: Session, visibility: Visibility | None) -> Page:
    return data.env.trail.query.object_history(
        session, "Invoice", "2", visibility=visibility
    )


def related(data: Data, session: Session, visibility: Visibility | None) -> Page:
    return data.env.trail.query.related(session, CORRELATION, visibility=visibility)


READERS = [list_groups, object_history, related]


def groups(
    data: Data, visibility: Visibility | None, reader: Reader = list_groups
) -> dict[str, Group]:
    names = {id_: name for name, id_ in data.transactions.items()}
    with Session(data.env.engine) as session:
        page = reader(data, session, visibility)
    return {names[group.transaction.id]: group for group in page.groups}


def by_label(group: Group) -> dict[str | None, ActivityRow]:
    return {row["object_label"]: row for row in group.activities}


def test_hidden_field_that_changes_nothing_is_dropped(data: Data) -> None:
    (row,) = groups(data, Visibility(hidden_fields={"iban"}))["T1"].activities

    assert row["data"]["changes"] == {"amount": [1, 2]}


def test_hidden_fields_do_not_change_compaction(data: Data) -> None:
    shown = groups(data, None)["T8"].activities
    hidden = groups(data, Visibility(hidden_fields={"iban"}))["T8"].activities

    # Invoice 7 merges into one row, invoice 8 changes back and is dropped,
    # with or without the hidden field.
    assert [row["id"] for row in hidden] == [row["id"] for row in shown]
    assert [row["object_id"] for row in shown] == ["7"]
    assert shown[0]["data"]["changes"] == {"iban": ["A", "C"]}
    assert hidden[0]["data"]["changes"] == {"iban": [MASKED, MASKED]}


@pytest.mark.parametrize("reader", READERS)
def test_hidden_fields_are_masked(data: Data, reader: Reader) -> None:
    visibility = Visibility(hidden_fields={"iban", "secret"})

    rows = by_label(groups(data, visibility, reader)["T2"])

    assert rows["r3"]["data"]["changes"] == {
        "iban": [None, MASKED],
        "secret": [MASKED, MASKED],
    }
    assert rows["r4"]["data"]["payload"] == {"iban": MASKED, "to": "x"}
    if reader is not object_history:
        assert rows["r5"]["data"]["changes"] == {"iban": [MASKED, MASKED]}


def test_type_rule_masks_only_its_type(data: Data) -> None:
    visibility = Visibility(types={"Invoice": TypeRule(hidden_fields={"iban"})})

    rows = by_label(groups(data, visibility)["T2"])

    assert rows["r3"]["data"]["changes"]["iban"] == [None, MASKED]
    assert rows["r5"]["data"]["changes"] == {"iban": ["A", "B"]}


def test_rows_of_two_actors_are_not_merged(data: Data) -> None:
    group = groups(data, Visibility(hidden_header_fields={"actor_id"}))["T3"]

    assert [row["actor_id"] for row in group.activities] == [MASKED, MASKED]
    assert [row["data"]["changes"] for row in group.activities] == [
        {"amount": [1, 2]},
        {"amount": [2, 3]},
    ]
    assert group.transaction.actor_id is None
    assert group.transaction.masked == {"actor_id"}


HEADER_FIELDS = {
    "actor_label",
    "remote_addr",
    "request_id",
    "correlation_id",
    "scope_id",
    "meta.plan",
}


@pytest.mark.parametrize("reader", READERS)
def test_header_fields_are_masked(data: Data, reader: Reader) -> None:
    visibility = Visibility(hidden_header_fields=HEADER_FIELDS)

    group = groups(data, visibility, reader)["T2"]

    header = group.transaction
    assert header.from_snapshot is False
    assert header.actor_type == "user"
    assert header.actor_id == "ann"
    assert (
        header.actor_label,
        header.remote_addr,
        header.request_id,
        header.correlation_id,
        header.scope_id,
    ) == (None, None, None, None, None)
    assert header.meta == {"tenant": "t1"}
    assert header.masked == HEADER_FIELDS
    for row in group.activities:
        assert row["data"]["context"] == {
            "actor_type": "user",
            "meta": {"tenant": "t1"},
        }
        assert row["correlation_id"] is None
        assert row["scope_id"] == MASKED
        assert row["actor_id"] == "ann"


def test_snapshot_header_is_masked(data: Data) -> None:
    visibility = Visibility(
        hidden_fields={"iban"},
        hidden_header_fields={"actor_id", "actor_label", "meta"},
    )

    group = groups(data, visibility)["T4"]

    header = group.transaction
    assert header.from_snapshot is True
    assert (header.actor_id, header.actor_label, header.meta) == (None, None, None)
    assert header.actor_type == "user"
    assert header.remote_addr == "192.0.2.7"
    assert header.masked == {"actor_id", "actor_label", "meta"}
    (row,) = group.activities
    assert row["actor_id"] == MASKED
    assert row["data"]["changes"] == {"iban": [MASKED, MASKED]}


@pytest.mark.parametrize(
    ("label", "snapshot", "iban"),
    [("r3", False, [None, MASKED]), ("r8", True, [MASKED, MASKED])],
)
def test_get_masks_the_entry_and_header(
    data: Data, label: str, snapshot: bool, iban: list[str | None]
) -> None:
    stored = data.rows[label]
    visibility = Visibility(
        hidden_fields={"iban"}, hidden_header_fields={"actor_id", "meta.plan"}
    )

    with Session(data.env.engine) as session:
        detail = data.env.trail.query.get(
            session, stored["id"], stored["created_at"], visibility=visibility
        )

    assert detail is not None
    assert detail.transaction.from_snapshot is snapshot
    assert detail.transaction.actor_id is None
    assert detail.transaction.meta == {"tenant": "t1"}
    assert detail.transaction.masked == {"actor_id", "meta.plan"}
    assert detail.activity["actor_id"] == MASKED
    assert detail.activity["data"]["changes"]["iban"] == iban
    assert detail.activity["data"]["context"]["meta"] == {"tenant": "t1"}


def test_reads_never_write(data: Data) -> None:
    before = data.env.activities()
    visibility = Visibility(
        hidden_fields={"iban", "secret"},
        hidden_header_fields={"actor_id", "scope_id", "meta"},
    )

    groups(data, visibility)
    with Session(data.env.engine) as session:
        stored = data.rows["r3"]
        data.env.trail.query.get(
            session, stored["id"], stored["created_at"], visibility=visibility
        )
        session.commit()

    assert data.env.activities() == before
    rows = by_label(groups(data, None)["T2"])
    assert rows["r3"]["data"]["changes"]["iban"] == [None, "B"]
    assert rows["r3"]["actor_id"] == "ann"


def access(data: Data, visibility: Visibility | None) -> list[AccessCount]:
    with Session(data.env.engine) as session:
        return data.env.trail.query.access_summary(
            session, "Invoice", "6", "invoice.viewed", visibility=visibility
        )


def test_access_summary_with_hidden_actor_is_one_count(data: Data) -> None:
    by_actor = access(data, None)

    masked = access(data, Visibility(hidden_header_fields={"actor_id"}))

    assert sorted(count.actor_id or "" for count in by_actor) == ["ann", "bob"]
    assert masked == [
        AccessCount(
            actor_id=MASKED,
            entries=3,
            first_at=min(count.first_at for count in by_actor),
            last_at=max(count.last_at for count in by_actor),
        )
    ]
