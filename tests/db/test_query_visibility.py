"""Exclusions and per-type rules of ``Visibility`` on every read."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import NamedTuple
from uuid import UUID

import pytest
from sqlalchemy import Engine, insert
from sqlalchemy.orm import Session

from audit_trail.maintenance import ensure_partitions
from audit_trail.query import Group
from audit_trail.visibility import TypeRule, Visibility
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
