"""Orphan deletes: objects a ``delete-orphan`` cascade deletes during the flush.

They are never in ``session.deleted``: SQLAlchemy finds them while it
flushes. Their ``entity.deleted`` entries must be the ones an explicit
``session.delete()`` writes.
"""

from __future__ import annotations

import base64
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from sqlalchemy import Engine, ForeignKey, MetaData, RowMapping, select
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
)

from audit_trail import AuditContext, Audited, AuditOptions, migrations
from audit_trail.integrity._commit import activity_groups, commitment
from audit_trail.integrity._options import Integrity
from audit_trail.integrity._verify import Status
from audit_trail.integrity._verify_db import verify
from tests.db.listener_support import (
    SESSION_KINDS,
    Env,
    SessionKind,
    Sev,
    each_session_kind,
    make_env,
    session_kind,
)

ANN = AuditContext(actor_type="user", actor_id="ann", scope_id="tenant-1")


@dataclass
class Models:
    Order: Any
    Line: Any
    Part: Any
    Stamp: Any
    Note: Any


@pytest.fixture
def models(engine: Engine, schema: str) -> Models:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Order(Base, Audited):
        __tablename__ = "orphan_order"
        id: Mapped[int] = mapped_column(primary_key=True)
        title: Mapped[str] = mapped_column(default="")
        # With a backref: removing a line changes the line itself.
        lines: Mapped[list[Line]] = relationship(
            back_populates="order", cascade="all, delete-orphan"
        )
        # Without one: only the order's collection changes.
        notes: Mapped[list[Note]] = relationship(cascade="all, delete-orphan")

    class Line(Base, Audited):
        __tablename__ = "orphan_line"
        id: Mapped[int] = mapped_column(primary_key=True)
        order_id: Mapped[int] = mapped_column(ForeignKey("orphan_order.id"))
        sku: Mapped[str] = mapped_column(default="")
        secret: Mapped[str | None] = mapped_column(info={"audit": "redact"})
        order: Mapped[Order | None] = relationship(back_populates="lines")
        parts: Mapped[list[Part]] = relationship(cascade="all, delete-orphan")
        stamps: Mapped[list[Stamp]] = relationship(
            cascade="all, delete-orphan", passive_deletes=True
        )

        __audit__ = AuditOptions(
            severity=Sev.HIGH,
            label=lambda line: line.sku,
            target=lambda line: ("Order", line.order_id),
        )

    class Part(Base, Audited):
        __tablename__ = "orphan_part"
        id: Mapped[int] = mapped_column(primary_key=True)
        line_id: Mapped[int] = mapped_column(ForeignKey("orphan_line.id"))

    class Stamp(Base, Audited):
        __tablename__ = "orphan_stamp"
        id: Mapped[int] = mapped_column(primary_key=True)
        line_id: Mapped[int] = mapped_column(
            ForeignKey("orphan_line.id", ondelete="CASCADE")
        )

    class Note(Base, Audited):
        __tablename__ = "orphan_note"
        id: Mapped[int] = mapped_column(primary_key=True)
        order_id: Mapped[int] = mapped_column(ForeignKey("orphan_order.id"))
        text: Mapped[str] = mapped_column(default="")

    Base.metadata.create_all(engine)
    return Models(Order, Line, Part, Stamp, Note)


@pytest.fixture(params=SESSION_KINDS)
async def kind(
    request: pytest.FixtureRequest, engine: Engine
) -> AsyncIterator[SessionKind]:
    async with session_kind(request.param, engine) as value:
        yield value


@pytest.fixture
def env(engine: Engine, schema: str, models: Models, kind: SessionKind) -> Env:
    return make_env(engine, schema, kind)


def add_order(env: Env, models: Models, order_id: int, line_ids: list[int]) -> None:
    with env.factory() as session:
        order = models.Order(id=order_id, title=f"o{order_id}")
        order.lines = [
            models.Line(id=i, sku="sku", secret="pin", parts=[models.Part(id=i)])
            for i in line_ids
        ]
        order.notes = [models.Note(id=i, text=f"n{i}") for i in line_ids]
        session.add(order)
        session.commit()


def get(session: Session, model: Any, ident: int) -> Any:
    obj = session.get(model, ident)
    assert obj is not None
    return obj


def deleted(env: Env, object_type: str | None = None) -> list[RowMapping]:
    return [
        row
        for row in env.activities()
        if row["verb"] == "entity.deleted"
        and (object_type is None or row["object_type"] == object_type)
    ]


def comparable(row: RowMapping) -> dict[str, Any]:
    """The row without what differs between two objects and transactions."""
    changes = {
        key: value
        for key, value in row["data"]["changes"].items()
        if key not in ("id", "order_id")
    }
    return {
        "verb": row["verb"],
        "severity": row["severity"],
        "object_type": row["object_type"],
        "object_label": row["object_label"],
        "target_type": row["target_type"],
        "actor_id": row["actor_id"],
        "scope_id": row["scope_id"],
        "changes": changes,
        "context": row["data"]["context"],
    }


@each_session_kind
def test_clear_writes_the_entries_of_an_explicit_delete(
    env: Env, models: Models
) -> None:
    add_order(env, models, 1, [1])
    add_order(env, models, 2, [2])
    with env.trail.context(ANN), env.factory() as session:
        line = get(session, models.Line, 1)
        session.delete(line)
        session.commit()
    with env.trail.context(ANN), env.factory() as session:
        order = get(session, models.Order, 2)
        order.lines.clear()
        session.commit()

    explicit, orphan = deleted(env, "Line")
    assert orphan["object_id"] == "2"
    assert orphan["target_id"] == "2"
    assert orphan["data"]["changes"] == {
        "id": [2, None],
        "order_id": [2, None],
        "sku": ["sku", None],
        "secret": ["***", None],
    }
    assert comparable(orphan) == comparable(explicit)
    assert orphan["severity"] == Sev.HIGH
    assert orphan["actor_id"] == "ann"
    assert orphan["scope_id"] == "tenant-1"


@each_session_kind
def test_remove_with_and_without_a_backref(env: Env, models: Models) -> None:
    add_order(env, models, 1, [1, 2])
    with env.factory() as session:
        order = get(session, models.Order, 1)
        order.lines.remove(order.lines[0])
        order.notes.remove(order.notes[0])
        session.commit()

    assert {(row["object_type"], row["object_id"]) for row in deleted(env)} == {
        ("Line", "1"),
        ("Part", "1"),
        ("Note", "1"),
    }
    (note,) = deleted(env, "Note")
    assert note["data"]["changes"] == {
        "id": [1, None],
        "order_id": [1, None],
        "text": ["n1", None],
    }
    with env.engine.connect() as conn:
        assert conn.execute(select(models.Line.id)).scalars().all() == [2]
        assert conn.execute(select(models.Note.id)).scalars().all() == [2]


@each_session_kind
def test_a_changed_orphan_gets_only_a_deleted_entry(env: Env, models: Models) -> None:
    add_order(env, models, 1, [1])
    with env.factory() as session:
        order = get(session, models.Order, 1)
        line = order.lines[0]
        line.sku = "changed"
        order.lines.remove(line)
        session.commit()

    rows = [row for row in env.activities() if row["object_type"] == "Line"]
    assert [row["verb"] for row in rows] == ["entity.created", "entity.deleted"]
    # As session.delete() of a changed object: the values it held.
    assert rows[1]["data"]["changes"]["sku"] == ["changed", None]


@each_session_kind
def test_moving_to_another_parent_is_an_update(env: Env, models: Models) -> None:
    add_order(env, models, 1, [1])
    add_order(env, models, 2, [])
    with env.factory() as session:
        line = get(session, models.Line, 1)
        line.order = get(session, models.Order, 2)
        session.commit()

    assert deleted(env) == []
    updated = [row for row in env.activities() if row["verb"] == "entity.updated"]
    assert [(row["object_type"], row["data"]["changes"]) for row in updated] == [
        ("Line", {"order_id": [1, 2]})
    ]


@each_session_kind
def test_orphans_of_an_orphan_and_passive_deletes(env: Env, models: Models) -> None:
    add_order(env, models, 1, [1])
    with env.factory() as session:
        line = get(session, models.Line, 1)
        line.stamps.append(models.Stamp(id=1))
        session.commit()
    with env.factory() as session:
        order = get(session, models.Order, 1)
        order.lines.clear()
        session.commit()

    # The part goes through the ORM cascade of the orphaned line. The stamp
    # uses passive_deletes: the database deletes it, the session never sees
    # it, and it has no entry, as for an explicit delete.
    assert {row["object_type"] for row in deleted(env)} == {"Line", "Part"}
    with env.engine.connect() as conn:
        assert conn.execute(select(models.Stamp.id)).all() == []


@each_session_kind
def test_orphans_share_the_transaction_of_the_flush(env: Env, models: Models) -> None:
    add_order(env, models, 1, [1, 2])
    with env.trail.context(ANN), env.factory() as session:
        order = get(session, models.Order, 1)
        order.title = "renamed"
        order.lines.clear()
        session.flush()
        order.notes.clear()
        session.commit()

    rows = env.activities()[-7:]
    assert sorted((row["verb"], row["object_type"]) for row in rows) == sorted(
        [
            ("entity.updated", "Order"),
            *[("entity.deleted", "Line")] * 2,
            *[("entity.deleted", "Part")] * 2,
            *[("entity.deleted", "Note")] * 2,
        ]
    )
    transaction = env.transactions()[-1]
    assert transaction["actor_id"] == "ann"
    assert {row["transaction_id"] for row in rows} == {transaction["id"]}


@pytest.fixture
def integrity_env(engine: Engine, schema: str, models: Models) -> Iterator[Env]:
    built = make_env(engine, schema, integrity=Integrity())
    with engine.begin() as conn:
        migrations.write_genesis(conn, built.trail.tables)
    yield built
    built.trail.dispose()


@pytest.mark.filterwarnings("ignore:Did not recognize type 'xid8'")
def test_orphan_entries_are_stamped_and_verify(
    integrity_env: Env, models: Models
) -> None:
    env = integrity_env
    add_order(env, models, 1, [1])
    with env.trail.context(ANN), env.factory() as session:
        order = get(session, models.Order, 1)
        order.lines.clear()
        session.commit()

    rows = deleted(env)
    assert {row["object_type"] for row in rows} == {"Line", "Part"}
    for row in rows:
        groups = activity_groups(row["object_label"], row["data"])
        present = {group for group, value in groups.items() if value is not None}
        assert set(row["seal_salts"]) == present
        for group in present:
            salt = base64.b64decode(row["seal_salts"][group])
            expected = base64.b64decode(row["seal_commitments"][group])
            assert commitment(group, salt, groups[group]) == expected
    assert env.trail.maintenance.seal().skipped is None
    report = verify(env.engine, env.trail.tables)
    assert report.failures == []
    assert report.status is Status.VALID
