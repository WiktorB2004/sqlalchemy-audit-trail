"""``AuditOptions(record_state=...)``: ``data.state`` written, read and erased."""

from __future__ import annotations

import logging
import warnings
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import (
    Column,
    Engine,
    ForeignKey,
    ForeignKeyConstraint,
    MetaData,
    Table,
    func,
    inspect,
    select,
)
from sqlalchemy.exc import IntegrityError, SAWarning
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    make_transient,
    mapped_column,
    relationship,
)
from sqlalchemy.orm.exc import ObjectDeletedError, StaleDataError

from audit_trail import Audited, AuditOptions, TypeRule, Visibility
from audit_trail._state import GONE_INFO_KEY, LOADED_INFO_KEY, MEMBERS_INFO_KEY
from audit_trail.checks import check_models
from tests.db.listener_support import (
    SESSION_KINDS,
    Env,
    SessionKind,
    each_session_kind,
    make_env,
    record_statements,
    session_kind,
)

KEY = b"k" * 32


@dataclass
class Models:
    Tag: Any
    Item: Any
    Gone: Any
    Plain: Any
    Animal: Any
    Dog: Any
    Shape: Any
    Circle: Any
    Parent: Any
    Kid: Any
    Pair: Any
    Owner: Any
    Pet: Any


@pytest.fixture
def models(engine: Engine, schema: str) -> Iterator[Models]:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    def tags_table(name: str, owner: str) -> Table:
        return Table(
            name,
            Base.metadata,
            Column(
                "owner_id",
                ForeignKey(f"{owner}.id", ondelete="CASCADE"),
                primary_key=True,
            ),
            Column("tag_id", ForeignKey("rs_tag.id"), primary_key=True),
        )

    class Tag(Base):
        __tablename__ = "rs_tag"
        id: Mapped[int] = mapped_column(primary_key=True)

    class Item(Base, Audited):
        __tablename__ = "rs_item"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str]
        secret: Mapped[str | None] = mapped_column(info={"audit": "redact"})
        email: Mapped[str | None] = mapped_column(info={"audit": "hash"})
        blob: Mapped[bytes | None] = mapped_column(info={"audit": "exclude"})
        body: Mapped[str | None] = mapped_column(deferred=True)
        tags: Mapped[list[Tag]] = relationship(
            secondary=tags_table("rs_item_tags", "rs_item"), lazy="raise"
        )

        __audit__ = AuditOptions(
            object_type="RsItem",
            track_relationships={"tags"},
            record_state="always",
        )

    class Gone(Base, Audited):
        __tablename__ = "rs_gone"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str]
        body: Mapped[str | None] = mapped_column(deferred=True)
        tags: Mapped[list[Tag]] = relationship(
            secondary=tags_table("rs_gone_tags", "rs_gone")
        )

        __audit__ = AuditOptions(
            object_type="RsGone",
            track_relationships={"tags"},
            record_state="on_delete",
        )

    class Plain(Base, Audited):
        __tablename__ = "rs_plain"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str]

        __audit__ = AuditOptions(object_type="RsPlain")

    class RsAnimal(Base, Audited):
        __tablename__ = "rs_animal"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str]
        name: Mapped[str]

        __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "a"}  # noqa: RUF012
        __audit__ = AuditOptions(record_state="always")

    class RsDog(RsAnimal):
        __tablename__ = "rs_dog"
        id: Mapped[int] = mapped_column(ForeignKey("rs_animal.id"), primary_key=True)
        breed: Mapped[str | None]

        __mapper_args__ = {"polymorphic_identity": "dog"}  # noqa: RUF012

    class RsShape(Base, Audited):
        __tablename__ = "rs_shape"
        id: Mapped[int] = mapped_column(primary_key=True)
        kind: Mapped[str]
        size: Mapped[int]

        __mapper_args__ = {"polymorphic_on": "kind", "polymorphic_identity": "s"}  # noqa: RUF012
        __audit__ = AuditOptions(record_state="on_delete")

    class RsCircle(RsShape):
        radius: Mapped[int | None] = mapped_column(nullable=True)

        __mapper_args__ = {"polymorphic_identity": "circle"}  # noqa: RUF012

    class RsParent(Base, Audited):
        __tablename__ = "rs_parent"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str]
        note: Mapped[str | None] = mapped_column(deferred=True)
        kids: Mapped[list[RsKid]] = relationship(
            back_populates="parent",
            cascade="all, delete-orphan",
            order_by="RsKid.id",
        )

        __audit__ = AuditOptions(track_relationships={"kids"}, record_state="always")

    class RsKid(Base, Audited):
        __tablename__ = "rs_kid"
        id: Mapped[int] = mapped_column(primary_key=True)
        parent_id: Mapped[int] = mapped_column(ForeignKey("rs_parent.id"))
        body: Mapped[str | None] = mapped_column(deferred=True)
        parent: Mapped[RsParent] = relationship(back_populates="kids")
        tags: Mapped[list[Tag]] = relationship(
            secondary=tags_table("rs_kid_tags", "rs_kid"), lazy="raise"
        )

        __audit__ = AuditOptions(track_relationships={"tags"}, record_state="on_delete")

    class RsPair(Base, Audited):
        __tablename__ = "rs_pair"
        a: Mapped[int] = mapped_column(primary_key=True)
        b: Mapped[int] = mapped_column(primary_key=True)
        body: Mapped[str | None] = mapped_column(deferred=True)
        tags: Mapped[list[Tag]] = relationship(
            secondary=Table(
                "rs_pair_tags",
                Base.metadata,
                Column("a", primary_key=True),
                Column("b", primary_key=True),
                Column("tag_id", ForeignKey("rs_tag.id"), primary_key=True),
                ForeignKeyConstraint(
                    ["a", "b"], ["rs_pair.a", "rs_pair.b"], ondelete="CASCADE"
                ),
            )
        )

        __audit__ = AuditOptions(track_relationships={"tags"}, record_state="on_delete")

    class Owner(Base, Audited):
        __tablename__ = "rs_owner"
        id: Mapped[int] = mapped_column(primary_key=True)
        note: Mapped[str | None] = mapped_column(deferred=True)
        pets: Mapped[list[RsPet]] = relationship()

        __audit__ = AuditOptions(
            object_type="RsOwner",
            track_relationships={"pets"},
            record_state="always",
        )

    class RsPet(Base):
        __tablename__ = "rs_pet"
        id: Mapped[int] = mapped_column(primary_key=True)
        owner_id: Mapped[int | None] = mapped_column(
            ForeignKey("rs_owner.id", ondelete="SET NULL")
        )

    Base.metadata.create_all(engine)
    yield Models(
        Tag,
        Item,
        Gone,
        Plain,
        RsAnimal,
        RsDog,
        RsShape,
        RsCircle,
        RsParent,
        RsKid,
        RsPair,
        Owner,
        RsPet,
    )
    forget_record_state(Item, Gone, RsAnimal, RsShape, RsParent, RsKid, RsPair, Owner)


def forget_record_state(*models: Any) -> None:
    # The classes outlive the test, and state_at refuses an object_type when
    # an imported model of it does not use "always".
    for model in models:
        model.__audit__ = AuditOptions()


@pytest.fixture(params=SESSION_KINDS)
async def kind(
    request: pytest.FixtureRequest, engine: Engine
) -> AsyncIterator[SessionKind]:
    async with session_kind(request.param, engine) as value:
        yield value


@pytest.fixture
def env(engine: Engine, schema: str, models: Models, kind: SessionKind) -> Env:
    return make_env(engine, schema, kind, pseudonymize_key=KEY, allow_scrub=True)


@pytest.fixture
def sync_env(engine: Engine, schema: str, models: Models) -> Env:
    return make_env(engine, schema, pseudonymize_key=KEY, allow_scrub=True)


def rows_of(env: Env, object_type: str) -> list[Any]:
    return [row for row in env.activities() if row["object_type"] == object_type]


# The write path


@each_session_kind
def test_always_records_the_state_after_each_change(env: Env, models: Models) -> None:
    with env.factory() as session:
        tag = models.Tag(id=1)
        item = models.Item(
            name="a", secret="s", email="e@x", blob=b"x", body="long", tags=[tag]
        )
        session.add_all([tag, item])
        session.commit()
        item_id = item.id
    with env.factory() as session:
        # body is deferred and not loaded: the state loads it.
        item = session.get_one(models.Item, item_id)
        item.name = "b"
        session.commit()
        item.name = "b"  # no change: no entry, state or not
        session.commit()
        session.delete(item)
        session.commit()

    created, updated, deleted = rows_of(env, "RsItem")
    email = created["data"]["changes"]["email"][1]
    assert email.startswith("hv1:")
    before = {
        "id": item_id,
        "name": "a",
        "secret": "***",
        "email": email,
        "body": "long",
        "tags": ["1"],
    }
    assert created["data"]["state"] == before
    assert updated["data"]["changes"] == {"name": ["a", "b"]}
    assert updated["data"]["state"] == {**before, "name": "b"}
    assert deleted["data"]["state"] == {**before, "name": "b"}


@each_session_kind
def test_on_delete_loads_unloaded_columns_and_keeps_members(
    env: Env, models: Models
) -> None:
    with env.factory() as session:
        tags = [models.Tag(id=2), models.Tag(id=1)]
        gone = models.Gone(name="n", body="long", tags=tags)
        session.add_all([*tags, gone])
        session.commit()
        gone.name = "m"
        session.commit()
        gone_id = gone.id
    with env.factory() as session:
        gone = session.get(models.Gone, gone_id)
        assert "body" not in gone.__dict__
        session.delete(gone)
        session.commit()

    created, updated, deleted = rows_of(env, "RsGone")
    assert "state" not in created["data"]
    assert "state" not in updated["data"]
    assert deleted["data"]["state"] == {
        "id": gone_id,
        "name": "m",
        "body": "long",
        "tags": ["1", "2"],
    }
    # The diff is the one written without record_state.
    assert deleted["data"]["changes"] == {
        "id": [gone_id, None],
        "name": ["m", None],
        "body": ["<unknown>", None],
    }


def test_loading_leaves_the_diff_of_an_expired_delete_alone(
    sync_env: Env, models: Models
) -> None:
    with sync_env.factory() as session:
        plain = models.Plain(name="p")
        gone = models.Gone(name="p")
        session.add_all([plain, gone])
        session.commit()  # expires both
        session.delete(plain)
        session.delete(gone)
        session.commit()

    (_, plain_deleted) = rows_of(sync_env, "RsPlain")
    (_, gone_deleted) = rows_of(sync_env, "RsGone")
    gone_changes = gone_deleted["data"]["changes"]
    assert plain_deleted["data"]["changes"] == {
        key: gone_changes[key] for key in ("id", "name")
    }
    assert gone_deleted["data"]["state"]["name"] == "p"


def test_joined_inheritance(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        dog = models.Dog(name="rex", breed=None)
        session.add(dog)
        session.commit()
        dog.breed = "pug"  # a change of the child table only
        session.commit()
        dog_id = dog.id
    with sync_env.factory() as session:
        session.delete(session.get(models.Animal, dog_id))
        session.commit()

    created, updated, deleted = rows_of(sync_env, "RsDog")
    state = {"id": dog_id, "kind": "dog", "name": "rex", "breed": "pug"}
    assert created["data"]["state"] == {**state, "breed": None}
    assert updated["data"]["state"] == state
    assert deleted["data"]["state"] == state


def test_single_table_inheritance(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        circle = models.Circle(size=3, radius=1)
        session.add(circle)
        session.commit()
        circle_id = circle.id
    with sync_env.factory() as session:
        session.delete(session.get(models.Shape, circle_id))
        session.commit()

    created, deleted = rows_of(sync_env, "RsCircle")
    assert "state" not in created["data"]
    assert deleted["data"]["state"] == {
        "id": circle_id,
        "kind": "circle",
        "size": 3,
        "radius": 1,
    }


def test_a_raise_collection_is_loaded(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        tag = models.Tag(id=1)
        item = models.Item(name="a", tags=[tag])
        session.add_all([tag, item])
        session.commit()
        item_id = item.id
    with sync_env.factory() as session:
        item = session.get_one(models.Item, item_id)  # tags: lazy="raise"
        item.name = "b"
        session.commit()

    _, updated = rows_of(sync_env, "RsItem")
    assert updated["data"]["changes"] == {"name": ["a", "b"]}
    assert updated["data"]["state"]["tags"] == ["1"]


@each_session_kind
def test_loading_keeps_pending_changes(env: Env, models: Models) -> None:
    with env.factory() as session:
        session.add_all(
            [
                models.Parent(id=1, name="p", note="n1", kids=[models.Kid(id=1)]),
                models.Parent(id=2, name="q", note="n2", kids=[models.Kid(id=2)]),
            ]
        )
        session.commit()
    with (
        env.factory(autoflush=False) as session,
        record_statements(env.engine) as log,
    ):
        p = session.get_one(models.Parent, 1)
        q = session.get_one(models.Parent, 2)
        p.name = "p2"
        q.name = "q2"
        q.note = "q-note"  # a pending value of a column the batch loads for p
        # A pending backref append to p.kids, which is not loaded.
        session.add(models.Kid(id=3, parent=p))
        assert "kids" not in p.__dict__
        log.recording = True
        session.flush()
        log.recording = False
        assert q.note == "q-note"
        assert [kid.id for kid in p.kids] == [1, 3]
        session.commit()
    selects = [sql for sql in log.statements if sql.lstrip().startswith("SELECT")]
    # p's note, then the kids of p and q.
    assert len(selects) == 2

    states = {
        row["object_id"]: row["data"]["state"]
        for row in rows_of(env, "RsParent")
        if row["verb"] == "entity.updated"
    }
    assert states == {
        "1": {"id": 1, "name": "p2", "note": "n1", "kids": ["1", "3"]},
        "2": {"id": 2, "name": "q2", "note": "q-note", "kids": ["2"]},
    }
    with env.factory() as session:
        assert session.get_one(models.Parent, 2).note == "q-note"


def test_a_cascade_loads_in_one_select_per_mapper_and_relationship(
    sync_env: Env, models: Models
) -> None:
    with sync_env.factory() as session:
        tags = [models.Tag(id=1), models.Tag(id=2)]
        session.add_all(tags)
        for parent_id in (1, 2):
            kids = [
                models.Kid(id=parent_id * 100 + i, body=f"b{i}", tags=tags[: i % 3])
                for i in range(1, 21)
            ]
            session.add(models.Parent(id=parent_id, name="p", note="n", kids=kids))
        session.commit()

    def delete_parent(parent_id: int) -> list[str]:
        with sync_env.factory() as session, record_statements(sync_env.engine) as log:
            session.delete(session.get_one(models.Parent, parent_id))  # loads kids
            log.recording = True
            session.flush()
            log.recording = False
            session.commit()
        return [sql for sql in log.statements if sql.lstrip().startswith("SELECT")]

    # Without the option, the flush loads each kid's tags itself, to delete
    # its association rows.
    parent_options, kid_options = models.Parent.__audit__, models.Kid.__audit__
    forget_record_state(models.Parent, models.Kid)
    baseline = delete_parent(2)
    models.Parent.__audit__, models.Kid.__audit__ = parent_options, kid_options
    # The parent's note, the kids' bodies, the kids' tag ids.
    assert len(delete_parent(1)) == len(baseline) + 3

    deleted = {
        row["object_id"]: row["data"]
        for row in rows_of(sync_env, "RsKid")
        if row["verb"] == "entity.deleted"
    }
    assert len(deleted) == 40
    assert deleted["105"]["state"] == {
        "id": 105,
        "parent_id": 1,
        "body": "b5",
        "tags": ["1", "2"],
    }
    assert deleted["103"]["state"]["tags"] == []
    assert deleted["105"]["changes"]["body"] == ["<unknown>", None]
    assert "state" not in deleted["205"]
    parents_deleted = {
        row["object_id"]: row["data"]
        for row in rows_of(sync_env, "RsParent")
        if row["verb"] == "entity.deleted"
    }
    assert parents_deleted["1"]["state"]["note"] == "n"
    assert "state" not in parents_deleted["2"]


@each_session_kind
def test_orphans_get_a_complete_state(env: Env, models: Models) -> None:
    with env.factory() as session:
        tag = models.Tag(id=1)
        kids = [models.Kid(id=1, body="b1", tags=[tag]), models.Kid(id=2, body="b2")]
        session.add_all([tag, models.Parent(id=1, name="p", kids=kids)])
        session.commit()
    with env.factory() as session, record_statements(env.engine) as log:
        parent = session.get_one(models.Parent, 1)
        assert [kid.id for kid in parent.kids] == [1, 2]  # bodies not loaded
        parent.kids.clear()  # delete-orphan: the flush deletes both
        log.recording = True
        session.commit()
        log.recording = False
    # The orphans' bodies in one SELECT. (The flush itself loads each
    # orphan's tags to delete its association rows.)
    selects = [sql for sql in log.statements if sql.lstrip().startswith("SELECT")]
    assert len([sql for sql in selects if "rs_kid.body" in sql]) == 1

    deleted = {
        row["object_id"]: row["data"]
        for row in rows_of(env, "RsKid")
        if row["verb"] == "entity.deleted"
    }
    assert deleted["1"]["state"] == {
        "id": 1,
        "parent_id": 1,
        "body": "b1",
        "tags": ["1"],
    }
    assert deleted["2"]["state"]["body"] == "b2"
    # The diff is the one of an explicit delete.
    assert deleted["1"]["changes"]["body"] == ["<unknown>", None]


@dataclass
class Passive:
    Owner: Any
    Pet: Any


@pytest.fixture(params=["nullable", "not-null", "delete-orphan"])
def passive(
    request: pytest.FixtureRequest, engine: Engine, schema: str
) -> Iterator[Passive]:
    # A tracked passive_deletes collection the database deletes by its
    # ON DELETE CASCADE foreign key.
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Owner(Base, Audited):
        __tablename__ = "rs_pd_owner"
        id: Mapped[int] = mapped_column(primary_key=True)
        name: Mapped[str]
        pets: Mapped[list[Pet]] = relationship(
            passive_deletes=True,
            cascade=(
                "all, delete-orphan"
                if request.param == "delete-orphan"
                else "save-update, merge"
            ),
        )

        __audit__ = AuditOptions(object_type="RsPdOwner", track_relationships={"pets"})

    class Pet(Base):
        __tablename__ = "rs_pd_pet"
        id: Mapped[int] = mapped_column(primary_key=True)
        owner_id: Mapped[int | None] = mapped_column(
            ForeignKey("rs_pd_owner.id", ondelete="CASCADE"),
            nullable=request.param == "nullable",
        )

    Base.metadata.create_all(engine)
    try:
        yield Passive(Owner, Pet)
    finally:
        Owner.__audit__ = AuditOptions()
        Base.registry.dispose()


def app_dml(log: Any) -> list[str]:
    return [
        sql
        for sql in log.statements
        if "rs_pd_" in sql and not sql.lstrip().startswith("SELECT")
    ]


@pytest.mark.parametrize("mode", ["on_delete", "always"])
def test_loading_never_changes_the_flush(
    sync_env: Env, passive: Passive, mode: str
) -> None:
    Owner, Pet = passive.Owner, passive.Pet
    with sync_env.factory() as session:
        for owner_id in (1, 2):
            pets = [Pet(id=owner_id * 10 + i) for i in (1, 2)]
            session.add(Owner(id=owner_id, name="o", pets=pets))
        session.commit()

    def change(owner_id: int, record_state: Any) -> list[str]:
        Owner.__audit__ = AuditOptions(
            object_type="RsPdOwner",
            track_relationships={"pets"},
            record_state=record_state,
        )
        with sync_env.factory() as session, record_statements(sync_env.engine) as log:
            owner = session.get_one(Owner, owner_id)
            if mode == "on_delete":
                session.delete(owner)
            else:
                owner.name = "p"
            log.recording = True
            session.commit()
        return app_dml(log)

    # The same statements, with and without the state.
    assert change(2, mode) == change(1, None)

    with sync_env.engine.connect() as conn:
        rows = conn.execute(select(Pet.id, Pet.owner_id).order_by(Pet.id)).all()
    if mode == "on_delete":
        assert rows == []  # deleted by the database
    else:
        assert rows == [(11, 1), (12, 1), (21, 2), (22, 2)]
    verb = "entity.deleted" if mode == "on_delete" else "entity.updated"
    (entry,) = [
        row
        for row in rows_of(sync_env, "RsPdOwner")
        if row["verb"] == verb and row["object_id"] == "2"
    ]
    assert entry["data"]["state"]["pets"] == ["21", "22"]


def test_a_composite_key_is_loaded(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        tags = [models.Tag(id=1), models.Tag(id=2)]
        session.add_all(
            [
                *tags,
                models.Pair(a=1, b=1, body="x", tags=tags),
                models.Pair(a=1, b=2, body="y", tags=tags[:1]),
                models.Pair(a=2, b=1, body="z"),
            ]
        )
        session.commit()
    with sync_env.factory() as session:
        for pair in session.scalars(select(models.Pair)).all():
            assert "body" not in pair.__dict__
            session.delete(pair)
        session.commit()

    states = {
        row["object_id"]: row["data"]["state"]
        for row in rows_of(sync_env, "RsPair")
        if row["verb"] == "entity.deleted"
    }
    assert states == {
        '["1","1"]': {"a": 1, "b": 1, "body": "x", "tags": ["1", "2"]},
        '["1","2"]': {"a": 1, "b": 2, "body": "y", "tags": ["1"]},
        '["2","1"]': {"a": 2, "b": 1, "body": "z", "tags": []},
    }


def test_loading_batches_500_rows(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        tag = models.Tag(id=1)
        session.add(tag)
        session.add_all(
            models.Gone(id=i, name="g", body=f"b{i}", tags=[tag] if i % 2 else [])
            for i in range(1, 502)
        )
        session.commit()
    with sync_env.factory() as session, record_statements(sync_env.engine) as log:
        for gone in session.scalars(select(models.Gone)).all():
            session.delete(gone)
        log.recording = True
        session.commit()
    selects = [sql for sql in log.statements if sql.lstrip().startswith("SELECT")]
    # Two batches for the bodies and two for the tag ids; the flush loads
    # each object's tags itself to delete its association rows.
    assert len([sql for sql in selects if "rs_gone.body" in sql]) == 2
    assert len([sql for sql in selects if "LEFT OUTER JOIN" in sql]) == 2

    states = {
        row["object_id"]: row["data"]["state"]
        for row in rows_of(sync_env, "RsGone")
        if row["verb"] == "entity.deleted"
    }
    assert len(states) == 501
    assert states["500"] == {"id": 500, "name": "g", "body": "b500", "tags": []}
    assert states["501"] == {"id": 501, "name": "g", "body": "b501", "tags": ["1"]}


def delete_by_sql(session: Any, model: Any, object_id: int) -> None:
    table = model.__table__
    session.connection().execute(table.delete().where(table.c.id == object_id))


def deletes_fewer_rows() -> Any:
    # The flush's DELETE of a gone row matches nothing, as without the option.
    return pytest.warns(SAWarning, match="expected to delete")


UNLOADED = ["deferred", "expired", "collection"]
"""What the state of a ``Gone`` loads: its deferred ``body`` (and the tags),
its ``name`` expired on its own (and the tags), or only the tags."""


def unload(session: Any, objs: list[Any], unloaded: str) -> None:
    for obj in objs:
        if unloaded != "deferred":
            assert obj.body is not None
        if unloaded == "expired":
            session.expire(obj, ["name"])


def count_rows(env: Env, model: Any) -> int:
    with env.engine.connect() as conn:
        return conn.scalar(select(func.count()).select_from(model.__table__)) or 0


@pytest.mark.parametrize("unloaded", UNLOADED)
def test_a_row_gone_before_loading_fails_the_flush_with_on_error_raise(
    engine: Engine, schema: str, models: Models, unloaded: str
) -> None:
    env = make_env(engine, schema, on_error="raise")
    with env.factory() as session:
        session.add(models.Gone(id=1, name="g", body="b"))
        session.commit()
    with env.factory() as session:
        gone = session.get_one(models.Gone, 1)
        unload(session, [gone], unloaded)
        delete_by_sql(session, models.Gone, 1)
        session.delete(gone)
        with pytest.raises(ObjectDeletedError, match="Gone 1: the row is gone"):
            session.flush()
        session.rollback()

    assert [row["verb"] for row in rows_of(env, "RsGone")] == ["entity.created"]
    assert count_rows(env, models.Gone) == 1


@pytest.mark.parametrize("unloaded", UNLOADED)
def test_a_row_gone_before_loading_writes_no_state_with_on_error_log(
    sync_env: Env, models: Models, unloaded: str, caplog: pytest.LogCaptureFixture
) -> None:
    with sync_env.factory() as session:
        tag = models.Tag(id=1)
        session.add_all(
            [
                tag,
                models.Gone(id=1, name="g", body="b"),
                models.Gone(id=2, name="h", body="c", tags=[tag]),
            ]
        )
        session.commit()
    with (
        sync_env.factory() as session,
        caplog.at_level(logging.WARNING, logger="audit_trail.listener"),
    ):
        gone = session.get_one(models.Gone, 1)
        kept = session.get_one(models.Gone, 2)
        unload(session, [gone, kept], unloaded)
        delete_by_sql(session, models.Gone, 1)
        session.delete(gone)
        session.delete(kept)
        with deletes_fewer_rows():
            session.commit()

    deleted = {
        row["object_id"]: row["data"]
        for row in rows_of(sync_env, "RsGone")
        if row["verb"] == "entity.deleted"
    }
    # No state, never a partial one, and the reason instead; the diff is the
    # one written without record_state.
    assert "state" not in deleted["1"]
    assert deleted["1"]["state_missing"] == "row_gone"
    assert deleted["1"]["changes"]["id"] == [1, None]
    # The other object of the flush keeps its full state.
    assert deleted["2"]["state"] == {"id": 2, "name": "h", "body": "c", "tags": ["1"]}
    assert "state_missing" not in deleted["2"]
    (record,) = [r for r in caplog.records if "the row is gone" in r.getMessage()]
    assert record.levelno == logging.WARNING
    assert record.name == "audit_trail.listener"
    assert "Gone 1: " in record.getMessage()
    assert count_rows(sync_env, models.Gone) == 0

    # The marker is not personal data: scrub() keeps it.
    sync_env.trail.scrub("RsGone", "1")
    (scrubbed,) = [
        row["data"]
        for row in rows_of(sync_env, "RsGone")
        if row["verb"] == "entity.deleted" and row["object_id"] == "1"
    ]
    assert scrubbed["state_missing"] == "row_gone"
    assert scrubbed["changes"]["name"] == ["[erased]", None]


def test_an_orphan_whose_row_is_gone_writes_no_state(
    sync_env: Env, models: Models
) -> None:
    with sync_env.factory() as session:
        kids = [models.Kid(id=1), models.Kid(id=2)]
        session.add(models.Parent(id=1, name="p", kids=kids))
        session.commit()
    with sync_env.factory() as session:
        parent = session.get_one(models.Parent, 1)
        assert len(parent.kids) == 2
        delete_by_sql(session, models.Kid, 1)
        parent.kids.clear()  # both are orphans; kid 1's row is gone
        with deletes_fewer_rows():
            session.commit()

    deleted = {
        row["object_id"]: row["data"]
        for row in rows_of(sync_env, "RsKid")
        if row["verb"] == "entity.deleted"
    }
    assert deleted["1"]["state_missing"] == "row_gone"
    assert "state" not in deleted["1"]
    assert deleted["2"]["state"] == {"id": 2, "parent_id": 1, "body": None, "tags": []}


def test_state_at_after_a_delete_without_a_state(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        session.add(models.Item(id=1, name="a", body="b"))
        session.commit()
    with sync_env.factory() as session:
        item = session.get_one(models.Item, 1)
        delete_by_sql(session, models.Item, 1)
        session.delete(item)
        with deletes_fewer_rows():
            session.commit()

    _, deleted = rows_of(sync_env, "RsItem")
    assert deleted["data"]["state_missing"] == "row_gone"
    with sync_env.factory() as session:
        query = sync_env.trail.query
        assert query.state_at(session, "RsItem", "1", deleted["created_at"]) is None


def test_an_update_of_a_gone_row_still_fails_in_sqlalchemy(
    sync_env: Env, models: Models
) -> None:
    with sync_env.factory() as session:
        session.add(models.Item(id=1, name="a", body="b"))
        session.commit()
    with sync_env.factory() as session:
        item = session.get_one(models.Item, 1)
        delete_by_sql(session, models.Item, 1)
        item.name = "b"
        with pytest.raises(StaleDataError):
            session.flush()
        session.rollback()
    assert [row["verb"] for row in rows_of(sync_env, "RsItem")] == ["entity.created"]


@pytest.mark.parametrize("model", ["Plain", "Gone"])
def test_an_object_expired_by_commit_fails_in_sqlalchemy(
    sync_env: Env, models: Models, model: str
) -> None:
    # Plain SQLAlchemy raises for an expired object whose row is gone, with
    # record_state or without it: the option adds nothing here.
    cls = getattr(models, model)
    with sync_env.factory() as session:
        obj = cls(id=1, name="x")
        session.add(obj)
        session.commit()  # expires obj
        delete_by_sql(session, cls, 1)
        session.delete(obj)
        with pytest.raises(ObjectDeletedError) as raised:
            session.flush()
        assert "record_state" not in str(raised.value)
        session.rollback()


@each_session_kind
def test_a_row_gone_before_loading_writes_no_state_in_every_session_kind(
    env: Env, models: Models
) -> None:
    with env.factory() as session:
        session.add_all(
            [
                models.Gone(id=1, name="g", body="b"),
                models.Gone(id=2, name="h", body="c"),
            ]
        )
        session.commit()
    with env.factory() as session:
        gone = session.get_one(models.Gone, 1)
        kept = session.get_one(models.Gone, 2)
        delete_by_sql(session, models.Gone, 1)
        session.delete(gone)
        session.delete(kept)
        with warnings.catch_warnings():
            # Whether the DELETE that matches no row warns depends on the
            # driver's rowcount support (asyncpg has none for executemany).
            warnings.simplefilter("ignore", SAWarning)
            session.commit()

    deleted = {
        row["object_id"]: row["data"]
        for row in rows_of(env, "RsGone")
        if row["verb"] == "entity.deleted"
    }
    assert deleted["1"]["state_missing"] == "row_gone"
    assert "state" not in deleted["1"]
    assert deleted["2"]["state"] == {"id": 2, "name": "h", "body": "c", "tags": []}
    assert "state_missing" not in deleted["2"]


@pytest.mark.parametrize("on_error", ["log", "raise"])
def test_an_update_of_a_tracked_collection_alone_of_a_gone_row(
    engine: Engine, schema: str, models: Models, on_error: str
) -> None:
    # No UPDATE of the owner's row (the pet's foreign key is set to NULL),
    # so SQLAlchemy does not fail the flush: the entry follows on_error, as
    # for a delete.
    env = make_env(engine, schema, on_error=on_error)
    with env.factory() as session:
        session.add(models.Owner(id=1, note="n", pets=[models.Pet(id=1)]))
        session.commit()
    with env.factory() as session:
        owner = session.get_one(models.Owner, 1)
        pet = owner.pets[0]  # the deferred note is what the state loads
        delete_by_sql(session, models.Owner, 1)
        owner.pets.remove(pet)
        if on_error == "raise":
            with pytest.raises(ObjectDeletedError, match="Owner 1: the row is gone"):
                session.flush()
            session.rollback()
            assert [row["verb"] for row in rows_of(env, "RsOwner")] == [
                "entity.created"
            ]
            return
        session.commit()

    _, updated = rows_of(env, "RsOwner")
    assert updated["verb"] == "entity.updated"
    assert updated["data"]["changes"] == {"pets": {"added": [], "removed": ["1"]}}
    assert updated["data"]["state_missing"] == "row_gone"
    assert "state" not in updated["data"]
    with (
        env.factory() as session,
        pytest.raises(ValueError, match="state_missing='row_gone'"),
    ):
        env.trail.query.state_at(session, "RsOwner", "1", updated["created_at"])


FLUSH_INFO_KEYS = (LOADED_INFO_KEY, MEMBERS_INFO_KEY, GONE_INFO_KEY)


def flush_keys(obj: Any) -> list[str]:
    info = inspect(obj).info
    return [key for key in FLUSH_INFO_KEYS if key in info]


def created_as_copy(session: Any, obj: Any, new_id: int) -> None:
    # The same Python object, inserted again as a new row.
    session.expunge(obj)
    make_transient(obj)
    obj.id = new_id
    obj.name = "copy"
    session.add(obj)
    session.commit()


@each_session_kind
def test_a_flush_that_fails_after_marking_a_gone_row_leaves_no_marker(
    env: Env, models: Models, caplog: pytest.LogCaptureFixture
) -> None:
    with env.factory() as session:
        session.add(models.Item(id=1, name="a", body="b"))
        session.commit()
    with env.factory() as session:
        item = session.get_one(models.Item, 1)
        item.name = "x"  # body is deferred: loading it finds the row gone
        delete_by_sql(session, models.Item, 1)
        with pytest.raises(StaleDataError):
            session.flush()
        assert flush_keys(item) == []
        session.rollback()
        with caplog.at_level(logging.WARNING, logger="audit_trail.listener"):
            created_as_copy(session, item, 2)

    (created,) = [
        row["data"]
        for row in rows_of(env, "RsItem")
        if row["verb"] == "entity.created" and row["object_id"] == "2"
    ]
    assert "state_missing" not in created
    assert created["state"]["name"] == "copy"
    assert not [r for r in caplog.records if "the row is gone" in r.getMessage()]


@each_session_kind
def test_a_flush_that_fails_after_loading_members_leaves_none(
    env: Env, models: Models
) -> None:
    with env.factory() as session:
        tag = models.Tag(id=1)
        session.add_all([tag, models.Item(id=1, name="a", tags=[tag])])
        session.add(models.Plain(id=1, name="p"))
        session.commit()
    with env.factory() as session:
        item = session.get_one(models.Item, 1)
        item.name = "x"  # the unloaded tags are read for the state
        session.add(models.Plain(id=1, name="dup"))  # fails the flush
        with pytest.raises(IntegrityError):
            session.flush()
        assert flush_keys(item) == []
        session.rollback()
        # A new instance's untouched collection is empty, not the stale ids.
        created_as_copy(session, item, 2)

    (created,) = [
        row["data"]
        for row in rows_of(env, "RsItem")
        if row["verb"] == "entity.created" and row["object_id"] == "2"
    ]
    assert created["state"]["tags"] == []


def test_a_load_that_raises_in_before_flush_leaves_no_keys(
    engine: Engine, schema: str, models: Models
) -> None:
    env = make_env(engine, schema, on_error="raise")
    with env.factory() as session:
        session.add_all([models.Gone(id=1, name="g"), models.Gone(id=2, name="h")])
        session.commit()
    with env.factory() as session:
        gone = session.get_one(models.Gone, 1)
        kept = session.get_one(models.Gone, 2)
        delete_by_sql(session, models.Gone, 1)
        session.delete(gone)
        session.delete(kept)
        with pytest.raises(ObjectDeletedError):
            session.flush()
        assert flush_keys(gone) == []
        assert flush_keys(kept) == []
        session.rollback()


def test_a_flush_inside_a_savepoint_that_fails_leaves_no_marker(
    sync_env: Env, models: Models
) -> None:
    with sync_env.factory() as session:
        session.add(models.Item(id=1, name="a", body="b"))
        session.commit()
    with sync_env.factory() as session:
        item = session.get_one(models.Item, 1)
        delete_by_sql(session, models.Item, 1)
        savepoint = session.begin_nested()
        item.name = "x"
        with pytest.raises(StaleDataError):
            session.flush()
        assert flush_keys(item) == []
        savepoint.rollback()
        session.rollback()


def test_no_entry_loads_nothing(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        session.add(models.Item(id=1, name="a", blob=b"x"))
        session.commit()
    with sync_env.factory() as session, record_statements(sync_env.engine) as log:
        item = session.get_one(models.Item, 1)
        item.blob = b"y"  # an excluded column: no entry
        log.recording = True
        session.commit()
        log.recording = False
    assert not [sql for sql in log.statements if sql.lstrip().startswith("SELECT")]
    assert len(rows_of(sync_env, "RsItem")) == 1


@pytest.mark.parametrize("lazy", ["write_only", "dynamic"])
def test_an_unloadable_collection_is_refused(
    engine: Engine, schema: str, sync_env: Env, lazy: str
) -> None:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Owner(Base, Audited):
        __tablename__ = "rs_owner"
        id: Mapped[int] = mapped_column(primary_key=True)
        pets: Mapped[list[Pet]] = relationship(lazy=lazy)  # type: ignore[arg-type]

        __audit__ = AuditOptions(track_relationships={"pets"}, record_state="on_delete")

    class Pet(Base):
        __tablename__ = "rs_pet"
        id: Mapped[int] = mapped_column(primary_key=True)
        owner_id: Mapped[int] = mapped_column(ForeignKey("rs_owner.id"))

    Base.metadata.create_all(engine)
    refused = f"Owner.pets \\(lazy='{lazy}'\\)"
    try:
        with pytest.raises(ValueError, match=refused):
            Base.registry.configure()
        # SQLAlchemy raises once; then check_models reports it, and every
        # flush of the model raises.
        (issue,) = [i for i in check_models(Base) if i.code == "state-collection"]
        assert (issue.model, issue.attribute, issue.level) == (Owner, "pets", "error")
        with sync_env.factory() as session:
            session.add(Owner(id=1))
            with pytest.raises(ValueError, match=refused):
                session.flush()
    finally:
        Owner.__audit__ = AuditOptions()
        Base.registry.dispose()


# Reading: masking, compaction, scrub


def test_masking_covers_the_state(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        tag = models.Tag(id=1)
        session.add_all([tag, models.Item(name="a", secret="s", tags=[tag])])
        session.commit()

    (row,) = rows_of(sync_env, "RsItem")
    query = sync_env.trail.query
    with sync_env.factory() as session:
        for visibility in (
            Visibility(hidden_fields={"name", "tags"}),
            Visibility(types={"RsItem": TypeRule(hidden_fields={"name", "tags"})}),
        ):
            detail = query.get(
                session, row["id"], row["created_at"], visibility=visibility
            )
            assert detail is not None
            state = detail.activity["data"]["state"]
            assert state["name"] == "[hidden]"
            assert state["tags"] == "[hidden]"
            assert state["secret"] == "***"
            assert state["body"] is None


def test_compaction_keeps_the_newest_state(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        item = models.Item(name="a")
        session.add(item)
        session.flush()
        item.name = "b"
        session.commit()
        item_id = str(item.id)

    query = sync_env.trail.query
    with sync_env.factory() as session:
        (group,) = query.object_history(session, "RsItem", item_id).groups
        raw = query.object_history(session, "RsItem", item_id, compact=False)
    (merged,) = group.activities
    assert merged["verb"] == "entity.created"
    assert merged["data"]["state"]["name"] == "b"
    assert [row["data"]["state"]["name"] for row in raw.groups[0].activities] == [
        "a",
        "b",
    ]


def test_scrub_erases_the_state(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        tag = models.Tag(id=1)
        item = models.Item(name="a", email=None, tags=[tag])
        session.add_all([tag, item])
        session.commit()
        item_id = str(item.id)

    sync_env.trail.scrub("RsItem", item_id)
    second = sync_env.trail.scrub("RsItem", item_id)

    assert second.activity_rows == 0  # nothing left to erase
    (row,) = [
        row for row in rows_of(sync_env, "RsItem") if row["verb"] != "audit.scrubbed"
    ]
    assert row["data"]["state"] == {
        "id": "[erased]",
        "name": "[erased]",
        "secret": None,
        "email": None,
        "body": None,
        "tags": "[erased]",
    }


# state_at


def test_state_at(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        item = models.Item(name="a", secret="s")
        session.add(item)
        session.commit()
        item.name = "b"
        session.commit()
        session.delete(item)
        session.commit()
        item_id = str(item.id)

    created, updated, deleted = rows_of(sync_env, "RsItem")
    query = sync_env.trail.query
    tick = timedelta(microseconds=1)
    with sync_env.factory() as session:

        def name_at(at: Any, **options: Any) -> object:
            state = query.state_at(session, "RsItem", item_id, at, **options)
            return None if state is None else state["name"]

        assert name_at(created["created_at"] - tick) is None
        assert name_at(created["created_at"]) == "a"
        assert name_at(updated["created_at"] - tick) == "a"
        assert name_at(updated["created_at"]) == "b"
        assert name_at(deleted["created_at"] - tick) == "b"
        assert name_at(deleted["created_at"]) is None
        at = updated["created_at"]
        hidden = Visibility(hidden_fields={"name"})
        assert name_at(at, visibility=hidden) == "[hidden]"
        hide_type = Visibility(exclude_object_types={"RsItem"})
        assert name_at(at, visibility=hide_type) is None
        # Hiding the newest entry hides the state, not an older one.
        hide_update = Visibility(exclude_verbs={"entity.updated"})
        assert name_at(at, visibility=hide_update) is None
        with pytest.raises(ValueError, match="timezone"):
            query.state_at(session, "RsItem", item_id, at.replace(tzinfo=None))


def test_state_at_needs_always(sync_env: Env, models: Models) -> None:
    with sync_env.factory() as session:
        plain = models.Plain(name="p")
        gone = models.Gone(name="g")
        session.add_all([plain, gone])
        session.commit()
        ids = {"RsPlain": str(plain.id), "RsGone": str(gone.id)}
        at = rows_of(sync_env, "RsPlain")[0]["created_at"]
        for object_type, object_id in ids.items():
            with pytest.raises(ValueError, match="record_state='always'"):
                sync_env.trail.query.state_at(session, object_type, object_id, at)


async def test_astate_at(
    sync_env: Env, models: Models, async_engine: AsyncEngine
) -> None:
    with sync_env.factory() as session:
        item = models.Item(name="a")
        session.add(item)
        session.commit()
        item_id = str(item.id)

    (row,) = rows_of(sync_env, "RsItem")
    async with AsyncSession(async_engine) as session:
        state = await sync_env.trail.query.astate_at(
            session, "RsItem", item_id, row["created_at"]
        )
    assert state is not None
    assert state["name"] == "a"
