"""``AuditOptions(record_state=...)``: ``data.state`` written, read and erased."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import Column, Engine, ForeignKey, MetaData, Table
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)

from audit_trail import Audited, AuditOptions, TypeRule, Visibility
from audit_trail.diff import AuditOptionError
from audit_trail.integrity import Integrity
from tests.db.listener_support import (
    SESSION_KINDS,
    Env,
    SessionKind,
    create_trail,
    each_session_kind,
    make_env,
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
            secondary=tags_table("rs_item_tags", "rs_item")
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

    Base.metadata.create_all(engine)
    yield Models(Tag, Item, Gone, Plain, RsAnimal, RsDog, RsShape, RsCircle)
    forget_record_state(Item, Gone, RsAnimal, RsShape)


def forget_record_state(*models: Any) -> None:
    # The classes outlive the test, and installing a trail with integrity
    # refuses every imported model with record_state.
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


def test_integrity_refuses_record_state(engine: Engine, schema: str) -> None:
    trail = create_trail(engine, schema, integrity=Integrity())
    factory = sessionmaker(engine)
    trail.install(factory)

    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Later(Base, Audited):
        __tablename__ = "rs_later"
        id: Mapped[int] = mapped_column(primary_key=True)

        __audit__ = AuditOptions(record_state="always")

    refused = "needs 0.8.0 integrity support"
    try:
        # A model imported after install is refused when it is written.
        Base.metadata.create_all(engine)
        with factory() as session:
            session.add(Later(id=1))
            with pytest.raises(AuditOptionError, match=refused):
                session.flush()
        with pytest.raises(AuditOptionError, match=refused):
            trail.install(type("RefusedSession", (Session,), {}))
    finally:
        forget_record_state(Later)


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
