"""The default visibility: ``AuditTrail(visibility=...)``, its resolution on
every read and ``by_actor_type``."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy import create_engine
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase, Session

from audit_trail import AuditContext, AuditTrail
from audit_trail.context import bind, context
from audit_trail.query import AuditQuery, LabelResolver
from audit_trail.tables import build_tables
from audit_trail.visibility import UNRESTRICTED, Visibility, by_actor_type

AWARE = datetime(2026, 9, 1, tzinfo=UTC)
CORRELATION = UUID("00000000-0000-0000-0000-00000000000c")

INVOICES = Visibility(object_types={"Invoice"})


class Base(DeclarativeBase):
    pass


class Recorder:
    """A resolver that records its contexts and returns ``result``."""

    def __init__(self, result: object = INVOICES) -> None:
        self.result = result
        self.contexts: list[AuditContext] = []

    def __call__(self, ctx: AuditContext) -> Any:
        self.contexts.append(ctx)
        return self.result


class Failed(Exception):
    pass


def failing(ctx: AuditContext) -> Visibility:
    raise Failed


def same(visibility: object, other: Visibility) -> bool:
    # `narrow` returns frozensets, which are not equal to the default `()`;
    # the repr shows only the rules.
    return repr(visibility) == repr(other)


def trail(**options: Any) -> AuditTrail:
    return AuditTrail(
        create_engine("postgresql+psycopg://localhost/unused"), events=[], **options
    )


# Every read, sync and async, by the name of its sync method.

SYNC_READS: dict[str, Callable[[AuditQuery, Session], object]] = {
    "list_groups": lambda q, s: q.list_groups(s),
    "get": lambda q, s: q.get(s, 1, AWARE),
    "object_history": lambda q, s: q.object_history(s, "Invoice", "1"),
    "related": lambda q, s: q.related(s, CORRELATION),
    "access_summary": lambda q, s: q.access_summary(s, "Invoice", "1", "v"),
}

ASYNC_READS: dict[str, Callable[[AuditQuery, AsyncSession], Any]] = {
    "list_groups": lambda q, s: q.alist_groups(s),
    "get": lambda q, s: q.aget(s, 1, AWARE),
    "object_history": lambda q, s: q.aobject_history(s, "Invoice", "1"),
    "related": lambda q, s: q.arelated(s, CORRELATION),
    "access_summary": lambda q, s: q.aaccess_summary(s, "Invoice", "1", "v"),
}


# The resolver runs before any statement, so these need no database.


@pytest.mark.parametrize("read", SYNC_READS)
def test_resolver_error_fails_every_read(read: str) -> None:
    query = AuditQuery(build_tables(), [10], visibility=failing)
    with pytest.raises(Failed), Session() as session:
        SYNC_READS[read](query, session)


@pytest.mark.parametrize("read", ASYNC_READS)
async def test_resolver_error_fails_every_async_read(read: str) -> None:
    query = AuditQuery(build_tables(), [10], visibility=failing)
    async with AsyncSession() as session:
        with pytest.raises(Failed):
            await ASYNC_READS[read](query, session)


@pytest.mark.parametrize("read", SYNC_READS)
def test_resolver_must_return_a_visibility(read: str) -> None:
    query = AuditQuery(build_tables(), [10], visibility=Recorder({"Invoice"}))
    with (
        pytest.raises(TypeError, match="must return a Visibility, got set"),
        Session() as session,
    ):
        SYNC_READS[read](query, session)


@pytest.mark.parametrize("read", ASYNC_READS)
async def test_async_read_checks_the_result(read: str) -> None:
    query = AuditQuery(build_tables(), [10], visibility=Recorder(None))
    async with AsyncSession() as session:
        with pytest.raises(TypeError, match="got NoneType"):
            await ASYNC_READS[read](query, session)


def test_label_resolver_resolves_the_default() -> None:
    labels = LabelResolver(build_tables(), Base, visibility=failing)
    with pytest.raises(Failed), Session() as session:
        labels.resolve(session, [])


async def test_label_resolver_async_resolves_the_default() -> None:
    labels = LabelResolver(build_tables(), Base, visibility=Recorder("x"))
    async with AsyncSession() as session:
        with pytest.raises(TypeError, match="got str"):
            await labels.aresolve(session, [])


@pytest.mark.parametrize(
    "build",
    [
        lambda bad: AuditQuery(build_tables(), [10], visibility=bad),
        lambda bad: LabelResolver(build_tables(), Base, visibility=bad),
        lambda bad: trail(visibility=bad),
    ],
)
def test_resolver_must_be_callable(build: Callable[[Any], object]) -> None:
    with pytest.raises(TypeError, match="callable"):
        build(INVOICES)


# An async read resolves once, in the caller's context, and hands the
# effective visibility to the sync method.


class SyncRead:
    def __init__(self) -> None:
        self.visibility: list[object] = []

    def __call__(self, session: object, *args: object, **kwargs: object) -> str:
        # Set on the class, so not bound: the first argument is the session.
        self.visibility.append(kwargs["visibility"])
        return "result"


@pytest.mark.parametrize("read", ASYNC_READS)
async def test_async_read_resolves_once_before_the_sync_method(
    monkeypatch: pytest.MonkeyPatch, read: str
) -> None:
    resolver = Recorder()
    sync_read = SyncRead()
    monkeypatch.setattr(AuditQuery, f"_{read}", sync_read)
    query = AuditQuery(build_tables(), [10], visibility=resolver)

    async with (
        context(actor_type="user", scope_id="t1") as ctx,
        AsyncSession() as session,
    ):
        assert await ASYNC_READS[read](query, session) == "result"

    assert resolver.contexts == [ctx]
    assert sync_read.visibility == [INVOICES]


async def test_async_read_narrows_the_default(monkeypatch: pytest.MonkeyPatch) -> None:
    sync_read = SyncRead()
    monkeypatch.setattr(AuditQuery, "_get", sync_read)
    query = AuditQuery(build_tables(), [10], visibility=Recorder())

    async with AsyncSession() as session:
        await query.aget(session, 1, AWARE, visibility=Visibility(verbs={"v"}))
        await query.aget(session, 1, AWARE, visibility=UNRESTRICTED)

    narrowed, skipped = sync_read.visibility
    assert same(narrowed, Visibility(object_types={"Invoice"}, verbs={"v"}))
    assert skipped is UNRESTRICTED


async def test_async_label_resolver_resolves_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    resolver = Recorder()
    sync_read = SyncRead()
    monkeypatch.setattr(LabelResolver, "_resolve", sync_read)
    labels = LabelResolver(build_tables(), Base, visibility=resolver)

    async with AsyncSession() as session:
        result: object = await labels.aresolve(session, [])

    assert result == "result"
    assert len(resolver.contexts) == 1
    assert sync_read.visibility == [INVOICES]


async def test_nested_read_during_an_async_read_resolves_its_own_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A read that runs inside another one's sync part, e.g. from an event
    # listener, on the same trail or another, still applies its default.
    outer = AuditQuery(build_tables(), [10], visibility=Recorder())
    nested_resolver = Recorder(Visibility(verbs={"v"}))
    nested = AuditQuery(build_tables(), [10], visibility=nested_resolver)
    labels_resolver = Recorder(Visibility(verbs={"w"}))
    labels = LabelResolver(build_tables(), Base, visibility=labels_resolver)
    nested_read = SyncRead()
    labels_read = SyncRead()
    monkeypatch.setattr(nested, "_get", nested_read)
    monkeypatch.setattr(labels, "_resolve", labels_read)

    def outer_get(session: Session, *args: object, **kwargs: object) -> str:
        nested.get(session, 1, AWARE)
        labels.resolve(session, [])
        return "result"

    monkeypatch.setattr(outer, "_get", outer_get)

    async with AsyncSession() as session:
        result: object = await outer.aget(session, 1, AWARE)

    assert result == "result"

    assert len(nested_resolver.contexts) == 1
    assert len(labels_resolver.contexts) == 1
    assert nested_read.visibility == [Visibility(verbs={"v"})]
    assert labels_read.visibility == [Visibility(verbs={"w"})]


# The context the resolver is given


def test_resolver_gets_the_bound_context_then_the_provided_one() -> None:
    resolver = Recorder(Visibility())
    bound = AuditContext(actor_type="bound")
    provided = AuditContext(actor_type="provided")
    query = AuditQuery(
        build_tables(), [10], visibility=resolver, context_provider=lambda: provided
    )

    with Session() as session, context(actor_type="active"):
        query._visibility(session, None)
        bind(session, bound)
        query._visibility(session, None)

    assert [ctx.actor_type for ctx in resolver.contexts] == ["provided", "bound"]


def test_resolver_gets_an_anonymous_context_by_default() -> None:
    resolver = Recorder()
    query = AuditQuery(build_tables(), [10], visibility=resolver)

    with Session() as session:
        query._visibility(session, None)

    assert resolver.contexts == [AuditContext()]


def test_without_a_resolver_the_visibility_is_unchanged() -> None:
    query = AuditQuery(build_tables(), [10])
    visibility = Visibility(verbs={"v"})

    with Session() as session:
        assert query._visibility(session, None) is None
        assert query._visibility(session, visibility) is visibility


def test_unrestricted_skips_the_resolver() -> None:
    query = AuditQuery(build_tables(), [10], visibility=failing)

    with Session() as session:
        assert query._visibility(session, UNRESTRICTED) is UNRESTRICTED


def test_per_call_visibility_cannot_widen_the_default() -> None:
    query = AuditQuery(build_tables(), [10], visibility=Recorder())

    with Session() as session:
        widened = query._visibility(session, Visibility())
        other = query._visibility(session, Visibility(object_types={"Note"}))

    assert same(widened, INVOICES)
    assert same(other, Visibility(object_types=()))


# AuditTrail


def test_audit_trail_passes_the_resolver_and_provider_to_query() -> None:
    def provider() -> AuditContext:
        return AuditContext()

    resolver = Recorder()
    audit = trail(visibility=resolver, context_provider=provider)

    assert audit.visibility is resolver
    assert audit.query.visibility is resolver
    assert audit.query.context_provider is provider
    assert trail().query.visibility is None


def test_audit_trail_visibility_is_read_only() -> None:
    resolver = Recorder()
    audit = trail(visibility=resolver)

    with pytest.raises(AttributeError):
        audit.visibility = Recorder()  # type: ignore[misc]

    audit.query.visibility = None
    assert audit.visibility is None


def test_label_resolver_gets_the_trail_resolver_and_provider() -> None:
    def provider() -> AuditContext:
        return AuditContext()

    resolver = Recorder()
    audit = trail(visibility=resolver, context_provider=provider)

    labels = audit.label_resolver(Base)

    assert labels.tables is audit.tables
    assert labels.visibility is resolver
    assert labels.context_provider is provider
    assert trail().label_resolver(Base).visibility is None


def test_resolver_names_exported_from_the_package() -> None:
    import audit_trail
    from audit_trail import visibility

    assert audit_trail.by_actor_type is by_actor_type
    assert audit_trail.VisibilityResolver is visibility.VisibilityResolver
    assert {"by_actor_type", "VisibilityResolver"} <= set(audit_trail.__all__)


def test_visibility_for_without_a_resolver_is_none() -> None:
    assert trail().visibility_for(AuditContext()) is None
    assert trail().visibility_for() is None


def test_visibility_for_a_given_context() -> None:
    resolver = Recorder()
    ctx = AuditContext(actor_type="user")

    assert trail(visibility=resolver).visibility_for(ctx) == INVOICES
    assert resolver.contexts == [ctx]


def test_visibility_for_the_current_context() -> None:
    resolver = Recorder()
    provided = AuditContext(actor_type="provided")
    with_provider = trail(visibility=resolver, context_provider=lambda: provided)
    without = trail(visibility=resolver)

    with context(actor_type="active"):
        with_provider.visibility_for()
        without.visibility_for()
    without.visibility_for()

    assert [ctx.actor_type for ctx in resolver.contexts] == [
        "provided",
        "active",
        "anonymous",
    ]


def test_visibility_for_checks_the_result() -> None:
    with pytest.raises(TypeError, match="must return a Visibility"):
        trail(visibility=Recorder("admin")).visibility_for(AuditContext())


# by_actor_type


class ActorType(StrEnum):
    USER = "user"
    ADMIN = "admin"


ADMIN = Visibility(verbs={"admin.viewed"})


def test_by_actor_type_looks_up_the_actor_type() -> None:
    resolve = by_actor_type({"user": INVOICES, "admin": ADMIN})

    assert resolve(AuditContext(actor_type="user")) is INVOICES
    assert resolve(AuditContext(actor_type="admin")) is ADMIN


def test_by_actor_type_str_enum_keys_match_their_value() -> None:
    resolve = by_actor_type({ActorType.USER: INVOICES})

    assert resolve(AuditContext(actor_type="user")) is INVOICES
    assert resolve(AuditContext(actor_type=ActorType.USER)) is INVOICES


def test_by_actor_type_unknown_types_get_the_default(
    caplog: pytest.LogCaptureFixture,
) -> None:
    resolve = by_actor_type({"user": INVOICES})
    with_default = by_actor_type({"user": INVOICES}, default=ADMIN)

    with caplog.at_level(logging.WARNING, logger="audit_trail.visibility"):
        assert resolve(AuditContext()) is Visibility.NOTHING
        assert resolve(AuditContext(actor_type="bot")) is Visibility.NOTHING
        assert resolve(AuditContext(actor_type="bot")) is Visibility.NOTHING
        assert resolve(AuditContext(actor_type="user")) is INVOICES
        assert with_default(AuditContext(actor_type="bot")) is ADMIN

    # One warning per unknown type and resolver.
    message = "by_actor_type: no visibility for actor type %r, using the default"
    assert [record.getMessage() for record in caplog.records] == [
        message % "anonymous",
        message % "bot",
        message % "bot",
    ]


def test_by_actor_type_warns_about_a_bounded_number_of_types(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr("audit_trail.visibility._MAX_WARNED_TYPES", 2)
    resolve = by_actor_type({"user": INVOICES})

    with caplog.at_level(logging.WARNING, logger="audit_trail.visibility"):
        for actor_type in ["a", "b", "c", "a", "d"]:
            assert resolve(AuditContext(actor_type=actor_type)) is Visibility.NOTHING

    assert [record.args for record in caplog.records] == [("a",), ("b",)]


def test_by_actor_type_warns_once_across_threads(
    caplog: pytest.LogCaptureFixture,
) -> None:
    resolve = by_actor_type({"user": INVOICES})
    start = threading.Barrier(8)

    def read() -> None:
        start.wait()
        for _ in range(100):
            resolve(AuditContext(actor_type="bot"))

    with caplog.at_level(logging.WARNING, logger="audit_trail.visibility"):
        threads = [threading.Thread(target=read) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    assert len(caplog.records) == 1


def test_by_actor_type_same_scope() -> None:
    resolve = by_actor_type(
        {"user": INVOICES, "admin": ADMIN},
        default=UNRESTRICTED,
        same_scope=True,
        unscoped={ActorType.ADMIN},
    )

    scoped = resolve(AuditContext(actor_type="user", scope_id="t1"))
    without_scope = resolve(AuditContext(actor_type="user"))
    unknown = resolve(AuditContext(actor_type="bot", scope_id="t2"))

    assert same(scoped, Visibility(object_types={"Invoice"}, scope_ids={"t1"}))
    assert same(without_scope, Visibility(object_types={"Invoice"}, scope_ids=()))
    assert same(unknown, Visibility(scope_ids={"t2"}))
    assert resolve(AuditContext(actor_type="admin")) is ADMIN
    assert resolve(AuditContext(actor_type="admin", scope_id="t1")) is ADMIN


@pytest.mark.parametrize(
    ("mapping", "message"),
    [
        ([("user", INVOICES)], "mapping"),
        ({1: INVOICES}, "actor type 1"),
        ({"user": {"Invoice"}}, r"mapping\['user'\]"),
    ],
)
def test_by_actor_type_checks_the_mapping(mapping: Any, message: str) -> None:
    with pytest.raises(TypeError, match=message):
        by_actor_type(mapping)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"default": None}, "default"),
        ({"unscoped": "admin"}, "unscoped"),
        ({"unscoped": [1]}, "unscoped"),
    ],
)
def test_by_actor_type_checks_its_options(
    options: dict[str, Any], message: str
) -> None:
    with pytest.raises(TypeError, match=message):
        by_actor_type({}, **options)
