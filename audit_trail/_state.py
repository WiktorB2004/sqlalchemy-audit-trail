"""Row state of ``entity.*`` entries: ``AuditOptions(record_state=...)``.

A model with ``record_state`` stores the row's state in ``data.state`` next
to the diff in ``data.changes``: every audited column under its field policy
(``exclude`` left out, ``redact`` as ``"***"``, ``hash`` hashed, other values
through ``encode_value``) and every tracked collection as the sorted ids of
its members.

The state is built in ``after_flush`` from memory, like the diff, so a value
that is not in memory is ``"<unknown>"``. ``load_for_state`` runs in
``before_flush`` and loads what would be missing: the unloaded columns and
the member ids of the unloaded tracked collections of the instances whose
entries will carry a state. Columns are set as committed values; member ids
are kept next to the instance (``MEMBERS_INFO_KEY``), never in the
collection, so the flush does what it would do without the option.

An instance whose row is gone when ``load_for_state`` reads it (deleted by
SQL earlier in the transaction, or by another transaction) cannot have a
complete state. With ``raise_gone`` the flush fails with
``ObjectDeletedError``; without, the instance is marked (``GONE_INFO_KEY``)
and its entry carries ``data.state_missing`` instead of a state.

These keys belong to one flush. ``after_flush`` takes them as it writes the
entries, and ``discard_flush_state`` drops what is left when the flush ends,
whether it succeeded or failed, so a later flush never reads them.
"""

from __future__ import annotations

import json
import threading
import weakref
from collections.abc import Collection, Iterator
from typing import TYPE_CHECKING, Any

from sqlalchemy import event, inspect, select, tuple_
from sqlalchemy.orm import aliased, attributes, mapperlib
from sqlalchemy.orm.attributes import instance_state, set_committed_value
from sqlalchemy.orm.base import PassiveFlag
from sqlalchemy.orm.exc import ObjectDeletedError

from audit_trail.config import RecordState
from audit_trail.diff import (
    _MISSING,
    UNKNOWN,
    FieldPolicyError,
    _audited_columns,
    _format_identity,
    _render,
    object_type_for,
    options_of,
    state_object_id,
)
from audit_trail.mixin import Audited
from audit_trail.relations import has_relationship_changes

if TYPE_CHECKING:
    from sqlalchemy.orm import (
        InstanceState,
        InstrumentedAttribute,
        Mapper,
        Session,
        UOWTransaction,
    )
    from sqlalchemy.sql import ColumnElement

    from audit_trail.diff import ChangeKind
    from audit_trail.serialization import JSONValue, KeyRing

LOADED_INFO_KEY = "audit_trail.state_loaded"
"""``InstanceState.info`` key: the column keys ``load_for_state`` loaded on
an instance about to be deleted, which its diff keeps as ``"<unknown>"``."""

MEMBERS_INFO_KEY = "audit_trail.state_members"
"""``InstanceState.info`` key: ``{collection key: Members}`` for the tracked
collections ``load_for_state`` found unloaded, read by ``entity_state``."""

GONE_INFO_KEY = "audit_trail.state_gone"
"""``InstanceState.info`` key: set when ``load_for_state`` found the
instance's row gone and did not raise; its entry gets no ``data.state``."""

STATE_MISSING_ROW_GONE = "row_gone"
"""``data.state_missing`` of an entry whose row was gone when its state was
to be loaded."""

State = dict[str, "JSONValue"]
"""``{attribute key: value}``: a column's value or a collection's member ids."""


def records_state(model: type[Any], kind: ChangeKind) -> bool:
    """Tell whether ``kind`` entries of ``model`` carry ``data.state``.

    Args:
        model: A mapped class.
        kind: The change.

    Returns:
        ``True`` with ``record_state="always"``, and for ``deleted`` with
        ``"on_delete"``.
    """
    mode = options_of(model).record_state
    return mode == "always" or (mode == "on_delete" and kind == "deleted")


def load_for_state(
    session: Session, flush_context: UOWTransaction, *, raise_gone: bool
) -> None:
    """Load what the states of this flush's entries need.

    Called from ``before_flush``, where loading may still run SQL. For the
    instances being deleted, and the ones being updated that will get an
    entry, whose entries carry a state: their unloaded audited columns, in
    one ``SELECT ... WHERE pk IN (...)`` per mapper, and their unloaded
    tracked collections, in one ``SELECT`` of member ids per mapper and
    relationship over the parents' ids. The columns are set as committed
    values, so pending changes, attribute history and the tracked changes
    stay as they are. A collection stays unloaded: its member ids, with its
    pending backref changes, are kept under ``MEMBERS_INFO_KEY``, as loading
    it would make the flush act on its members (a ``passive_deletes``
    collection would have its members' foreign keys set to NULL). A new
    instance needs nothing: its unloaded collections are empty.

    The flush finds the orphans of ``delete-orphan`` cascades only after
    this; they are loaded the same way by the first ``before_delete`` of an
    ``Audited`` instance in the flush, before any of its rows is deleted.

    An instance whose row is gone gets ``GONE_INFO_KEY`` unless
    ``raise_gone``; the other instances are loaded as if it were not there.

    Args:
        session: The session about to flush.
        flush_context: The flush's unit of work.
        raise_gone: Raise for a row that is gone (``on_error="raise"``)
            instead of marking its instance.

    Raises:
        ObjectDeletedError: With ``raise_gone``, the row of an instance whose
            state needs loading is gone (deleted by SQL in the same
            transaction, say), so its state cannot be complete.
    """
    states: list[tuple[ChangeKind, InstanceState[Any]]] = []
    for obj in list(session.dirty):
        state = instance_state(obj)
        if _needs_state(obj, "updated") and _may_write_update(state):
            states.append(("updated", state))
    deleted = {instance_state(obj) for obj in session.deleted}
    states.extend(("deleted", state) for state in deleted)
    try:
        _load(session, states, raise_gone)
    except BaseException:
        # before_flush runs before the flush's transaction begins, so its
        # end will not clean up after a failure here.
        discard_flush_state(session)
        raise
    session.info[_ORPHANS_KEY] = (flush_context, deleted, raise_gone)


_ORPHANS_KEY = "audit_trail.state_orphans"
"""``Session.info`` key: the flush's unit of work, the instances
``load_for_state`` saw deleted and its ``raise_gone``, until the orphans are
loaded."""

_MARKED_KEY = "audit_trail.state_marked"
"""``Session.info`` key: the instances of the flush that ``_load`` gave
``InstanceState.info`` keys, for ``discard_flush_state``."""

_FLUSH_INFO_KEYS = (LOADED_INFO_KEY, MEMBERS_INFO_KEY, GONE_INFO_KEY)


def _load_orphans(mapper: Mapper[Any], connection: Any, target: object) -> None:
    # Audited's before_delete: the unit of work knows every instance it
    # deletes, orphans included, and has deleted no row yet.
    session = instance_state(target).session
    pending = None if session is None else session.info.pop(_ORPHANS_KEY, None)
    if session is None or pending is None:
        return
    flush_context, seen, raise_gone = pending
    orphans = [
        state
        for state, (isdelete, _listonly) in list(flush_context.states.items())
        if isdelete and state not in seen
    ]
    _load(session, [("deleted", state) for state in orphans], raise_gone)


def discard_flush_state(session: Session) -> None:
    """Forget what ``load_for_state`` left for the flush that just ended.

    Called when the flush ends, after it succeeded or failed. ``after_flush``
    takes the instance keys of the entries it writes; the rest (a flush that
    failed before ``after_flush``, an instance that got no entry) would
    otherwise stay on the instance and reach the entry of a later flush, in
    this session or another: a ``row_gone`` marker or member ids that do not
    belong to it.

    Args:
        session: The session whose flush ended.
    """
    session.info.pop(_ORPHANS_KEY, None)
    for state in session.info.pop(_MARKED_KEY, ()):
        for key in _FLUSH_INFO_KEYS:
            state.info.pop(key, None)


def _needs_state(obj: object, kind: ChangeKind) -> bool:
    return isinstance(obj, Audited) and records_state(type(obj), kind)


def _load(
    session: Session,
    states: list[tuple[ChangeKind, InstanceState[Any]]],
    raise_gone: bool,
) -> None:
    by_mapper: dict[Mapper[Any], list[InstanceState[Any]]] = {}
    marked: list[InstanceState[Any]] = session.info.setdefault(_MARKED_KEY, [])
    for kind, state in states:
        obj = state.obj()
        if obj is None or state.key is None or not _needs_state(obj, kind):
            continue
        marked.append(state)
        if kind == "deleted":
            # The flush of a delete loads expired columns itself, not the
            # ones never loaded (deferred).
            state.info[LOADED_INFO_KEY] = frozenset(
                _unloaded_columns(state)
            ).difference(state.expired_attributes)
        state.info[MEMBERS_INFO_KEY] = {}
        state.info.pop(GONE_INFO_KEY, None)
        by_mapper.setdefault(state.mapper, []).append(state)
    for mapper, group in by_mapper.items():
        gone = _gone_rows(_load_columns(session, mapper, group), raise_gone)
        for key in _tracked(mapper):
            # An unloadable one fails the entry in after_flush.
            if mapper.relationships[key].lazy not in UNLOADABLE_LAZY:
                left = [state for state in group if state not in gone]
                found = _load_members(session, mapper, key, left)
                gone.update(_gone_rows(found, raise_gone))


def _gone_rows(
    states: list[InstanceState[Any]], raise_gone: bool
) -> set[InstanceState[Any]]:
    # The instances whose row is gone: raised for, or marked and returned.
    for state in states:
        if raise_gone:
            raise _gone(state)
        state.info[GONE_INFO_KEY] = True
        # Members read before the row was found gone are not a state.
        state.info[MEMBERS_INFO_KEY] = {}
    return set(states)


event.listen(Audited, "before_delete", _load_orphans, propagate=True)


def _may_write_update(state: InstanceState[Any]) -> bool:
    # Whether the flush may write an `entity.updated` entry for the instance:
    # an audited column with history, unless both values are known and equal,
    # or a tracked collection change. Never False when an entry is written;
    # columns the UPDATE sets on its own only come next to such a change.
    for spec in _audited_columns(state.mapper):
        history = state.attrs[spec.key].history
        if not history.added and not history.deleted:
            continue
        if not history.added or not history.deleted:
            return True
        if not spec.column.type.compare_values(history.deleted[0], history.added[0]):
            return True
    return has_relationship_changes(state.obj())


def _unloaded_columns(state: InstanceState[Any]) -> list[str]:
    unloaded = state.unloaded
    return [spec.key for spec in _audited_columns(state.mapper) if spec.key in unloaded]


# Parents per SELECT: keeps the bound parameters of a large flush well under
# the driver limits.
_CHUNK = 500


def _chunks(states: list[InstanceState[Any]]) -> Iterator[list[InstanceState[Any]]]:
    for start in range(0, len(states), _CHUNK):
        yield states[start : start + _CHUNK]


def _gone(state: InstanceState[Any]) -> ObjectDeletedError:
    return ObjectDeletedError(
        state,
        f"{state.class_.__qualname__} {state_object_id(state)}: the row is gone "
        "(deleted outside the session?), so AuditOptions.record_state cannot "
        "load its state",
    )


def _identity_filter(
    pk: list[InstrumentedAttribute[Any]], states: list[InstanceState[Any]]
) -> ColumnElement[bool]:
    # The rows of `states`, by the primary key of their identity.
    identities = [state.key[1] for state in states if state.key is not None]
    if len(pk) == 1:
        return pk[0].in_([identity[0] for identity in identities])
    return tuple_(*pk).in_(identities)


def _primary_key(entity: Any, mapper: Mapper[Any]) -> list[InstrumentedAttribute[Any]]:
    # The attributes of the mapper's primary key on `entity`, in its order.
    return [
        getattr(entity, mapper.get_property_by_column(column).key)
        for column in mapper.primary_key
    ]


def _load_columns(
    session: Session, mapper: Mapper[Any], states: list[InstanceState[Any]]
) -> list[InstanceState[Any]]:
    # Unloaded columns have no pending change, so setting the loaded value as
    # the committed one changes nothing else. Returns the states whose row
    # is gone.
    wanted = {state: _unloaded_columns(state) for state in states}
    targets = [state for state in states if wanted[state]]
    keys = sorted({key for state in targets for key in wanted[state]})
    gone: list[InstanceState[Any]] = []
    if not keys:
        return gone
    pk = _primary_key(mapper.class_, mapper)
    columns = [getattr(mapper.class_, key) for key in keys]
    for chunk in _chunks(targets):
        by_identity = {state.key[1]: state for state in chunk if state.key is not None}
        rows = session.execute(select(*pk, *columns).where(_identity_filter(pk, chunk)))
        for row in rows:
            state = by_identity.pop(tuple(row[: len(pk)]), None)
            if state is None:
                continue
            values = dict(zip(keys, row[len(pk) :], strict=True))
            obj = state.obj()
            for key in wanted[state]:
                set_committed_value(obj, key, values[key])
        gone.extend(by_identity.values())
    return gone


Members = tuple[list[str], tuple[object, ...], tuple[object, ...]]
"""An unloaded collection: the ids of its members in the database, and the
members its pending changes add and remove."""


def _load_members(
    session: Session, mapper: Mapper[Any], key: str, states: list[InstanceState[Any]]
) -> list[InstanceState[Any]]:
    # The member ids of every parent's collection in one SELECT, outer
    # joined from an alias of the parent: a self-referential relationship
    # works, and a parent without members still has a row. Returns the
    # states whose row is gone.
    targets = [state for state in states if key not in state.dict]
    gone: list[InstanceState[Any]] = []
    if not targets:
        return gone
    prop = mapper.relationships[key]
    parent = aliased(mapper.class_)
    pk = _primary_key(parent, mapper)
    member_pk = _primary_key(prop.mapper.class_, prop.mapper)
    statement = (
        select(*pk, *member_pk).select_from(parent).outerjoin(getattr(parent, key))
    )
    for chunk in _chunks(targets):
        by_identity = {state.key[1]: state for state in chunk if state.key is not None}
        members: dict[Any, list[str]] = {}
        rows = session.execute(statement.where(_identity_filter(pk, chunk)))
        for row in rows:
            ids = members.setdefault(tuple(row[: len(pk)]), [])
            member = tuple(row[len(pk) :])
            if member[0] is not None:
                ids.append(_format_identity(member))
        for identity, state in by_identity.items():
            if identity not in members:
                gone.append(state)
                continue
            history = attributes.get_history(
                state.obj(),
                key,
                passive=PassiveFlag.PASSIVE_NO_INITIALIZE
                | PassiveFlag.INCLUDE_PENDING_MUTATIONS,
            )
            state.info[MEMBERS_INFO_KEY][key] = (
                members[identity],
                tuple(history.added),
                tuple(history.deleted),
            )
    return gone


def _tracked(mapper: Mapper[Any]) -> Iterator[str]:
    # The tracked collections, as check_models validates them; a bad name is
    # left out, as the listener leaves it untracked.
    relationships = mapper.relationships
    for key in sorted(options_of(mapper.class_).track_relationships):
        prop = relationships.get(key)
        if prop is not None and prop.uselist:
            yield key


UNLOADABLE_LAZY = frozenset({"write_only", "dynamic"})
"""``lazy`` strategies of collections that never hold their members in
memory, so the state cannot list them."""


def unloadable_collections(mapper: Mapper[Any]) -> list[str]:
    """Return the tracked collections a state of the model cannot list.

    Args:
        mapper: The mapper of an ``Audited`` model.

    Returns:
        The keys of the ``write_only`` and ``dynamic`` collections the model
        tracks when it sets ``record_state``; empty otherwise.
    """
    if options_of(mapper.class_).record_state is None:
        return []
    return [
        key
        for key in _tracked(mapper)
        if mapper.relationships[key].lazy in UNLOADABLE_LAZY
    ]


def entity_state(
    obj: object,
    kind: ChangeKind,
    *,
    members: dict[str, Members] | None = None,
    keys: KeyRing | None = None,
    json_encoder: type[json.JSONEncoder] | None = None,
    global_redact: Collection[str] = (),
) -> State:
    """Build the ``data.state`` of an ``entity.*`` entry from an instance.

    Meant for ``after_flush``, next to ``entity_changes``, under the same
    field policy. Reads only what is in memory: the state after the change,
    or for ``deleted`` the one before it. A column that is not in memory is
    ``"<unknown>"``: a column written by SQL and not fetched back (as in
    ``entity_changes``), or one left unloaded when ``load_for_state`` did not
    run for the instance. A column never set on a new instance, without a
    server-side default, is ``None``. A tracked collection is the sorted ids
    of its members that have a primary key: from memory, else from
    ``members``, else ``"<unknown>"``.

    Args:
        obj: A mapped instance.
        kind: The change.
        members: The member ids ``load_for_state`` read for the instance's
            unloaded collections (taken from ``MEMBERS_INFO_KEY``).
        keys: Key ring for ``hash`` columns.
        json_encoder: Host encoder for types ``encode_value`` does not handle.
        global_redact: Attribute keys or column names redacted when the column
            has no explicit policy.

    Returns:
        ``{attribute key: value}`` with JSON-ready values.

    Raises:
        FieldPolicyError: A column has an unknown policy, or the model has a
            ``hash`` column and ``keys`` is ``None``.
        UnserializableValueError: A value cannot be encoded.
    """
    state = instance_state(obj)
    result: State = {}
    for spec in _audited_columns(state.mapper, frozenset(global_redact)):
        if spec.policy == "hash" and keys is None:
            raise FieldPolicyError(
                f"{state.class_.__qualname__}.{spec.key}: the hash policy "
                "needs a key ring (pseudonymize_key)"
            )
        value = state.dict.get(spec.key, _MISSING)
        if (
            value is _MISSING
            and kind == "created"
            and spec.column.server_default is None
            and spec.key not in state.expired_attributes
        ):
            value = None  # as entity_changes renders a column never set
        result[spec.key] = _render(value, spec.policy, keys, json_encoder)
    loaded = members or {}
    for key in _tracked(state.mapper):
        in_memory = state.dict.get(key, _MISSING)
        ids: list[JSONValue] = []
        if in_memory is not _MISSING:
            ids.extend(sorted(_member_ids(in_memory)))
        elif key in loaded:
            in_db, added, removed = loaded[key]
            found = set(in_db).difference(_member_ids(removed))
            ids.extend(sorted(found.union(_member_ids(added))))
        else:
            # A new instance's collection that was never touched is empty.
            result[key] = [] if kind == "created" else UNKNOWN
            continue
        result[key] = ids
    return result


def _member_ids(members: Any) -> Iterator[str]:
    # A list or set collection, or a dict one (attribute_keyed_dict).
    values = members.values() if isinstance(members, dict) else members
    for member in values:
        object_id = state_object_id(instance_state(member))
        if object_id is not None:
            yield object_id


_MappersKey = tuple[frozenset["weakref.ref[Any]"], int]

# The registries and the total number of mappers the modes were read from
# (None: not read yet) and the modes per object type, replaced together.
_modes: tuple[_MappersKey | None, dict[str, frozenset[RecordState | None]]] = (
    None,
    {},
)
_modes_lock = threading.Lock()


def _mappers_key() -> _MappersKey:
    # Every registry of the process (private in SQLAlchemy 2.0 and 2.1), by
    # weak reference: one that is gone no longer equals a live one.
    registries = list(mapperlib._all_registries())
    return (
        frozenset(weakref.ref(reg) for reg in registries),
        sum(len(reg.mappers) for reg in registries),
    )


def modes_of(object_type: str) -> frozenset[RecordState | None]:
    """Return the ``record_state`` of the models writing ``object_type``.

    Looks at every mapped ``Audited`` class imported in the process whose
    entries are written with that ``object_type``: a trail is not given its
    models. The result is read once and read again when the set of
    registries or the number of mappers changes, as ``by_actor_type`` reads
    the model rules.

    Args:
        object_type: An ``object_type``.

    Returns:
        The modes, one per distinct setting; empty when no such model is
        imported.
    """
    global _modes
    key, by_type = _modes
    if key != _mappers_key():
        # Imported here: the listener imports this module.
        from audit_trail.listener import _subclasses

        with _modes_lock:
            key = _mappers_key()
            found: dict[str, set[RecordState | None]] = {}
            for cls in _subclasses(Audited):
                if inspect(cls, raiseerr=False) is None:
                    continue  # a mixin or an abstract base, not a model
                found.setdefault(object_type_for(cls), set()).add(
                    options_of(cls).record_state
                )
            by_type = {name: frozenset(modes) for name, modes in found.items()}
            _modes = (key, by_type)
    return by_type.get(object_type, frozenset())
