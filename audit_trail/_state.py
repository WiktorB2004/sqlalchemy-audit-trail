"""Row state of ``entity.*`` entries: ``AuditOptions(record_state=...)``.

A model with ``record_state`` stores the row's state in ``data.state`` next
to the diff in ``data.changes``: every audited column under its field policy
(``exclude`` left out, ``redact`` as ``"***"``, ``hash`` hashed, other values
through ``encode_value``) and every tracked collection as the sorted ids of
its members.

The state is built in ``after_flush`` from memory, like the diff, so a value
that is not in memory is ``"<unknown>"``. ``load_for_state`` runs in
``before_flush`` and loads what would be missing: the unloaded columns and
tracked collections of the instances whose entries will carry a state.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable, Iterator
from typing import TYPE_CHECKING, Any

from sqlalchemy import inspect
from sqlalchemy.orm.attributes import instance_state

from audit_trail.config import RecordState
from audit_trail.diff import (
    _MISSING,
    UNKNOWN,
    FieldPolicyError,
    _audited_columns,
    _render,
    object_type_for,
    options_of,
    state_object_id,
)
from audit_trail.mixin import Audited

if TYPE_CHECKING:
    from sqlalchemy.orm import InstanceState, Session

    from audit_trail.diff import ChangeKind
    from audit_trail.serialization import JSONValue, KeyRing

LOADED_INFO_KEY = "audit_trail.state_loaded"
"""``InstanceState.info`` key: the column keys ``load_for_state`` loaded on
an instance about to be deleted, which its diff keeps as ``"<unknown>"``."""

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


def load_for_state(session: Session) -> None:
    """Load what the states of this flush's entries need.

    Called from ``before_flush``, where loading may still run SQL. For each
    instance whose entry will carry a state: the unloaded audited columns of
    an instance being updated or deleted, in one ``SELECT``, and its unloaded
    tracked collections (for a new instance without SQL). Loading leaves
    attribute history and the tracked changes alone. Instances without
    unsaved changes are skipped, as their flush writes no entry.

    Args:
        session: The session about to flush.
    """
    batches: tuple[tuple[ChangeKind, Iterable[object]], ...] = (
        ("created", session.new),
        ("updated", session.dirty),
        ("deleted", session.deleted),
    )
    for kind, objects in batches:
        for obj in list(objects):
            if not isinstance(obj, Audited) or not records_state(type(obj), kind):
                continue
            if kind == "updated" and not session.is_modified(obj):
                continue
            _load(session, obj, kind)


def _load(session: Session, obj: object, kind: ChangeKind) -> None:
    state = instance_state(obj)
    unloaded = state.unloaded
    if kind != "created":
        columns = [
            spec.key for spec in _audited_columns(state.mapper) if spec.key in unloaded
        ]
        if kind == "deleted":
            # The flush of a delete loads expired columns itself, not the
            # ones never loaded (deferred). Replaced on every flush, so a
            # failed one leaves nothing stale.
            state.info[LOADED_INFO_KEY] = frozenset(columns).difference(
                state.expired_attributes
            )
        if columns:
            session.refresh(obj, attribute_names=columns)
    for key in _tracked(state):
        if key in state.unloaded:
            getattr(obj, key)


def _tracked(state: InstanceState[Any]) -> Iterator[str]:
    # The tracked collections, as check_models validates them; a bad name is
    # left out, as the listener leaves it untracked.
    relationships = state.mapper.relationships
    for key in sorted(options_of(state.class_).track_relationships):
        prop = relationships.get(key)
        if prop is not None and prop.uselist:
            yield key


def entity_state(
    obj: object,
    kind: ChangeKind,
    *,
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
    of its members that have a primary key, or ``"<unknown>"`` when it is not
    loaded.

    Args:
        obj: A mapped instance.
        kind: The change.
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
    for key in _tracked(state):
        members = state.dict.get(key, _MISSING)
        if members is _MISSING:
            # load_for_state initializes a new instance's collections; one it
            # did not is empty, as nothing was ever added to it.
            result[key] = [] if kind == "created" else UNKNOWN
            continue
        ids: list[JSONValue] = []
        ids.extend(sorted(_member_ids(members)))
        result[key] = ids
    return result


def _member_ids(members: Any) -> Iterator[str]:
    # A list or set collection, or a dict one (attribute_keyed_dict).
    values = members.values() if isinstance(members, dict) else members
    for member in values:
        object_id = state_object_id(instance_state(member))
        if object_id is not None:
            yield object_id


def modes_of(object_type: str) -> set[RecordState | None]:
    """Return the ``record_state`` of the models writing ``object_type``.

    Looks at every mapped ``Audited`` class imported in the process whose
    entries are written with that ``object_type``.

    Args:
        object_type: An ``object_type``.

    Returns:
        The modes, one per distinct setting; empty when no such model is
        imported.
    """
    modes: set[RecordState | None] = set()
    pending: list[type[Any]] = list(Audited.__subclasses__())
    while pending:
        cls = pending.pop()
        pending.extend(cls.__subclasses__())
        if inspect(cls, raiseerr=False) is None:
            continue  # a mixin or an abstract base, not a model
        if object_type_for(cls) == object_type:
            modes.add(options_of(cls).record_state)
    return modes
