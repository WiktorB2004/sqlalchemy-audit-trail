"""GDPR operations: scrub and scrub_actor.

These are the only updates the library ever makes to audit rows. Each one
runs in the caller's transaction on a ``Connection`` and records itself as an
``audit.scrubbed`` entry in that same transaction, so the erasure and its
record are committed together or not at all. The entry holds what was
scrubbed and how many rows changed, never an erased value; with integrity,
also the ``id`` and ``xid`` of the rows it erased that carry no commitments
(``uncommitted``), which it cannot stamp, for the erasure journal.
"""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Callable, Collection, Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from typing import TYPE_CHECKING, Any, NamedTuple

from sqlalchemy import (
    Boolean,
    ColumnElement,
    Connection,
    Numeric,
    Table,
    Text,
    Update,
    and_,
    case,
    cast,
    exists,
    false,
    func,
    literal_column,
    not_,
    null,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, aggregate_order_by

from audit_trail.context import AuditContext, current_context
from audit_trail.diff import ERASED
from audit_trail.events import AuditSystem
from audit_trail.integrity import _schema as integrity_schema
from audit_trail.integrity._commit import ACTOR_FIELDS as _ACTOR_FIELDS
from audit_trail.integrity._commit import OPTIONAL_SCRUB_GROUPS, SCRUB_GROUPS
from audit_trail.query import _check_collection, _member_of
from audit_trail.writer import (
    ENVELOPE_VERSION,
    Entry,
    context_data,
    insert_activities,
    insert_transaction,
    transaction_values,
)

if TYPE_CHECKING:
    from audit_trail.serialization import JSONValue
    from audit_trail.tables import AuditTables

ACTOR_FIELDS = _ACTOR_FIELDS
"""Columns of ``audit_transaction`` and keys of ``data.context`` that
``scrub_actor`` clears."""

_LIBRARY_VERBS = [member.value for member in AuditSystem]

# SQL building blocks of the erased ``data``. ``data`` is the column of the
# row being updated; the subquery aliases (e, f, r) have no column of that
# name. The marker is a constant, never a bound value.
_MARK = f"'{json.dumps(ERASED)}'::jsonb"


def _erase(value: str) -> str:
    # A non-null JSON value becomes the marker; JSON null stays null.
    return f"CASE WHEN jsonb_typeof({value}) = 'null' THEN {value} ELSE {_MARK} END"


def _erase_items(array: str) -> str:
    # Every element of a JSON array erased, order and length kept.
    return (
        f"(SELECT coalesce(jsonb_agg({_erase('e.x')} ORDER BY e.n), '[]'::jsonb) "
        f"FROM jsonb_array_elements({array}) WITH ORDINALITY AS e(x, n))"
    )


# One entry of data.changes: a column change [old, new], or a relationship
# change {"added": [...], "removed": [...]}; both keep their shape.
_ERASED_CHANGE = (
    "CASE jsonb_typeof(f.v) "
    f"WHEN 'array' THEN {_erase_items('f.v')} "
    "WHEN 'object' THEN (SELECT coalesce(jsonb_object_agg(r.k, "
    f"CASE WHEN jsonb_typeof(r.v) = 'array' THEN {_erase_items('r.v')} "
    f"ELSE {_erase('r.v')} END), '{{}}'::jsonb) "
    "FROM jsonb_each(f.v) AS r(k, v)) "
    f"ELSE {_erase('f.v')} END"
)

# Keys of data.changes and data.payload are kept. A payload value is erased
# whole: keys nested inside it can be personal data themselves. A changes or
# payload that is not an object is erased whole; a missing one stays missing.
_ERASED_CHANGES = (
    "CASE WHEN jsonb_typeof(data -> 'changes') = 'object' THEN "
    f"(SELECT coalesce(jsonb_object_agg(f.k, {_ERASED_CHANGE}), '{{}}'::jsonb) "
    f"FROM jsonb_each(data -> 'changes') AS f(k, v)) ELSE {_MARK} END"
)
_ERASED_PAYLOAD = (
    "CASE WHEN jsonb_typeof(data -> 'payload') = 'object' THEN "
    f"(SELECT coalesce(jsonb_object_agg(f.k, {_erase('f.v')}), '{{}}'::jsonb) "
    f"FROM jsonb_each(data -> 'payload') AS f(k, v)) ELSE {_MARK} END"
)
# Keys of data.state are kept and each value is erased whole, a collection's
# member ids too.
_ERASED_STATE = (
    "CASE WHEN jsonb_typeof(data -> 'state') = 'object' THEN "
    f"(SELECT coalesce(jsonb_object_agg(f.k, {_erase('f.v')}), '{{}}'::jsonb) "
    f"FROM jsonb_each(data -> 'state') AS f(k, v)) ELSE {_MARK} END"
)
_ERASED_DATA = (
    "jsonb_set(jsonb_set(jsonb_set("
    f"data, '{{changes}}', {_ERASED_CHANGES}, false), "
    f"'{{payload}}', {_ERASED_PAYLOAD}, false), "
    f"'{{state}}', {_ERASED_STATE}, false)"
)

# The integrity groups scrub_actor erases.
_ACTOR_GROUPS = ("actor",)

_ACTOR_KEYS = "ARRAY[" + ", ".join(f"'{key}'" for key in ACTOR_FIELDS) + "]"

REASON_PATTERN = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
"""What a scrub's ``reason`` code must match in full: a short code such as
``retention`` or ``legal_request``, never free text."""

RESERVED_REASON_PREFIX = "audit."
"""Reason codes starting with this are the package's own."""

REAPPLY_REASON = "audit.restore_reapply"
"""The reason of the ``audit.scrubbed`` entries ``reapply_erasures`` writes."""


class ScrubNotAllowedError(RuntimeError):
    """``scrub`` or ``scrub_actor`` was called without ``allow_scrub=True``."""


class ScrubResult(NamedTuple):
    """Rows a scrub changed.

    Attributes:
        activity_rows: ``audit_activity`` rows updated.
        transaction_rows: ``audit_transaction`` rows updated (always ``0``
            for ``scrub``).
    """

    activity_rows: int
    transaction_rows: int


class ScrubbedRecord(NamedTuple):
    """What the ``audit.scrubbed`` entry of a scrub is built from.

    Attributes:
        severity: Severity of the entry (the registry's ``system_severity``).
        context: Context of whoever runs the scrub.
        json_encoder: Host encoder for ``extra`` values of the context.
    """

    severity: int
    context: AuditContext
    json_encoder: type[json.JSONEncoder] | None


def check_allowed(allow_scrub: bool) -> None:
    """Refuse a scrub unless it was enabled.

    Args:
        allow_scrub: The ``AuditTrail`` setting.

    Raises:
        ScrubNotAllowedError: ``allow_scrub`` is ``False``.
    """
    if not allow_scrub:
        raise ScrubNotAllowedError(
            "scrub needs AuditTrail(allow_scrub=True) and an engine whose role "
            "may update the audit tables"
        )


def check_since(since: datetime | None) -> None:
    """Refuse a naive ``since``, which PostgreSQL would read in the session's zone.

    Args:
        since: The lower bound of ``created_at``, or ``None``.

    Raises:
        ValueError: ``since`` has no time zone.
    """
    if since is not None and since.utcoffset() is None:
        raise ValueError("since must be timezone-aware")


def check_reason(reason: str | None) -> None:
    """Refuse a scrub reason that is not a short code.

    The reason is stored in the ``audit.scrubbed`` entry, which is never
    erased itself, so it must not be able to hold personal data: only a
    code matching ``REASON_PATTERN``, such as ``retention`` or
    ``legal_request``. Codes starting with ``audit.`` are the package's.

    Args:
        reason: The code, or ``None`` for none.

    Raises:
        ValueError: ``reason`` is not such a code.
    """
    if reason is None:
        return
    if not isinstance(reason, str) or REASON_PATTERN.fullmatch(reason) is None:
        raise ValueError(
            "reason is a short code: a lowercase letter, then up to 63 "
            "lowercase letters, digits, '_', '.' or '-' (such as "
            "'legal_request'), never free text"
        )
    if reason.startswith(RESERVED_REASON_PREFIX):
        raise ValueError(
            f"reason codes starting with {RESERVED_REASON_PREFIX!r} are the package's"
        )


def check_scope_ids(scope_ids: Collection[str] | None) -> None:
    """Refuse a ``str`` as ``scope_ids``, which would be read as its letters.

    Args:
        scope_ids: The scope restriction, or ``None``.

    Raises:
        TypeError: ``scope_ids`` is a ``str``.
    """
    _check_collection(scope_ids, "scope_ids")


def scrub_context(
    context_provider: Callable[[], AuditContext | None] | None,
) -> AuditContext:
    """Return the context of whoever runs a scrub; there is no session.

    Args:
        context_provider: The host hook, checked before the context variable.

    Returns:
        The provided context, else the active ``context()``, else an
        anonymous one.
    """
    if context_provider is not None:
        provided = context_provider()
        if provided is not None:
            return provided
    active = current_context()
    return AuditContext() if active is None else active


def scrub_statement(
    tables: AuditTables,
    object_type: str,
    object_id: str,
    *,
    include_targets: bool,
    since: datetime | None,
    scope_ids: Collection[str] | None = None,
) -> Update:
    """Build the ``UPDATE`` that erases the entries of one object.

    Args:
        tables: The audit tables.
        object_type: Stored ``object_type`` of the object.
        object_id: Stored ``object_id`` of the object.
        include_targets: Also erase entries whose target is the object.
        since: Only entries with ``created_at >= since``; ``None`` for all.
        scope_ids: Only entries whose ``scope_id`` is one of these; ``None``
            for all, empty for none. Entries without a scope never match a
            restriction.

    Returns:
        The statement; its rowcount is the number of rows erased.
    """
    c = tables.activity.c
    match = and_(c.object_type == object_type, c.object_id == object_id)
    if include_targets:
        match = or_(match, and_(c.target_type == object_type, c.target_id == object_id))
    conditions = [match, c.verb.not_in(_LIBRARY_VERBS)]
    if since is not None:
        conditions.append(c.created_at >= since)
    in_scope = _member_of(c.scope_id, scope_ids)
    if in_scope is not None:
        conditions.append(in_scope)
    # Rows already erased are left alone, so a repeated scrub changes nothing.
    conditions.append(_scrub_pending(tables.activity))
    return (
        update(tables.activity)
        .where(*conditions)
        .values(_erase_values(tables.activity))
    )


def scrub(
    connection: Connection,
    tables: AuditTables,
    object_type: str,
    object_id: str,
    *,
    include_targets: bool,
    since: datetime | None,
    scope_ids: Collection[str] | None,
    record: ScrubbedRecord,
    reason: str | None = None,
) -> ScrubResult:
    """Erase the values an object's entries hold, and record it.

    In every matching ``audit_activity`` row (except the library's own
    ``audit.*`` entries), each non-null value in ``data.changes``,
    ``data.payload`` and ``data.state`` becomes ``"[erased]"``, and
    ``object_label`` becomes ``NULL``. Field keys stay, so the history still
    shows what changed; a ``null`` stays ``null``. Column changes keep their
    ``[old, new]`` shape and relationship changes their ``added``/``removed``
    lists, with every id erased; a payload or state value is erased whole,
    including anything nested in it (a collection's member ids too).
    ``data.context`` is left to ``scrub_actor``.

    With ``scope_ids``, only entries whose ``scope_id`` is one of them are
    erased: an empty collection erases nothing, and an entry without a scope
    never matches. The ``audit.scrubbed`` entry records the restriction.

    Runs in the connection's current transaction; the caller commits.

    Args:
        connection: Connection whose role may update the audit tables.
        tables: The audit tables.
        object_type: Stored ``object_type`` of the object.
        object_id: Stored ``object_id`` of the object.
        include_targets: Also erase entries whose target is the object, such
            as changes of its children.
        since: Only entries with ``created_at >= since``; ``None`` for all.
        scope_ids: Only entries with one of these ``scope_id`` values;
            ``None`` for no restriction.
        record: Builds the ``audit.scrubbed`` entry.
        reason: A short code (``check_reason``) stored in the entry.

    Returns:
        The number of rows erased.

    Raises:
        ValueError: The connection is in ``AUTOCOMMIT`` mode, or ``reason``
            is not a code.
    """
    check_reason(reason)
    _check_transaction(connection)
    statement = scrub_statement(
        tables,
        object_type,
        object_id,
        include_targets=include_targets,
        since=since,
        scope_ids=scope_ids,
    )
    with _without_jit(connection):
        erased = _count_stamped(connection, tables.activity, statement, state=True)
    _write_record(
        connection,
        tables,
        record.context,
        record,
        object_type=object_type,
        object_id=object_id,
        payload={
            "operation": "scrub",
            "object_type": object_type,
            "object_id": object_id,
            "include_targets": include_targets,
            "since": None if since is None else since.isoformat(),
            "scope_ids": _recorded(scope_ids),
            "activity_rows": erased.rows,
            **_stamped_counts(tables, activity_rows=erased),
            **_reason(reason),
        },
    )
    return ScrubResult(activity_rows=erased.rows, transaction_rows=0)


def scrub_actor(
    connection: Connection,
    tables: AuditTables,
    actor_id: str,
    *,
    scope_ids: Collection[str] | None,
    record: ScrubbedRecord,
    reason: str | None = None,
) -> ScrubResult:
    """Clear an actor's personal context, and record it.

    ``audit_transaction`` rows with this ``actor_id`` get ``actor_label``,
    ``remote_addr``, ``user_agent`` and ``meta`` set to ``NULL``; the
    ``audit_activity`` rows with this ``actor_id`` lose those keys from
    ``data.context``. ``actor_id`` itself stays everywhere.

    A transaction row belongs to the actor it was created with: a request
    that wrote its first entry anonymously and then called ``set_actor``
    keeps its address and user agent on that anonymous row.

    With ``scope_ids``, only activity rows whose ``scope_id`` is one of them
    are changed, and a transaction row only when it has activity rows and
    every one of them, whoever its actor, is in those scopes: its fields are
    shared by all its entries, so a request that also wrote entries of
    another scope, or without a scope, keeps them, as does a transaction row
    without entries. An empty collection changes nothing. Clearing an
    actor completely across scopes takes a run without ``scope_ids``.

    When the actor scrubs themself, the ``audit.scrubbed`` entry is written
    without those fields too.

    Runs in the connection's current transaction; the caller commits.

    Args:
        connection: Connection whose role may update the audit tables.
        tables: The audit tables.
        actor_id: The actor's ``actor_id``.
        scope_ids: The scopes the scrub is restricted to; ``None`` for no
            restriction.
        record: Builds the ``audit.scrubbed`` entry.
        reason: A short code (``check_reason``) stored in the entry.

    Returns:
        The numbers of rows changed.

    Raises:
        ValueError: The connection is in ``AUTOCOMMIT`` mode, or ``reason``
            is not a code.
    """
    check_reason(reason)
    _check_transaction(connection)
    transaction = tables.transaction
    activity = tables.activity
    in_scope = _member_of(activity.c.scope_id, scope_ids)
    tx_conditions = [
        transaction.c.actor_id == actor_id,
        _transaction_actor_pending(transaction),
    ]
    activity_conditions = [activity.c.actor_id == actor_id]
    if in_scope is not None:
        tx_conditions.append(_all_entries_match(tables, in_scope))
        activity_conditions.append(in_scope)
    with _without_jit(connection):
        cleared = _count_stamped(
            connection,
            transaction,
            update(transaction)
            .where(*tx_conditions)
            .values(_clear_actor_values(transaction)),
        )
        stripped = _count_stamped(
            connection,
            activity,
            update(activity)
            .where(*activity_conditions, _activity_actor_pending(activity))
            .values(_strip_actor_values(activity)),
        )

    ctx = record.context
    if ctx.actor_id == actor_id:
        ctx = dataclasses.replace(
            ctx, actor_label=None, remote_addr=None, user_agent=None, extra={}
        )
    _write_record(
        connection,
        tables,
        ctx,
        record,
        object_type=None,
        object_id=None,
        payload={
            "operation": "scrub_actor",
            "actor_id": actor_id,
            "scope_ids": _recorded(scope_ids),
            "transaction_rows": cleared.rows,
            "activity_rows": stripped.rows,
            **_stamped_counts(tables, activity_rows=stripped, transaction_rows=cleared),
            **_reason(reason),
        },
    )
    return ScrubResult(activity_rows=stripped.rows, transaction_rows=cleared.rows)


def reapply(
    connection: Connection,
    tables: AuditTables,
    *,
    scrub_ids: Collection[int],
    actor_ids: Collection[int],
    transaction_ids: Collection[int],
    reapplies: dict[str, JSONValue],
    record: ScrubbedRecord,
    uncommitted: bool = False,
) -> ScrubResult:
    """Erase the parts of the rows a scrub erased once more, and record it.

    The row-by-row form of ``scrub`` and ``scrub_actor``, for
    ``reapply_erasures`` after a restore undid them: the caller has
    checked the rows and names them by ``id``. A group already stamped is
    left alone. Writes one ``audit.scrubbed`` entry per operation that
    changed a row, with ``REAPPLY_REASON`` and ``reapplies``, in the
    connection's current transaction.

    Args:
        connection: Connection whose role may update the audit tables.
        tables: Audit tables built with integrity.
        scrub_ids: ``audit_activity`` rows whose label, changes, payload and state
            to erase, as ``scrub`` does.
        actor_ids: ``audit_activity`` rows whose context keys to remove, as
            ``scrub_actor`` does.
        transaction_ids: ``audit_transaction`` rows whose actor fields to
            clear, as ``scrub_actor`` does.
        reapplies: What the entries record about the original scrub.
        record: Builds the ``audit.scrubbed`` entries.
        uncommitted: The rows carry no commitments, and so no stamps: only
            those still without commitments and not in erased form yet are
            changed, and the entries list them in ``uncommitted``, as
            ``scrub`` lists such rows.

    Returns:
        The numbers of rows changed.
    """
    activity, transaction = tables.activity, tables.transaction
    erased = stripped = cleared = _Changed()

    def pending(
        table: Table,
        groups: Sequence[str],
        not_erased: ColumnElement[bool],
        optional: Sequence[str] = (),
    ) -> ColumnElement[bool]:
        if not uncommitted:
            return _unstamped(table, groups, optional)
        return and_(table.c[integrity_schema.COMMITMENTS].is_(None), not_erased)

    with _without_jit(connection):
        if scrub_ids:
            erased = _count_stamped(
                connection,
                activity,
                update(activity)
                .where(
                    activity.c.id.in_(sorted(scrub_ids)),
                    pending(
                        activity,
                        SCRUB_GROUPS,
                        _scrub_pending(activity),
                        OPTIONAL_SCRUB_GROUPS,
                    ),
                )
                .values(_erase_values(activity)),
                state=True,
            )
        if actor_ids:
            stripped = _count_stamped(
                connection,
                activity,
                update(activity)
                .where(
                    activity.c.id.in_(sorted(actor_ids)),
                    pending(activity, _ACTOR_GROUPS, _activity_actor_pending(activity)),
                )
                .values(_strip_actor_values(activity)),
            )
        if transaction_ids:
            cleared = _count_stamped(
                connection,
                transaction,
                update(transaction)
                .where(
                    transaction.c.id.in_(sorted(transaction_ids)),
                    pending(
                        transaction,
                        _ACTOR_GROUPS,
                        _transaction_actor_pending(transaction),
                    ),
                )
                .values(_clear_actor_values(transaction)),
            )
    common: dict[str, JSONValue] = {
        "reason": REAPPLY_REASON,
        "reapplies": reapplies,
    }
    if erased.rows:
        _write_record(
            connection,
            tables,
            record.context,
            record,
            object_type=None,
            object_id=None,
            payload={
                "operation": "scrub",
                "activity_rows": erased.rows,
                **_stamped_counts(tables, activity_rows=erased),
                **common,
            },
        )
    if stripped.rows or cleared.rows:
        _write_record(
            connection,
            tables,
            record.context,
            record,
            object_type=None,
            object_id=None,
            payload={
                "operation": "scrub_actor",
                "activity_rows": stripped.rows,
                "transaction_rows": cleared.rows,
                **_stamped_counts(
                    tables, activity_rows=stripped, transaction_rows=cleared
                ),
                **common,
            },
        )
    return ScrubResult(
        activity_rows=erased.rows + stripped.rows, transaction_rows=cleared.rows
    )


def _scrub_pending(activity: Table) -> ColumnElement[bool]:
    """A row ``scrub`` would still change: its label or data not erased."""
    c = activity.c
    erased = literal_column(_ERASED_DATA, JSONB)
    return or_(c.object_label.is_not(None), c.data.is_distinct_from(erased))


def _activity_actor_pending(activity: Table) -> ColumnElement[bool]:
    """An entry ``scrub_actor`` would still change: an actor key in its context."""
    keys = literal_column(_ACTOR_KEYS, ARRAY(Text))
    pending: ColumnElement[bool] = activity.c.data["context"].has_any(keys)
    return pending


def _transaction_actor_pending(transaction: Table) -> ColumnElement[bool]:
    """A transaction row ``scrub_actor`` would still change."""
    return or_(*(transaction.c[name].is_not(None) for name in ACTOR_FIELDS))


def _unstamped(
    table: Table, groups: Sequence[str], optional: Sequence[str] = ()
) -> ColumnElement[bool]:
    # A row with any of the groups not yet stamped, or a key of data that an
    # optional group erases without its stamp; rows written without
    # integrity have no stamps and never get here.
    stamps = table.c[integrity_schema.ERASED]
    return or_(
        stamps.is_(None),
        *(not_(stamps.has_key(group)) for group in groups),
        *(
            and_(_has_key(table.c.data, group), not_(_has_key(stamps, group)))
            for group in optional
        ),
    )


def _has_key(column: ColumnElement[Any], key: str) -> ColumnElement[bool]:
    """``column ? key``, the key a constant, never a bound value."""
    name = literal_column(f"'{key}'::text", Text)
    return column.op("?", return_type=Boolean)(name)


def _reason(reason: str | None) -> dict[str, JSONValue]:
    return {} if reason is None else {"reason": reason}


def _erase_values(activity: Table) -> dict[str, Any]:
    """The ``SET`` of a scrub: label, changes, payload and state erased, stamped."""
    return {
        "object_label": null(),
        "data": literal_column(_ERASED_DATA, JSONB),
        **_seal_erased(activity, SCRUB_GROUPS, OPTIONAL_SCRUB_GROUPS),
    }


def _strip_actor_values(activity: Table) -> dict[str, Any]:
    """The ``SET`` of ``scrub_actor`` on an entry: context keys removed, stamped."""
    keys = literal_column(_ACTOR_KEYS, ARRAY(Text))
    return {
        "data": func.jsonb_set(
            activity.c.data,
            literal_column("'{context}'"),
            activity.c.data["context"].op("-", return_type=JSONB)(keys),
            false(),
            type_=JSONB,
        ),
        **_seal_erased(activity, _ACTOR_GROUPS),
    }


def _clear_actor_values(transaction: Table) -> dict[str, Any]:
    """The ``SET`` of ``scrub_actor`` on a transaction row: actor fields
    ``NULL``, stamped."""
    return {
        **{name: null() for name in ACTOR_FIELDS},
        **_seal_erased(transaction, _ACTOR_GROUPS),
    }


def _all_entries_match(
    tables: AuditTables, in_scope: ColumnElement[bool]
) -> ColumnElement[bool]:
    # A transaction row has entries, and none of them fails in_scope. A NULL
    # scope_id makes in_scope NULL rather than false, so it is excluded
    # explicitly.
    activity = tables.activity
    of_row = activity.c.transaction_id == tables.transaction.c.id
    outside = or_(activity.c.scope_id.is_(None), not_(in_scope))
    return and_(exists().where(of_row), ~exists().where(of_row, outside))


def _seal_erased(
    table: Table, groups: Sequence[str], optional: Sequence[str] = ()
) -> dict[str, ColumnElement[Any]]:
    """The integrity column updates of a scrub erasing ``groups`` of a row.

    Each group's salt is removed from ``seal_salts``, and ``seal_erased`` maps
    it to the scrub's transaction id: the ``audit.scrubbed`` entry is written
    in the same transaction, so it has that ``xid`` and the stamp points to
    it. ``coalesce`` is needed because ``NULL || ...`` is ``NULL``, which
    would lose the stamp. A row written without integrity (``NULL``
    ``seal_commitments``) has nothing to stamp and is left as it is; a row
    with commitments gets every group of the operation stamped, also one it
    has no commitment for. An ``optional`` group (``OPTIONAL_SCRUB_GROUPS``)
    is stamped only on a row whose ``data`` has its key, as it was before
    the update: a row without ``data.state`` gets the stamps it got before
    that group existed. Nothing on a table without the integrity columns.
    """
    if not integrity_schema.has_integrity(table):
        return {}
    # The group names are constants, never bound values.
    names = [literal_column(f"'{group}'::text", Text) for group in groups]
    salts: ColumnElement[Any] = table.c[integrity_schema.SALTS]
    for name in names:
        salts = salts.op("-", return_type=JSONB)(name)
    xid = func.pg_current_xact_id().cast(Text)
    stamps: ColumnElement[Any] = func.jsonb_build_object(
        *(item for name in names for item in (name, xid)), type_=JSONB
    )
    for group in optional:
        name = literal_column(f"'{group}'::text", Text)
        salts = salts.op("-", return_type=JSONB)(name)
        stamps = stamps.op("||", return_type=JSONB)(
            case(
                (
                    _has_key(table.c.data, group),
                    func.jsonb_build_object(name, xid, type_=JSONB),
                ),
                else_=literal_column("'{}'::jsonb"),
            )
        )
    erased = func.coalesce(
        table.c[integrity_schema.ERASED], literal_column("'{}'::jsonb"), type_=JSONB
    )
    sealed = table.c[integrity_schema.COMMITMENTS].is_not(None)
    return {
        integrity_schema.SALTS: salts,
        integrity_schema.ERASED: case(
            (sealed, erased.op("||", return_type=JSONB)(stamps)),
            else_=table.c[integrity_schema.ERASED],
        ),
    }


@contextmanager
def _without_jit(connection: Connection) -> Iterator[None]:
    """Run the scrub ``UPDATE`` statements with JIT off, then set it back.

    They erase with ``jsonb_each`` subplans over every partition, which the
    planner costs high enough for JIT compilation with inlining and
    optimization: seconds of compiling for an update of a few rows, while
    the scrub holds their row locks. ``set_config`` with ``is_local`` lasts
    until the transaction ends at most, so nothing reaches the session (and
    a transaction-mode pooler's next client); the value is set back after
    the statements, so the rest of the caller's transaction keeps it too.
    """
    previous = connection.execute(text("SELECT current_setting('jit')")).scalar_one()
    connection.execute(text("SELECT set_config('jit', 'off', true)"))
    yield
    connection.execute(
        text("SELECT set_config('jit', :value, true)"), {"value": previous}
    )


class _Changed(NamedTuple):
    """What one scrub ``UPDATE`` changed.

    Attributes:
        rows: The rows it changed.
        stamped: Those of them it stamped: the rows with commitments.
        stamped_state: Those of them it stamped ``state`` on: the rows with
            commitments and a ``data.state``.
        uncommitted: ``[id, xid]`` of the others, by ``id``; ``xid`` is
            ``None`` for a row written before the column existed.
    """

    rows: int = 0
    stamped: int = 0
    uncommitted: tuple[JSONValue, ...] = ()
    stamped_state: int = 0


def _count_stamped(
    connection: Connection, table: Table, statement: Update, *, state: bool = False
) -> _Changed:
    """Run a scrub ``UPDATE``; the rows it changed, and those it stamped.

    Without the integrity columns it runs as it is, and only the rows are
    counted. With them, the rows written without integrity (``NULL``
    ``seal_commitments``) are changed but not stamped: the verifier needs
    the stamped number to compare its count of stamps with, and the
    erasure journal the ``id`` and ``xid`` of the others to erase them
    again after a restore. The list is built in the database and read back
    as text, so the ids are exact.

    With ``state``, for a scrub of activity rows, the rows stamped with
    ``state`` are counted too: those with commitments whose ``data`` has
    the key, which the scrub keeps.
    """
    if not integrity_schema.has_integrity(table):
        return _Changed(connection.execute(statement).rowcount)
    sealed = table.c[integrity_schema.COMMITMENTS].is_not(None).label("sealed")
    xid = cast(cast(table.c[integrity_schema.XID], Text), Numeric).label("row_xid")
    has_state = (_has_key(table.c.data, "state") if state else false()).label(
        "has_state"
    )
    changed = statement.returning(sealed, table.c.id, xid, has_state).cte("changed")
    pair = func.jsonb_build_array(changed.c.id, changed.c.row_xid, type_=JSONB)
    listed = func.jsonb_agg(aggregate_order_by(pair, changed.c.id), type_=JSONB)
    counts = connection.execute(
        select(
            func.count(),
            func.count().filter(changed.c.sealed),
            cast(listed.filter(not_(changed.c.sealed)), Text),
            func.count().filter(and_(changed.c.sealed, changed.c.has_state)),
        )
    ).one()
    uncommitted = () if counts[2] is None else tuple(json.loads(counts[2]))
    return _Changed(int(counts[0]), int(counts[1]), uncommitted, int(counts[3]))


def _stamped_counts(tables: AuditTables, **changed: _Changed) -> dict[str, JSONValue]:
    """The integrity keys of an ``audit.scrubbed`` payload.

    Only with integrity: each ``stamped_*`` is the number of rows of that
    table the scrub stamped in ``seal_erased``, which leaves out the rows
    written without integrity that ``activity_rows`` and
    ``transaction_rows`` count. Those rows are listed in ``uncommitted``,
    ``{"activity": [[id, xid], ...], "transaction": [...]}``, for the
    erasure journal: only the tables that have some, and the key only when
    there are any. ``stamped_state_rows`` is the number of activity rows
    the scrub stamped ``state`` on, only when there are any: a record
    without it accounts for none, as every record written before the
    group existed.
    """
    if not integrity_schema.has_integrity(tables.activity):
        return {}
    keys: dict[str, JSONValue] = {
        f"stamped_{name}": value.stamped for name, value in changed.items()
    }
    state = sum(value.stamped_state for value in changed.values())
    if state:
        keys["stamped_state_rows"] = state
    uncommitted: dict[str, JSONValue] = {
        name.removesuffix("_rows"): list(value.uncommitted)
        for name, value in changed.items()
        if value.uncommitted
    }
    if uncommitted:
        keys["uncommitted"] = uncommitted
    return keys


def _recorded(scope_ids: Collection[str] | None) -> JSONValue:
    if scope_ids is None:
        return None
    recorded: list[JSONValue] = [*sorted(scope_ids)]
    return recorded


def _check_transaction(connection: Connection) -> None:
    if getattr(connection.connection.dbapi_connection, "autocommit", False):
        raise ValueError("scrub needs a transaction, not AUTOCOMMIT")


def _write_record(
    connection: Connection,
    tables: AuditTables,
    ctx: AuditContext,
    record: ScrubbedRecord,
    *,
    object_type: str | None,
    object_id: str | None,
    payload: dict[str, JSONValue],
) -> None:
    # The payload comes from the arguments and the row counts only.
    row = insert_transaction(
        connection, tables.transaction, transaction_values(ctx, record.json_encoder)
    )
    entry: Entry = {
        "verb": AuditSystem.SCRUBBED.value,
        "severity": record.severity,
        "object_type": object_type,
        "object_id": object_id,
        "object_label": None,
        "target_type": None,
        "target_id": None,
        "actor_id": ctx.actor_id,
        "scope_id": ctx.scope_id,
        "data": {
            "v": ENVELOPE_VERSION,
            "payload": payload,
            "context": context_data(ctx, record.json_encoder),
        },
    }
    insert_activities(connection, tables.activity, row, [entry])
