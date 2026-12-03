"""Read path of ``AuditQuery.list_operations``: entries grouped by correlation id.

An operation is keyed by its correlation id, or by its transaction id for the
entries of a transaction without one. A page is read in two stages:

1. The streams of ``list_groups`` are merged, newest first, until ``limit``
   distinct operations are found. A walk reads as of its first page, whose
   newest row is the cursor's ``as_of``: from the second page on, the
   operations that an earlier page listed are skipped, those with a matching
   entry between the cursor and ``as_of``. A transaction's, as in
   ``list_groups``; a correlation id's through one probe per id that stops
   at its first such entry (one query per batch of new correlation ids).
   Entries newer than ``as_of`` are ignored, so an operation that gets one
   mid-walk is still listed once, at its place as of the first page.
2. The page's correlation ids are counted with ``correlation_id IN (...)``
   over their whole history, through the correlation index; the page's
   transactions with ``transaction_id IN (...)`` and their ``created_at``,
   which prunes to their months. The oldest visible entry of each operation
   is then read with the ``created_at`` the counts found, and the header of
   its transaction with that ``issued_at``: both prune to the months where
   the operations start.
"""

from __future__ import annotations

import heapq
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any, NamedTuple, TypeAlias
from uuid import UUID

from sqlalchemy import (
    ARRAY,
    ColumnElement,
    String,
    Uuid,
    column,
    func,
    select,
    true,
    tuple_,
    type_coerce,
    values,
)

from audit_trail.diff import MASKED
from audit_trail.query import (
    _ACTIVITY_COLUMNS,
    _CUSTOM_PLAN,
    _HEADER_COLUMNS,
    AllHistory,
    Cursor,
    Operation,
    OperationCursor,
    OperationPage,
    TransactionHeader,
    _activity,
    _header,
    _Hit,
    _lower,
    _read,
    _Streams,
)
from audit_trail.tables import audit_connection

if TYPE_CHECKING:
    from datetime import datetime

    from sqlalchemy import ColumnClause, Connection, RowMapping, Select
    from sqlalchemy.orm import Session

    from audit_trail.query import ActivityRow, AuditQuery
    from audit_trail.visibility import Visibility

_MAX_ACTORS = 10

_Key: TypeAlias = UUID | int
"""An operation's key: its correlation id, else its transaction id."""


class _Counts(NamedTuple):
    key: _Key
    entry_count: int
    transaction_count: int
    first_at: datetime
    last_at: datetime
    severity: int
    actors: list[str] | None


def operation_page(
    query: AuditQuery,
    session: Session,
    selected: _Streams,
    cursor: OperationCursor | None,
    limit: int,
    visibility: Visibility | None,
    bound: datetime | AllHistory,
) -> OperationPage:
    """One page of ``list_operations``, from its stage 1 streams."""
    connection = audit_connection(session, query.tables)
    connection.execute(_CUSTOM_PLAN)
    listed, next_cursor = _select(query, connection, selected, cursor, limit)
    operations = _operations(query, connection, listed, visibility)
    if next_cursor is not None:
        next_cursor = next_cursor._replace(since=bound)
    return OperationPage(
        operations=operations, next_cursor=next_cursor, since=_lower(bound)
    )


def _key(hit: _Hit) -> _Key:
    return hit.transaction_id if hit.correlation_id is None else hit.correlation_id


def _select(
    query: AuditQuery,
    connection: Connection,
    selected: _Streams,
    cursor: OperationCursor | None,
    limit: int,
) -> tuple[dict[_Key, _Hit], OperationCursor | None]:
    # The page's operations, each with its newest matching row, and the next
    # cursor: the last row consumed before the first operation beyond the
    # page, as in `AuditQuery._select`, and the walk's `as_of`: the newest
    # row of its first page.
    a = query.tables.activity
    position = None if cursor is None else Cursor(cursor.created_at, cursor.id)
    as_of = None if cursor is None else cursor.as_of
    # The streams read below the cursor, which lies below `as_of`: only the
    # checks of rows above the cursor need its bound.
    merged: Iterator[_Hit] = heapq.merge(
        *(
            query._hits(connection, stream, position, limit + 1)
            for stream in selected.streams
        ),
        key=lambda hit: (hit.created_at, hit.id),
        reverse=True,
    )
    # A transaction without a correlation id was listed when it has a
    # matching row at or above the cursor, which can only share its
    # created_at; a correlation id is checked once found.
    uncorrelated = [*selected.boundary, a.c.correlation_id.is_(None)]
    if as_of is not None:
        uncorrelated.append(tuple_(a.c.created_at, a.c.id) <= tuple_(*as_of))
    skipped: set[_Key] = set(query._shown(connection, uncorrelated, position))
    listed: dict[_Key, _Hit] = {}
    last: Cursor | None = None
    while True:
        # Rows up to one operation more than the page has room for, not
        # counting the ones known to be listed or skipped.
        room = limit - len(listed)
        batch: list[_Hit] = []
        found: set[_Key] = set()
        exhausted = True
        for hit in merged:
            batch.append(hit)
            key = _key(hit)
            if key not in listed and key not in skipped:
                found.add(key)
                if len(found) > room:
                    exhausted = False
                    break
        if as_of is None and batch:
            # The first page: the newest row of the walk.
            as_of = (batch[0].created_at, batch[0].id)
        skipped |= _listed_before(query, connection, selected, cursor, found)
        for hit in batch:
            key = _key(hit)
            if key not in listed and key not in skipped:
                if len(listed) == limit:
                    # Both set: a full page has consumed rows.
                    assert last is not None
                    assert as_of is not None
                    return listed, OperationCursor(last.created_at, last.id, as_of)
                listed[key] = hit
            last = Cursor(hit.created_at, hit.id)
        if exhausted:
            return listed, None


def _listed_before(
    query: AuditQuery,
    connection: Connection,
    selected: _Streams,
    cursor: OperationCursor | None,
    keys: set[_Key],
) -> set[UUID]:
    # The correlation ids among `keys` with a matching row between the
    # cursor and `as_of`: their newest matching row was on an earlier page.
    # One probe per id through the correlation index, which stops at the
    # first such row.
    ids = sorted(key for key in keys if isinstance(key, UUID))
    if cursor is None or not ids:
        return set()
    a = query.tables.activity
    as_of_at, as_of_id = cursor.as_of
    wanted = values(column("id", Uuid), name="wanted").data([(id_,) for id_ in ids])
    probe = (
        select(a.c.id)
        .where(
            *selected.boundary,
            a.c.correlation_id == wanted.c.id,
            # The row comparisons alone do not prune partitions.
            a.c.created_at >= cursor.created_at,
            a.c.created_at <= as_of_at,
            tuple_(a.c.created_at, a.c.id) >= tuple_(cursor.created_at, cursor.id),
            tuple_(a.c.created_at, a.c.id) <= tuple_(as_of_at, as_of_id),
        )
        # The index order: an index scan that stops at the first row, not a
        # bitmap scan that reads every row of the id.
        .order_by(a.c.created_at)
        .limit(1)
        .lateral("probe")
    )
    statement = select(wanted.c.id).select_from(wanted.join(probe, true()))
    return set(connection.scalars(statement))


def _operations(
    query: AuditQuery,
    connection: Connection,
    listed: dict[_Key, _Hit],
    visibility: Visibility | None,
) -> list[Operation]:
    a = query.tables.activity
    correlations = sorted(key for key in listed if isinstance(key, UUID))
    transactions = {
        key: hit.created_at for key, hit in listed.items() if isinstance(key, int)
    }
    # The rows of each kind of operation, by its key column: a correlation
    # id's over its whole history, a transaction's in its own month (all its
    # rows share one created_at).
    scopes: list[tuple[ColumnClause[Any], list[ColumnElement[bool]]]] = []
    if correlations:
        scopes.append((a.c.correlation_id, [a.c.correlation_id.in_(correlations)]))
    if transactions:
        scopes.append(
            (
                a.c.transaction_id,
                [
                    a.c.transaction_id.in_(sorted(transactions)),
                    a.c.created_at.in_(sorted(set(transactions.values()))),
                    a.c.correlation_id.is_(None),
                ],
            )
        )

    counts: dict[_Key, _Counts] = {}
    first: dict[_Key, ActivityRow] = {}
    hidden: set[_Key] = set()
    for key_column, rows in scopes:
        visible = rows if visibility is None else [*rows, visibility.predicate(a)]
        found = {
            row.key: row
            for row in map(
                _Counts._make, connection.execute(_count(query, key_column, visible))
            )
        }
        counts.update(found)
        if not found:
            continue
        # The oldest visible row of each operation: among the rows at the
        # operations' first_at, which prunes to their months, the first by id.
        oldest = (
            select(*_read(a, _ACTIVITY_COLUMNS))
            .where(
                *visible,
                a.c.created_at.in_(sorted({row.first_at for row in found.values()})),
            )
            .order_by(a.c.id)
        )
        for mapping in connection.execute(oldest).mappings():
            activity = _activity(mapping)
            key = mapping[key_column.name]
            if key in found and found[key].first_at == activity["created_at"]:
                first.setdefault(key, activity)
        if visibility is not None and visibility.mark_hidden:
            # `IS NOT true` also counts the rows for which the predicate is
            # NULL, which it hides too (see `AuditQuery._groups`).
            hiding = (
                select(key_column)
                .distinct()
                .where(*rows, visibility.predicate(a).is_not(true()))
            )
            hidden.update(connection.scalars(hiding))

    from audit_trail.visibility import _mask_header

    transaction_rows = _transactions(query, connection, list(first.values()))
    operations: list[Operation] = []
    for key in listed:
        count = counts.get(key)
        earliest = first.get(key)
        if count is None or earliest is None:
            continue  # removed between the stages
        header = _header(transaction_rows.get(earliest["transaction_id"]), earliest)
        if visibility is not None:
            header = _mask_header(header, visibility)
        operations.append(_operation(key, count, header, key in hidden, visibility))
    return operations


def _count(
    query: AuditQuery,
    key_column: ColumnClause[Any],
    conditions: list[ColumnElement[bool]],
) -> Select[Any]:
    a = query.tables.activity
    # One actor more than shown tells whether there are more.
    actors = type_coerce(
        func.array_agg(a.c.actor_id.distinct()).filter(a.c.actor_id.is_not(None)),
        ARRAY(String),
    )[1 : _MAX_ACTORS + 1]
    return (
        select(
            key_column,
            func.count(),
            func.count(a.c.transaction_id.distinct()),
            func.min(a.c.created_at),
            func.max(a.c.created_at),
            func.max(a.c.severity),
            actors,
        )
        .where(*conditions)
        .group_by(key_column)
    )


def _transactions(
    query: AuditQuery, connection: Connection, earliest: list[ActivityRow]
) -> dict[int, RowMapping]:
    # The `audit_transaction` rows of the entries, by id; `issued_at` prunes
    # to their months.
    if not earliest:
        return {}
    t = query.tables.transaction
    statement = select(*_read(t, _HEADER_COLUMNS)).where(
        t.c.id.in_(sorted({row["transaction_id"] for row in earliest})),
        t.c.issued_at.in_(sorted({row["created_at"] for row in earliest})),
    )
    return {
        mapping["id"]: mapping for mapping in connection.execute(statement).mappings()
    }


def _operation(
    key: _Key,
    counts: _Counts,
    header: TransactionHeader,
    partial: bool,
    visibility: Visibility | None,
) -> Operation:
    actors = counts.actors or []
    more_actors = len(actors) > _MAX_ACTORS
    actors = actors[:_MAX_ACTORS]
    correlation_id = key if isinstance(key, UUID) else None
    hidden = frozenset(() if visibility is None else visibility.hidden_header_fields)
    if "actor_id" in hidden:
        # Neither the actors nor how many there are.
        actors, more_actors = ([MASKED] if actors else []), False
    if "correlation_id" in hidden:
        correlation_id = None
    return Operation(
        correlation_id=correlation_id,
        transaction_id=key if isinstance(key, int) else None,
        first_at=counts.first_at,
        last_at=counts.last_at,
        transaction_count=counts.transaction_count,
        entry_count=counts.entry_count,
        actors=actors,
        more_actors=more_actors,
        severity=counts.severity,
        header=header,
        partial=partial,
    )
