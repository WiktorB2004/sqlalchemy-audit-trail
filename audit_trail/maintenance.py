"""Partition management, retention and health checks.

``ensure_partitions`` creates the partitions writes will need: every
severity partition of the activity table, and the monthly partitions of the
transaction table and of each severity partition, from the current UTC month
``months_ahead`` months forward. There is no ``DEFAULT`` partition, so a row
without a partition fails with SQLSTATE ``23514``; run it on a schedule
(cron, worker, application start) with enough months ahead to cover a missed
run.

Existing partitions are found by their bounds in the catalog, not by name: a
partition created by hand or by another tool under a different name, with the
same (or wider) bounds, counts as present. Names and bounds are described in
``audit_trail.migrations``.

Locking: ``CREATE TABLE ... PARTITION OF`` takes an ``ACCESS EXCLUSIVE`` lock
on the parent, so it waits for every open transaction that has touched the
parent, including business transactions with uncommitted audit rows. Under
PostgreSQL's documented lock queueing, later lock requests that conflict with
the waiting one, such as new audit inserts, queue behind it. ``lock_timeout``
bounds that wait: past it the whole call is rolled back and
``PartitionLockTimeoutError`` is raised; retrying later is safe.

``drop_expired`` removes monthly partitions older than a per-severity
retention, with ``ALTER TABLE ... DETACH PARTITION ... CONCURRENTLY`` and then
``DROP TABLE``. ``health`` reports how many months ahead are covered, detaches
left pending and leftover tables that look like detached partitions.

Locks taken by ``drop_expired``, as observed in ``pg_locks`` on PostgreSQL 14
and 18:

* ``DETACH ... CONCURRENTLY`` first takes ``SHARE UPDATE EXCLUSIVE`` on the
  parent, which does not conflict with inserts. It then waits for every
  transaction that has used the parent, holding no lock on any table while
  it waits, so new audit inserts go ahead. Last, it takes ``SHARE UPDATE
  EXCLUSIVE`` on the parent and ``ACCESS EXCLUSIVE`` on the partition, which
  waits for readers of that partition.
* ``DETACH ... FINALIZE`` takes the same locks as that last step, and waits
  for the same transactions.
* ``DROP TABLE`` of the detached table takes ``ACCESS EXCLUSIVE`` on that
  table only.

``lock_timeout`` bounds each of these waits, including the wait for other
transactions. An application transaction left open on an audit table for
longer than ``lock_timeout`` therefore makes ``drop_expired`` fail with
``PartitionLockTimeoutError``; this is expected. If that happens after a
detach has started, the partition stays "pending detach" and the next call
finalizes and drops it.

Poolers: ``ensure_partitions`` holds its advisory lock and ``lock_timeout``
for one transaction, so it works behind a pooler in transaction mode.
``drop_expired`` cannot: ``DETACH ... CONCURRENTLY`` must run outside a
transaction, so its lock and ``lock_timeout`` belong to the session and stay
on whichever backend they were set on. It needs a direct connection or a
session-mode pool, and raises ``PartitionError`` when its statements reach
more than one backend.
"""

from __future__ import annotations

import logging
import re
from collections import ChainMap
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING, Final, Literal, NamedTuple, TypeVar

from sqlalchemy import Connection, Engine, Table, bindparam, text
from sqlalchemy.exc import DBAPIError

from audit_trail import _pg
from audit_trail.integrity._schema import has_integrity
from audit_trail.integrity._seal import (
    DEFAULT_MAX_ROWS,
    DEFAULT_MAX_SEAL_LAG,
    SealHealth,
    SealResult,
    seal,
    seal_health,
)
from audit_trail.migrations import (
    create_month_partition_sql,
    create_severity_partition_sql,
    month_bounds,
    month_partition_name,
    qualified_name,
    severity_partition_name,
    severity_values,
)
from audit_trail.tables import MAX_IDENTIFIER_LENGTH, AuditTables

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncEngine

    from audit_trail.integrity._checkpoint import Checkpoint
    from audit_trail.integrity._history import KeyHistory
    from audit_trail.integrity._retire import Retirer
    from audit_trail.integrity._sign import SignatureVerifier, Signer
    from audit_trail.integrity._verify import FailureKind, VerificationReport

LOCK_NOT_AVAILABLE = _pg.LOCK_NOT_AVAILABLE
"""SQLSTATE raised when ``lock_timeout`` expires."""

OBJECT_NOT_IN_PREREQUISITE_STATE = _pg.OBJECT_NOT_IN_PREREQUISITE_STATE
"""SQLSTATE of a ``DETACH`` while a detach from the same parent is pending."""

logger = logging.getLogger(__name__)

# Lets a mapping keyed by a severity IntEnum pass where ints are expected.
_Severity = TypeVar("_Severity", bound=int)

# integrity.verify's default; its module imports this one, so it is repeated.
_DEFAULT_CHUNK_ROWS = 2_000

_RANGE_BOUND = r"^FOR VALUES FROM \((.*)\) TO \((.*)\)$"
_LIST_BOUND = re.compile(r"^FOR VALUES IN \((.*)\)$")

# Bounds are cast back to timestamptz in the same statement that renders them,
# so the round trip is exact whatever the session's TimeZone and DateStyle.
# MINVALUE / MAXVALUE come out as NULL, meaning unbounded.
_CHILDREN = text(
    """
    SELECT oid, nspname, relname, relkind, bound, m IS NOT NULL AS is_range,
           CASE WHEN m[1] LIKE '''%' THEN btrim(m[1], '''')::timestamptz END
               AS lower,
           CASE WHEN m[2] LIKE '''%' THEN btrim(m[2], '''')::timestamptz END
               AS upper,
           pending
    FROM (
        SELECT c.oid, n.nspname, c.relname, c.relkind::text AS relkind, b.bound,
               regexp_match(b.bound, :range_pattern) AS m,
               i.inhdetachpending AS pending
        FROM pg_catalog.pg_inherits i
        JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN LATERAL pg_catalog.pg_get_expr(c.relpartbound, c.oid) AS b(bound)
        WHERE i.inhparent = :parent
    ) s
    ORDER BY nspname, relname
    """
).bindparams(bindparam("range_pattern", _RANGE_BOUND))


class PartitionError(Exception):
    """Partition maintenance could not be done."""


class PartitionLockTimeoutError(PartitionError):
    """A lock needed for partition maintenance was not granted within ``lock_timeout``.

    ``lock_timeout`` applies to each lock wait, not to the whole call, so
    ``ensure_partitions`` blocked behind ``drop_expired`` and then behind an
    open transaction can take about twice ``lock_timeout`` before this is
    raised. From ``ensure_partitions``, nothing was created; ``months_ahead``
    leaves room for a later retry. From ``drop_expired``, the partitions dropped
    before the timeout stay dropped (each one is logged), and a detach left
    pending is finalized by the next call.
    """


SkipReason = Literal[
    "unsealed",
    "verify_failed",
    "lock_not_available",
    "detach_pending",
    "changed_after_retire",
    "not_retired",
    "kept_for_keep",
]
"""Why ``drop_expired`` kept an expired partition."""


@dataclass(frozen=True)
class SkippedPartition:
    """An expired partition that ``drop_expired`` kept, with integrity.

    The next call tries it again.

    Attributes:
        partition: Schema-qualified name, as ``drop_expired`` returns names.
        reason: ``unsealed``: it holds rows the chain has not sealed yet.
            ``verify_failed``: ``verify`` found a failure in it, or in the
            chain. ``lock_not_available``: a lock was not granted within
            ``lock_timeout`` (SQLSTATE ``55P03``), for example while an
            open transaction has used it. ``detach_pending``: a detach from
            the same parent is pending (SQLSTATE ``55000``).
            ``changed_after_retire``: after its retire block, rows reached it
            that the block does not cover; it is left detached.
            ``not_retired``: it is detached, but no valid retire block
            covers it; it is left in place. ``kept_for_keep``: a severity
            partition shared by ``KEEP`` severities and severities whose
            retention has passed; it is kept for the ``KEEP`` ones, with or
            without integrity.
        detail: A sentence for people.
    """

    partition: str
    reason: SkipReason
    detail: str


class DroppedPartitions(list[str]):
    """What ``drop_expired`` returns: the names dropped, in order.

    A ``list`` of names, as before. ``skipped`` lists the expired partitions
    kept instead of dropped: with integrity on, those that could not be
    retired, and, with or without it, those kept only for a ``KEEP``
    severity sharing them (``kept_for_keep``).
    """

    def __init__(
        self, dropped: Iterable[str] = (), skipped: Iterable[SkippedPartition] = ()
    ) -> None:
        super().__init__(dropped)
        self.skipped: list[SkippedPartition] = list(skipped)


class _Keep(timedelta):
    """The type of ``KEEP``: the longest ``timedelta``, marked."""

    def __repr__(self) -> str:
        return "KEEP"

    __str__ = __repr__


KEEP: Final[timedelta] = _Keep(
    days=timedelta.max.days, seconds=86_399, microseconds=999_999
)
"""Retention value of a severity that ``drop_expired`` must never drop.

``None`` keeps a severity forever too. ``KEEP`` also refuses a finite
retention for the same severity found anywhere else in the map, such as in
another layer of a ``collections.ChainMap``: ``drop_expired`` raises
``ValueError`` instead of dropping anything. It is a ``timedelta`` (the
longest one), so a map annotated ``dict[Severity, timedelta | None]`` takes
it as it is; it is recognised by its type, not its value.
"""


def _items(
    retention: Mapping[_Severity, timedelta | None],
) -> Iterator[tuple[int, object]]:
    """Every (severity, value) pair the map holds, in every layer."""
    if isinstance(retention, ChainMap):
        for layer in retention.maps:
            yield from _items(layer)
        return
    for severity, value in retention.items():
        yield int(severity), value


def _retention_limits(
    retention: Mapping[_Severity, timedelta | None],
    transaction_retention: timedelta | None = None,
) -> tuple[dict[int, timedelta | None], frozenset[int]]:
    """Retention by plain int severity, and the ``KEEP`` severities.

    ``KEEP`` is read as ``None`` in the retention. Every layer of a
    ``ChainMap`` is read, and a severity is ``KEEP`` when any layer says so.

    Raises:
        ValueError: If a severity is ``KEEP`` and also has a finite
            retention, in the same map or another layer, or
            ``transaction_retention`` is ``KEEP``.
        TypeError: If a value is not a ``timedelta``, ``None`` or ``KEEP``.
    """
    if isinstance(transaction_retention, _Keep):
        raise ValueError(
            "transaction_retention cannot be KEEP: transaction partitions are "
            "shared by every severity and expire with the shortest finite "
            "retention; use None to keep them while no severity has one"
        )
    keep: set[int] = set()
    finite: dict[int, timedelta] = {}
    for severity, value in _items(retention):
        if isinstance(value, _Keep):
            keep.add(severity)
        elif isinstance(value, timedelta):
            finite.setdefault(severity, value)
        elif value is not None:
            raise TypeError(
                f"retention of severity {severity} must be a timedelta, None "
                f"or KEEP, not {value!r}"
            )
    conflicts = sorted(keep & finite.keys())
    if conflicts:
        severity = conflicts[0]
        raise ValueError(
            f"severity {severity} is KEEP in the retention map but also has "
            f"a finite retention of {finite[severity]}; a KEEP severity is "
            "never dropped, so remove the finite value"
        )
    limits: dict[int, timedelta | None] = {}
    for severity, value in retention.items():
        number = int(severity)
        kept = number in keep or not isinstance(value, timedelta)
        limits[number] = None if kept else value
    return limits, frozenset(keep)


def _limit_without_keep(
    limits: dict[int, timedelta | None], keep: frozenset[int], values: set[int]
) -> timedelta | None:
    """The retention a shared partition would have without its ``KEEP`` values.

    ``None`` unless it holds both ``KEEP`` severities and others that all have
    a finite retention.
    """
    others = values - keep
    if not (values & keep) or not others:
        return None
    finite = [limits.get(value) for value in others]
    if any(limit is None for limit in finite):
        return None
    return max(limit for limit in finite if limit is not None)


class _RetentionTarget(NamedTuple):
    """A partitioned table whose monthly partitions expire together."""

    parent: str
    """Quoted, schema-qualified name of the partitioned table."""
    oid: int
    limit: timedelta | None
    """How long its partitions are kept; ``None`` keeps them forever."""
    values: frozenset[int] | None = None
    """The severities of a severity partition; ``None`` for the transaction
    table."""
    limit_without_keep: timedelta | None = None
    """For a partition kept only because it holds ``KEEP`` severities, the
    retention its other severities would give it; else ``None``."""


class _Coverage(NamedTuple):
    covers_now: bool
    months_ahead: int | None
    """Whole months after the current one covered; ``None`` when unbounded."""


class _ShownSchemas(NamedTuple):
    """Schemas of the audit tables, as used in returned names."""

    transaction: str
    activity: str


@dataclass(frozen=True)
class _Child:
    oid: int
    schema: str
    name: str
    relkind: str
    bound: str
    is_range: bool
    lower: datetime | None
    upper: datetime | None
    pending: bool

    @property
    def qualified(self) -> str:
        return qualified_name(self.schema, self.name)

    @property
    def display(self) -> str:
        return _name(self.schema, self.name)

    def covers(self, start: datetime, end: datetime) -> bool:
        return (
            self.is_range
            and (self.lower is None or self.lower <= start)
            and (self.upper is None or self.upper >= end)
        )

    def list_values(self) -> set[int]:
        match = _LIST_BOUND.match(self.bound)
        if match is None:
            return set()
        values = (v.strip().strip("'") for v in match.group(1).split(","))
        return {int(v) for v in values if v.lstrip("-").isdigit()}


def ensure_partitions(
    connection: Connection,
    tables: AuditTables,
    severities: Iterable[int],
    *,
    months_ahead: int = 3,
    now: datetime | None = None,
    lock_timeout: str | None = "5s",
) -> list[str]:
    """Create the missing severity and monthly partitions.

    Covers the UTC month of ``now`` and the ``months_ahead`` months after it,
    for the transaction table and for every severity. Idempotent: a partition
    that already exists with the same or wider bounds, under any name, is
    left alone.

    Runs in the connection's current transaction, which must not be
    ``AUTOCOMMIT``; the caller commits, or rolls back on error. Concurrent
    calls are serialized with a transaction-level advisory lock.

    Args:
        connection: Connection with DDL privileges.
        tables: The audit tables, from ``audit_trail.tables.build_tables``.
        severities: A severity ``IntEnum`` class, or any iterable of ints.
        months_ahead: Months to create after the current one.
        now: Reference time. ``None`` uses the database's ``now()``.
        lock_timeout: PostgreSQL ``lock_timeout`` for this transaction, such
            as ``"5s"``. ``None`` keeps the session's setting. It bounds each
            lock wait, not the whole call: blocked behind ``drop_expired``
            (the advisory lock) and then behind an open transaction (the
            ``CREATE``), a call can take about twice ``lock_timeout``.

    Returns:
        Schema-qualified names of the partitions created, parents first.

    Raises:
        ValueError: If ``months_ahead`` is negative or the connection is in
            ``AUTOCOMMIT`` mode.
        PartitionError: If a parent table does not exist, or a monthly
            partition name derived from an existing severity partition would
            be longer than PostgreSQL allows.
        PartitionLockTimeoutError: If a lock was not granted within
            ``lock_timeout``; the transaction must be rolled back.
    """
    if months_ahead < 0:
        raise ValueError("months_ahead must not be negative")
    if getattr(connection.connection.dbapi_connection, "autocommit", False):
        raise ValueError("ensure_partitions needs a transaction, not AUTOCOMMIT")
    try:
        return _ensure(
            connection,
            tables,
            severity_values(severities),
            months_ahead,
            now,
            lock_timeout,
        )
    except DBAPIError as exc:
        if _pg.is_sqlstate(exc, LOCK_NOT_AVAILABLE):
            raise PartitionLockTimeoutError(
                f"partitions were not created: a lock was not granted within "
                f"lock_timeout={lock_timeout!r}, which applies to each lock "
                "wait, so waiting behind drop_expired and then an open "
                "transaction takes about twice as long; retry later"
            ) from exc
        raise


@dataclass(frozen=True)
class PartitionHealth:
    """How far ahead one partitioned parent is covered by monthly partitions.

    Attributes:
        table: Schema-qualified name of the parent (the transaction table or a
            severity partition), or ``None`` if the severity has no partition.
        covers_now: Whether the current UTC month has a partition.
        months_ahead: Whole months after the current one covered without a
            gap; ``0`` when the current month is not covered, ``None`` when
            there is no upper bound (a ``MAXVALUE`` partition, or a severity
            partition that is a plain table).
        below: Whether the current month is not covered or ``months_ahead``
            is below the threshold.
    """

    table: str | None
    covers_now: bool
    months_ahead: int | None
    below: bool


@dataclass(frozen=True)
class HealthReport:
    """Result of ``health``.

    Attributes:
        min_months_ahead: The threshold the report was made with.
        transaction: Coverage of the transaction table.
        activity: Coverage of each requested severity, by severity value.
        pending_detach: Schema-qualified names of partitions left "pending
            detach" by an interrupted ``drop_expired``; its next call
            finalizes them.
        orphaned: Schema-qualified names of tables in the audit schemas that
            are named like monthly partitions but are no partition. A crash
            between the detach and the drop in ``drop_expired`` leaves one
            behind; nothing drops them automatically. Check the name, then
            ``DROP TABLE`` it by hand.
        seal: Sealing lag of tables built with integrity, else ``None``.
    """

    min_months_ahead: int
    transaction: PartitionHealth
    activity: dict[int, PartitionHealth]
    pending_detach: list[str]
    orphaned: list[str]
    seal: SealHealth | None = None

    @property
    def ok(self) -> bool:
        """Whether nothing is below the threshold, pending, orphaned or lagging."""
        return not (
            self.transaction.below
            or any(h.below for h in self.activity.values())
            or self.pending_detach
            or self.orphaned
            or (self.seal is not None and not self.seal.ok)
        )


def drop_expired(
    connection: Connection,
    tables: AuditTables,
    retention: Mapping[_Severity, timedelta | None],
    *,
    transaction_retention: timedelta | None = None,
    now: datetime | None = None,
    lock_timeout: str | None = "5s",
    verify_before_drop: bool = True,
    signer: Signer | None = None,
) -> DroppedPartitions:
    """Detach and drop the monthly partitions past their retention.

    A partition is dropped when its upper bound is earlier than
    ``now - retention``; one whose upper bound is exactly that instant is
    kept. Each partition is detached with ``DETACH PARTITION ...
    CONCURRENTLY`` from its parent (the transaction table or a severity
    partition) and then dropped, one at a time. Detaches left pending by an
    interrupted call are finalized first. Concurrent calls, and
    ``ensure_partitions``, are serialized with an advisory lock.

    ``DETACH ... CONCURRENTLY`` cannot run inside a transaction block, so
    ``connection`` must be in ``AUTOCOMMIT`` mode. ``lock_timeout`` is set for
    the session during the call and restored afterwards. The locks taken are
    listed in the module documentation. Waiting for application transactions
    that have used an audit table counts against ``lock_timeout``, so a long
    open transaction makes this call fail; that is expected, and retrying
    later is safe.

    The advisory lock and ``lock_timeout`` are held by the session, not a
    transaction, so every statement must reach the same backend. Use a direct
    connection or a session-mode pool: behind a pooler in transaction or
    statement mode (PgBouncer ``pool_mode=transaction``), the call checks the
    backend before setting anything and before each DDL statement, and raises
    ``PartitionError`` when it changed. ``ensure_partitions`` runs in one
    transaction and works behind such a pooler.

    With integrity on, the call first seals the finished
    transactions and, with ``verify_before_drop``, verifies the expired
    partitions, on a second connection from ``connection.engine``. Before
    each detach it appends a ``retire`` block for the partition to the hash
    chain and commits it. An expired partition that cannot be retired, or
    whose detach or drop is refused with SQLSTATE ``55P03`` (a lock not
    granted within ``lock_timeout``) or ``55000`` (a sibling's detach
    pending), is kept and reported in ``skipped`` instead of failing the
    call; no partition is dropped without a retire block. The backend is
    also checked before each retire block, so behind a transaction-mode
    pooler none is written. An expired partition left detached by an
    earlier call (its drop refused, or the call stopped after the detach) is
    dropped when its retire block is valid and still covers it; without one
    it is kept and reported. Before the chain is started (the block table is
    empty: ``write_genesis`` has not run), nothing has been sealed, and the
    call drops as without integrity.
    Otherwise the call holds a second connection from the pool of
    ``connection.engine`` while it runs; a pool with no free connection for
    it raises ``PartitionError`` at once, instead of waiting for its
    ``pool_timeout``.

    Args:
        connection: ``AUTOCOMMIT`` connection with DDL privileges, direct or
            through a session-mode pool.
        tables: The audit tables, from ``audit_trail.tables.build_tables``.
        retention: Retention by severity value. ``None`` keeps a severity
            forever, and so does ``KEEP``, which also refuses a finite
            retention for that severity anywhere else in the map (another
            layer of a ``ChainMap``). A severity that has a partition but no
            key here is also kept forever, and a warning names it, so an empty
            mapping drops no activity partition. A severity partition holding
            several values keeps the longest of their retentions, so a
            ``KEEP`` value keeps the whole partition.
        transaction_retention: Retention of the transaction table. It is
            capped at the shortest finite severity retention, with a warning
            if it is longer; ``None`` uses that shortest retention. When no
            severity has a finite retention and this is ``None``, transaction
            partitions are kept. Transaction partitions are shared by every
            severity, ``KEEP`` ones included, and expire with this value;
            each activity row keeps its context in ``data["context"]``.
        now: Reference time, timezone-aware. ``None`` uses the database's
            ``now()``.
        lock_timeout: PostgreSQL ``lock_timeout`` for each statement, such as
            ``"5s"``. ``None`` keeps the session's setting.
        verify_before_drop: With integrity, verify the expired partitions
            and the chain before the first detach, and keep the partitions a
            failure names (all of them after a failure of the chain itself).
            The verify runs once, before the drops: a sealed row changed in
            place after it, and before its partition is dropped, is not
            seen, and is dropped with the partition. Ignored without
            integrity.
        signer: With integrity, signs the retire blocks.

    Returns:
        Schema-qualified names of the partitions dropped, in order: a
        ``list``, with the expired partitions kept in ``skipped``.

    Raises:
        ValueError: If the connection is not in ``AUTOCOMMIT`` mode, a
            retention is negative, ``now`` is naive, or a ``KEEP`` severity
            also has a finite retention (the message names the severity), or
            ``transaction_retention`` is ``KEEP``;
            nothing was dropped.
        TypeError: If a retention is not a ``timedelta``, ``None`` or
            ``KEEP``.
        PartitionError: If a parent table does not exist, or the statements
            reached more than one backend, as behind a transaction-mode
            pooler (partitions dropped before that stay dropped), or, with
            integrity, the pool of ``connection.engine`` has no free
            connection for the second one (nothing was dropped).
        PartitionLockTimeoutError: If a lock was not granted within
            ``lock_timeout``. Partitions dropped before that stay dropped.
            With integrity, a detach or drop skips the partition instead.
        SealRefusedError: With integrity, the block table holds blocks but
            no genesis block, or the transaction ids were rewound; nothing
            was dropped.
    """
    if not getattr(connection.connection.dbapi_connection, "autocommit", False):
        raise ValueError(
            "drop_expired needs an AUTOCOMMIT connection: DETACH PARTITION "
            "... CONCURRENTLY cannot run inside a transaction block"
        )
    limits, keep = _retention_limits(retention, transaction_retention)
    if any(r is not None and r < timedelta(0) for r in limits.values()) or (
        transaction_retention is not None and transaction_retention < timedelta(0)
    ):
        raise ValueError("retention must not be negative")
    _check_aware(now)
    try:
        return _drop(
            connection,
            tables,
            limits,
            keep,
            transaction_retention,
            now,
            lock_timeout,
            verify_before_drop,
            signer,
        )
    except DBAPIError as exc:
        if _pg.is_sqlstate(exc, LOCK_NOT_AVAILABLE):
            raise PartitionLockTimeoutError(
                f"expired partitions were not all dropped: a lock was not "
                f"granted within lock_timeout={lock_timeout!r}, which applies to "
                "each lock wait. An application "
                "transaction left open on an audit table for longer than that "
                "causes this and is expected; retry later, and a detach left "
                "pending is finalized then"
            ) from exc
        raise


def health(
    connection: Connection,
    tables: AuditTables,
    severities: Iterable[int],
    *,
    min_months_ahead: int = 2,
    now: datetime | None = None,
    max_seal_lag: timedelta = DEFAULT_MAX_SEAL_LAG,
) -> HealthReport:
    """Report partition coverage, pending detaches and orphaned partitions.

    Read-only; runs on any connection. For tables built with integrity it
    also reports the sealing lag in ``seal``.

    Args:
        connection: Connection that can read the catalog.
        tables: The audit tables, from ``audit_trail.tables.build_tables``.
        severities: A severity ``IntEnum`` class, or any iterable of ints.
        min_months_ahead: Coverage below this many months after the current
            one is flagged. The default of ``2`` flags one missed run of
            ``ensure_partitions(months_ahead=3)``.
        now: Reference time, timezone-aware. ``None`` uses the database's
            ``now()``.
        max_seal_lag: With integrity, unsealed rows and prepared
            transactions older than this are flagged. A row's age counts
            from its event time, so a transaction that ran longer than this
            is flagged until the next seal after its commit.

    Returns:
        The report.

    Raises:
        ValueError: If ``now`` is naive.
        PartitionError: If a parent table does not exist.
    """
    _check_aware(now)
    transaction_oid = _oid(connection, _qualified(tables.transaction))
    activity_oid = _oid(connection, _qualified(tables.activity))
    if now is None:
        now = connection.execute(text("SELECT now()")).scalar_one()

    transaction_months = _children(connection, transaction_oid)
    severity_parents = _children(connection, activity_oid)
    months = {
        parent.oid: _children(connection, parent.oid)
        for parent in severity_parents
        if parent.relkind == "p"
    }
    by_severity: dict[int, _Child] = {}
    for parent in severity_parents:
        for value in parent.list_values():
            by_severity.setdefault(value, parent)

    def check(table: str | None, children: list[_Child] | None) -> PartitionHealth:
        if children is None:  # a plain table takes any date
            covers_now, months_ahead = True, None
        else:
            covers_now, months_ahead = _coverage(children, now)
        below = not covers_now or (
            months_ahead is not None and months_ahead < min_months_ahead
        )
        return PartitionHealth(table, covers_now, months_ahead, below)

    activity: dict[int, PartitionHealth] = {}
    for value in severity_values(severities):
        severity_parent = by_severity.get(value)
        if severity_parent is None:
            activity[value] = check(None, [])
        else:
            activity[value] = check(
                severity_parent.display, months.get(severity_parent.oid)
            )

    return HealthReport(
        min_months_ahead=min_months_ahead,
        transaction=check(
            _name(
                _shown_schemas(connection, tables).transaction, tables.transaction.name
            ),
            transaction_months,
        ),
        activity=activity,
        pending_detach=[
            child.display
            for children in (transaction_months, *months.values())
            for child in children
            if child.pending
        ],
        orphaned=_orphans(connection, tables, severity_parents),
        seal=(
            seal_health(connection, tables, now=now, max_seal_lag=max_seal_lag)
            if has_integrity(tables.transaction)
            else None
        ),
    )


class PartitionManager:
    """Runs partition maintenance on the library's own connections.

    ``ensure_partitions`` runs in one transaction; ``drop_expired`` switches
    its connection to ``AUTOCOMMIT`` itself.

    Args:
        engine: Sync or async engine with DDL privileges. Must not be
            configured for ``AUTOCOMMIT``.
        tables: The audit tables, from ``audit_trail.tables.build_tables``.
        severities: A severity ``IntEnum`` class, or any iterable of ints.
        system_severity: Severity of the ``audit.scrubbed`` records, which
            ``verify`` and ``acknowledge`` need; ``AuditTrail`` passes its
            ``system_severity``.
    """

    def __init__(
        self,
        engine: Engine | AsyncEngine,
        tables: AuditTables,
        severities: Iterable[int],
        *,
        system_severity: int | None = None,
    ) -> None:
        self.engine = engine
        self.tables = tables
        self.severities = severity_values(severities)
        self.system_severity = None if system_severity is None else int(system_severity)

    def ensure_partitions(
        self, months_ahead: int = 3, *, lock_timeout: str | None = "5s"
    ) -> list[str]:
        """Create missing partitions in one transaction; see ``ensure_partitions``.

        Args:
            months_ahead: Months to create after the current UTC month.
            lock_timeout: PostgreSQL ``lock_timeout`` for the transaction.

        Returns:
            Schema-qualified names of the partitions created.

        Raises:
            TypeError: If the manager was built with an ``AsyncEngine``.
            PartitionLockTimeoutError: If a lock was not granted in time.
        """
        if not isinstance(self.engine, Engine):
            raise TypeError("the engine is async; use aensure_partitions")
        with self.engine.begin() as conn:
            return ensure_partitions(
                conn,
                self.tables,
                self.severities,
                months_ahead=months_ahead,
                lock_timeout=lock_timeout,
            )

    async def aensure_partitions(
        self, months_ahead: int = 3, *, lock_timeout: str | None = "5s"
    ) -> list[str]:
        """Async ``ensure_partitions``, for a manager built with an ``AsyncEngine``.

        Args:
            months_ahead: Months to create after the current UTC month.
            lock_timeout: PostgreSQL ``lock_timeout`` for the transaction.

        Returns:
            Schema-qualified names of the partitions created.

        Raises:
            TypeError: If the manager was built with a sync ``Engine``.
            PartitionLockTimeoutError: If a lock was not granted in time.
        """
        if isinstance(self.engine, Engine):
            raise TypeError("the engine is sync; use ensure_partitions")
        async with self.engine.begin() as conn:
            return await conn.run_sync(
                lambda sync_conn: ensure_partitions(
                    sync_conn,
                    self.tables,
                    self.severities,
                    months_ahead=months_ahead,
                    lock_timeout=lock_timeout,
                )
            )

    def drop_expired(
        self,
        retention: Mapping[_Severity, timedelta | None],
        *,
        transaction_retention: timedelta | None = None,
        lock_timeout: str | None = "5s",
        verify_before_drop: bool = True,
        signer: Signer | None = None,
    ) -> DroppedPartitions:
        """Drop expired partitions in ``AUTOCOMMIT`` mode; see ``drop_expired``.

        Args:
            retention: Retention by severity value; ``None`` and ``KEEP`` keep
                forever.
            transaction_retention: Retention of the transaction table.
            lock_timeout: PostgreSQL ``lock_timeout`` for each statement.
            verify_before_drop: With integrity, verify before the first
                detach.
            signer: With integrity, signs the retire blocks.

        Returns:
            Schema-qualified names of the partitions dropped, with the
            expired partitions kept in ``skipped``.

        Raises:
            TypeError: If the manager was built with an ``AsyncEngine``.
            PartitionLockTimeoutError: If a lock was not granted in time.
        """
        if not isinstance(self.engine, Engine):
            raise TypeError("the engine is async; use adrop_expired")
        with self.engine.connect() as conn:
            return drop_expired(
                conn.execution_options(isolation_level="AUTOCOMMIT"),
                self.tables,
                retention,
                transaction_retention=transaction_retention,
                lock_timeout=lock_timeout,
                verify_before_drop=verify_before_drop,
                signer=signer,
            )

    async def adrop_expired(
        self,
        retention: Mapping[_Severity, timedelta | None],
        *,
        transaction_retention: timedelta | None = None,
        lock_timeout: str | None = "5s",
        verify_before_drop: bool = True,
        signer: Signer | None = None,
    ) -> DroppedPartitions:
        """Async ``drop_expired``, for a manager built with an ``AsyncEngine``.

        Args:
            retention: Retention by severity value; ``None`` and ``KEEP`` keep
                forever.
            transaction_retention: Retention of the transaction table.
            lock_timeout: PostgreSQL ``lock_timeout`` for each statement.
            verify_before_drop: With integrity, verify before the first
                detach.
            signer: With integrity, signs the retire blocks.

        Returns:
            Schema-qualified names of the partitions dropped, with the
            expired partitions kept in ``skipped``.

        Raises:
            TypeError: If the manager was built with a sync ``Engine``.
            PartitionLockTimeoutError: If a lock was not granted in time.
        """
        if isinstance(self.engine, Engine):
            raise TypeError("the engine is sync; use drop_expired")
        async with self.engine.connect() as conn:
            auto = await conn.execution_options(isolation_level="AUTOCOMMIT")
            return await auto.run_sync(
                lambda sync_conn: drop_expired(
                    sync_conn,
                    self.tables,
                    retention,
                    transaction_retention=transaction_retention,
                    lock_timeout=lock_timeout,
                    verify_before_drop=verify_before_drop,
                    signer=signer,
                )
            )

    def health(
        self,
        min_months_ahead: int = 2,
        *,
        max_seal_lag: timedelta = DEFAULT_MAX_SEAL_LAG,
    ) -> HealthReport:
        """Report partition health; see ``health``.

        Args:
            min_months_ahead: Coverage threshold in months after the current one.
            max_seal_lag: Sealing lag threshold, with integrity.

        Returns:
            The report.

        Raises:
            TypeError: If the manager was built with an ``AsyncEngine``.
        """
        if not isinstance(self.engine, Engine):
            raise TypeError("the engine is async; use ahealth")
        with self.engine.connect() as conn:
            return health(
                conn,
                self.tables,
                self.severities,
                min_months_ahead=min_months_ahead,
                max_seal_lag=max_seal_lag,
            )

    def seal(
        self, max_rows: int = DEFAULT_MAX_ROWS, *, signer: Signer | None = None
    ) -> SealResult:
        """Seal finished transactions into the next block of the hash chain.

        Runs on a connection of its own, in one ``REPEATABLE READ``
        transaction. On a standby, on a logical-replication subscriber of the
        block table, or while another sealer runs, it returns without
        sealing. Run it on a schedule, every minute for example; a missed run
        only leaves rows unsealed for longer.

        Args:
            max_rows: Soft cap on the rows of the block; one transaction is
                never split, so a larger one is sealed whole.
            signer: Signs the block; ``None`` leaves it unsigned.

        Returns:
            What was sealed; when ``capped``, call again.

        Raises:
            TypeError: If the manager was built with an ``AsyncEngine``.
            ValueError: If the tables were built without integrity.
            SealRefusedError: The transaction ids were rewound, or the chain
                has no genesis block; nothing was written.
        """
        if not isinstance(self.engine, Engine):
            raise TypeError("the engine is async; use aseal")
        with self.engine.connect() as conn:
            return seal(conn, self.tables, max_rows=max_rows, signer=signer)

    async def aseal(
        self, max_rows: int = DEFAULT_MAX_ROWS, *, signer: Signer | None = None
    ) -> SealResult:
        """Async ``seal``, for a manager built with an ``AsyncEngine``.

        Args:
            max_rows: Soft cap on the rows of the block.
            signer: Signs the block; ``None`` leaves it unsigned.

        Returns:
            What was sealed; when ``capped``, call again.

        Raises:
            TypeError: If the manager was built with a sync ``Engine``.
            ValueError: If the tables were built without integrity.
            SealRefusedError: The transaction ids were rewound, or the chain
                has no genesis block; nothing was written.
        """
        if isinstance(self.engine, Engine):
            raise TypeError("the engine is sync; use seal")
        async with self.engine.connect() as conn:
            return await conn.run_sync(
                lambda sync_conn: seal(
                    sync_conn, self.tables, max_rows=max_rows, signer=signer
                )
            )

    async def ahealth(
        self,
        min_months_ahead: int = 2,
        *,
        max_seal_lag: timedelta = DEFAULT_MAX_SEAL_LAG,
    ) -> HealthReport:
        """Async ``health``, for a manager built with an ``AsyncEngine``.

        Args:
            min_months_ahead: Coverage threshold in months after the current one.
            max_seal_lag: Sealing lag threshold, with integrity.

        Returns:
            The report.

        Raises:
            TypeError: If the manager was built with a sync ``Engine``.
        """
        if isinstance(self.engine, Engine):
            raise TypeError("the engine is sync; use health")
        async with self.engine.connect() as conn:
            return await conn.run_sync(
                lambda sync_conn: health(
                    sync_conn,
                    self.tables,
                    self.severities,
                    min_months_ahead=min_months_ahead,
                    max_seal_lag=max_seal_lag,
                )
            )

    def verify(
        self,
        *,
        retention: Mapping[_Severity, timedelta | None] | None = None,
        transaction_retention: timedelta | None = None,
        checkpoints: Iterable[Checkpoint | str] = (),
        verifier: SignatureVerifier | None = None,
        require_signatures: bool = False,
        chunk_rows: int = _DEFAULT_CHUNK_ROWS,
        key_history: KeyHistory | None = None,
        since: VerificationReport | None = None,
    ) -> VerificationReport:
        """Check the hash chain and every row it seals; see ``integrity.verify``.

        Passes this manager's ``system_severity``. Read-only: the role of
        ``engine`` needs ``SELECT`` on the audit tables, on each of their
        partitions and on the block table.

        Args:
            retention: Retention by severity, as ``drop_expired`` takes it;
                given, a partition retired too early is ``RETIRED_EARLY``.
            transaction_retention: Retention of the transaction table.
            checkpoints: Trusted checkpoints kept off the database host, as
                ``Checkpoint`` objects or their note texts.
            verifier: Checks the signatures of signed blocks and checkpoints.
            require_signatures: Every block must be signed by a key
                ``verifier`` knows.
            chunk_rows: Rows read per ``READ ONLY`` transaction.
            key_history: When each key was valid, by block ``seq``.
            since: An earlier clean report: read only the rows after its
                head.

        Returns:
            The report.

        Raises:
            TypeError: If the manager was built with an ``AsyncEngine``.
            ValueError: As ``integrity.verify``.
        """
        from audit_trail.integrity._verify_db import verify

        if not isinstance(self.engine, Engine):
            raise TypeError("the engine is async; use averify")
        return verify(
            self.engine,
            self.tables,
            retention=_int_keys(retention),
            transaction_retention=transaction_retention,
            system_severity=self.system_severity,
            chunk_rows=chunk_rows,
            checkpoints=checkpoints,
            verifier=verifier,
            require_signatures=require_signatures,
            key_history=key_history,
            since=since,
        )

    async def averify(
        self,
        *,
        retention: Mapping[_Severity, timedelta | None] | None = None,
        transaction_retention: timedelta | None = None,
        checkpoints: Iterable[Checkpoint | str] = (),
        verifier: SignatureVerifier | None = None,
        require_signatures: bool = False,
        chunk_rows: int = _DEFAULT_CHUNK_ROWS,
        key_history: KeyHistory | None = None,
        since: VerificationReport | None = None,
    ) -> VerificationReport:
        """Async ``verify``, for a manager built with an ``AsyncEngine``.

        Args:
            retention: Retention by severity, as ``drop_expired`` takes it.
            transaction_retention: Retention of the transaction table.
            checkpoints: Trusted checkpoints kept off the database host.
            verifier: Checks the signatures of signed blocks and checkpoints.
            require_signatures: Every block must be signed by a known key.
            chunk_rows: Rows read per ``READ ONLY`` transaction.
            key_history: When each key was valid, by block ``seq``.
            since: An earlier clean report: read only the rows after its
                head.

        Returns:
            The report.

        Raises:
            TypeError: If the manager was built with a sync ``Engine``.
            ValueError: As ``integrity.verify``.
        """
        from audit_trail.integrity._verify_db import averify

        if isinstance(self.engine, Engine):
            raise TypeError("the engine is sync; use verify")
        return await averify(
            self.engine,
            self.tables,
            retention=_int_keys(retention),
            transaction_retention=transaction_retention,
            system_severity=self.system_severity,
            chunk_rows=chunk_rows,
            checkpoints=checkpoints,
            verifier=verifier,
            require_signatures=require_signatures,
            key_history=key_history,
            since=since,
        )

    def acknowledge(
        self,
        kind: FailureKind | str,
        scope: Mapping[str, object],
        reason: str,
        *,
        retention: Mapping[_Severity, timedelta | None] | None = None,
        transaction_retention: timedelta | None = None,
        signer: Signer | None = None,
        chunk_rows: int = _DEFAULT_CHUNK_ROWS,
    ) -> int:
        """Waive a known incident with an ``ack`` block; see ``integrity.acknowledge``.

        Runs on a connection of its own and passes this manager's
        ``system_severity``. The role of ``engine`` needs ``INSERT`` on the
        block table, and what ``verify`` needs.

        Args:
            kind: The failure kind to waive.
            scope: What the ack covers, such as
                ``{"xid_from": a, "xid_to": b}``.
            reason: Why, stored in clear in the chain.
            retention: As ``verify`` takes it.
            transaction_retention: As ``verify`` takes it.
            signer: Signs the ack block; ``None`` leaves it unsigned.
            chunk_rows: As ``verify`` takes it.

        Returns:
            The ``seq`` of the ack block.

        Raises:
            TypeError: If the manager was built with an ``AsyncEngine``.
            ValueError: As ``integrity.acknowledge``.
        """
        from audit_trail.integrity._verify_db import acknowledge

        if not isinstance(self.engine, Engine):
            raise TypeError("the engine is async; use aacknowledge")
        with self.engine.connect() as conn:
            return acknowledge(
                conn,
                self.tables,
                kind,
                scope,
                reason,
                retention=_int_keys(retention),
                transaction_retention=transaction_retention,
                system_severity=self.system_severity,
                chunk_rows=chunk_rows,
                signer=signer,
            )

    async def aacknowledge(
        self,
        kind: FailureKind | str,
        scope: Mapping[str, object],
        reason: str,
        *,
        retention: Mapping[_Severity, timedelta | None] | None = None,
        transaction_retention: timedelta | None = None,
        signer: Signer | None = None,
        chunk_rows: int = _DEFAULT_CHUNK_ROWS,
    ) -> int:
        """Async ``acknowledge``, for a manager built with an ``AsyncEngine``.

        Args:
            kind: The failure kind to waive.
            scope: What the ack covers.
            reason: Why, stored in clear in the chain.
            retention: As ``verify`` takes it.
            transaction_retention: As ``verify`` takes it.
            signer: Signs the ack block; ``None`` leaves it unsigned.
            chunk_rows: As ``verify`` takes it.

        Returns:
            The ``seq`` of the ack block.

        Raises:
            TypeError: If the manager was built with a sync ``Engine``.
            ValueError: As ``integrity.acknowledge``.
        """
        from audit_trail.integrity._verify_db import aacknowledge

        if isinstance(self.engine, Engine):
            raise TypeError("the engine is sync; use acknowledge")
        async with self.engine.connect() as conn:
            return await aacknowledge(
                conn,
                self.tables,
                kind,
                scope,
                reason,
                retention=_int_keys(retention),
                transaction_retention=transaction_retention,
                system_severity=self.system_severity,
                chunk_rows=chunk_rows,
                signer=signer,
            )


def _int_keys(
    retention: Mapping[_Severity, timedelta | None] | None,
) -> dict[int, timedelta | None] | None:
    """A retention mapping keyed by plain ints, as ``verify`` takes it.

    ``KEEP`` is resolved to ``None``, and ``KEEP`` mixed with a finite
    retention for the same severity raises ``ValueError``.
    """
    if retention is None:
        return None
    return _retention_limits(retention)[0]


def _ensure(
    conn: Connection,
    tables: AuditTables,
    severities: list[int],
    months_ahead: int,
    now: datetime | None,
    lock_timeout: str | None,
) -> list[str]:
    transaction, activity = tables.transaction, tables.activity
    parents = [_qualified(t) for t in (transaction, activity)]
    previous_timeout: str | None = None
    if lock_timeout is not None:
        previous_timeout = _pg.set_config(
            conn, "lock_timeout", lock_timeout, local=True
        )
    _pg.xact_lock(conn, _lock_key(tables))
    if now is None:
        now = conn.execute(text("SELECT now()")).scalar_one()
    months = _months(now, months_ahead)
    transaction_oid, activity_oid = (_oid(conn, name) for name in parents)

    transaction_schema, activity_schema = _shown_schemas(conn, tables)
    created: list[str] = []
    created += _ensure_months(
        conn,
        transaction.schema,
        transaction_schema,
        transaction.name,
        transaction_oid,
        months,
    )

    by_severity: dict[int, _Child] = {}
    for partition in _children(conn, activity_oid):
        for value in partition.list_values():
            by_severity.setdefault(value, partition)
    for value in severities:
        child = by_severity.get(value)
        if child is None:
            name = severity_partition_name(activity.name, value)
            _pg.execute_ddl(conn, create_severity_partition_sql(tables, value, name))
            created.append(_name(activity_schema, name))
            created += _ensure_months(
                conn, activity.schema, activity_schema, name, None, months
            )
        elif child.relkind == "p":
            created += _ensure_months(
                conn, child.schema, child.schema, child.name, child.oid, months
            )
        # A severity partition that is a plain table takes any date.

    if previous_timeout is not None:
        _pg.set_config(conn, "lock_timeout", previous_timeout, local=True)
    return created


def _ensure_months(
    conn: Connection,
    schema: str | None,
    shown_schema: str,
    parent: str,
    parent_oid: int | None,
    months: list[date],
) -> list[str]:
    existing = [] if parent_oid is None else _children(conn, parent_oid)
    created = []
    for month in months:
        start, end = month_bounds(month)
        if any(child.covers(start, end) for child in existing):
            continue
        name = month_partition_name(parent, month)
        if len(name.encode()) > MAX_IDENTIFIER_LENGTH:
            raise PartitionError(
                f"cannot name the {month:%Y-%m} partition of "
                f"{_name(shown_schema, parent)}: "
                f"{name!r} is longer than {MAX_IDENTIFIER_LENGTH} bytes and "
                "PostgreSQL would truncate it; rename the parent partition"
            )
        _pg.execute_ddl(conn, create_month_partition_sql(schema, parent, month, name))
        created.append(_name(shown_schema, name))
    return created


def _children(conn: Connection, parent_oid: int) -> list[_Child]:
    rows = conn.execute(_CHILDREN, {"parent": parent_oid})
    return [_Child(*row) for row in rows]


def _oid(conn: Connection, qualified: str) -> int:
    oid: int | None = conn.execute(
        text("SELECT to_regclass(:name)::oid"), {"name": qualified}
    ).scalar_one()
    if oid is None:
        raise PartitionError(
            f"table {qualified} does not exist; create the audit tables first"
        )
    return oid


def _months(now: datetime, months_ahead: int) -> list[date]:
    utc = now.astimezone(UTC)
    index = utc.year * 12 + utc.month - 1
    return [
        date(i // 12, i % 12 + 1, 1) for i in range(index, index + months_ahead + 1)
    ]


_DetachMode = Literal["CONCURRENTLY", "FINALIZE"]


def _drop(
    conn: Connection,
    tables: AuditTables,
    limits: dict[int, timedelta | None],
    keep: frozenset[int],
    transaction_retention: timedelta | None,
    now: datetime | None,
    lock_timeout: str | None,
    verify_before_drop: bool = True,
    signer: Signer | None = None,
) -> DroppedPartitions:
    transaction, activity = tables.transaction, tables.activity
    transaction_oid = _oid(conn, _qualified(transaction))
    activity_oid = _oid(conn, _qualified(activity))

    # Checked before any session state is set, so a pooler that moves
    # statements between backends is caught before it can strand a lock.
    session = _Session(conn)
    session.check()
    key = _lock_key(tables)
    previous_timeout: str | None = None
    locked = False
    try:
        if lock_timeout is not None:
            previous_timeout = _set_session(session, "lock_timeout", lock_timeout)
        pid = _pg.session_lock(conn, key)
        locked = True
        session.check(pid)
        if now is None:
            now = conn.execute(text("SELECT now()")).scalar_one()

        targets = [
            _RetentionTarget(
                _qualified(transaction),
                transaction_oid,
                _transaction_limit(limits, transaction_retention),
            )
        ]
        partitioned: set[int] = set()
        severity_parents: list[_Child] = []
        for child in _children(conn, activity_oid):
            values = child.list_values()
            partitioned |= values
            if child.relkind == "p":
                severity_parents.append(child)
                targets.append(
                    _RetentionTarget(
                        child.qualified,
                        child.oid,
                        _longest(limits, values),
                        frozenset(values),
                        _limit_without_keep(limits, keep, values),
                    )
                )
        for value in sorted(partitioned - limits.keys()):
            logger.warning(
                "severity %s has no retention; its partitions are kept. "
                "Declare it, with None to keep it forever.",
                value,
            )
        for value in sorted(limits.keys() - partitioned):
            logger.warning(
                "retention names severity %s, which has no partition; "
                "check for a typo or run ensure_partitions",
                value,
            )

        if has_integrity(transaction):
            # Imported here: the integrity modules import this one.
            from audit_trail.integrity._retire import Retirer, chain_started

            retiring = chain_started(conn, tables)
        else:
            retiring = False
        if not retiring:
            dropped = DroppedPartitions()
            for target in targets:
                dropped += _drop_months(session, target, now)
        else:
            session.check()
            with Retirer(
                conn, tables, verify_before_drop=verify_before_drop, signer=signer
            ) as retirer:
                orphans = _expired_orphans(conn, tables, targets, severity_parents, now)
                retirer.prepare(
                    (
                        child
                        for target in targets
                        for child in _children(conn, target.oid)
                        if _is_expired(child, target, now)
                    ),
                    detached=[child for _target, child in orphans],
                )
                dropped = DroppedPartitions()
                for target, child in orphans:
                    if _drop_orphan(session, target, child, retirer):
                        dropped.append(child.display)
                for target in targets:
                    dropped += _drop_months(session, target, now, retirer)
                dropped.skipped = retirer.skipped
        for target in targets:
            dropped.skipped += _kept_for_keep(conn, target, keep, now)
    except BaseException:
        # A broken connection is discarded by the pool, which releases the
        # session's lock and setting; touching it would hide the real error.
        if not conn.invalidated:
            _release(session, key, locked, previous_timeout)
        raise
    if not _release(session, key, locked, previous_timeout):
        raise PartitionError(session.error())
    return dropped


def _release(
    session: _Session,
    key: str,
    locked: bool,
    previous_timeout: str | None,
) -> bool:
    """Undo ``_drop``'s session state; whether it was still on its backend."""
    conn = session.conn
    held = True
    if locked:
        unlocked, pid = _pg.session_unlock(conn, key)
        held = unlocked and pid == session.pid
    if previous_timeout is not None:
        pid = conn.execute(
            text("SELECT pg_backend_pid() FROM set_config(:name, :value, false)"),
            {"name": "lock_timeout", "value": previous_timeout},
        ).scalar_one()
        held = held and pid == session.pid
    return held


def _kept_for_keep(
    conn: Connection, target: _RetentionTarget, keep: frozenset[int], now: datetime
) -> list[SkippedPartition]:
    """The partitions of ``target`` kept only for its ``KEEP`` severities."""
    if target.limit_without_keep is None or target.values is None:
        return []
    kept = []
    without_keep = target._replace(limit=target.limit_without_keep)
    kept_values = ", ".join(str(v) for v in sorted(target.values & keep))
    others = ", ".join(str(v) for v in sorted(target.values - keep))
    live = [
        c
        for c in _children(conn, target.oid)
        if not c.pending and _is_expired(c, without_keep, now)
    ]
    # Oldest first, as the drops are; the catalog gives no order.
    for child in sorted(live, key=lambda c: c.upper or now):
        logger.warning(
            "partition %s is past the retention of severity %s but is kept: "
            "it also holds severity %s, which is KEEP",
            child.display,
            others,
            kept_values,
        )
        kept.append(
            SkippedPartition(
                child.display,
                "kept_for_keep",
                f"past the retention of severity {others}, but it also holds "
                f"severity {kept_values}, which is KEEP",
            )
        )
    return kept


def _is_expired(child: _Child, target: _RetentionTarget, now: datetime) -> bool:
    return (
        target.limit is not None
        and child.is_range
        and child.upper is not None
        and child.upper < now - target.limit
    )


def _drop_months(
    session: _Session,
    target: _RetentionTarget,
    now: datetime,
    retirer: Retirer | None = None,
) -> list[str]:
    conn = session.conn

    def expired(child: _Child) -> bool:
        return _is_expired(child, target, now)

    children = _children(conn, target.oid)
    dropped: list[str] = []
    # At most one partition per parent can be pending; finish it first.
    for child in (c for c in children if c.pending):
        finalize = _detach_sql(target.parent, child, "FINALIZE")
        if retirer is not None and expired(child):
            if _retire_and_drop(session, target, child, finalize, retirer):
                dropped.append(child.display)
            continue
        session.check()
        _pg.execute_ddl(conn, finalize)
        if expired(child):
            session.check()
            dropped.append(_drop_table(conn, child))
        else:
            logger.warning(
                "finalized the pending detach of %s, which has not expired; "
                "it is left as a standalone table",
                child.display,
            )
    live = [c for c in children if not c.pending and expired(c)]
    for child in sorted(live, key=lambda c: c.upper or now):
        detach = _detach_sql(target.parent, child, "CONCURRENTLY")
        if retirer is not None:
            if _retire_and_drop(session, target, child, detach, retirer):
                dropped.append(child.display)
            continue
        session.check()
        _pg.execute_ddl(conn, detach)
        session.check()
        dropped.append(_drop_table(conn, child))
    return dropped


def _retire_and_drop(
    session: _Session,
    target: _RetentionTarget,
    child: _Child,
    detach: str,
    retirer: Retirer,
) -> bool:
    """Retire, detach, check and drop one partition; whether it was dropped.

    The retire block is committed before the detach starts, so no partition
    is detached, and none dropped, without one. The backend is checked
    before the retire block and before each DDL statement, so a pooler that
    moved the connection off the advisory lock stops the call first.
    """
    conn = session.conn
    session.check()
    if not retirer.retire(target, child):
        return False
    session.check()
    if not retirer.ddl(conn, detach, child):
        return False
    if not retirer.check_detached(child):
        return False
    session.check()
    if not retirer.ddl(conn, f"DROP TABLE {child.qualified}", child):
        return False
    logger.info("dropped expired partition %s", child.display)
    return True


def _expired_orphans(
    conn: Connection,
    tables: AuditTables,
    targets: list[_RetentionTarget],
    severity_parents: list[_Child],
    now: datetime,
) -> list[tuple[_RetentionTarget, _Child]]:
    """Detached partitions past the retention of the parent they left.

    The tables ``health`` lists as orphaned, such as one left detached by a
    drop refused with ``55P03`` or a crash between the detach and the drop.
    Their bound is read from their name, their parent from its prefix; one
    whose parent is gone is left alone.
    """
    shown = _shown_schemas(conn, tables)
    parents = {(shown.transaction, tables.transaction.name): targets[0]}
    for parent in severity_parents:
        target = next((t for t in targets if t.oid == parent.oid), None)
        if target is not None:
            parents[(parent.schema, parent.name)] = target
    found: list[tuple[_RetentionTarget, _Child]] = []
    for display in _orphans(conn, tables, severity_parents):
        schema, _, name = display.rpartition(".")
        match = _ORPHAN_MONTH.match(name)
        if match is None:
            continue
        target = parents.get((schema, match.group(1)))
        if target is None:
            continue
        lower, upper = month_bounds(date(int(match.group(2)), int(match.group(3)), 1))
        child = _Child(
            _oid(conn, qualified_name(schema, name)),
            schema,
            name,
            "r",
            "",
            True,
            lower,
            upper,
            False,
        )
        if _is_expired(child, target, now):
            found.append((target, child))
    return found


_ORPHAN_MONTH = re.compile(r"^(.+)_p(\d{4})_(\d{2})$")


def _drop_orphan(
    session: _Session, target: _RetentionTarget, child: _Child, retirer: Retirer
) -> bool:
    """Drop a detached, expired partition covered by its retire block."""
    if not retirer.check_orphan(target, child):
        return False
    if not retirer.check_detached(child):
        return False
    session.check()
    if not retirer.ddl(session.conn, f"DROP TABLE {child.qualified}", child):
        return False
    logger.info("dropped expired detached partition %s", child.display)
    return True


def _drop_table(conn: Connection, child: _Child) -> str:
    _pg.execute_ddl(conn, f"DROP TABLE {child.qualified}")
    logger.info("dropped expired partition %s", child.display)
    return child.display


def _detach_sql(parent: str, child: _Child, mode: _DetachMode) -> str:
    return f"ALTER TABLE {parent} DETACH PARTITION {child.qualified} {mode}"


def _transaction_limit(
    limits: dict[int, timedelta | None], requested: timedelta | None
) -> timedelta | None:
    finite = [limit for limit in limits.values() if limit is not None]
    shortest = min(finite, default=None)
    if shortest is None:
        return requested
    if requested is None:
        return shortest
    if requested > shortest:
        logger.warning(
            "transaction_retention %s is longer than the shortest severity "
            "retention %s; using %s, so no transaction row outlives the "
            "activity it describes",
            requested,
            shortest,
            shortest,
        )
        return shortest
    return requested


def _longest(limits: dict[int, timedelta | None], values: set[int]) -> timedelta | None:
    longest = timedelta(0)
    for value in values:
        limit = limits.get(value)
        if limit is None:
            return None
        longest = max(longest, limit)
    return longest if values else None


def _coverage(children: list[_Child], now: datetime) -> _Coverage:
    """Whether the current month is covered, and how many months after it."""
    live = [c for c in children if not c.pending]
    month = _months(now, 0)[0]
    months_ahead = -1
    while True:
        start, end = month_bounds(month)
        covering = next((c for c in live if c.covers(start, end)), None)
        if covering is None:
            return _Coverage(months_ahead >= 0, max(months_ahead, 0))
        if covering.upper is None:
            return _Coverage(True, None)
        months_ahead += 1
        month = end.date()


def _orphans(
    conn: Connection, tables: AuditTables, severity_parents: list[_Child]
) -> list[str]:
    prefixes = [
        re.escape(tables.transaction.name),
        re.escape(tables.activity.name) + r"_-?\d+",
        *(re.escape(p.name) for p in severity_parents),
    ]
    pattern = re.compile(rf"^(?:{'|'.join(prefixes)})_p\d{{4}}_\d{{2}}$")
    rows = conn.execute(
        text(
            """
            SELECT n.nspname, c.relname
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
              AND c.relnamespace IN (
                  SELECT relnamespace FROM pg_catalog.pg_class
                  WHERE oid IN (to_regclass(:transaction), to_regclass(:activity))
              )
            ORDER BY n.nspname, c.relname
            """
        ),
        {
            "transaction": _qualified(tables.transaction),
            "activity": _qualified(tables.activity),
        },
    )
    return [_name(schema, name) for schema, name in rows if pattern.match(name)]


def _check_aware(now: datetime | None) -> None:
    if now is not None and now.tzinfo is None:
        raise ValueError("now must be timezone-aware")


def _qualified(table: Table) -> str:
    return qualified_name(table.schema, table.name)


def _name(schema: str, name: str) -> str:
    """Unquoted ``schema.name`` for returned and logged names."""
    return f"{schema}.{name}"


def _shown_schemas(conn: Connection, tables: AuditTables) -> _ShownSchemas:
    """Schemas of the transaction and activity tables, for returned names.

    A table declared without a schema lives in the session's
    ``current_schema()``, looked up once.
    """
    declared = (tables.transaction.schema, tables.activity.schema)
    if None not in declared:
        return _ShownSchemas(str(declared[0]), str(declared[1]))
    current: str | None = conn.execute(text("SELECT current_schema()")).scalar_one()
    if current is None:
        raise PartitionError("no schema on the search_path holds the audit tables")
    return _ShownSchemas(declared[0] or current, declared[1] or current)


def _lock_key(tables: AuditTables) -> str:
    parents = (_qualified(t) for t in (tables.transaction, tables.activity))
    return "audit_trail.partitions:" + ",".join(parents)


class _Session:
    """The backend ``drop_expired`` runs on, and a check that it stays there.

    ``drop_expired`` holds a session-level advisory lock and ``lock_timeout``
    across statements, because ``DETACH ... CONCURRENTLY`` cannot run in a
    transaction. Behind a pooler in transaction or statement mode, statements
    of one connection can reach different backends, which would strand the
    lock and the setting on one of them.
    """

    def __init__(self, conn: Connection) -> None:
        self.conn = conn
        self.pid = self._current()
        self.other: int | None = None

    def _current(self) -> int:
        pid: int = self.conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
        return pid

    def check(self, pid: int | None = None) -> None:
        """Raise ``PartitionError`` if ``pid``, or the current backend, moved."""
        pid = self._current() if pid is None else pid
        if pid != self.pid:
            self.other = pid
            raise PartitionError(self.error())

    def error(self) -> str:
        moved = "" if self.other is None else f" ({self.pid}, then {self.other})"
        return (
            "drop_expired needs a direct or session-pooled connection: its "
            f"statements reached more than one server backend{moved}, as "
            "they do behind a pooler in transaction or statement mode, such "
            "as PgBouncer with pool_mode=transaction. It holds a session-level "
            "advisory lock and lock_timeout across statements because DETACH "
            "PARTITION ... CONCURRENTLY cannot run in a transaction"
        )


def _set_session(session: _Session, setting: str, value: str) -> str:
    """Set ``setting`` for the session; return the old value."""
    previous, pid = session.conn.execute(
        text("SELECT current_setting(:name), pg_backend_pid()"), {"name": setting}
    ).one()
    session.check(pid)
    session.conn.execute(
        text("SELECT set_config(:name, :value, false)"),
        {"name": setting, "value": value},
    )
    return str(previous)
