"""Creating chains and appending entries."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from sqlalchemy import Connection, Row, TextClause, text
from sqlalchemy.exc import DBAPIError

from audit_trail import _pg
from audit_trail.integrity._canonical import canonical
from audit_trail.ledger import _entry, _migrations, _schema
from audit_trail.ledger._entry import ChainConfig, Entry, Head
from audit_trail.ledger._permissions import explains_permissions
from audit_trail.ledger._schema import LedgerTables

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection

_NO_DATA_FOUND = "P0002"
_DUPLICATE_OBJECT = "42710"


class LedgerBusyError(Exception):
    """The chain's lock was not granted within the ``lock_timeout``.

    Another transaction is appending to the chain and has not ended. The
    transaction that raised this is aborted: roll it back and retry later.
    ``lock_timeout`` bounds each lock wait, not the call: set
    ``statement_timeout`` to bound the total, which cancels the statement
    with SQLSTATE ``57014`` instead of raising this.
    """


@explains_permissions
def create_chain(
    connection: Connection,
    tables: LedgerTables,
    chain: str,
    config: ChainConfig | None = None,
    *,
    actor: str | None = None,
) -> Head:
    """Create a chain, with ``ledger.chain_started`` as its first entry.

    The entry's ``attributes`` hold the whole config, which is also stored in
    ``audit_ledger_config``, so the chain never runs under a config it has
    not recorded. With ``config.detect_restores`` on (the default) the state
    row stores the cluster identity: the system identifier, the WAL timeline
    from ``pg_walfile_name(pg_current_wal_lsn())``, the state table's OID
    and the server's major version.

    Runs in the connection's current transaction; the caller commits. It
    calls ``audit_ledger_create_chain``, which by default only the owner of
    the ledger functions may execute.

    Args:
        connection: Connection to run on.
        tables: The ledger tables.
        chain: The new chain's name, matching ``CHAIN_PATTERN``.
        config: The chain's config; ``ChainConfig()`` by default.
        actor: The ``actor`` of the first entry.

    Returns:
        The head after the first entry: ``seq`` and ``size`` 1.

    Raises:
        ValueError: The name is refused, the connection is in
            ``AUTOCOMMIT``, or a chain of that name exists (the transaction
            is then aborted). Two transactions creating the same name: the
            second waits for the first and gets this error if it commits.
        DBAPIError: The database refused it, for example because the
            identity functions cannot be called with detection on, or the
            config names a precondition function that exists and does not
            set a ``search_path`` ending in ``pg_temp`` (see ``erase``).
    """
    _schema.check_chain(chain)
    _pg.check_transactional(connection, "create_chain")
    if config is None:
        config = ChainConfig()
    encoded = _entry.encode_entry(
        Entry(_entry.CHAIN_STARTED, attributes=config.as_dict(), actor=actor),
        package=True,
    )
    function = _migrations.function_name(tables, _schema.CREATE_CHAIN_FUNCTION)
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root FROM "
        f"{function}(CAST(:chain AS text), CAST(CAST(:config AS text) AS jsonb), "
        "CAST(:body AS bytea))"
    )
    try:
        row = connection.execute(
            statement,
            {
                "chain": chain,
                "config": _entry.config_json(config),
                "body": encoded.body,
            },
        ).one()
    except DBAPIError as exc:
        if _pg.is_sqlstate(exc, _DUPLICATE_OBJECT):
            raise ValueError(
                f"there is a ledger chain named {chain!r} already"
            ) from exc
        raise
    return _head(row)


@explains_permissions
def append(
    connection: Connection,
    tables: LedgerTables,
    chain: str,
    entry: Entry,
    *,
    lock_timeout: str | None = None,
) -> Head:
    """Append one entry to a chain, in the connection's current transaction.

    See ``append_many``.

    Returns:
        The head after the entry.
    """
    return append_many(connection, tables, chain, [entry], lock_timeout=lock_timeout)[0]


@explains_permissions
def append_many(
    connection: Connection,
    tables: LedgerTables,
    chain: str,
    entries: Sequence[Entry],
    *,
    lock_timeout: str | None = None,
) -> list[Head]:
    """Append entries to a chain in one call, under one lock.

    Each entry is checked and its body encoded, with fresh salts for its
    payload groups, before the database is called. ``audit_ledger_append``
    then locks the chain's state row, gives the entries consecutive ``seq`` numbers in
    order, reads ``clock_timestamp()`` once as their append time, computes
    their leaves and the new roots, and stores the entries, their payloads
    and the subtree nodes they close.

    With the chain's ``detect_restores`` on, the function first compares
    the stored cluster identity with the observed one, under the lock, and
    when the database was restored starts a new incarnation: it appends
    ``ledger.incarnation_started`` before the entries, which then go into
    the new incarnation (``ledger.cluster_changed`` after a ``pg_upgrade``).
    That entry gets no head here; the heads returned are the entries'. See
    "Restore detection" in ``audit_trail.ledger._migrations`` for the rules.

    The lock is held until the transaction ends, so append last, just before
    commit. The heads are provisional until then: a rollback frees their
    numbers. An empty ``entries`` touches nothing and takes no lock.

    ``lock_timeout`` bounds each lock wait, not the total: the call can
    wait for the row's lock, then for the transaction of each writer that
    held it before. Set ``statement_timeout`` to bound the whole call. The
    lock is not fair, so under many writers on one chain the slowest
    appends wait far longer than the median; spread writers over chains.

    Append under ``READ COMMITTED``. Under ``REPEATABLE READ`` or
    ``SERIALIZABLE``, a transaction that waited for the lock while another
    appended to the chain fails with a serialization failure (SQLSTATE
    ``40001``) once the other commits; roll back and retry it. The
    connection must not be in ``AUTOCOMMIT``: the lock and ``lock_timeout``
    would then last only for the call.

    Args:
        connection: Connection to run on; the caller commits.
        tables: The ledger tables.
        chain: The chain's name.
        entries: The entries, in order, at most ``MAX_BATCH``. Their types
            may not start with ``ledger.``.
        lock_timeout: The ``lock_timeout`` for the call, such as ``"2s"``;
            ``None`` keeps the transaction's. It bounds each lock wait, not
            the whole call.

    Returns:
        One head per entry, in order.

    Raises:
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: An entry or the chain name is refused, there are more
            than ``MAX_BATCH`` entries, the connection is in ``AUTOCOMMIT``,
            or there is no such chain (the transaction is then aborted).
        TypeError: An entry field has the wrong type.
    """
    _schema.check_chain(chain)
    if not entries:
        return []
    if len(entries) > _schema.MAX_BATCH:
        raise ValueError(
            f"append_many takes at most {_schema.MAX_BATCH} entries in one call"
        )
    _pg.check_transactional(connection, "append_many")
    encoded = [_entry.encode_entry(entry) for entry in entries]
    payload = [
        (index, row)
        for index, item in enumerate(encoded, start=1)
        for row in item.payload
    ]
    function = _migrations.function_name(tables, _schema.APPEND_FUNCTION)
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root FROM "
        f"{function}(CAST(:chain AS text), CAST(:bodies AS bytea[]), "
        "CAST(:entries AS integer[]), CAST(:groups AS text[]), "
        "CAST(:salts AS bytea[]), CAST(:values AS bytea[]))"
    )
    parameters = {
        "chain": chain,
        "bodies": [item.body for item in encoded],
        "entries": [index for index, _row in payload],
        "groups": [row.group for _index, row in payload],
        "salts": [row.salt for _index, row in payload],
        "values": [row.value for _index, row in payload],
    }
    with _lock_timeout(connection, lock_timeout):
        rows = _call(connection, chain, statement, parameters)
    return [_head(row) for row in rows]


@explains_permissions
def record_maintenance(
    connection: Connection,
    tables: LedgerTables,
    chain: str,
    reason: str,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Append ``ledger.maintenance``, explaining the chain's incarnation.

    A restore the append function detects starts a new incarnation with a
    ``ledger.incarnation_started`` entry. Planned work can look the same
    from inside the database: a dump-and-restore upgrade, a switchover. After
    it, record the reason, so that a verifier can tell it from an
    unexplained incarnation. The entry's attributes are ``{"incarnation":
    n, "reason": reason}``: ``n`` is the chain's incarnation after the
    append's own restore detection, so a restore detected by this call is
    the one it explains.

    Runs in the connection's current transaction, under the chain's lock,
    as ``append_many`` does; the caller commits. It calls
    ``audit_ledger_record_maintenance``, which by default only the owner of
    the ledger functions may execute.

    Args:
        connection: Connection to run on.
        tables: The ledger tables.
        chain: The chain's name.
        reason: The host's reason code (``REASON_CODE_PATTERN``, not
            starting with ``ledger.``); no free text.
        actor: The ``actor`` of the entry, at most ``MAX_ACTOR_LENGTH``
            characters.
        lock_timeout: The ``lock_timeout`` for the call; ``None`` keeps the
            transaction's. It bounds each lock wait, not the whole call.

    Returns:
        The head after the entry.

    Raises:
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: The chain name, the reason code or the actor is
            refused, the connection is in ``AUTOCOMMIT``, or there is no such chain (the
            transaction is then aborted).
        TypeError: ``actor`` is not a ``str`` or ``None``.
    """
    _schema.check_chain(chain)
    _schema.check_reason_code(reason)
    _schema.check_actor(actor)
    if actor is not None:
        canonical(actor)  # refuses what has no canonical encoding
    _pg.check_transactional(connection, "record_maintenance")
    function = _migrations.function_name(tables, _schema.RECORD_MAINTENANCE_FUNCTION)
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root FROM "
        f"{function}(CAST(:chain AS text), CAST(:reason AS text), "
        "CAST(:actor AS text))"
    )
    parameters = {"chain": chain, "reason": reason, "actor": actor}
    with _lock_timeout(connection, lock_timeout):
        rows = _call(connection, chain, statement, parameters)
    return _head(rows[0])


@explains_permissions
async def arecord_maintenance(
    connection: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    reason: str,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Async ``record_maintenance``, on an ``AsyncConnection``; the same arguments."""
    return await connection.run_sync(
        lambda sync_conn: record_maintenance(
            sync_conn, tables, chain, reason, actor=actor, lock_timeout=lock_timeout
        )
    )


def _call(
    connection: Connection,
    chain: str,
    statement: TextClause,
    parameters: dict[str, Any],
) -> Sequence[Row[Any]]:
    try:
        return connection.execute(statement, parameters).all()
    except DBAPIError as exc:
        if _pg.is_sqlstate(exc, _pg.LOCK_NOT_AVAILABLE):
            raise LedgerBusyError(
                f"ledger chain {chain!r} is busy: its lock was not granted "
                "within lock_timeout"
            ) from exc
        if _pg.is_sqlstate(exc, _NO_DATA_FOUND):
            raise ValueError(f"there is no ledger chain named {chain!r}") from exc
        raise


@explains_permissions
async def acreate_chain(
    connection: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    config: ChainConfig | None = None,
    *,
    actor: str | None = None,
) -> Head:
    """Async ``create_chain``, on an ``AsyncConnection``; the same arguments."""
    return await connection.run_sync(
        lambda sync_conn: create_chain(sync_conn, tables, chain, config, actor=actor)
    )


@explains_permissions
async def aappend(
    connection: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    entry: Entry,
    *,
    lock_timeout: str | None = None,
) -> Head:
    """Async ``append``, on an ``AsyncConnection``; the same arguments."""
    return await connection.run_sync(
        lambda sync_conn: append(
            sync_conn, tables, chain, entry, lock_timeout=lock_timeout
        )
    )


@explains_permissions
async def aappend_many(
    connection: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    entries: Sequence[Entry],
    *,
    lock_timeout: str | None = None,
) -> list[Head]:
    """Async ``append_many``, on an ``AsyncConnection``; the same arguments."""
    if not entries:
        _schema.check_chain(chain)
        return []
    return await connection.run_sync(
        lambda sync_conn: append_many(
            sync_conn, tables, chain, entries, lock_timeout=lock_timeout
        )
    )


@contextmanager
def _lock_timeout(connection: Connection, value: str | None) -> Iterator[None]:
    if value is None:
        yield
        return
    previous = _pg.set_config(connection, "lock_timeout", value, local=True)
    yield
    # Restored only after a success: a failed call aborted the transaction,
    # and a rollback (to a savepoint, too) undoes the setting.
    _pg.set_config(connection, "lock_timeout", previous, local=True)


def _head(row: Sequence[Any]) -> Head:
    incarnation, seq, leaf_hash, size, root = row
    return Head(
        incarnation=int(incarnation),
        seq=int(seq),
        leaf_hash=bytes(leaf_hash),
        size=int(size),
        root=bytes(root),
    )
