"""Creating chains and appending entries."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from audit_trail import _pg
from audit_trail.ledger import _entry, _migrations, _schema
from audit_trail.ledger._entry import ChainConfig, Entry, Head
from audit_trail.ledger._schema import LedgerTables

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection

_NO_DATA_FOUND = "P0002"
_DUPLICATE_OBJECT = "42710"


class LedgerBusyError(Exception):
    """The chain's lock was not granted within the ``lock_timeout``.

    Another transaction is appending to the chain and has not ended. The
    transaction that raised this is aborted: roll it back and retry later.
    """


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
            identity functions cannot be called with detection on.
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
    then locks the chain's state row (waiting at most the transaction's
    ``lock_timeout``), gives the entries consecutive ``seq`` numbers in
    order, reads ``clock_timestamp()`` once as their append time, computes
    their leaves and the new roots, and stores the entries, their payloads
    and the subtree nodes they close.

    The lock is held until the transaction ends, so append last, just before
    commit. The heads are provisional until then: a rollback frees their
    numbers. An empty ``entries`` touches nothing and takes no lock.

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
        entries: The entries, in order. Their types may not start with
            ``ledger.``.
        lock_timeout: The ``lock_timeout`` for the call, such as ``"2s"``;
            ``None`` keeps the transaction's.

    Returns:
        One head per entry, in order.

    Raises:
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: An entry or the chain name is refused, the connection
            is in ``AUTOCOMMIT``, or there is no such chain (the transaction
            is then aborted).
        TypeError: An entry field has the wrong type.
    """
    _schema.check_chain(chain)
    if not entries:
        return []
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
        try:
            rows = connection.execute(statement, parameters).all()
        except DBAPIError as exc:
            if _pg.is_sqlstate(exc, _pg.LOCK_NOT_AVAILABLE):
                raise LedgerBusyError(
                    f"ledger chain {chain!r} is busy: its lock was not granted "
                    "within lock_timeout"
                ) from exc
            if _pg.is_sqlstate(exc, _NO_DATA_FOUND):
                raise ValueError(f"there is no ledger chain named {chain!r}") from exc
            raise
    return [_head(row) for row in rows]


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
