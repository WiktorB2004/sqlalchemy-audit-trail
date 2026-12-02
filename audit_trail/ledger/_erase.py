"""Erasing an entry's payload, and changing a chain's config."""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING, Any

from sqlalchemy import Connection, select, text
from sqlalchemy.exc import DBAPIError

from audit_trail import _pg
from audit_trail.ledger import _entry, _migrations, _schema
from audit_trail.ledger._append import LedgerBusyError, _head, _lock_timeout
from audit_trail.ledger._entry import ChainConfig, Entry, Head
from audit_trail.ledger._permissions import explains_permissions
from audit_trail.ledger._schema import LedgerTables

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection

_NO_DATA_FOUND = "P0002"


class ErasureRefusedError(ValueError):
    """The erase function refused the erasure; nothing was erased.

    The message says why: the reason code is not one of the chain's, the
    entry's type is protected or the package's, the entry has no payload or
    is erased already, or the precondition refused it (or cannot be
    called). The transaction is aborted: roll it back.
    """


@explains_permissions
def erase(
    connection: Connection,
    tables: LedgerTables,
    chain: str,
    entry_id: uuid.UUID,
    reason: str,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Erase an entry's payload, and append the receipt, ``ledger.erased``.

    ``audit_ledger_erase``, a ``SECURITY DEFINER`` function, locks the
    chain's state row (each lock wait bounded by ``lock_timeout``, not the
    total), then checks, under
    the chain's current config:

    1. that ``reason`` is one of the chain's reason codes;
    2. that the entry is in the chain, and its type is neither one of the
       chain's protected types nor one of the package's (``ledger.``), so a
       receipt is never erased;
    3. that the entry has a payload, not yet erased: erasing an entry twice
       is refused, not repeated;
    4. that the chain's precondition function, if it has one, sets a
       ``search_path`` ending in ``pg_temp`` and returns ``true`` for
       ``(chain, entry_id, reason)``.

    It then deletes the entry's payload rows (values and salts) and appends
    the receipt, whose ``attributes`` are the entry's ``entry_id``,
    ``incarnation`` and ``seq`` and the ``reason_code``; no free text. The
    entry's body and its commitments stay, so the tree is unchanged.

    A restore brings the payload back. ``record_restore`` erases it again
    only when the journal of the restore kit it is given lists the
    erasure, and does not report an erasure made after that kit's
    checkpoint. After erasures, take a checkpoint with ``journal=True`` and
    keep its new kit; keep a log of erasures off the database too, and
    after a restore erase again what it lists after the newest kit. The
    restore may have lost a ``change_config`` that the reason code needs:
    run it again first.

    The precondition is the name of a function, never SQL text: the erase
    function quotes its parts with ``format('%I')``, resolves the exact
    signature ``(text, uuid, text)`` and calls it with bound arguments. A
    bare name is looked up in the ledger's schema. It must return
    ``boolean`` and be owned by the ledger owner, so that no other role can
    change what runs with the owner's rights. It may read what the owner
    may: the entry and the other ledger tables, and host tables the owner
    is granted. It must set its own ``search_path``, ending in ``pg_temp``,
    or the eraser's temporary tables are searched first and could stand in
    for the tables it reads; qualify the names it uses, or list their
    schemas before ``pg_temp``::

        CREATE FUNCTION audit.may_erase(chain text, entry_id uuid, reason text)
        RETURNS boolean LANGUAGE sql STABLE
        SET search_path = pg_catalog, pg_temp
        AS $$
            SELECT NOT EXISTS (
                SELECT FROM audit.legal_hold AS h WHERE h.entry_id = $2
            )
        $$;

    Runs in the connection's current transaction; the caller commits. The
    calling role needs ``EXECUTE`` on ``audit_ledger_erase`` and ``SELECT``
    on ``audit_ledger_entry``: see ``ledger_eraser_grant_statements`` and
    ``ledger_grant_statements(..., erase=True)``.

    Args:
        connection: Connection to run on.
        tables: The ledger tables.
        chain: The chain's name.
        entry_id: The entry's id.
        reason: A reason code of the chain's config.
        actor: The ``actor`` of the receipt.
        lock_timeout: The ``lock_timeout`` for the call, such as ``"2s"``;
            ``None`` keeps the transaction's. It bounds each lock wait, not
            the whole call.

    Returns:
        The head after the receipt.

    Raises:
        ErasureRefusedError: A check refused the erasure.
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: The chain name or reason code is refused, the
            connection is in ``AUTOCOMMIT``, or the chain or the entry does
            not exist.
        TypeError: ``entry_id`` is not a ``uuid.UUID``.
    """
    _schema.check_chain(chain)
    _schema.check_reason_code(reason)
    if not isinstance(entry_id, uuid.UUID):
        raise TypeError("entry_id must be a uuid.UUID")
    _pg.check_transactional(connection, "erase")
    entry = tables.entry
    target = connection.execute(
        select(entry.c.incarnation, entry.c.seq).where(
            entry.c.chain == chain, entry.c.entry_id == entry_id
        )
    ).one_or_none()
    if target is None:
        raise ValueError(f"ledger chain {chain!r} has no entry {entry_id}")
    receipt = _entry.encode_entry(
        Entry(
            _entry.ERASED,
            attributes={
                "entry_id": str(entry_id),
                "incarnation": int(target.incarnation),
                "reason_code": reason,
                "seq": int(target.seq),
            },
            actor=actor,
        ),
        package=True,
    )
    function = _migrations.function_name(tables, _schema.ERASE_FUNCTION)
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root FROM "
        f"{function}(CAST(:chain AS text), CAST(:entry_id AS uuid), "
        "CAST(:reason AS text), CAST(:body AS bytea))"
    )
    parameters = {
        "chain": chain,
        "entry_id": str(entry_id),
        "reason": reason,
        "body": receipt.body,
    }
    return _call(
        connection, chain, statement, parameters, lock_timeout, ErasureRefusedError
    )


@explains_permissions
def change_config(
    connection: Connection,
    tables: LedgerTables,
    chain: str,
    config: ChainConfig,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Replace a chain's config, recording it in ``ledger.config_changed``.

    ``audit_ledger_change_config``, a ``SECURITY DEFINER`` function, locks
    the chain's state row, checks the config as ``create_chain`` does,
    appends the entry, whose ``attributes`` are the whole new config, and
    stores the config with that entry's ``seq`` as its ``recorded_seq``,
    all under the lock: an append or erasure runs under the config before
    the change or after it, never a mix. ``detect_restores`` is fixed when
    the chain is created and cannot change.

    Runs in the connection's current transaction; the caller commits. By
    default only the owner of the ledger functions may call it.

    Args:
        connection: Connection to run on.
        tables: The ledger tables.
        chain: The chain's name.
        config: The new config, whole.
        actor: The ``actor`` of the entry.
        lock_timeout: The ``lock_timeout`` for the call; ``None`` keeps the
            transaction's. It bounds each lock wait, not the whole call.

    Returns:
        The head after the entry.

    Raises:
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: The chain name is refused, the connection is in
            ``AUTOCOMMIT``, there is no such chain, or the config changes
            ``detect_restores``.
        DBAPIError: The config names a precondition function that exists
            and does not set a ``search_path`` ending in ``pg_temp`` (see
            ``erase``).
    """
    _schema.check_chain(chain)
    if not isinstance(config, ChainConfig):
        raise TypeError("config must be a ChainConfig")
    _pg.check_transactional(connection, "change_config")
    encoded = _entry.encode_entry(
        Entry(_entry.CONFIG_CHANGED, attributes=config.as_dict(), actor=actor),
        package=True,
    )
    function = _migrations.function_name(tables, _schema.CHANGE_CONFIG_FUNCTION)
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root FROM "
        f"{function}(CAST(:chain AS text), CAST(CAST(:config AS text) AS jsonb), "
        "CAST(:body AS bytea))"
    )
    parameters = {
        "chain": chain,
        "config": _entry.config_json(config),
        "body": encoded.body,
    }
    return _call(connection, chain, statement, parameters, lock_timeout, ValueError)


@explains_permissions
async def aerase(
    connection: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    entry_id: uuid.UUID,
    reason: str,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Async ``erase``, on an ``AsyncConnection``; the same arguments."""
    return await connection.run_sync(
        lambda sync_conn: erase(
            sync_conn,
            tables,
            chain,
            entry_id,
            reason,
            actor=actor,
            lock_timeout=lock_timeout,
        )
    )


@explains_permissions
async def achange_config(
    connection: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    config: ChainConfig,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Async ``change_config``, on an ``AsyncConnection``; the same arguments."""
    return await connection.run_sync(
        lambda sync_conn: change_config(
            sync_conn, tables, chain, config, actor=actor, lock_timeout=lock_timeout
        )
    )


def _call(
    connection: Connection,
    chain: str,
    statement: Any,
    parameters: dict[str, Any],
    lock_timeout: str | None,
    refused: type[ValueError],
) -> Head:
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
                raise ValueError(_message(exc)) from exc
            if _pg.is_sqlstate(exc, _pg.OBJECT_NOT_IN_PREREQUISITE_STATE):
                raise refused(_message(exc)) from exc
            raise
    # The function's own entry is the last one appended.
    return _head(rows[-1])


def _message(exc: DBAPIError) -> str:
    """The server's message, without the driver's decorations."""
    diag = getattr(exc.orig, "diag", None)
    message = getattr(diag, "message_primary", None)
    return str(message) if message else str(exc.orig)
