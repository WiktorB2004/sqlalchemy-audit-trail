"""Confirming a cluster upgrade: ``ledger.upgrade_confirmed``.

Restore detection takes a new system identifier with a higher major
version for a ``pg_upgrade`` and writes ``ledger.cluster_changed``, with no
new incarnation. A data-only restore of an older dump into a fresh cluster
of a higher major version looks the same from inside the database, so a
verifier notes each such entry ``UNCONFIRMED_UPGRADE`` until the owner,
having checked the chain against a checkpoint taken just before the
upgrade, confirms it with ``confirm_upgrade``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from sqlalchemy import Connection, text

from audit_trail import _pg
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import is_int
from audit_trail.ledger import _migrations, _schema
from audit_trail.ledger._entry import Head
from audit_trail.ledger._erase import _call
from audit_trail.ledger._permissions import explains_permissions
from audit_trail.ledger._schema import LedgerTables

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection


@explains_permissions
def confirm_upgrade(
    connection: Connection,
    tables: LedgerTables,
    chain: str,
    seq: int,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Append ``ledger.upgrade_confirmed``, confirming a cluster change.

    Confirm a ``ledger.cluster_changed`` entry only after checking that the
    chain still holds what a checkpoint taken just before the upgrade
    holds, with ``verify(..., checkpoints=[that checkpoint])``: restore
    detection cannot tell a ``pg_upgrade`` from a data-only restore of an
    older dump into a fresh cluster of a higher major version, which loses
    the entries written after the dump. Until then a verifier notes the
    entry ``UNCONFIRMED_UPGRADE``. Appends go on either way.

    The entry's attributes are the ``entry_id``, ``incarnation`` and
    ``seq`` of the entry it confirms. Runs in the connection's current
    transaction, under the chain's lock, as ``append_many`` does; the
    caller commits. It calls ``audit_ledger_confirm_upgrade``, which by
    default only the owner of the ledger functions may execute.

    Args:
        connection: Connection to run on.
        tables: The ledger tables.
        chain: The chain's name.
        seq: The ``seq`` of the ``ledger.cluster_changed`` entry.
        actor: The ``actor`` of the entry, at most ``MAX_ACTOR_LENGTH``
            characters.
        lock_timeout: The ``lock_timeout`` for the call; ``None`` keeps the
            transaction's.

    Returns:
        The head after the entry.

    Raises:
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: The chain name, ``seq`` or the actor is refused, the
            connection is in ``AUTOCOMMIT``, there is no such chain, the
            entry at ``seq`` is missing or not a ``ledger.cluster_changed``,
            or it is confirmed already (the transaction is then aborted).
        TypeError: ``actor`` is not a ``str`` or ``None``.
    """
    _schema.check_chain(chain)
    if not is_int(seq) or seq < 1:
        raise ValueError(f"seq must be an integer of at least 1, not {seq!r}")
    _schema.check_actor(actor)
    if actor is not None:
        canonical(actor)  # refuses what has no canonical encoding
    _pg.check_transactional(connection, "confirm_upgrade")
    function = _migrations.function_name(tables, _schema.CONFIRM_UPGRADE_FUNCTION)
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root FROM "
        f"{function}(CAST(:chain AS text), CAST(:seq AS bigint), "
        "CAST(:actor AS text))"
    )
    parameters = {"chain": chain, "seq": seq, "actor": actor}
    return _call(connection, chain, statement, parameters, lock_timeout, ValueError)


@explains_permissions
async def aconfirm_upgrade(
    connection: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    seq: int,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Async ``confirm_upgrade``, on an ``AsyncConnection``; the same arguments."""
    return await connection.run_sync(
        lambda sync_conn: confirm_upgrade(
            sync_conn, tables, chain, seq, actor=actor, lock_timeout=lock_timeout
        )
    )
