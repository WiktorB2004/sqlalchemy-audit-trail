"""The session buffer: entries collected during a request, appended at commit.

``add`` puts an entry in a buffer kept in ``session.info`` and returns a
``PendingHead``. The first ``add`` on a session registers listeners on that
session object only, never on its class, so sessions that never call ``add``
run no extra code.

``before_commit`` of the outermost transaction, when the buffer holds
entries:

1. flushes the session, so the pending ORM changes and the rows an
   installed ``AuditTrail`` writes in ``after_flush`` go in before the lock
   is taken, and a constraint error among them comes before the append;
2. appends each chain's entries with one ``append_many`` call, the chains
   sorted by ledger schema and name, so two sessions writing the same
   chains lock them in the same order and cannot deadlock. A chain with
   more than ``MAX_BATCH`` entries gets one call per ``MAX_BATCH`` of
   them, in order, under the lock the first call takes; each call reads
   its own append time.

An empty buffer runs no SQL and takes no lock. The ledger writes through
Core and adds no ORM objects, so the commit's own flush has nothing left to
write.

``before_commit`` also fires when a savepoint is released. That release
appends nothing: the buffer waits for the outermost commit. Committing an
outer transaction while a savepoint inside it is still open releases the
savepoint first, which fires ``before_commit`` twice for one open savepoint;
the second time, the buffer is appended then, since no later
``before_commit`` comes.

The heads are handed out in ``after_commit`` of the outermost transaction,
once the database has committed. A rollback of the transaction, or of the
savepoint an entry was added in, discards the entry: its ``PendingHead``
never gets a head, and the buffer forgets it. Closing the session without
committing does the same.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, cast

from sqlalchemy import event
from sqlalchemy.orm import Session, SessionTransaction

from audit_trail.ledger import _entry, _schema
from audit_trail.ledger._append import append_many
from audit_trail.ledger._entry import Entry, Head
from audit_trail.ledger._schema import LedgerTables

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

_INFO_KEY = "audit_ledger_buffer"


class PendingHead:
    """The head of a buffered entry, set once its transaction has committed.

    ``add`` returns one per entry. Until the commit, ``head`` is ``None``:
    the entry has no sequence number yet, or only a provisional one that a
    rollback would free. After the commit, ``head`` is the entry's
    ``Head``. If the entry is discarded instead (rolled back, or the session
    closed without committing), ``discarded`` is ``True`` and ``head`` stays
    ``None``.

    Attributes:
        chain: The chain the entry goes to.
        entry: The entry.
    """

    __slots__ = ("_discarded", "_head", "_provisional", "chain", "entry")

    def __init__(self, chain: str, entry: Entry) -> None:
        self.chain = chain
        self.entry = entry
        self._head: Head | None = None
        self._provisional: Head | None = None
        self._discarded = False

    @property
    def head(self) -> Head | None:
        """The entry's head once its transaction has committed, else ``None``."""
        return self._head

    @property
    def discarded(self) -> bool:
        """Whether the entry was discarded, so it will never have a head."""
        return self._discarded

    def __repr__(self) -> str:
        if self._head is not None:
            status = f"seq={self._head.seq}"
        elif self._discarded:
            status = "discarded"
        else:
            status = "pending"
        return f"<PendingHead {self.chain!r} {self.entry.entry_id} {status}>"


@dataclass
class _Item:
    tables: LedgerTables
    chain: str
    entry: Entry
    lock_timeout: str | None
    pending: PendingHead
    # The savepoint the entry was added in, or appended in once appended;
    # None for the outermost transaction.
    owner: SessionTransaction | None
    appended: bool = False


@dataclass
class _Buffer:
    items: list[_Item] = field(default_factory=list)
    # The savepoint that was current at the last before_commit that did not
    # append, while it stays open (see the module docstring).
    release: SessionTransaction | None = None


def add(
    session: Session | AsyncSession,
    tables: LedgerTables,
    chain: str,
    entry: Entry,
    *,
    lock_timeout: str | None = None,
) -> PendingHead:
    """Buffer an entry, to be appended when the session commits.

    The recommended way to write the ledger from a session. The entries of
    a transaction are appended at its commit, after a final flush, with one
    ``append_many`` call per chain (per ``MAX_BATCH`` entries of it), so
    the chain's lock is held only from the append to the commit (see
    ``audit_trail.ledger._buffer``). The entry is checked now, and refused
    entries raise here.

    The head comes back in the returned ``PendingHead``, after the commit:
    a head handed out before it could name an entry a rollback undoes. An
    entry added in a savepoint that is rolled back is discarded with it.

    ``add`` runs no SQL, so it is called the same way with an
    ``AsyncSession``: the append then runs in ``await session.commit()``.
    It begins the session's transaction if none has begun, as a query
    would, so ``session.begin()`` comes before it, not after.

    The commit raises what the append raises, and does not commit:
    ``LedgerBusyError`` when a chain's lock was not granted within
    ``lock_timeout``, ``ValueError`` for an unknown chain, an
    ``IntegrityError`` for an entry id used before, or the error of the
    final flush. The database transaction is then aborted: roll the session
    back.

    Args:
        session: The session, sync or async. Its transaction must not be in
            ``AUTOCOMMIT``.
        tables: The ledger tables. The connection is the session's for
            ``tables.state`` (``Session.get_bind``).
        chain: The chain's name.
        entry: The entry. Its type may not start with ``ledger.``.
        lock_timeout: The ``lock_timeout`` of the chain's append, such as
            ``"2s"``; ``None`` keeps the transaction's. Every entry for one
            chain in a transaction must give the same value.

    Returns:
        The entry's pending head.

    Raises:
        ValueError: The chain name or the entry is refused, or
            ``lock_timeout`` differs from the one given before for the chain
            in this transaction.
        InvalidRequestError: No transaction has begun and the session's
            ``autobegin`` is off.
        TypeError: An entry field has the wrong type.
    """
    sync_session = _sync_session(session)
    _schema.check_chain(chain)
    # Checked now, so a bad entry fails where it was added; encoded again,
    # with fresh salts, at the append.
    _entry.encode_entry(entry)
    buffer = _buffer(sync_session)
    # The entry belongs to the transaction: begin it, as a query would, so
    # that a rollback or a close before any SQL also discards the entry.
    # Beginning connects to nothing.
    sync_session._autobegin_t()
    key = _key(tables, chain)
    for item in buffer.items:
        if not item.appended and _key(item.tables, item.chain) == key:
            if item.lock_timeout != lock_timeout:
                raise ValueError(
                    f"lock_timeout {lock_timeout!r} differs from "
                    f"{item.lock_timeout!r}, given before for chain {chain!r}"
                )
            break
    pending = PendingHead(chain, entry)
    buffer.items.append(
        _Item(
            tables=tables,
            chain=chain,
            entry=entry,
            lock_timeout=lock_timeout,
            pending=pending,
            owner=sync_session.get_nested_transaction(),
        )
    )
    return pending


def _sync_session(session: Session | AsyncSession) -> Session:
    if isinstance(session, Session):
        return session
    # Looked up through sys.modules so sync-only hosts never import asyncio
    # support: an AsyncSession implies it is loaded already.
    asyncio_module = sys.modules.get("sqlalchemy.ext.asyncio")
    if asyncio_module is not None and isinstance(session, asyncio_module.AsyncSession):
        return cast("AsyncSession", session).sync_session
    raise TypeError(f"add() needs a Session or an AsyncSession, got {session!r}")


def _key(tables: LedgerTables, chain: str) -> tuple[str, str]:
    return (tables.state.fullname, chain)


def _buffer(session: Session) -> _Buffer:
    buffer = session.info.get(_INFO_KEY)
    if buffer is None:
        buffer = session.info[_INFO_KEY] = _Buffer()
        event.listen(session, "before_commit", _before_commit)
        event.listen(session, "after_commit", _after_commit)
        event.listen(session, "after_soft_rollback", _after_soft_rollback)
        event.listen(session, "after_transaction_end", _after_transaction_end)
    elif not isinstance(buffer, _Buffer):
        raise TypeError(f'session.info["{_INFO_KEY}"] is not a ledger buffer')
    return buffer


def _before_commit(session: Session) -> None:
    buffer: _Buffer = session.info[_INFO_KEY]
    if not any(not item.appended for item in buffer.items):
        return
    savepoint = session.get_nested_transaction()
    if savepoint is not None and buffer.release is not savepoint:
        # A savepoint is being released, or an outer transaction is being
        # committed through it: the second before_commit for it tells.
        buffer.release = savepoint
        return
    buffer.release = None
    session.flush()
    # The flush may have run listeners that added entries.
    pending = [item for item in buffer.items if not item.appended]
    chains: dict[tuple[str, str], list[_Item]] = {}
    for item in pending:
        chains.setdefault(_key(item.tables, item.chain), []).append(item)
    owner = session.get_nested_transaction()
    for key in sorted(chains):
        items = chains[key]
        first = items[0]
        connection = session.connection(bind_arguments={"clause": first.tables.state})
        heads: list[Head] = []
        for start in range(0, len(items), _schema.MAX_BATCH):
            heads += append_many(
                connection,
                first.tables,
                first.chain,
                [item.entry for item in items[start : start + _schema.MAX_BATCH]],
                lock_timeout=first.lock_timeout,
            )
        for item, head in zip(items, heads, strict=True):
            item.pending._provisional = head
            item.appended = True
            # The rows now live in the current savepoint, whatever savepoint
            # the entry was added in.
            item.owner = owner


def _after_commit(session: Session) -> None:
    if session.get_nested_transaction() is not None:
        return  # A savepoint was released.
    buffer: _Buffer = session.info[_INFO_KEY]
    for item in buffer.items:
        if item.appended:
            item.pending._head = item.pending._provisional
        else:
            # Added after the append, by a listener of the commit's own
            # flush: it was not written.
            item.pending._discarded = True
        item.pending._provisional = None
    buffer.items.clear()
    buffer.release = None


def _after_soft_rollback(
    session: Session, previous_transaction: SessionTransaction
) -> None:
    buffer: _Buffer = session.info[_INFO_KEY]
    if previous_transaction.parent is None:
        _discard(buffer, buffer.items)
        return
    if not previous_transaction.nested:
        return
    _discard(
        buffer,
        [
            item
            for item in buffer.items
            if item.owner is not None and _within(item.owner, previous_transaction)
        ],
    )


def _after_transaction_end(session: Session, transaction: SessionTransaction) -> None:
    # Fires however the transaction ends, Session.close() included, which
    # fires no rollback event. A commit has handed out its heads already.
    buffer: _Buffer = session.info[_INFO_KEY]
    if buffer.release is transaction:
        buffer.release = None
    if transaction.parent is None:
        _discard(buffer, buffer.items)


def _discard(buffer: _Buffer, items: list[_Item]) -> None:
    if not items:
        return
    gone = {id(item) for item in items}
    for item in items:
        item.pending._provisional = None
        item.pending._discarded = True
    buffer.items[:] = [item for item in buffer.items if id(item) not in gone]


def _within(transaction: SessionTransaction, ancestor: SessionTransaction) -> bool:
    current: SessionTransaction | None = transaction
    while current is not None:
        if current is ancestor:
            return True
        current = current.parent
    return False
