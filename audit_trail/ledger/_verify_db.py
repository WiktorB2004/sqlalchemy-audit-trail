"""``verify`` and ``averify`` of a ledger chain against the database.

The run reads the state row first: its size bounds the run, so entries
appended meanwhile are left to the next one. It then reads the entries in
``seq`` order, ``chunk_rows`` at a time with their payload rows, and the
stored nodes level by level in ``index`` order, each page in a short
``READ ONLY`` transaction of its own (or in the caller's transaction). Its
memory does not grow with the chain: a chunk of entries, a page of nodes
per level, the frontier, and the entries whose payload is missing until a
receipt explains them.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import TYPE_CHECKING

from sqlalchemy import Connection

from audit_trail.integrity import _merkle
from audit_trail.ledger import _schema
from audit_trail.ledger._entry import CHAIN_STARTED, CONFIG_CHANGED, ERASED
from audit_trail.ledger._proof import frontier_positions, serve_consistency
from audit_trail.ledger._read import (
    read_entries,
    read_entry,
    read_latest_of_types,
    read_level,
    read_of_type_after,
    read_positions,
    read_receipt_before,
    read_state,
    reading,
)
from audit_trail.ledger._schema import LedgerTables
from audit_trail.ledger._verify import (
    ChainVerifier,
    LedgerFailure,
    LedgerFinding,
    LedgerHead,
    LedgerReport,
    Start,
    StoredEntry,
    StoredState,
    config_of,
    make_report,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection

DEFAULT_CHUNK_ROWS = 2_000
"""Entries, or nodes of one level, read per ``READ ONLY`` transaction."""


class _Level:
    """The stored nodes of one level, read forward on demand."""

    def __init__(self, nodes: Iterator[tuple[int, bytes]]) -> None:
        self.nodes = nodes
        self.peeked = next(nodes, None)

    def get(self, index: int) -> bytes | None:
        while self.peeked is not None and self.peeked[0] < index:
            self.peeked = next(self.nodes, None)
        if self.peeked is None or self.peeked[0] != index:
            return None
        found = self.peeked[1]
        self.peeked = next(self.nodes, None)
        return found


class _Source:
    """The rows a ``ChainVerifier`` reads out of ``seq`` order."""

    def __init__(
        self,
        conn: Connection,
        tables: LedgerTables,
        chain: str,
        size: int,
        chunk_rows: int,
        own: bool,
    ) -> None:
        self.conn = conn
        self.tables = tables
        self.chain = chain
        self.size = size
        self.chunk_rows = chunk_rows
        self.own = own
        self.levels: dict[int, _Level] = {}

    def node(self, level: int, index: int) -> bytes | None:
        cursor = self.levels.get(level)
        if cursor is None:
            cursor = self.levels[level] = _Level(
                read_level(
                    self.conn,
                    self.tables,
                    self.chain,
                    level,
                    first=index,
                    stop=self.size >> level,
                    chunk_rows=self.chunk_rows,
                    own=self.own,
                )
            )
        return cursor.get(index)

    def entry(self, seq: int) -> StoredEntry | None:
        return read_entry(self.conn, self.tables, self.chain, seq, own=self.own)

    def receipts_after(self, size: int) -> Iterator[StoredEntry]:
        return read_of_type_after(
            self.conn,
            self.tables,
            self.chain,
            ERASED,
            after=size,
            chunk_rows=self.chunk_rows,
            own=self.own,
        )

    def receipt_before(self, entry_id: uuid.UUID, seq: int) -> int | None:
        return read_receipt_before(
            self.conn,
            self.tables,
            self.chain,
            ERASED,
            entry_id,
            before=seq,
            own=self.own,
        )


def _since_head(since: LedgerReport | None, chain: str) -> LedgerHead | None:
    if since is None:
        return None
    if not isinstance(since, LedgerReport):
        raise ValueError("since is a LedgerReport")
    if since.chain != chain:
        raise ValueError(
            f"the report given as since is of chain {since.chain!r}, not {chain!r}"
        )
    if since.failures:
        kinds = ", ".join(sorted({str(f.kind) for f in since.failures}))
        raise ValueError(
            f"the report given as since has {len(since.failures)} failures "
            f"({kinds}); a later run builds only on a clean one"
        )
    return since.head


def _after(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    state: StoredState,
    old: LedgerHead,
    own: bool,
) -> Start | LedgerFinding:
    """Where a run after ``old`` starts, or why it cannot."""
    if old.size > state.size:
        return LedgerFinding(
            LedgerFailure.TRUNCATED,
            f"the chain has {state.size} entries, fewer than the earlier "
            f"head's {old.size}",
            seq=old.size,
        )
    mismatch = LedgerFinding(
        LedgerFailure.CHAIN_MISMATCH,
        f"the earlier head (size {old.size}) is not a head of the stored tree",
        seq=old.size,
    )
    with reading(conn, own):
        try:
            proof = serve_consistency(conn, tables, chain, old.size, state.size)
        except ValueError:
            return mismatch
        stored = read_positions(conn, tables, chain, frontier_positions(old.size))
    hashes = tuple(stored.get(p, b"") for p in frontier_positions(old.size))
    try:
        frontier = _merkle.Frontier(old.size, hashes)
    except ValueError:
        return mismatch
    if not (
        _merkle.root(frontier) == old.root
        and _merkle.verify_consistency(
            old.size, state.size, old.root, state.root, list(proof.path)
        )
    ):
        return mismatch
    previous = read_entry(conn, tables, chain, old.size, own=own)
    if previous is None or previous.incarnation != old.incarnation:
        return mismatch
    recorded = read_latest_of_types(
        conn,
        tables,
        chain,
        (CHAIN_STARTED, CONFIG_CHANGED),
        through=old.size,
        own=own,
    )
    return Start(
        frontier=frontier,
        previous=previous,
        config=None if recorded is None else config_of(recorded.attributes),
        config_seq=None if recorded is None else recorded.seq,
    )


def verify(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    *,
    since: LedgerReport | None = None,
    chunk_rows: int = DEFAULT_CHUNK_ROWS,
) -> LedgerReport:
    """Check a chain from its stored rows; report every failure and note.

    Recomputes each entry's leaf from its header columns and body bytes,
    the tree from the leaves, and compares them with the stored leaf
    hashes, every stored node the entries close, and the state row's root,
    frontier, incarnation and last append time. Checks that ``seq`` is
    gapless from a first ``ledger.chain_started`` entry, that each body is
    canonical and its columns copy it, that each payload row matches its
    commitment and a missing one has a ``ledger.erased`` receipt, the
    package's own entries by type, and the config table against the newest
    config entry. See ``audit_trail.ledger._verify`` for every finding.

    Reads the state row first, and checks the chain up to the size it
    names, so the report's ``head`` is a head the run verified. It takes no
    lock: appends may go on during the run. A connection outside a
    transaction is read in short ``READ ONLY`` transactions, one per chunk;
    one inside a transaction is read in it.

    Args:
        conn: The connection; a role that can read the ledger tables.
        tables: The ledger tables.
        chain: The chain.
        since: An earlier report of this chain without failures. Its head
            must be a head of the stored tree: the stored frontier of its
            size must give its root, and a consistency proof from the stored
            nodes must lead from it to the current root, or the run fails
            with ``CHAIN_MISMATCH`` (``TRUNCATED`` when the chain is shorter
            now). Then only the entries after it are read and checked, from
            that frontier; the entries before it are left to the next full
            run. ``report.since`` names the size it started from.
        chunk_rows: Entries, or nodes of one level, read per transaction;
            at least 1.

    Returns:
        The report.

    Raises:
        TypeError: ``chunk_rows`` is not an int.
        ValueError: There is no such chain, ``chunk_rows`` is below 1, or
            ``since`` is not a clean report of this chain.
    """
    _schema.check_chain(chain)
    if isinstance(chunk_rows, bool) or not isinstance(chunk_rows, int):
        raise TypeError("chunk_rows must be an int")
    if chunk_rows < 1:
        raise ValueError("chunk_rows must be at least 1")
    old = _since_head(since, chain)
    own = not conn.in_transaction()
    with reading(conn, own):
        state = read_state(conn, tables, chain)
    start = Start()
    if old is not None:
        found = _after(conn, tables, chain, state, old, own)
        if isinstance(found, LedgerFinding):
            return make_report(chain, state, [found], [], since=old.size, entries=0)
        start = found
    verifier = ChainVerifier(
        chain,
        state,
        _Source(conn, tables, chain, state.size, chunk_rows, own),
        start,
        since=None if old is None else old.size,
    )
    for entry in read_entries(
        conn,
        tables,
        chain,
        after=start.frontier.size,
        through=state.size,
        chunk_rows=chunk_rows,
        own=own,
    ):
        verifier.add(entry)
    verifier.finish()
    return verifier.report()


async def averify(
    conn: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    *,
    since: LedgerReport | None = None,
    chunk_rows: int = DEFAULT_CHUNK_ROWS,
) -> LedgerReport:
    """Async ``verify``, on an ``AsyncConnection``; the same arguments."""
    return await conn.run_sync(
        lambda sync_conn: verify(
            sync_conn, tables, chain, since=since, chunk_rows=chunk_rows
        )
    )
