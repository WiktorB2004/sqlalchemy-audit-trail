"""Reading a chain's rows: the state, entries in chunks, and stored nodes.

A connection outside a transaction is read in short ``READ ONLY``
transactions, one per chunk, so a long verification holds no snapshot; one
inside a transaction is read in it.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import Connection, Select, select, tuple_

from audit_trail import _pg
from audit_trail.integrity._types import read_exactly
from audit_trail.ledger._entry import ChainConfig
from audit_trail.ledger._schema import LedgerTables, check_chain
from audit_trail.ledger._verify import (
    StoredEntry,
    StoredPayload,
    StoredState,
)

Position = tuple[int, int]
"""A node position, ``(level, index)``; level 0 is a leaf."""


@contextmanager
def reading(conn: Connection, own: bool) -> Iterator[Connection]:
    """A ``READ ONLY`` transaction of its own, or the caller's."""
    if own:
        with _pg.read_only(conn):
            yield conn
    else:
        yield conn


def read_state(conn: Connection, tables: LedgerTables, chain: str) -> StoredState:
    """The chain's state row and config row, in one statement.

    Raises:
        ValueError: There is no such chain.
    """
    check_chain(chain)
    state, config = tables.state, tables.config
    row = conn.execute(
        select(
            state.c.incarnation,
            state.c.size,
            state.c.root,
            state.c.frontier,
            state.c.last_appended_at,
            config.c.chain.label("config_chain"),
            config.c.reason_codes,
            config.c.protected_types,
            config.c.precondition,
            config.c.detect_restores,
            config.c.recorded_seq,
        )
        .select_from(state.outerjoin(config, config.c.chain == state.c.chain))
        .where(state.c.chain == chain)
    ).one_or_none()
    if row is None:
        raise ValueError(f"there is no ledger chain named {chain!r}")
    stored_config: ChainConfig | None = None
    if row.config_chain is not None:
        try:
            stored_config = ChainConfig(
                reason_codes=tuple(row.reason_codes),
                protected_types=tuple(row.protected_types),
                precondition=row.precondition,
                detect_restores=row.detect_restores,
            )
        except (ValueError, TypeError):
            stored_config = None
    return StoredState(
        incarnation=int(row.incarnation),
        size=int(row.size),
        root=bytes(row.root),
        frontier=tuple(bytes(h) for h in row.frontier),
        last_appended_at=row.last_appended_at,
        config=stored_config,
        config_valid=stored_config is not None,
        recorded_seq=None if row.recorded_seq is None else int(row.recorded_seq),
    )


def _entry_select(tables: LedgerTables, chain: str) -> Select[Any]:
    entry = tables.entry
    return select(
        entry.c.seq,
        entry.c.incarnation,
        entry.c.entry_id,
        entry.c.type,
        entry.c.type_version,
        entry.c.declared_at,
        entry.c.actor,
        entry.c.appended_at,
        read_exactly(entry.c.attributes),
        entry.c.body,
        entry.c.leaf_hash,
    ).where(entry.c.chain == chain)


def _payload(
    conn: Connection, tables: LedgerTables, chain: str, first: int, last: int
) -> dict[int, list[StoredPayload]]:
    payload = tables.payload
    rows = conn.execute(
        select(payload.c.seq, payload.c.group_name, payload.c.salt, payload.c.value)
        .where(
            payload.c.chain == chain,
            payload.c.seq >= first,
            payload.c.seq <= last,
        )
        .order_by(payload.c.seq, payload.c.group_name)
    ).all()
    out: dict[int, list[StoredPayload]] = {}
    for row in rows:
        out.setdefault(int(row.seq), []).append(
            StoredPayload(str(row.group_name), bytes(row.salt), bytes(row.value))
        )
    return out


def _stored_entry(row: Any, payload: Iterable[StoredPayload] = ()) -> StoredEntry:
    return StoredEntry(
        seq=int(row.seq),
        incarnation=int(row.incarnation),
        entry_id=row.entry_id,
        type=str(row.type),
        type_version=int(row.type_version),
        declared_at=row.declared_at,
        actor=row.actor,
        appended_at=row.appended_at,
        attributes=row.attributes,
        body=bytes(row.body),
        leaf_hash=bytes(row.leaf_hash),
        payload=tuple(payload),
    )


def read_entries(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    *,
    after: int,
    through: int,
    chunk_rows: int,
    own: bool,
) -> Iterator[StoredEntry]:
    """The entries with ``after < seq <= through``, in ``seq`` order.

    Each chunk of ``chunk_rows`` entries is read with its payload rows in
    one transaction, and handed over after it ended.
    """
    entry = tables.entry
    while after < through:
        with reading(conn, own):
            rows = conn.execute(
                _entry_select(tables, chain)
                .where(entry.c.seq > after, entry.c.seq <= through)
                .order_by(entry.c.seq)
                .limit(chunk_rows)
            ).all()
            payload = (
                _payload(conn, tables, chain, int(rows[0].seq), int(rows[-1].seq))
                if rows
                else {}
            )
        for row in rows:
            yield _stored_entry(row, payload.get(int(row.seq), ()))
        if len(rows) < chunk_rows:
            return
        after = int(rows[-1].seq)


def read_entry(
    conn: Connection, tables: LedgerTables, chain: str, seq: int, *, own: bool
) -> StoredEntry | None:
    """The entry at ``seq`` with its payload rows, or ``None``."""
    entry = tables.entry
    with reading(conn, own):
        row = conn.execute(
            _entry_select(tables, chain).where(entry.c.seq == seq)
        ).one_or_none()
        if row is None:
            return None
        payload = _payload(conn, tables, chain, seq, seq)
    return _stored_entry(row, payload.get(seq, ()))


def read_latest_of_types(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    types: Iterable[str],
    *,
    through: int,
    own: bool,
) -> StoredEntry | None:
    """The entry of one of ``types`` with the highest ``seq <= through``."""
    entry = tables.entry
    with reading(conn, own):
        row = conn.execute(
            _entry_select(tables, chain)
            .where(entry.c.seq <= through, entry.c.type.in_(list(types)))
            .order_by(entry.c.seq.desc())
            .limit(1)
        ).one_or_none()
    return None if row is None else _stored_entry(row)


def read_of_type_after(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    entry_type: str,
    *,
    after: int,
    chunk_rows: int,
    own: bool,
    through: int | None = None,
) -> Iterator[StoredEntry]:
    """The entries of ``entry_type`` with a ``seq`` above ``after`` (and up
    to ``through``), in order."""
    entry = tables.entry
    while True:
        query = _entry_select(tables, chain).where(
            entry.c.seq > after, entry.c.type == entry_type
        )
        if through is not None:
            query = query.where(entry.c.seq <= through)
        with reading(conn, own):
            rows = conn.execute(query.order_by(entry.c.seq).limit(chunk_rows)).all()
        yield from (_stored_entry(row) for row in rows)
        if len(rows) < chunk_rows:
            return
        after = int(rows[-1].seq)


def read_of_type_before(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    entry_type: str,
    *,
    through: int,
    chunk_rows: int,
    own: bool,
) -> Iterator[StoredEntry]:
    """The entries of ``entry_type`` with a ``seq`` up to ``through``, newest
    first."""
    entry = tables.entry
    while through > 0:
        query = _entry_select(tables, chain).where(
            entry.c.seq <= through, entry.c.type == entry_type
        )
        with reading(conn, own):
            rows = conn.execute(
                query.order_by(entry.c.seq.desc()).limit(chunk_rows)
            ).all()
        yield from (_stored_entry(row) for row in rows)
        if len(rows) < chunk_rows:
            return
        through = int(rows[-1].seq) - 1


def read_level(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    level: int,
    *,
    first: int,
    stop: int,
    chunk_rows: int,
    own: bool,
) -> Iterator[tuple[int, bytes]]:
    """The stored nodes of one level with ``first <= index < stop``, in order."""
    node = tables.node
    index = node.c["index"]
    while first < stop:
        with reading(conn, own):
            rows = conn.execute(
                select(index, node.c.hash)
                .where(
                    node.c.chain == chain,
                    node.c.level == level,
                    index >= first,
                    index < stop,
                )
                .order_by(index)
                .limit(chunk_rows)
            ).all()
        for row in rows:
            yield int(row[0]), bytes(row[1])
        if len(rows) < chunk_rows:
            return
        first = int(rows[-1][0]) + 1


def read_positions(
    conn: Connection, tables: LedgerTables, chain: str, positions: Iterable[Position]
) -> dict[Position, bytes]:
    """The stored hashes at ``positions``: leaves from the entries, the rest
    from the node table. Missing ones are left out."""
    wanted = set(positions)
    leaves = sorted(index + 1 for level, index in wanted if level == 0)
    nodes = sorted(p for p in wanted if p[0] > 0)
    out: dict[Position, bytes] = {}
    entry, node = tables.entry, tables.node
    if leaves:
        for seq, leaf in conn.execute(
            select(entry.c.seq, entry.c.leaf_hash).where(
                entry.c.chain == chain, entry.c.seq.in_(leaves)
            )
        ):
            out[0, int(seq) - 1] = bytes(leaf)
    if nodes:
        for level, index, digest in conn.execute(
            select(node.c.level, node.c["index"], node.c.hash).where(
                node.c.chain == chain,
                tuple_(node.c.level, node.c["index"]).in_(nodes),
            )
        ):
            out[int(level), int(index)] = bytes(digest)
    return out
