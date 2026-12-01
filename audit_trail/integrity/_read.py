"""Readers that page through the block table and the audit rows.

Both read in chunks, each in a short ``READ ONLY`` transaction of its own
or in the caller's transaction, and keyset-paged: blocks by ``seq``, rows by
``(xid, id)``. Neither holds one snapshot over the whole read, so neither
holds back vacuum or blocks ``DETACH ... CONCURRENTLY``.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterator, Sequence
from typing import Any

from sqlalchemy import ColumnElement, Connection, Table, bindparam, select, tuple_

from audit_trail import _pg
from audit_trail.integrity import _schema
from audit_trail.integrity._types import Xid8, read_exactly
from audit_trail.integrity._verify import StoredBlock


def read_blocks(
    conn: Connection,
    block: Table,
    *,
    after: int = 0,
    through: int | None = None,
    kinds: Collection[str] | None = None,
    own_transactions: bool = True,
) -> Iterator[StoredBlock]:
    """The blocks after ``after``, in ``seq`` order.

    Args:
        conn: The connection.
        block: The block table.
        after: Read the blocks with a higher ``seq``.
        through: Stop after this ``seq``; ``None`` reads to the end.
        kinds: Only blocks of these kinds; ``None`` for every kind.
        own_transactions: Read each page of ``BLOCK_CHUNK_ROWS`` blocks in a
            ``READ ONLY`` transaction of its own; ``False`` reads in the
            caller's transaction.
    """
    columns = (
        block.c.seq,
        block.c.kind,
        block.c.body,
        block.c.prev_hash,
        block.c.block_hash,
        block.c.sealed_at,
        block.c.signature,
        block.c.key_id,
        block.c.alg,
        block.c.retired_partition,
    )
    while True:
        statement = select(*columns).where(block.c.seq > after)
        if through is not None:
            statement = statement.where(block.c.seq <= through)
        if kinds is not None:
            statement = statement.where(block.c.kind.in_(list(kinds)))
        statement = statement.order_by(block.c.seq).limit(_schema.BLOCK_CHUNK_ROWS)
        if own_transactions:
            with _pg.read_only(conn):
                rows = conn.execute(statement).all()
        else:
            rows = conn.execute(statement).all()
        for row in rows:
            yield StoredBlock(
                int(row.seq),
                str(row.kind),
                bytes(row.body),
                bytes(row.prev_hash),
                bytes(row.block_hash),
                row.sealed_at,
                None if row.signature is None else bytes(row.signature),
                row.key_id,
                row.alg,
                row.retired_partition,
            )
        if len(rows) < _schema.BLOCK_CHUNK_ROWS:
            return
        after = int(rows[-1].seq)


def keyset_rows(
    conn: Connection,
    table: Table,
    conditions: Sequence[ColumnElement[bool]],
    chunk_rows: int,
    *,
    extra: Sequence[ColumnElement[Any]] = (),
    after_chunk: Callable[[Connection], None] | None = None,
) -> Iterator[dict[str, Any]]:
    """The rows of ``table`` that match ``conditions``, in ``(xid, id)`` order.

    JSON columns are read exactly (``read_exactly``), as the spec requires.

    Read ``chunk_rows`` at a time, each chunk in a ``READ ONLY`` transaction
    of its own, after the last ``(xid, id)`` of the chunk before; so at most
    one chunk is held at a time.

    Args:
        conn: The connection, not in a transaction.
        table: An audit table, or one partition of it.
        conditions: The rows wanted.
        chunk_rows: Rows per chunk, at least 1.
        extra: More columns to select besides those of ``table``.
        after_chunk: Called in each chunk's transaction after its rows were
            read, before they are handed over.
    """
    xid, row_id = table.c[_schema.XID], table.c.id
    last: tuple[int, int] | None = None
    while True:
        statement = select(*map(read_exactly, table.c), *extra).where(*conditions)
        if last is not None:
            statement = statement.where(
                tuple_(xid, row_id)
                > tuple_(
                    bindparam("last_xid", last[0], type_=Xid8()),
                    bindparam("last_id", last[1]),
                )
            )
        statement = statement.order_by(xid, row_id).limit(chunk_rows)
        with _pg.read_only(conn):
            rows = [dict(row) for row in conn.execute(statement).mappings()]
            if after_chunk is not None:
                after_chunk(conn)
        yield from rows
        if len(rows) < chunk_rows:
            return
        last = (int(rows[-1][_schema.XID]), int(rows[-1]["id"]))
