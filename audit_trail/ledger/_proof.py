"""Inclusion and consistency proofs served from a chain's stored nodes.

A proof takes O(log n) stored hashes: the leaves from ``audit_ledger_entry``,
the closed subtrees from ``audit_ledger_node``. Each call works out which
it needs, reads them in one statement, and builds the proof with the RFC
9162 functions of ``integrity._merkle``. The root of an older size is
rebuilt the same way, from the stored nodes of its frontier.

What a client trusts is its own head, ``(size, root)``: it checks a proof
against that root, never against the root the proof carries.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from sqlalchemy import Connection

from audit_trail.integrity import _merkle
from audit_trail.ledger._permissions import explains_permissions
from audit_trail.ledger._read import Position, read_positions, read_state, reading
from audit_trail.ledger._schema import LedgerTables
from audit_trail.ledger._tree import ConsistencyProof as ConsistencyProof
from audit_trail.ledger._tree import InclusionProof as InclusionProof
from audit_trail.ledger._tree import frontier_positions as frontier_positions
from audit_trail.ledger._tree import tree_root

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection

_PLACEHOLDER = bytes(_merkle.HASH_SIZE)


def needed(build: Callable[[_merkle.NodeGetter], object]) -> set[Position]:
    """The positions ``build`` asks its getter for."""
    asked: set[Position] = set()

    def record(level: int, index: int) -> bytes:
        asked.add((level, index))
        return _PLACEHOLDER

    build(record)
    return asked


class _Stored:
    """A getter over hashes read beforehand."""

    def __init__(self, chain: str, hashes: dict[Position, bytes]) -> None:
        self.chain = chain
        self.hashes = hashes

    def __call__(self, level: int, index: int) -> bytes:
        try:
            return self.hashes[level, index]
        except KeyError:
            raise ValueError(
                f"ledger chain {self.chain!r} has no stored node ({level}, {index}); "
                "run verify"
            ) from None


def _check_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    return value


def _bounded(size: int | None, current: int, name: str) -> int:
    if size is None:
        return current
    _check_int(size, name)
    if size > current:
        raise ValueError(f"{name} {size} is above the chain's size {current}")
    return size


def serve_inclusion(
    conn: Connection, tables: LedgerTables, chain: str, seq: int, size: int
) -> InclusionProof:
    """``inclusion_proof`` for known bounds, in the caller's transaction."""
    index = seq - 1

    def build(get: _merkle.NodeGetter) -> tuple[list[bytes], bytes, bytes]:
        path = _merkle.inclusion_proof(index, size, get)
        return path, tree_root(get, size), get(0, index)

    get = _Stored(chain, read_positions(conn, tables, chain, needed(build)))
    path, root, leaf = build(get)
    return InclusionProof(chain, seq, size, leaf, root, tuple(path))


def serve_consistency(
    conn: Connection, tables: LedgerTables, chain: str, old_size: int, new_size: int
) -> ConsistencyProof:
    """``consistency_proof`` for known bounds, in the caller's transaction."""

    def build(get: _merkle.NodeGetter) -> tuple[list[bytes], bytes, bytes]:
        path = _merkle.consistency_proof(old_size, new_size, get)
        return path, tree_root(get, old_size), tree_root(get, new_size)

    get = _Stored(chain, read_positions(conn, tables, chain, needed(build)))
    path, old_root, new_root = build(get)
    return ConsistencyProof(chain, old_size, new_size, old_root, new_root, tuple(path))


@explains_permissions
def inclusion_proof(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    seq: int,
    size: int | None = None,
) -> InclusionProof:
    """The inclusion proof of the entry at ``seq`` in the tree of ``size``.

    Reads the state row and O(log size) stored hashes, in a ``READ ONLY``
    transaction of its own, or in the connection's when it has one.

    Args:
        conn: The connection; a role that can read the ledger tables.
        tables: The ledger tables.
        chain: The chain.
        seq: The entry's ``seq``, from 1.
        size: The tree's size, at least ``seq``; the chain's current size
            by default.

    Returns:
        The proof, with the leaf hash and the root of that size.

    Raises:
        ValueError: There is no such chain, ``seq`` is not in ``[1, size]``,
            ``size`` is above the chain's size, or a stored node is missing.
        TypeError: ``seq`` or ``size`` is not an int.
    """
    _check_int(seq, "seq")
    with reading(conn, not conn.in_transaction()):
        current = read_state(conn, tables, chain).size
        size = _bounded(size, current, "size")
        if not 1 <= seq <= size:
            raise ValueError(f"seq {seq} is not in [1, {size}]")
        return serve_inclusion(conn, tables, chain, seq, size)


@explains_permissions
def consistency_proof(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    old_size: int,
    new_size: int | None = None,
) -> ConsistencyProof:
    """The consistency proof from the tree of ``old_size`` to ``new_size``.

    Reads as ``inclusion_proof`` does. The proof is empty when ``old_size``
    is 0 or equals ``new_size``.

    Args:
        conn: The connection; a role that can read the ledger tables.
        tables: The ledger tables.
        chain: The chain.
        old_size: The smaller size, 0 or more.
        new_size: The larger size; the chain's current size by default.

    Returns:
        The proof, with the roots of both sizes.

    Raises:
        ValueError: There is no such chain, ``old_size`` is negative or
            above ``new_size``, ``new_size`` is above the chain's size, or a
            stored node is missing.
        TypeError: A size is not an int.
    """
    _check_int(old_size, "old_size")
    with reading(conn, not conn.in_transaction()):
        current = read_state(conn, tables, chain).size
        new_size = _bounded(new_size, current, "new_size")
        if not 0 <= old_size <= new_size:
            raise ValueError(f"old_size {old_size} is not in [0, {new_size}]")
        return serve_consistency(conn, tables, chain, old_size, new_size)


@explains_permissions
async def ainclusion_proof(
    conn: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    seq: int,
    size: int | None = None,
) -> InclusionProof:
    """Async ``inclusion_proof``, on an ``AsyncConnection``; the same arguments."""
    return await conn.run_sync(
        lambda sync_conn: inclusion_proof(sync_conn, tables, chain, seq, size)
    )


@explains_permissions
async def aconsistency_proof(
    conn: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    old_size: int,
    new_size: int | None = None,
) -> ConsistencyProof:
    """Async ``consistency_proof``, on an ``AsyncConnection``; the same arguments."""
    return await conn.run_sync(
        lambda sync_conn: consistency_proof(
            sync_conn, tables, chain, old_size, new_size
        )
    )
