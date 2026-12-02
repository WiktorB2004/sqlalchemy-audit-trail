"""Positions in a chain's tree, without a database.

Node ``(level, index)`` is the tree hash of leaves ``[index * 2**level,
(index + 1) * 2**level)``, by 0-based leaf index (``seq - 1``); level 0 is
an entry's leaf hash. Nothing here imports SQLAlchemy.
"""

from __future__ import annotations

from audit_trail.integrity import _merkle

Position = tuple[int, int]
"""A node position, ``(level, index)``; level 0 is a leaf."""


def frontier_positions(size: int) -> list[Position]:
    """The positions of the frontier of a tree of ``size``, largest first."""
    positions: list[Position] = []
    start = 0
    for level in reversed(range(size.bit_length())):
        if size >> level & 1:
            positions.append((level, start >> level))
            start += 1 << level
    return positions


def tree_root(get: _merkle.NodeGetter, size: int) -> bytes:
    """The root of the tree of ``size``, from the nodes of its frontier."""
    hashes = tuple(get(level, index) for level, index in frontier_positions(size))
    return _merkle.root(_merkle.Frontier(size, hashes))


def span(position: Position) -> tuple[int, int]:
    """The leaves ``[start, end)`` a node covers."""
    level, index = position
    return index << level, (index + 1) << level
