"""Positions in a chain's tree, and proofs over it, without a database.

Node ``(level, index)`` is the tree hash of leaves ``[index * 2**level,
(index + 1) * 2**level)``, by 0-based leaf index (``seq - 1``); level 0 is
an entry's leaf hash. Nothing here imports SQLAlchemy.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_trail.integrity import _merkle
from audit_trail.ledger._display import readable_repr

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


@dataclass(frozen=True)
class InclusionProof:
    """An RFC 9162 inclusion proof of one entry in a tree of a chain.

    Check it with ``verify(root)``, giving the root of a head of ``size``
    you trust, never ``self.root``.

    Attributes:
        chain: The chain.
        seq: The entry's ``seq``; its leaf index is ``seq - 1``.
        size: The size of the tree.
        leaf_hash: The entry's stored leaf hash.
        root: The root of the tree of ``size``, from the stored nodes.
        path: The proof, nearest the leaf first.
    """

    chain: str
    seq: int
    size: int
    leaf_hash: bytes
    root: bytes
    path: tuple[bytes, ...]

    def __repr__(self) -> str:
        return readable_repr(self)

    def verify(self, root: bytes, leaf_hash: bytes | None = None) -> bool:
        """Check that the entry is in the tree of ``size`` whose root is
        ``root``, by RFC 9162 section 2.1.3.2.

        Args:
            root: The root of a head of ``size`` you trust.
            leaf_hash: The entry's leaf hash as you hold it, such as the
                ``Head`` its append returned; ``self.leaf_hash`` by default.

        Returns:
            ``True`` when the proof leads from the leaf to ``root``; never
            raises, malformed input gives ``False``.
        """
        leaf = self.leaf_hash if leaf_hash is None else leaf_hash
        return _merkle.verify_inclusion(
            leaf, self.seq - 1, self.size, list(self.path), root
        )


@dataclass(frozen=True)
class ConsistencyProof:
    """An RFC 9162 consistency proof between two sizes of a chain's tree.

    Check it with ``verify(old_root, new_root)``, giving the roots of heads
    you trust, never ``self.old_root`` and ``self.new_root``.

    Attributes:
        chain: The chain.
        old_size: The smaller size.
        new_size: The larger size.
        old_root: The root of the tree of ``old_size``, from the stored nodes.
        new_root: The root of the tree of ``new_size``, from the stored nodes.
        path: The proof.
    """

    chain: str
    old_size: int
    new_size: int
    old_root: bytes
    new_root: bytes
    path: tuple[bytes, ...]

    def __repr__(self) -> str:
        return readable_repr(self)

    def verify(self, old_root: bytes, new_root: bytes) -> bool:
        """Check that the tree of ``new_size`` with root ``new_root`` extends
        the tree of ``old_size`` with root ``old_root``, by RFC 9162 section
        2.1.4.2.

        Args:
            old_root: The root of a head of ``old_size`` you trust.
            new_root: The root of a head of ``new_size`` you trust.

        Returns:
            ``True`` when the proof holds; never raises, malformed input
            gives ``False``.
        """
        return _merkle.verify_consistency(
            self.old_size, self.new_size, old_root, new_root, list(self.path)
        )
