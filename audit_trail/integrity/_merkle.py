"""The RFC 6962 Merkle tree hash, stored nodes and proofs.

Leaves are hashed by the caller (``_commit.leaf_hash``, with its ``0x00``
prefix); inner nodes are ``SHA-256(0x01 || left || right)``.

Stored nodes: node ``(level, index)`` is the tree hash of leaves
``[index * 2**level, (index + 1) * 2**level)``. Level 0 is the leaf hash, and
a node is stored once its subtree is complete, by the append that adds its
last leaf. Proofs are built from those nodes alone and follow RFC 9162,
sections 2.1.3 (inclusion) and 2.1.4 (consistency).
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass

HASH_SIZE = 32
#: The largest tree size, so that sizes fit a PostgreSQL ``bigint``.
MAX_SIZE = 2**63 - 1
#: The tree hash of no leaves, ``SHA-256("")``.
EMPTY_ROOT = hashlib.sha256(b"").digest()

#: ``get(level, index)`` returns the stored node ``(level, index)``.
NodeGetter = Callable[[int, int], bytes]


def node_hash(left: bytes, right: bytes) -> bytes:
    """The RFC 6962 hash of an inner node."""
    return hashlib.sha256(b"\x01" + left + right).digest()


class MerkleTree:
    """The RFC 6962 Merkle tree hash of leaves added one at a time.

    Holds one hash per set bit of the leaf count, so memory is O(log n)
    however many leaves a segment has.
    """

    def __init__(self) -> None:
        self.size = 0
        # (leaf count, hash) of perfect subtrees, largest first.
        self._stack: list[tuple[int, bytes]] = []

    def add(self, leaf: bytes) -> None:
        """Append a leaf hash (from ``leaf_hash``)."""
        self.size += 1
        count, digest = 1, leaf
        while self._stack and self._stack[-1][0] == count:
            left_count, left = self._stack.pop()
            count, digest = left_count + count, node_hash(left, digest)
        self._stack.append((count, digest))

    def root(self) -> bytes:
        """The tree hash; ``SHA-256("")`` for no leaves, as RFC 6962 has it."""
        if not self._stack:
            return hashlib.sha256(b"").digest()
        digest = self._stack[-1][1]
        for _count, left in reversed(self._stack[:-1]):
            digest = node_hash(left, digest)
        return digest


def merkle_root(leaves: Iterable[bytes]) -> bytes:
    """The RFC 6962 Merkle tree hash of a sequence of leaf hashes."""
    tree = MerkleTree()
    for leaf in leaves:
        tree.add(leaf)
    return tree.root()


@dataclass(frozen=True, slots=True)
class Node:
    """Stored node ``(level, index)``: the hash of leaves
    ``[index * 2**level, (index + 1) * 2**level)``."""

    level: int
    index: int
    hash: bytes


@dataclass(frozen=True)
class Frontier:
    """The complete subtrees that make up a tree of ``size`` leaves.

    One hash per set bit of ``size``, largest subtree first. They are the
    stored nodes of the frontier, as ``nodes()`` lists them.
    """

    size: int = 0
    hashes: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        if not _is_size(self.size):
            raise ValueError(f"frontier size out of range: {self.size!r}")
        if len(self.hashes) != self.size.bit_count():
            raise ValueError("a frontier holds one hash per set bit of its size")
        if not all(_is_hash(h) for h in self.hashes):
            raise ValueError("frontier hashes are 32 bytes")

    def nodes(self) -> list[Node]:
        """The frontier as stored nodes, largest first."""
        out: list[Node] = []
        start = 0
        levels = [
            b for b in reversed(range(self.size.bit_length())) if self.size >> b & 1
        ]
        for level, digest in zip(levels, self.hashes, strict=True):
            out.append(Node(level, start >> level, digest))
            start += 1 << level
        return out


def append(frontier: Frontier, leaf: bytes) -> tuple[Frontier, list[Node]]:
    """Append a leaf hash to a frontier.

    Returns the new frontier and the nodes the leaf completes, lowest level
    first: the leaf itself as ``(0, old size)``, then every subtree it
    closes. ``ValueError`` for a leaf that is not 32 bytes or a full tree.
    """
    if not _is_hash(leaf):
        raise ValueError("a leaf hash is 32 bytes")
    index = frontier.size
    if index == MAX_SIZE:
        raise ValueError("the tree is full")
    closed = [Node(0, index, leaf)]
    hashes = list(frontier.hashes)
    digest = leaf
    level = 0
    while index >> level & 1:
        digest = node_hash(hashes.pop(), digest)
        level += 1
        closed.append(Node(level, index >> level, digest))
    hashes.append(digest)
    return Frontier(index + 1, tuple(hashes)), closed


def root(frontier: Frontier) -> bytes:
    """The tree hash of a frontier; ``SHA-256("")`` for the empty tree."""
    if not frontier.hashes:
        return EMPTY_ROOT
    digest = frontier.hashes[-1]
    for left in reversed(frontier.hashes[:-1]):
        digest = node_hash(left, digest)
    return digest


def encode_frontier(frontier: Frontier) -> bytes:
    """The stored form of a frontier: the size, then the hashes.

    The size is 8 bytes, unsigned big-endian (``int8send(size)`` in SQL),
    followed by its ``popcount(size)`` hashes of 32 bytes, largest subtree
    first. Hash ``k`` (from 0) is ``substring(f from 9 + 32 * k for 32)``.
    """
    return frontier.size.to_bytes(8, "big") + b"".join(frontier.hashes)


def decode_frontier(data: bytes) -> Frontier:
    """Parse ``encode_frontier`` output; ``ValueError`` if it is malformed."""
    if not isinstance(data, bytes) or len(data) < 8:
        raise ValueError("a frontier is at least 8 bytes")
    size = int.from_bytes(data[:8], "big")
    if size > MAX_SIZE:
        raise ValueError(f"frontier size out of range: {size}")
    body = data[8:]
    if len(body) != HASH_SIZE * size.bit_count():
        raise ValueError("a frontier holds 32 bytes per set bit of its size")
    hashes = tuple(body[i : i + HASH_SIZE] for i in range(0, len(body), HASH_SIZE))
    return Frontier(size, hashes)


def _split(n: int) -> int:
    """The largest power of two below ``n`` (``n >= 2``), where RFC 9162 splits."""
    return 1 << ((n - 1).bit_length() - 1)


def _subtree(get: NodeGetter, start: int, end: int) -> bytes:
    """``MTH(D[start:end])`` from stored nodes.

    ``start`` is a multiple of ``_split(end - start) * 2`` for every range a
    proof asks for, so each part is a stored node.
    """
    n = end - start
    if n & (n - 1) == 0:
        level = n.bit_length() - 1
        digest = get(level, start >> level)
        if not _is_hash(digest):
            raise ValueError(f"node ({level}, {start >> level}) is not 32 bytes")
        return digest
    k = _split(n)
    return node_hash(_subtree(get, start, start + k), _subtree(get, start + k, end))


def _check_size(value: int, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    if not 0 <= value <= MAX_SIZE:
        raise ValueError(f"{name} out of range: {value}")


def inclusion_proof(index: int, size: int, get: NodeGetter) -> list[bytes]:
    """The RFC 9162 inclusion proof of leaf ``index`` in the tree of ``size``.

    ``PATH(index, D[0:size])``, nearest the leaf first. ``get`` is asked
    only for complete subtrees of that tree, O(log size) of them.
    ``ValueError`` unless ``0 <= index < size``; ``TypeError`` for a
    non-integer; whatever ``get`` raises.
    """
    _check_size(index, "index")
    _check_size(size, "size")
    if index >= size:
        raise ValueError(f"index {index} is not below size {size}")
    path: list[bytes] = []
    start, end = 0, size
    while end - start > 1:
        k = _split(end - start)
        if index < start + k:
            path.append(_subtree(get, start + k, end))
            end = start + k
        else:
            path.append(_subtree(get, start, start + k))
            start += k
    path.reverse()
    return path


def consistency_proof(old_size: int, new_size: int, get: NodeGetter) -> list[bytes]:
    """The RFC 9162 consistency proof between trees of two sizes.

    ``PROOF(old_size, D[0:new_size])``, empty when ``old_size`` is 0 or
    equals ``new_size``. ``get`` is asked only for complete subtrees of the
    new tree. ``ValueError`` unless ``0 <= old_size <= new_size``;
    ``TypeError`` for a non-integer; whatever ``get`` raises.
    """
    _check_size(old_size, "old_size")
    _check_size(new_size, "new_size")
    if old_size > new_size:
        raise ValueError(f"old_size {old_size} is above new_size {new_size}")
    if old_size in (0, new_size):
        return []
    # SUBPROOF(m, D[start:end], whole), unrolled. Each step appends the node
    # that the recursion adds after its inner result, so the path is built
    # outside in and reversed at the end.
    path: list[bytes] = []
    m, start, end, whole = old_size, 0, new_size, True
    while m != end - start:
        k = _split(end - start)
        if m <= k:
            path.append(_subtree(get, start + k, end))
            end = start + k
        else:
            path.append(_subtree(get, start, start + k))
            start += k
            m -= k
            whole = False
    if not whole:
        path.append(_subtree(get, start, end))
    path.reverse()
    return path


def _is_hash(value: object) -> bool:
    return isinstance(value, bytes) and len(value) == HASH_SIZE


def _is_size(value: object) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= MAX_SIZE
    )


def _is_path(proof: object) -> bool:
    return isinstance(proof, list | tuple) and all(_is_hash(p) for p in proof)


def _shift_to_odd(fn: int, sn: int) -> tuple[int, int]:
    """Shift both right until ``fn`` is odd or 0."""
    while fn and not fn & 1:
        fn >>= 1
        sn >>= 1
    return fn, sn


def verify_inclusion(
    leaf_hash: bytes, index: int, size: int, proof: Sequence[bytes], root: bytes
) -> bool:
    """Check an inclusion proof, by RFC 9162 section 2.1.3.2.

    Never raises: malformed input (a wrong type, a hash that is not 32
    bytes, a size out of range, a proof of the wrong length) gives
    ``False``. ``proof`` is a list or tuple.
    """
    if not (
        _is_hash(leaf_hash)
        and _is_size(index)
        and _is_size(size)
        and _is_path(proof)
        and _is_hash(root)
    ):
        return False
    if index >= size:
        return False
    fn, sn = index, size - 1
    r = leaf_hash
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            fn, sn = _shift_to_odd(fn, sn)
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(r, root)


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Check a consistency proof, by RFC 9162 section 2.1.4.2.

    Equal sizes take an empty proof and equal roots; an old size of 0 takes
    an empty proof and ``SHA-256("")`` as the old root. Never raises:
    malformed input gives ``False``, as for ``verify_inclusion``.
    """
    if not (
        _is_size(old_size)
        and _is_size(new_size)
        and _is_hash(old_root)
        and _is_hash(new_root)
        and _is_path(proof)
    ):
        return False
    if old_size > new_size:
        return False
    if old_size == 0:
        return not proof and hmac.compare_digest(old_root, EMPTY_ROOT)
    if old_size == new_size:
        return not proof and hmac.compare_digest(old_root, new_root)
    if not proof:
        return False
    path = list(proof)
    if old_size & (old_size - 1) == 0:
        path.insert(0, old_root)
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            fn, sn = _shift_to_odd(fn, sn)
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return (
        sn == 0
        and hmac.compare_digest(fr, old_root)
        and hmac.compare_digest(sr, new_root)
    )
