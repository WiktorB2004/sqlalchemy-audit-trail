"""Stored Merkle nodes, the frontier, and RFC 9162 proofs."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from audit_trail.integrity._merkle import (
    EMPTY_ROOT,
    MAX_SIZE,
    Frontier,
    MerkleTree,
    Node,
    append,
    consistency_proof,
    decode_frontier,
    encode_frontier,
    inclusion_proof,
    merkle_root,
    node_hash,
    root,
    verify_consistency,
    verify_inclusion,
)
from tests.unit.merkle_vectors import DIRECTORY, build, leaf


def load(name: str) -> Any:
    return json.loads((DIRECTORY / name).read_text(encoding="utf-8"))


def unhex(values: Sequence[str]) -> list[bytes]:
    return [bytes.fromhex(v) for v in values]


# RFC 9162 section 2.1, written recursively over the leaves.


def split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: Sequence[bytes]) -> bytes:
    if not leaves:
        return EMPTY_ROOT
    if len(leaves) == 1:
        return leaves[0]
    k = split(len(leaves))
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def path(m: int, leaves: Sequence[bytes]) -> list[bytes]:
    n = len(leaves)
    if n == 1:
        return []
    k = split(n)
    if m < k:
        return [*path(m, leaves[:k]), mth(leaves[k:])]
    return [*path(m - k, leaves[k:]), mth(leaves[:k])]


def subproof(m: int, leaves: Sequence[bytes], whole: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if whole else [mth(leaves)]
    k = split(n)
    if m <= k:
        return [*subproof(m, leaves[:k], whole), mth(leaves[k:])]
    return [*subproof(m - k, leaves[k:], False), mth(leaves[:k])]


def proof(m: int, leaves: Sequence[bytes]) -> list[bytes]:
    if m in (0, len(leaves)):
        return []
    return subproof(m, leaves, True)


class Nodes:
    """Nodes stored as ``append`` closes them; counts the lookups."""

    def __init__(self, leaves: Sequence[bytes]) -> None:
        self.nodes: dict[tuple[int, int], bytes] = {}
        self.frontier = Frontier()
        self.calls = 0
        for value in leaves:
            self.frontier, closed = append(self.frontier, value)
            for node in closed:
                assert (node.level, node.index) not in self.nodes
                self.nodes[node.level, node.index] = node.hash

    def get(self, level: int, index: int) -> bytes:
        self.calls += 1
        return self.nodes[level, index]


def leaves_of(n: int) -> list[bytes]:
    return [leaf(i) for i in range(n)]


# Vectors.


def test_the_vectors_on_disk_are_the_ones_built() -> None:
    built = build()
    assert sorted(p.name for p in DIRECTORY.iterdir()) == sorted(built)
    for name, data in built.items():
        hint = f"{name} differs; run: uv run python -m tests.unit.merkle_vectors"
        assert (DIRECTORY / name).read_bytes() == data, hint


def test_tree_vectors() -> None:
    cases = load("trees.json")["trees"]
    assert [c["size"] for c in cases][:65] == list(range(65))
    for case in cases:
        n = case["size"]
        leaves = leaves_of(n)
        assert bytes.fromhex(case["root"]) == merkle_root(leaves)
        frontier = decode_frontier(bytes.fromhex(case["frontier"]))
        assert frontier.size == n
        assert root(frontier) == merkle_root(leaves)
        if n <= 64:
            assert frontier == Nodes(leaves).frontier
        for level, index, digest in case.get("closed", []):
            start = index << level
            assert bytes.fromhex(digest) == mth(leaves[start : start + (1 << level)])


def test_inclusion_vectors() -> None:
    cases = load("inclusion.json")["proofs"]
    sizes = {(c["index"], c["size"]) for c in cases}
    assert {(i, n) for n in range(1, 17) for i in range(n)} <= sizes
    for case in cases:
        i, n = case["index"], case["size"]
        expected = unhex(case["proof"])
        if n <= 1025:
            assert expected == path(i, leaves_of(n))
        assert verify_inclusion(
            bytes.fromhex(case["leaf_hash"]),
            i,
            n,
            expected,
            bytes.fromhex(case["root"]),
        )


def test_consistency_vectors() -> None:
    cases = load("consistency.json")["proofs"]
    pairs = {(c["old_size"], c["new_size"]) for c in cases}
    assert {(m, n) for n in range(17) for m in range(n + 1)} <= pairs
    for case in cases:
        m, n = case["old_size"], case["new_size"]
        expected = unhex(case["proof"])
        if n <= 1025:
            assert expected == proof(m, leaves_of(n))
        assert verify_consistency(
            m,
            n,
            bytes.fromhex(case["old_root"]),
            bytes.fromhex(case["new_root"]),
            expected,
        )


def test_bad_vectors_are_rejected() -> None:
    document = load("bad.json")
    assert len(document["inclusion"]) >= 10
    assert len(document["consistency"]) >= 10
    for case in document["inclusion"]:
        assert not verify_inclusion(
            bytes.fromhex(case["leaf_hash"]),
            case["index"],
            case["size"],
            unhex(case["proof"]),
            bytes.fromhex(case["root"]),
        ), case["name"]
    for case in document["consistency"]:
        assert not verify_consistency(
            case["old_size"],
            case["new_size"],
            bytes.fromhex(case["old_root"]),
            bytes.fromhex(case["new_root"]),
            unhex(case["proof"]),
        ), case["name"]


# The node layout and the frontier.


def test_append_closes_each_node_once_with_its_subtree_hash() -> None:
    leaves = leaves_of(40)
    store = Nodes(leaves)
    assert len(store.nodes) == 2 * 40 - (40).bit_count()
    for (level, index), digest in store.nodes.items():
        start = index << level
        assert start + (1 << level) <= 40
        assert digest == mth(leaves[start : start + (1 << level)])


def test_append_returns_the_leaf_then_the_closed_nodes() -> None:
    frontier = Frontier()
    for i in range(7):
        frontier, _ = append(frontier, leaf(i))
    frontier, closed = append(frontier, leaf(7))
    leaves = leaves_of(8)
    assert closed == [
        Node(0, 7, leaf(7)),
        Node(1, 3, mth(leaves[6:8])),
        Node(2, 1, mth(leaves[4:8])),
        Node(3, 0, mth(leaves)),
    ]
    assert frontier == Frontier(8, (mth(leaves),))
    assert frontier.nodes() == [Node(3, 0, mth(leaves))]


def test_frontier_nodes_are_largest_first() -> None:
    leaves = leaves_of(13)
    frontier = Nodes(leaves).frontier
    assert frontier.nodes() == [
        Node(3, 0, mth(leaves[:8])),
        Node(2, 2, mth(leaves[8:12])),
        Node(0, 12, leaves[12]),
    ]


def test_frontier_encoding() -> None:
    assert encode_frontier(Frontier()) == bytes(8)
    assert decode_frontier(bytes(8)) == Frontier()
    frontier = Nodes(leaves_of(5)).frontier
    data = encode_frontier(frontier)
    assert data[:8] == (5).to_bytes(8, "big")
    assert data[8:] == frontier.hashes[0] + frontier.hashes[1]
    assert decode_frontier(data) == frontier


@pytest.mark.parametrize(
    "data",
    [
        b"",
        bytes(7),
        bytes(9),
        (1).to_bytes(8, "big"),
        (1).to_bytes(8, "big") + bytes(31),
        (1).to_bytes(8, "big") + bytes(64),
        (3).to_bytes(8, "big") + bytes(32),
        (2**63).to_bytes(8, "big"),
    ],
)
def test_malformed_frontiers_are_refused(data: bytes) -> None:
    with pytest.raises(ValueError, match="frontier"):
        decode_frontier(data)


def test_frontier_checks_its_fields() -> None:
    with pytest.raises(ValueError, match="per set bit"):
        Frontier(1, ())
    with pytest.raises(ValueError, match="32 bytes"):
        Frontier(1, (bytes(31),))
    with pytest.raises(ValueError, match="out of range"):
        Frontier(-1, ())
    with pytest.raises(ValueError, match="32 bytes"):
        append(Frontier(), bytes(31))
    full = Frontier(MAX_SIZE, tuple(bytes(32) for _ in range(63)))
    with pytest.raises(ValueError, match="full"):
        append(full, bytes(32))


def test_empty_frontier_root() -> None:
    assert root(Frontier()) == hashlib.sha256(b"").digest()


@settings(max_examples=60, deadline=None)
@given(n=st.integers(min_value=0, max_value=300))
def test_frontier_append_matches_merkle_tree(n: int) -> None:
    tree = MerkleTree()
    frontier = Frontier()
    for i in range(n):
        tree.add(leaf(i))
        frontier, _ = append(frontier, leaf(i))
        assert root(frontier) == tree.root()
        assert decode_frontier(encode_frontier(frontier)) == frontier
    assert frontier.size == tree.size == n


# Proofs.


@settings(max_examples=200, deadline=None)
@given(data=st.data(), n=st.integers(min_value=1, max_value=200))
def test_inclusion_proof_from_nodes_equals_proof_from_leaves(
    data: st.DataObject, n: int
) -> None:
    leaves = leaves_of(n)
    store = Nodes(leaves)
    i = data.draw(st.integers(min_value=0, max_value=n - 1))
    got = inclusion_proof(i, n, store.get)
    assert got == path(i, leaves)
    assert verify_inclusion(leaves[i], i, n, got, mth(leaves))
    # O(log n) lookups.
    assert store.calls <= 2 * n.bit_length()


@settings(max_examples=200, deadline=None)
@given(data=st.data(), n=st.integers(min_value=0, max_value=200))
def test_consistency_proof_from_nodes_equals_proof_from_leaves(
    data: st.DataObject, n: int
) -> None:
    leaves = leaves_of(n)
    store = Nodes(leaves)
    m = data.draw(st.integers(min_value=0, max_value=n))
    got = consistency_proof(m, n, store.get)
    assert got == proof(m, leaves)
    assert verify_consistency(m, n, mth(leaves[:m]), mth(leaves), got)
    assert store.calls <= 3 * n.bit_length()


def test_proofs_read_only_nodes_inside_the_tree() -> None:
    # Nodes of a larger tree are stored too; proofs for size n never ask
    # for one that size n does not hold.
    big = Nodes(leaves_of(64))
    asked: list[tuple[int, int]] = []

    def get(level: int, index: int) -> bytes:
        asked.append((level, index))
        return big.nodes[level, index]

    for n in range(1, 40):
        asked.clear()
        for i in range(n):
            inclusion_proof(i, n, get)
        for m in range(n + 1):
            consistency_proof(m, n, get)
        assert all((index + 1) << level <= n for level, index in asked), n


def test_proof_arguments_are_checked() -> None:
    get = Nodes(leaves_of(4)).get
    with pytest.raises(ValueError, match="not below size"):
        inclusion_proof(4, 4, get)
    with pytest.raises(ValueError, match="not below size"):
        inclusion_proof(0, 0, get)
    with pytest.raises(ValueError, match="out of range"):
        inclusion_proof(-1, 4, get)
    with pytest.raises(ValueError, match="above new_size"):
        consistency_proof(5, 4, get)
    with pytest.raises(ValueError, match="out of range"):
        consistency_proof(1, MAX_SIZE + 1, get)
    with pytest.raises(TypeError):
        inclusion_proof(True, 4, get)
    with pytest.raises(TypeError):
        consistency_proof(1.0, 4, get)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="32 bytes"):
        inclusion_proof(0, 2, lambda level, index: b"short")


def test_a_failing_lookup_propagates() -> None:
    def get(level: int, index: int) -> bytes:
        raise LookupError((level, index))

    with pytest.raises(LookupError):
        inclusion_proof(0, 2, get)


GOOD = leaf(0)


@pytest.mark.parametrize(
    "args",
    [
        (b"x", 0, 1, [], GOOD),
        (GOOD, 0, 1, [], b"x"),
        ("00" * 32, 0, 1, [], GOOD),
        (GOOD, -1, 1, [], GOOD),
        (GOOD, 0, -1, [], GOOD),
        (GOOD, 0, 0, [], GOOD),
        (GOOD, 0, 2**63, [], GOOD),
        (GOOD, True, 2, [GOOD], GOOD),
        (GOOD, 0, 1.0, [], GOOD),
        (GOOD, 0, 1, None, GOOD),
        (GOOD, 0, 1, b"", GOOD),
        (GOOD, 0, 1, [None], GOOD),
        (GOOD, 0, 2, iter([GOOD]), GOOD),
        (GOOD, None, None, None, None),
    ],
)
def test_verify_inclusion_never_raises_on_malformed_input(
    args: tuple[Any, ...],
) -> None:
    assert verify_inclusion(*args) is False


def test_verify_inclusion_of_a_single_leaf() -> None:
    assert verify_inclusion(GOOD, 0, 1, [], GOOD)
    assert verify_inclusion(GOOD, 0, 1, (), GOOD)
    assert not verify_inclusion(GOOD, 0, 1, [], leaf(1))


@pytest.mark.parametrize(
    "args",
    [
        (1, 2, b"x", GOOD, [GOOD]),
        (1, 2, GOOD, b"x", [GOOD]),
        (-1, 2, GOOD, GOOD, []),
        (1, 2**63, GOOD, GOOD, [GOOD]),
        (False, 2, GOOD, GOOD, []),
        (1, 2, GOOD, GOOD, None),
        (1, 2, GOOD, GOOD, [b"short"]),
        (1, 2, GOOD, GOOD, "ab"),
        (None, None, None, None, None),
    ],
)
def test_verify_consistency_never_raises_on_malformed_input(
    args: tuple[Any, ...],
) -> None:
    assert verify_consistency(*args) is False


def test_verify_consistency_edge_sizes() -> None:
    leaves = leaves_of(3)
    assert verify_consistency(0, 3, EMPTY_ROOT, mth(leaves), [])
    # The empty tree has one root, which the Go verifier does not check.
    assert not verify_consistency(0, 3, GOOD, mth(leaves), [])
    assert not verify_consistency(0, 3, EMPTY_ROOT, mth(leaves), [GOOD])
    assert verify_consistency(0, 0, EMPTY_ROOT, EMPTY_ROOT, [])
    assert verify_consistency(3, 3, mth(leaves), mth(leaves), [])
    assert not verify_consistency(3, 3, mth(leaves), mth(leaves), [GOOD])
    assert not verify_consistency(1, 3, GOOD, mth(leaves), [])


@settings(max_examples=100, deadline=None)
@given(data=st.data(), n=st.integers(min_value=2, max_value=64))
def test_a_changed_proof_hash_is_rejected(data: st.DataObject, n: int) -> None:
    leaves = leaves_of(n)
    store = Nodes(leaves)
    i = data.draw(st.integers(min_value=0, max_value=n - 1))
    got = inclusion_proof(i, n, store.get)
    k = data.draw(st.integers(min_value=0, max_value=len(got) - 1))
    changed = [*got[:k], hashlib.sha256(got[k]).digest(), *got[k + 1 :]]
    assert not verify_inclusion(leaves[i], i, n, changed, mth(leaves))
    m = data.draw(st.integers(min_value=1, max_value=n - 1))
    cons = consistency_proof(m, n, store.get)
    k = data.draw(st.integers(min_value=0, max_value=len(cons) - 1))
    changed = [*cons[:k], hashlib.sha256(cons[k]).digest(), *cons[k + 1 :]]
    assert not verify_consistency(m, n, mth(leaves[:m]), mth(leaves), changed)
