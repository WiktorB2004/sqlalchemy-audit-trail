"""The Merkle vectors under ``docs/spec/vectors/merkle/``, built deterministically.

Leaf ``i`` of every tree is the RFC 6962 leaf hash of its index as 8 bytes,
big-endian: ``SHA-256(0x00 || uint64be(i))``. Hashes are lowercase hex.

- ``trees.json``: for each size, the root, the stored frontier
  (``encode_frontier``) and the nodes the last leaf closed;
- ``inclusion.json``: inclusion proofs, every index of trees up to 16
  leaves and some of larger trees;
- ``consistency.json``: consistency proofs, every pair of sizes up to 16
  and some larger pairs;
- ``bad.json``: proofs a verifier must reject, each with what is wrong.

Proofs come from the stored nodes (``inclusion_proof`` and
``consistency_proof``); ``tests/unit/test_merkle.py`` checks them against a
recursive RFC 9162 implementation over the leaves, and that the files on
disk are what this module builds. ``tools/crosscheck/merkle.go`` checks them
against ``github.com/transparency-dev/merkle``. Regenerate after a deliberate
change with::

    uv run python -m tests.unit.merkle_vectors
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any

from audit_trail.integrity._merkle import (
    Frontier,
    MerkleTree,
    append,
    consistency_proof,
    encode_frontier,
    inclusion_proof,
    root,
)

ROOT = Path(__file__).parent.parent.parent
DIRECTORY = ROOT / "docs" / "spec" / "vectors" / "merkle"

LEAVES = "leaf i is SHA-256(0x00 || uint64be(i)); hashes are lowercase hex"
SMALL = range(65)
LARGE = (100, 127, 128, 129, 1000, 1023, 1024, 1025, 4097, 65535, 65536, 65537)
INCLUSION_LARGE = (
    (0, 1000),
    (499, 1000),
    (999, 1000),
    (1023, 1025),
    (1024, 1025),
    (0, 65537),
    (32767, 65537),
    (65535, 65537),
    (65536, 65537),
)
CONSISTENCY_LARGE = (
    (1, 1000),
    (17, 1000),
    (512, 1000),
    (999, 1000),
    (1000, 1024),
    (1024, 1025),
    (1023, 65537),
    (4097, 65535),
    (65536, 65537),
)


def leaf(i: int) -> bytes:
    return hashlib.sha256(b"\x00" + i.to_bytes(8, "big")).digest()


class Store:
    """The stored nodes of a tree, built by ``append``."""

    def __init__(self, size: int) -> None:
        self.nodes: dict[tuple[int, int], bytes] = {}
        self.frontier = Frontier()
        self.closed: list[tuple[int, int, bytes]] = []
        for i in range(size):
            self.frontier, closed = append(self.frontier, leaf(i))
            self.closed = [(n.level, n.index, n.hash) for n in closed]
            for node in closed:
                self.nodes[node.level, node.index] = node.hash

    def get(self, level: int, index: int) -> bytes:
        return self.nodes[level, index]

    def root_at(self, size: int) -> bytes:
        tree = MerkleTree()
        for i in range(size):
            tree.add(self.nodes[0, i])
        return tree.root()


@cache
def store() -> Store:
    return Store(max(LARGE))


@cache
def root_at(size: int) -> bytes:
    return store().root_at(size)


def h(data: bytes) -> str:
    return data.hex()


def trees() -> dict[str, Any]:
    cases = []
    for size in (*SMALL, *LARGE):
        small = Store(size) if size in SMALL else None
        frontier = small.frontier if small else _frontier(size)
        case: dict[str, Any] = {
            "size": size,
            "root": h(root(frontier)),
            "frontier": h(encode_frontier(frontier)),
        }
        if small and size:
            case["closed"] = [[lv, ix, h(d)] for lv, ix, d in small.closed]
        cases.append(case)
    return {
        "description": (
            "Roots, stored frontiers and the nodes closed by the last leaf. "
            "Node (level, index) is the hash of leaves "
            "[index * 2**level, (index + 1) * 2**level). The frontier is the "
            "size as 8 bytes big-endian, then one 32-byte hash per set bit of "
            "the size, largest subtree first. closed lists [level, index, hash], "
            "lowest level first, the leaf itself as level 0."
        ),
        "leaves": LEAVES,
        "trees": cases,
    }


def _frontier(size: int) -> Frontier:
    nodes = store().nodes
    hashes = []
    start = 0
    for level in reversed(range(size.bit_length())):
        if size >> level & 1:
            hashes.append(nodes[level, start >> level])
            start += 1 << level
    return Frontier(size, tuple(hashes))


def inclusion() -> dict[str, Any]:
    pairs = [(i, n) for n in range(1, 17) for i in range(n)] + list(INCLUSION_LARGE)
    return {
        "description": (
            "RFC 9162 inclusion proofs, nearest the leaf first, of every index "
            "of trees of 1 to 16 leaves and some of larger trees."
        ),
        "leaves": LEAVES,
        "proofs": [
            {
                "index": i,
                "size": n,
                "leaf_hash": h(leaf(i)),
                "root": h(root_at(n)),
                "proof": [h(p) for p in inclusion_proof(i, n, store().get)],
            }
            for i, n in pairs
        ],
    }


def consistency() -> dict[str, Any]:
    pairs = [(m, n) for n in range(17) for m in range(n + 1)]
    pairs += list(CONSISTENCY_LARGE)
    return {
        "description": (
            "RFC 9162 consistency proofs between every pair of sizes from 0 to "
            "16 and some larger pairs. A proof from size 0 or to the same size "
            "is empty."
        ),
        "leaves": LEAVES,
        "proofs": [
            {
                "old_size": m,
                "new_size": n,
                "old_root": h(root_at(m)),
                "new_root": h(root_at(n)),
                "proof": [h(p) for p in consistency_proof(m, n, store().get)],
            }
            for m, n in pairs
        ],
    }


def _flip(data: bytes) -> bytes:
    return bytes([data[0] ^ 1]) + data[1:]


def bad() -> dict[str, Any]:
    get = store().get
    i, n = 5, 13
    proof = inclusion_proof(i, n, get)
    base = {"index": i, "size": n, "leaf_hash": leaf(i), "root": root_at(n)}
    inclusion_cases: list[tuple[str, dict[str, Any]]] = [
        ("wrong leaf", {"leaf_hash": leaf(i + 1)}),
        ("wrong index", {"index": i + 1}),
        ("index equals size", {"index": n}),
        ("index above size", {"index": n + 3}),
        ("smaller size", {"size": 8}),
        ("larger size", {"size": 17}),
        ("wrong root", {"root": root_at(n - 1)}),
        ("flipped proof hash", {"proof": [*proof[:1], _flip(proof[1]), *proof[2:]]}),
        ("proof missing its last hash", {"proof": proof[:-1]}),
        ("proof missing its first hash", {"proof": proof[1:]}),
        ("proof with an extra hash", {"proof": [*proof, leaf(0)]}),
        ("proof hashes swapped", {"proof": [proof[1], proof[0], *proof[2:]]}),
        ("empty proof", {"proof": []}),
        ("short proof hash", {"proof": [proof[0][:31], *proof[1:]]}),
        (
            "single leaf with a proof",
            {
                "index": 0,
                "size": 1,
                "leaf_hash": leaf(0),
                "root": leaf(0),
                "proof": [leaf(1)],
            },
        ),
        ("proof for another tree size", {"proof": inclusion_proof(i, n + 1, get)}),
    ]
    m, n2 = 6, 13
    cproof = consistency_proof(m, n2, get)
    p2 = consistency_proof(4, 13, get)
    cbase = {
        "old_size": m,
        "new_size": n2,
        "old_root": root_at(m),
        "new_root": root_at(n2),
    }
    consistency_cases: list[tuple[str, dict[str, Any]]] = [
        ("wrong old root", {"old_root": root_at(m + 1)}),
        ("wrong new root", {"new_root": root_at(n2 - 1)}),
        ("roots swapped", {"old_root": root_at(n2), "new_root": root_at(m)}),
        (
            "old size above new size",
            {
                "old_size": n2,
                "new_size": m,
                "old_root": root_at(n2),
                "new_root": root_at(m),
            },
        ),
        ("wrong old size", {"old_size": m + 1}),
        ("wrong new size", {"new_size": 17}),
        ("flipped proof hash", {"proof": [cproof[0], _flip(cproof[1]), *cproof[2:]]}),
        ("proof missing its last hash", {"proof": cproof[:-1]}),
        ("proof missing its first hash", {"proof": cproof[1:]}),
        ("proof with an extra hash", {"proof": [*cproof, leaf(0)]}),
        ("empty proof", {"proof": []}),
        ("short proof hash", {"proof": [cproof[0][:31], *cproof[1:]]}),
        (
            "power-of-two old size, old root included",
            {"old_size": 4, "old_root": root_at(4), "proof": [root_at(4), *p2]},
        ),
        (
            "power-of-two old size, wrong old root",
            {"old_size": 4, "old_root": root_at(5), "proof": p2},
        ),
        (
            "equal sizes with a proof",
            {"old_size": n2, "old_root": root_at(n2), "proof": [leaf(0)]},
        ),
        ("equal sizes, different roots", {"old_size": n2, "proof": []}),
    ]

    def entry(
        name: str,
        fields: dict[str, Any],
        defaults: dict[str, Any],
        default_proof: list[bytes],
    ) -> dict[str, Any]:
        out: dict[str, Any] = {"name": name}
        merged = {**defaults, "proof": default_proof, **fields}
        for key, value in merged.items():
            out[key] = _encode(value)
        return out

    return {
        "description": (
            "Proofs a verifier must reject. Each changes one thing in a valid "
            "proof, named by name."
        ),
        "leaves": LEAVES,
        "inclusion": [entry(k, f, base, proof) for k, f in inclusion_cases],
        "consistency": [entry(k, f, cbase, cproof) for k, f in consistency_cases],
    }


def _encode(value: Any) -> Any:
    if isinstance(value, bytes):
        return h(value)
    if isinstance(value, list):
        return [_encode(v) for v in value]
    return value


BUILDERS: dict[str, Callable[[], dict[str, Any]]] = {
    "trees.json": trees,
    "inclusion.json": inclusion,
    "consistency.json": consistency,
    "bad.json": bad,
}


def build() -> dict[str, bytes]:
    return {
        name: (json.dumps(make(), indent=1) + "\n").encode()
        for name, make in BUILDERS.items()
    }


def main() -> None:
    DIRECTORY.mkdir(parents=True, exist_ok=True)
    files = build()
    for stale in DIRECTORY.iterdir():
        if stale.name not in files:
            stale.unlink()
    for name, data in files.items():
        (DIRECTORY / name).write_bytes(data)
    print(f"wrote {len(files)} files to {DIRECTORY.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
