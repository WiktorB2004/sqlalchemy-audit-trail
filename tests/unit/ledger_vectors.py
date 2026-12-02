"""The vector bundles of ``docs/spec/ledger-v1.md``, built deterministically.

Every input is fixed: entry ids, times and salts, Ed25519 keys from fixed
seeds (their signatures are deterministic), and zip entries stored with a
fixed time, so the same code gives the same bytes on every machine. The
chains are built here as the append function builds them (body, leaf, tree)
without a database, and the bundle entries as the specification lays them
out, independently of ``audit_trail.ledger.export_bundle``. A vector is a
bundle (``<name>.zip``) and a JSON file (``<name>.json``) with the options
to verify it with and the findings expected: those ``verify_bundle`` gives,
checked here against the kinds each vector is built to show.

Regenerate after a deliberate change with::

    uv run python -m tests.unit.ledger_vectors

``tests/unit/test_ledger_spec_vectors.py`` fails when the files on disk are
not what this module builds.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import io
import json
import uuid
import zipfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

from audit_trail.integrity import _merkle
from audit_trail.integrity._bundle_verify import BundleError
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import b64, rfc3339
from audit_trail.integrity._commit import commitment
from audit_trail.integrity._history import KeyHistory, KeyWindow
from audit_trail.integrity._keys import KeyVerifier
from audit_trail.integrity._note import sign_note
from audit_trail.integrity._sign import Signer
from audit_trail.integrity._verify import Anchor
from audit_trail.ledger._bundle_verify import verify_bundle
from audit_trail.ledger._checkpoint import LedgerCheckpoint
from audit_trail.ledger._entry import (
    BUNDLE_MANIFEST,
    CHAIN_STARTED,
    CHECKPOINT,
    CLUSTER_CHANGED,
    ERASED,
    INCARNATION_STARTED,
    REAPPLIES,
    RESTORED,
    UPGRADE_CONFIRMED,
    ChainConfig,
    entry_leaf_hash,
)
from audit_trail.ledger._journal import JournalErasure, LedgerJournal, journal_erasure
from audit_trail.ledger._tree import Position, frontier_positions, span, tree_root
from audit_trail.ledger._verify import (
    LedgerFailure,
    LedgerFinding,
    LedgerNote,
    LedgerReport,
    StoredEntry,
    StoredPayload,
)
from tests.unit.bundle_support import ARCHIVE, OTHER, SEALER

ROOT = Path(__file__).parents[2]
DIRECTORY = ROOT / "docs" / "spec" / "vectors" / "ledger"

CHAIN = "box-1"
ORIGIN = "audit.example/ledger"
CONFIG = ChainConfig(reason_codes=("RETENTION",))
TRUSTED = [SEALER.vkey, ARCHIVE.vkey]
KEY_IDS = [SEALER.key_id, ARCHIVE.key_id]
T0 = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
HOST = {"host/report.txt": b"the quarterly report\n"}
MANIFEST_HEADER = "sqlalchemy-audit-trail/bundle-manifest/v1"
HOST_FILES_TAG = b"sqlalchemy-audit-trail/ledger-host-files/v1"
LAYOUT = (
    "header.json",
    "entries.jsonl",
    "context.jsonl",
    "nodes.jsonl",
    "checkpoints.jsonl",
    "keys.json",
)

_ZIP_TIME = (1980, 1, 1, 0, 0, 0)

IDENTITY = {
    "server_major": 17,
    "system_identifier": "7310000000000000001",
    "table_oid": 16400,
    "timeline": 1,
}


# -- chains ----------------------------------------------------------------------


def salt(seq: int, group: str) -> bytes:
    """A fixed salt per entry and group; real salts are random."""
    return hashlib.sha256(f"ledger-vector-salt/{seq}/{group}".encode()).digest()[:16]


def host_digest(host: Mapping[str, bytes]) -> bytes:
    """The host-files digest, written out from the specification: the files
    in the order of the zip, which is the mapping's."""
    form = canonical(
        {
            "chain": CHAIN,
            "files": [
                {
                    "name": name,
                    "sha256": b64(hashlib.sha256(data).digest()),
                    "size": len(data),
                }
                for name, data in host.items()
            ],
        }
    )
    return hashlib.sha256(HOST_FILES_TAG + b"\x00" + form).digest()


@dataclass
class Chain:
    """A chain built as the append function builds one."""

    entries: list[StoredEntry] = field(default_factory=list)
    nodes: dict[Position, bytes] = field(default_factory=dict)
    frontier: _merkle.Frontier = field(default_factory=_merkle.Frontier)
    incarnation: int = 1

    def add(
        self,
        type_: str,
        attributes: Mapping[str, Any] | None = None,
        payload: Mapping[str, Any] | None = None,
        *,
        actor: str | None = None,
        body: bytes | None = None,
        appended_at: datetime | None = None,
        incarnation: int | None = None,
        entry_id: uuid.UUID | None = None,
    ) -> StoredEntry:
        """Append an entry; ``body`` replaces the one built."""
        seq = len(self.entries) + 1
        when = appended_at or T0 + timedelta(minutes=seq)
        rows: list[StoredPayload] = []
        commitments: dict[str, str] = {}
        for group, value in sorted((payload or {}).items()):
            drawn = salt(seq, group)
            rows.append(StoredPayload(group, drawn, canonical(value)))
            commitments[group] = b64(commitment(group, drawn, value))
        entry_id = entry_id or uuid.UUID(int=0x1000 + seq)
        value = {
            "actor": actor,
            "attributes": dict(attributes or {}),
            "commitments": commitments,
            "declared_at": rfc3339(when),
            "id": str(entry_id),
            "type": type_,
            "type_version": 1,
        }
        raw = canonical(value) if body is None else body
        incarnation = incarnation or self.incarnation
        leaf = entry_leaf_hash(CHAIN, incarnation, seq, when, raw)
        entry = StoredEntry(
            seq=seq,
            incarnation=incarnation,
            entry_id=entry_id,
            type=type_,
            type_version=1,
            declared_at=when,
            actor=actor,
            appended_at=when,
            attributes=value["attributes"],
            body=raw,
            leaf_hash=leaf,
            payload=tuple(rows),
        )
        self.entries.append(entry)
        self.frontier, closed = _merkle.append(self.frontier, leaf)
        for node in closed:
            self.nodes[node.level, node.index] = node.hash
        return entry

    def get(self, level: int, index: int) -> bytes:
        return self.nodes[level, index]

    def root(self, size: int) -> bytes:
        return tree_root(self.get, size)

    def checkpoint(
        self,
        size: int,
        signers: Iterable[Signer] = (SEALER,),
        *,
        journal: bool = False,
        root: bytes | None = None,
    ) -> LedgerCheckpoint:
        incarnation = self.entries[size - 1].incarnation
        commitment_ = None
        if journal:
            items = [
                item
                for e in self.entries[:size]
                if e.type == ERASED and (item := journal_erasure(e)) is not None
            ]
            commitment_ = LedgerJournal(CHAIN, size, tuple(items)).commitment
        statement = LedgerCheckpoint(
            f"{ORIGIN}/{CHAIN}/i{incarnation}",
            size,
            self.root(size) if root is None else root,
            commitment_,
        )
        return statement.signed(list(signers)) if signers else statement

    def erase(
        self, seq: int, *, reapplies: uuid.UUID | None = None, **options: Any
    ) -> None:
        target = self.entries[seq - 1]
        self.entries[seq - 1] = dataclasses.replace(target, payload=())
        attributes: dict[str, Any] = {
            "entry_id": str(target.entry_id),
            "incarnation": target.incarnation,
            "reason_code": "RETENTION",
            "seq": seq,
        }
        if reapplies is not None:
            attributes[REAPPLIES] = str(reapplies)
        self.add(ERASED, attributes, **options)

    def confirm(self, seq: int) -> None:
        """Append ``ledger.upgrade_confirmed`` naming the entry at ``seq``."""
        target = self.entries[seq - 1]
        self.add(
            UPGRADE_CONFIRMED,
            {
                "entry_id": str(target.entry_id),
                "incarnation": target.incarnation,
                "seq": seq,
            },
        )


def base(*, erase: bool = False, host: Mapping[str, bytes] = HOST) -> Chain:
    """The chain most vectors start from: a config, two notes with payload,
    the host files recorded, a signed checkpoint of size 4 and a note."""
    built = Chain()
    built.add(CHAIN_STARTED, CONFIG.as_dict())
    built.add("note.added", {"n": 1}, {"name": "Ann"}, actor="u1")
    built.add("note.added", {"n": 2}, {"name": "Bob", "email": "bob@example.org"})
    if erase:
        built.erase(2)
    built.add(BUNDLE_MANIFEST, {"sha256": b64(host_digest(host))})
    size = len(built.entries)
    built.add(CHECKPOINT, {"note": built.checkpoint(size, journal=erase).to_note()})
    built.add("note.added", {"n": 3})
    return built


# -- bundles ---------------------------------------------------------------------


def record(entry: StoredEntry) -> dict[str, Any]:
    return {
        "seq": entry.seq,
        "incarnation": entry.incarnation,
        "appended_at": rfc3339(entry.appended_at),
        "body": b64(entry.body),
        "leaf_hash": b64(entry.leaf_hash),
        "payload": [
            {"group": p.group, "salt": b64(p.salt), "value": b64(p.value)}
            for p in entry.payload
        ],
    }


def lines(records: Iterable[Mapping[str, Any]]) -> bytes:
    return b"".join(canonical(r) + b"\n" for r in records)


def needed(build: Callable[[Callable[[int, int], bytes]], object]) -> set[Position]:
    asked: set[Position] = set()

    def get(level: int, index: int) -> bytes:
        asked.add((level, index))
        return bytes(32)

    build(get)
    return asked


def checkpoint_lines(
    built: Chain, listed: list[tuple[str, int | None, LedgerCheckpoint]]
) -> list[dict[str, Any]]:
    """The lines of ``checkpoints.jsonl``: each checkpoint whose root is the
    chain's at its size gets the consistency proof from the first line of
    the next smaller such size."""
    size = len(built.entries)
    first: dict[int, int] = {}
    for number, (_s, _q, c) in enumerate(listed):
        if 1 <= c.size <= size and built.root(c.size) == c.root:
            first.setdefault(c.size, number)
    sizes = sorted(first)
    previous = dict(zip(sizes[1:], sizes, strict=False))
    out = []
    for source, seq, c in listed:
        old = previous.get(c.size)
        proof = None
        if old is not None and built.root(c.size) == c.root:
            path = _merkle.consistency_proof(old, c.size, built.get)
            proof = {"from": first[old], "path": [b64(h) for h in path]}
        out.append({"source": source, "seq": seq, "note": c.to_note(), "proof": proof})
    return out


def entries_of(
    built: Chain,
    *,
    first: int = 1,
    last: int | None = None,
    listed: Iterable[tuple[str, int | None, LedgerCheckpoint]] = (),
    hosts: Mapping[str, bytes] = HOST,
) -> dict[str, bytes]:
    """The entries of a bundle of ``[first, last]``, as the spec lays them out."""
    last = last or len(built.entries)
    start = first - 1
    scope = built.entries[start:last]
    listed = list(listed)
    by_seq = {e.seq: e for e in built.entries}
    context: dict[int, StoredEntry] = {}
    pairs: list[tuple[int, int]] = []
    for entry in scope:
        if entry.type in (ERASED, UPGRADE_CONFIRMED):
            target = entry.attributes["seq"]
            context[target] = by_seq[target]
        if entry.type == CHECKPOINT:
            size = LedgerCheckpoint.from_note(entry.attributes["note"]).size
            if size < start:
                pairs.append((size, entry.seq))
        if entry.type == RESTORED:
            proven = entry.attributes["proven"]
            if proven is not None and proven["size"] < start:
                pairs.append((proven["size"], entry.seq))
    if start:
        context[start] = by_seq[start]
        before = built.entries[:start]
        for types in ((CHAIN_STARTED,), (INCARNATION_STARTED,), (RESTORED,)):
            newest = [e for e in before if e.type in types]
            if newest:
                context[newest[-1].seq] = newest[-1]
        for e in before:
            if e.type == ERASED:
                context[e.seq] = e
    restores = [e for e in built.entries[:last] if e.type == RESTORED]
    announced = (
        restores[-1].seq + restores[-1].attributes["reapplied"] if restores else 0
    )
    for e in built.entries[last:]:
        if e.type == ERASED and (
            first <= e.attributes["seq"] <= last
            or (e.seq <= announced and REAPPLIES in e.attributes)
        ):
            context[e.seq] = e
        if e.type == UPGRADE_CONFIRMED and first <= e.attributes["seq"] <= last:
            context[e.seq] = e
    below = {c.size for _s, _q, c in listed if c.size < start}
    for size in below:
        context[size] = by_seq[size]
    wanted: set[Position] = set(frontier_positions(start)) if start else set()
    for seq in context:
        if seq <= start:
            wanted |= needed(partial(_merkle.inclusion_proof, seq - 1, start))
    for size in below:
        wanted |= needed(partial(_merkle.consistency_proof, size, start))
    for size, seq in pairs:
        wanted |= needed(partial(_merkle.consistency_proof, size, seq))
    nodes = sorted(p for p in wanted if span(p)[1] <= start)
    key_ids = sorted(
        {s.key_id for _s, _q, c in listed for s in c.signatures}
        | {
            s.key_id
            for e in scope
            if e.type in (CHECKPOINT, RESTORED)
            for s in LedgerCheckpoint.from_note(
                e.attributes["note" if e.type == CHECKPOINT else "checkpoint"]
            ).signatures
        }
    )
    found = {
        "header.json": canonical(
            {
                "bundle_version": 1,
                "stream_type": "ledger",
                "chain": CHAIN,
                "scope": {"first": first, "last": last},
                "created_at": "2026-12-02T09:00:00.000000Z",
            }
        ),
        "entries.jsonl": lines(record(e) for e in scope),
        "context.jsonl": lines(record(context[s]) for s in sorted(context)),
        "nodes.jsonl": lines(
            {"level": level, "index": index, "hash": b64(built.nodes[level, index])}
            for level, index in nodes
        ),
        "checkpoints.jsonl": lines(checkpoint_lines(built, listed)),
        "keys.json": canonical({"key_ids": key_ids, "history": None}),
    }
    found.update(hosts)
    return found


def manifest(found: Mapping[str, bytes], signer: Signer | None = None) -> str:
    statement = canonical(
        {
            "bundle_version": 1,
            "chain": CHAIN,
            "files": [
                {
                    "name": name,
                    "sha256": b64(hashlib.sha256(data).digest()),
                    "size": len(data),
                }
                for name, data in found.items()
            ],
        }
    )
    text = f"{MANIFEST_HEADER}\n{statement.decode()}\n"
    return str(sign_note(text, [] if signer is None else [signer]))


def pack(found: Mapping[str, bytes], note: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in (*found.items(), ("manifest.note", note.encode())):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return out.getvalue()


def bundle(found: Mapping[str, bytes], signer: Signer | None = None) -> bytes:
    return pack(found, manifest(found, signer))


def edit_line(
    found: dict[str, bytes],
    name: str,
    seq: int,
    change: Callable[[dict[str, Any]], None],
) -> dict[str, bytes]:
    records = [json.loads(line) for line in found[name].splitlines()]
    for item in records:
        if item["seq"] == seq:
            change(item)
    return {**found, name: lines(records)}


def drop_lines(found: dict[str, bytes], name: str, seqs: set[int]) -> dict[str, bytes]:
    records = [json.loads(line) for line in found[name].splitlines()]
    return {**found, name: lines(r for r in records if r["seq"] not in seqs)}


# -- vectors ---------------------------------------------------------------------


@dataclass(frozen=True)
class Options:
    """What a vector is verified with, as its JSON file holds it."""

    keys: list[str] = field(default_factory=lambda: list(TRUSTED))
    checkpoints: list[str] = field(default_factory=list)
    key_history: dict[str, dict[str, int | None]] | None = None
    require_signatures: bool = False
    manifest_sha256: str | None = None


@dataclass(frozen=True)
class Vector:
    name: str
    description: str
    data: bytes
    options: Options
    shows: frozenset[LedgerFailure | LedgerNote]
    anchor: Anchor = Anchor.ANCHORED
    malformed: bool = False
    """A bundle a verifier must refuse as malformed, without a report."""


def run(data: bytes, options: Mapping[str, Any]) -> LedgerReport:
    """``verify_bundle`` with the options of a vector's JSON file."""
    history = options["key_history"]
    return verify_bundle(
        io.BytesIO(data),
        verifier=KeyVerifier(options["keys"]),
        key_history=None
        if history is None
        else KeyHistory({k: KeyWindow(**w) for k, w in history.items()}),
        checkpoints=options["checkpoints"],
        require_signatures=options["require_signatures"],
        manifest_sha256=options["manifest_sha256"],
    )


def finding(item: LedgerFinding) -> dict[str, Any]:
    """A finding as a vector expects it: its kind and where, not its detail."""
    return {
        key: str(value) if key in ("kind", "entry_id") else value
        for key, value in dataclasses.asdict(item).items()
        if key != "detail" and value is not None
    }


def expected(report: LedgerReport) -> dict[str, Any]:
    return {
        "status": str(report.status),
        "anchor": str(report.anchor),
        "verified_to": report.verified_to,
        "failures": [finding(f) for f in report.failures],
        "notes": [finding(f) for f in report.notes],
    }


def file_name(kind: LedgerFailure | LedgerNote) -> str:
    """The vector named for a finding kind: ``SEQ_GAP`` is ``seq-gap``."""
    return str(kind).lower().replace("_", "-")


def note_of(checkpoint: LedgerCheckpoint) -> str:
    return checkpoint.to_note()


def vectors() -> list[Vector]:
    F, N = LedgerFailure, LedgerNote
    found: list[Vector] = []

    def add(
        name: str,
        description: str,
        data: bytes,
        shows: Iterable[LedgerFailure | LedgerNote] = (),
        options: Options | None = None,
        anchor: Anchor = Anchor.ANCHORED,
        *,
        malformed: bool = False,
    ) -> None:
        found.append(
            Vector(
                name,
                description,
                data,
                options or Options(),
                frozenset(shows),
                anchor,
                malformed,
            )
        )

    chain = base()
    whole = entries_of(chain)
    bare = entries_of(chain, hosts={})
    other_host = {**whole, "host/report.txt": b"another report\n"}
    unsigned = bundle(other_host)
    at_last = Options(checkpoints=[note_of(chain.checkpoint(6))])

    add(
        "valid",
        "VALID, ANCHORED: the whole chain, a checkpoint of its last entry given, "
        "and a host file its ledger.bundle_manifest entry anchors",
        bundle(whole),
        options=at_last,
    )
    ranged = base()
    add(
        "valid-range",
        "VALID: entries 3 to 6, resumed from the frontier of size 2, with the "
        "entry before the scope and the config entry in context.jsonl",
        bundle(entries_of(ranged, first=3)),
        options=at_last,
    )
    add(
        "recorded-checkpoint-before-scope",
        "ANCHORED, UNANCHORED_TAIL: entry 6 alone, anchored by the checkpoint "
        "recorded at seq 5, of size 4, before the scope, through a consistency "
        "proof from nodes.jsonl",
        bundle(
            entries_of(
                ranged,
                first=6,
                hosts={},
                listed=[
                    (
                        "chain",
                        5,
                        LedgerCheckpoint.from_note(
                            ranged.entries[4].attributes["note"]
                        ),
                    )
                ],
            )
        ),
        [N.UNANCHORED_TAIL],
    )
    both = [
        ("given", None, chain.checkpoint(4)),
        ("given", None, chain.checkpoint(6)),
    ]
    proved = entries_of(chain, listed=both)
    add(
        "checkpoint-proofs",
        "VALID: two checkpoints in checkpoints.jsonl, the one of size 6 with "
        "the consistency proof from the one of size 4",
        bundle(proved),
    )

    def broken(found: dict[str, bytes]) -> dict[str, bytes]:
        records = [json.loads(line) for line in found["checkpoints.jsonl"].splitlines()]
        records[1]["proof"]["path"][0] = b64(bytes(32))
        return {**found, "checkpoints.jsonl": lines(records)}

    add(
        "checkpoint-proof-mismatch",
        "CHAIN_MISMATCH: the consistency proof from the checkpoint of size 4 to "
        "the one of size 6 in checkpoints.jsonl does not hold; both checkpoints "
        "still match the entries",
        bundle(broken(proved)),
        [F.CHAIN_MISMATCH],
    )
    add(
        "manifest-sha256",
        "VALID: another host file, under an unsigned manifest anchored by the "
        "manifest hash given",
        unsigned,
        options=dataclasses.replace(
            at_last,
            manifest_sha256=hashlib.sha256(manifest(other_host).encode()).hexdigest(),
        ),
    )
    add(
        "manifest-signed",
        "VALID: another host file, under a manifest a trusted key signed",
        bundle(other_host, ARCHIVE),
        options=at_last,
    )
    add(
        "manifest-mismatch",
        "MANIFEST_MISMATCH, UNANCHORED: the host file changed after the "
        "manifest was written, so the ledger.bundle_manifest entry no longer "
        "anchors it",
        pack(
            {**whole, "host/report.txt": b"changed\n"},
            manifest(whole),
        ),
        [F.MANIFEST_MISMATCH, N.UNANCHORED],
        at_last,
    )
    add(
        "unanchored",
        "UNANCHORED: another host file, under an unsigned manifest",
        unsigned,
        [N.UNANCHORED],
        at_last,
    )
    add(
        "unanchored-tail",
        "UNANCHORED_TAIL: only the checkpoint recorded at seq 5, of size 4",
        bundle(whole),
        [N.UNANCHORED_TAIL],
    )

    # Failures.
    add(
        "seq-gap",
        "SEQ_GAP: the scope ends at 6, the entries at 5",
        bundle(drop_lines(whole, "entries.jsonl", {6})),
        [F.SEQ_GAP],
        Options(checkpoints=[note_of(chain.checkpoint(5))]),
    )
    add(
        "truncated",
        "TRUNCATED, SEQ_GAP: a checkpoint given of size 6, the entries end at 4",
        bundle(drop_lines(bare, "entries.jsonl", {5, 6})),
        [F.SEQ_GAP, F.TRUNCATED],
        at_last,
        Anchor.UNANCHORED,
    )

    def zero_leaf(item: dict[str, Any]) -> None:
        item["leaf_hash"] = b64(bytes(32))

    add(
        "leaf-mismatch",
        "LEAF_MISMATCH: entry 2's stored leaf hash is not its leaf",
        bundle(edit_line(whole, "entries.jsonl", 2, zero_leaf)),
        [F.LEAF_MISMATCH],
        at_last,
    )

    def built_with(body: bytes) -> tuple[Chain, Options]:
        tail = base()
        tail.entries.pop()
        rebuilt = Chain()
        for entry in tail.entries:
            rebuilt.add(
                entry.type,
                entry.attributes,
                {p.group: json.loads(p.value) for p in entry.payload},
                actor=entry.actor,
            )
        rebuilt.add("note.added", body=body)
        return rebuilt, Options(checkpoints=[note_of(rebuilt.checkpoint(6))])

    malformed, options = built_with(b'{"type":"note.added"}')
    add(
        "malformed-entry",
        "MALFORMED_ENTRY: entry 6's body lacks the entry members",
        bundle(entries_of(malformed)),
        [F.MALFORMED_ENTRY],
        options,
    )
    good = canonical(
        {
            "actor": None,
            "attributes": {"n": 3},
            "commitments": {},
            "declared_at": rfc3339(T0 + timedelta(minutes=6)),
            "id": str(uuid.UUID(int=0x1006)),
            "type": "note.added",
            "type_version": 1,
        }
    )
    spaced, options = built_with(good.replace(b'"n":3', b'"n": 3'))
    add(
        "non-canonical",
        "NON_CANONICAL: entry 6's body has a space the canonical encoding has not",
        bundle(entries_of(spaced)),
        [F.NON_CANONICAL],
        options,
    )

    def other_value(item: dict[str, Any]) -> None:
        item["payload"][0]["value"] = b64(b'"Eve"')

    add(
        "commitment-mismatch",
        "COMMITMENT_MISMATCH: entry 2's payload value is not the one committed",
        bundle(edit_line(whole, "entries.jsonl", 2, other_value)),
        [F.COMMITMENT_MISMATCH],
        at_last,
    )

    def no_payload(item: dict[str, Any]) -> None:
        item["payload"] = []

    add(
        "payload-missing",
        "PAYLOAD_MISSING: entry 2's payload is gone without a receipt",
        bundle(edit_line(whole, "entries.jsonl", 2, no_payload)),
        [F.PAYLOAD_MISSING],
        at_last,
    )
    erased = base(erase=True)
    add(
        "erased",
        "ERASED: entry 2's payload erased by the receipt at seq 4; the "
        "checkpoint recorded at seq 6 commits to the erasure journal",
        bundle(entries_of(erased)),
        [N.ERASED],
        Options(checkpoints=[note_of(erased.checkpoint(7))]),
    )
    wrong = Chain()
    wrong.add(CHAIN_STARTED, CONFIG.as_dict())
    wrong.add("note.added", {"n": 1}, {"name": "Ann"})
    wrong.entries[1] = dataclasses.replace(wrong.entries[1], payload=())
    wrong.add(
        ERASED,
        {
            "entry_id": str(wrong.entries[1].entry_id),
            "incarnation": 1,
            "reason_code": "WHIM",
            "seq": 2,
        },
    )
    add(
        "receipt-mismatch",
        "RECEIPT_MISMATCH, ERASED: a receipt with a reason code the config "
        "does not allow",
        bundle(entries_of(wrong, hosts={})),
        [F.RECEIPT_MISMATCH, N.ERASED],
        Options(checkpoints=[note_of(wrong.checkpoint(3))]),
    )
    headless = Chain()
    headless.add("note.added", {"n": 1})
    headless.add("note.added", {"n": 2})
    add(
        "chain-start-missing",
        "CHAIN_START_MISSING: the first entry is not ledger.chain_started",
        bundle(entries_of(headless, hosts={})),
        [F.CHAIN_START_MISSING],
        Options(checkpoints=[note_of(headless.checkpoint(2))]),
    )
    jumped = Chain()
    jumped.add(CHAIN_STARTED, CONFIG.as_dict())
    jumped.add("note.added", {"n": 1}, incarnation=2)
    add(
        "incarnation-mismatch",
        "INCARNATION_MISMATCH: entry 2 is in incarnation 2 with no entry that "
        "starts it",
        bundle(entries_of(jumped, hosts={})),
        [F.INCARNATION_MISMATCH],
        Options(checkpoints=[note_of(jumped.checkpoint(2))]),
    )
    add(
        "chain-mismatch",
        "CHAIN_MISMATCH, UNANCHORED_TAIL: a checkpoint given of size 6 with "
        "another root; the recorded one of size 4 still anchors",
        bundle(whole),
        [F.CHAIN_MISMATCH, N.UNANCHORED_TAIL],
        Options(checkpoints=[note_of(chain.checkpoint(6, root=bytes(32)))]),
    )
    bad_root = base()
    bad_root.entries.pop()
    rebuilt = Chain()
    for entry in bad_root.entries[:4]:
        rebuilt.add(
            entry.type,
            entry.attributes,
            {p.group: json.loads(p.value) for p in entry.payload},
            actor=entry.actor,
        )
    rebuilt.add(CHECKPOINT, {"note": rebuilt.checkpoint(4, root=bytes(32)).to_note()})
    rebuilt.add("note.added", {"n": 3})
    add(
        "checkpoint-mismatch",
        "CHECKPOINT_MISMATCH: the checkpoint recorded at seq 5 states another "
        "root than the chain's at size 4",
        bundle(entries_of(rebuilt)),
        [F.CHECKPOINT_MISMATCH],
        Options(checkpoints=[note_of(rebuilt.checkpoint(6))]),
    )
    forged = Chain()
    for entry in bad_root.entries[:4]:
        forged.add(
            entry.type,
            entry.attributes,
            {p.group: json.loads(p.value) for p in entry.payload},
            actor=entry.actor,
        )
    note = forged.checkpoint(4).to_note()
    line = note.rstrip("\n").rsplit("\n", 1)[1]
    key, signature = line.rsplit(" ", 1)
    raw = bytearray(base64.b64decode(signature))
    raw[-1] ^= 1
    forged.add(
        CHECKPOINT,
        {"note": note.replace(line, f"{key} {b64(bytes(raw))}")},
    )
    forged.add("note.added", {"n": 3})
    add(
        "bad-signature",
        "BAD_SIGNATURE: the checkpoint recorded at seq 5 has a signature of a "
        "trusted key that does not verify",
        bundle(entries_of(forged)),
        [F.BAD_SIGNATURE],
        Options(checkpoints=[note_of(forged.checkpoint(6))]),
    )
    unsigned_at_last = [note_of(chain.checkpoint(6, signers=()))]
    add(
        "key-not-valid",
        "KEY_NOT_VALID: the key that signed the checkpoint recorded at seq 5 "
        "is valid from seq 10 on",
        bundle(whole),
        [F.KEY_NOT_VALID],
        Options(
            checkpoints=unsigned_at_last,
            key_history={
                SEALER.key_id: {
                    "valid_from": 10,
                    "retired_at": None,
                    "compromised_from": None,
                }
            },
        ),
    )
    add(
        "key-compromised",
        "KEY_COMPROMISED: the key that signed the checkpoint recorded at seq 5 "
        "is compromised from seq 1",
        bundle(whole),
        [F.KEY_COMPROMISED],
        Options(
            checkpoints=unsigned_at_last,
            key_history={
                SEALER.key_id: {
                    "valid_from": 1,
                    "retired_at": None,
                    "compromised_from": 1,
                }
            },
        ),
    )
    add(
        "unknown-key",
        "UNKNOWN_KEY: a checkpoint given signed only by a key the verifier "
        "does not trust",
        bundle(whole),
        [F.UNKNOWN_KEY],
        Options(
            checkpoints=[
                note_of(chain.checkpoint(6, signers=(OTHER,))),
                *unsigned_at_last,
            ]
        ),
    )

    # Notes.
    late = Chain()
    late.add(CHAIN_STARTED, CONFIG.as_dict())
    late.add("note.added", {"n": 1})
    late.add("note.added", {"n": 2}, appended_at=T0)
    add(
        "clock-back",
        "CLOCK_BACK: entry 3 was appended earlier than entry 2",
        bundle(entries_of(late, hosts={})),
        [N.CLOCK_BACK],
        Options(checkpoints=[note_of(late.checkpoint(3))]),
    )
    restored = Chain()
    restored.add(CHAIN_STARTED, CONFIG.as_dict())
    restored.add("note.added", {"n": 1})
    restored.add(
        INCARNATION_STARTED,
        {
            "cause": "new_timeline",
            "from": IDENTITY,
            "to": {**IDENTITY, "timeline": 2},
        },
        incarnation=2,
    )
    add(
        "unexplained-incarnation",
        "UNEXPLAINED_INCARNATION: incarnation 2 starts at seq 3, a new "
        "timeline, and no ledger.maintenance entry explains it",
        bundle(entries_of(restored, hosts={})),
        [N.UNEXPLAINED_INCARNATION],
        Options(checkpoints=[note_of(restored.checkpoint(3))]),
    )
    upgraded = Chain()
    upgraded.add(CHAIN_STARTED, CONFIG.as_dict())
    upgraded.add(
        CLUSTER_CHANGED,
        {
            "from": IDENTITY,
            "to": {
                **IDENTITY,
                "server_major": 18,
                "system_identifier": "7320000000000000002",
            },
        },
    )
    add(
        "unconfirmed-upgrade",
        "CLUSTER_CHANGED, UNCONFIRMED_UPGRADE: a pg_upgrade recorded at seq 2 "
        "that no ledger.upgrade_confirmed entry confirms",
        bundle(entries_of(upgraded, hosts={})),
        [N.CLUSTER_CHANGED, N.UNCONFIRMED_UPGRADE],
        Options(checkpoints=[note_of(upgraded.checkpoint(2))]),
    )
    confirmed = dataclasses.replace(
        upgraded, entries=list(upgraded.entries), nodes=dict(upgraded.nodes)
    )
    confirmed.confirm(2)
    add(
        "cluster-changed",
        "CLUSTER_CHANGED: a pg_upgrade recorded at seq 2, confirmed by the "
        "ledger.upgrade_confirmed entry at seq 3",
        bundle(entries_of(confirmed, hosts={})),
        [N.CLUSTER_CHANGED],
        Options(checkpoints=[note_of(confirmed.checkpoint(3))]),
    )
    add(
        "upgrade-confirmed-range",
        "VALID: entry 3 alone, the ledger.upgrade_confirmed entry; the "
        "ledger.cluster_changed entry it names, before the scope, is in "
        "context.jsonl",
        bundle(entries_of(confirmed, first=3, hosts={})),
        options=Options(checkpoints=[note_of(confirmed.checkpoint(3))]),
    )
    add(
        "upgrade-confirmed-after-scope",
        "CLUSTER_CHANGED, OUT_OF_SCOPE: entries 1 and 2; the "
        "ledger.upgrade_confirmed entry at seq 3, after the scope, in "
        "context.jsonl, confirms the cluster change at seq 2 as a note",
        bundle(entries_of(confirmed, last=2, hosts={})),
        [N.CLUSTER_CHANGED, N.OUT_OF_SCOPE],
        Options(checkpoints=[note_of(confirmed.checkpoint(2))]),
    )
    twice = dataclasses.replace(
        confirmed, entries=list(confirmed.entries), nodes=dict(confirmed.nodes)
    )
    twice.confirm(2)
    add(
        "upgrade-confirmed-twice",
        "CLUSTER_CHANGED, MALFORMED_ENTRY: the ledger.upgrade_confirmed entry "
        "at seq 4 confirms the cluster change at seq 2 a second time",
        bundle(entries_of(twice, hosts={})),
        [N.CLUSTER_CHANGED, F.MALFORMED_ENTRY],
        Options(checkpoints=[note_of(twice.checkpoint(4))]),
    )
    elsewhere = dataclasses.replace(
        upgraded, entries=list(upgraded.entries), nodes=dict(upgraded.nodes)
    )
    elsewhere.confirm(1)
    add(
        "upgrade-confirmed-elsewhere",
        "MALFORMED_ENTRY, CLUSTER_CHANGED, UNCONFIRMED_UPGRADE: the "
        "ledger.upgrade_confirmed entry at seq 3 names entry 1, the "
        "ledger.chain_started, so the cluster change at seq 2 stays "
        "unconfirmed",
        bundle(entries_of(elsewhere, hosts={})),
        [F.MALFORMED_ENTRY, N.CLUSTER_CHANGED, N.UNCONFIRMED_UPGRADE],
        Options(checkpoints=[note_of(elsewhere.checkpoint(3))]),
    )
    future = Chain()
    future.add(CHAIN_STARTED, CONFIG.as_dict())
    future.add("ledger.future", {"x": 1})
    add(
        "unknown-type",
        "UNKNOWN_TYPE: a package entry type this version does not check",
        bundle(entries_of(future, hosts={})),
        [N.UNKNOWN_TYPE],
        Options(checkpoints=[note_of(future.checkpoint(2))]),
    )
    unknown = Chain()
    unknown.add(CHAIN_STARTED, CONFIG.as_dict())
    unknown.add(CHECKPOINT, {"note": unknown.checkpoint(1, signers=(OTHER,)).to_note()})
    add(
        "unchecked-signatures",
        "UNCHECKED_SIGNATURES: the checkpoint recorded at seq 2 is signed only "
        "by a key the verifier does not know",
        bundle(entries_of(unknown, hosts={})),
        [N.UNCHECKED_SIGNATURES],
        Options(checkpoints=[note_of(unknown.checkpoint(2))]),
    )
    add(
        "out-of-scope",
        "OUT_OF_SCOPE: entries 1 to 3, whose entry 2 the receipt at seq 4, "
        "after the scope, erased; and a checkpoint given of size 7, after the "
        "scope",
        bundle(entries_of(erased, last=3, hosts={})),
        [N.OUT_OF_SCOPE],
        Options(
            checkpoints=[
                note_of(erased.checkpoint(3, signers=())),
                note_of(erased.checkpoint(7)),
            ]
        ),
    )

    # Restores.
    restored_chain = restore_chains()
    at_restored = Options(checkpoints=[note_of(restored_chain.checkpoint(7))])
    add(
        "restored",
        "ERASED: a restore to size 4 lost entries 5 and 6; ledger.restored at "
        "seq 5 starts incarnation 2 with the signed checkpoint of size 6, the "
        "prefix of size 3 proven shared by a consistency proof kept before the "
        "restore, and the receipt at seq 6 re-applies the lost erasure of "
        "entry 2",
        bundle(entries_of(restored_chain, hosts={})),
        [N.ERASED],
        at_restored,
    )
    add(
        "restored-range",
        "ERASED: entries 5 to 7 of the restored chain; the proven prefix, of "
        "size 3, ends before the scope, so nodes.jsonl holds the nodes of its "
        "consistency proof",
        bundle(entries_of(restored_chain, first=5, hosts={})),
        [N.ERASED],
        at_restored,
    )
    add(
        "restored-receipt-range",
        "ERASED: entries 6 and 7 of the restored chain; the scope starts at "
        "the re-applied receipt, so context.jsonl carries the ledger.restored "
        "entry that announced it",
        bundle(entries_of(restored_chain, first=6, hosts={})),
        [N.ERASED],
        at_restored,
    )
    add(
        "restored-receipt-after-scope",
        "OUT_OF_SCOPE, UNANCHORED_TAIL: entries 1 to 5 of the restored chain; "
        "the re-applied receipt at seq 6 follows the scope, in context.jsonl, "
        "counted for the ledger.restored entry but not checked",
        bundle(entries_of(restored_chain, last=5, hosts={})),
        [N.OUT_OF_SCOPE, N.UNANCHORED_TAIL],
        Options(checkpoints=[note_of(restored_chain.checkpoint(4))]),
    )
    mismatched = restore_chains(lost_range=[6, 6])
    add(
        "restore-mismatch",
        "RESTORE_MISMATCH, ERASED: the ledger.restored entry at seq 5 names "
        "the lost range 6 to 6; a restore to size 4 under a checkpoint of "
        "size 6 lost 5 to 6",
        bundle(entries_of(mismatched, hosts={})),
        [F.RESTORE_MISMATCH, N.ERASED],
        Options(checkpoints=[note_of(mismatched.checkpoint(7))]),
    )
    forged = forged_restore()
    add(
        "restore-forged-journal",
        "RESTORE_MISMATCH, RECEIPT_MISMATCH, ERASED: ledger.restored at seq 5 "
        "names a checkpoint of size 4, at its restored size, whose journal "
        "line commits to an erasure of entry 2 by a receipt the chain does "
        "not hold; the receipt at seq 6 re-applies that erasure, which is "
        "not in the journal of the chain's receipts up to 4",
        bundle(entries_of(forged, hosts={})),
        [F.RESTORE_MISMATCH, F.RECEIPT_MISMATCH, N.ERASED],
        Options(checkpoints=[note_of(forged.checkpoint(6))]),
    )
    unsigned_restore = restore_chains(signers=())
    add(
        "restore-unsigned",
        "RESTORE_MISMATCH, ERASED: the restored chain under an unsigned "
        "checkpoint of size 6, verified with trusted keys and no key history: "
        "its re-applied erasure is trusted through no key, and record_restore "
        "never records an unsigned checkpoint",
        bundle(entries_of(unsigned_restore, hosts={})),
        [F.RESTORE_MISMATCH, N.ERASED],
        Options(checkpoints=[note_of(unsigned_restore.checkpoint(7))]),
    )
    add(
        "restore-unsigned-history",
        "RESTORE_MISMATCH, ERASED: the same bundle verified with a key history",
        bundle(entries_of(unsigned_restore, hosts={})),
        [F.RESTORE_MISMATCH, N.ERASED],
        Options(
            checkpoints=[note_of(unsigned_restore.checkpoint(7))],
            key_history={key: {"valid_from": 1} for key in KEY_IDS},
        ),
    )
    add(
        "restore-unsigned-required",
        "RESTORE_MISMATCH, ERASED: the same bundle verified with signatures "
        "required and no key history",
        bundle(entries_of(unsigned_restore, hosts={})),
        [F.RESTORE_MISMATCH, N.ERASED],
        Options(
            checkpoints=[note_of(unsigned_restore.checkpoint(7))],
            require_signatures=True,
        ),
    )
    other_restore = restore_chains(signers=(OTHER,))
    add(
        "restore-unknown-key",
        "UNCHECKED_SIGNATURES, ERASED: the restored chain under a checkpoint "
        "signed only by a key the verifier does not know, verified without a "
        "key history or signatures required: the restore's checkpoint is noted",
        bundle(entries_of(other_restore, hosts={})),
        [N.UNCHECKED_SIGNATURES, N.ERASED],
        Options(checkpoints=[note_of(other_restore.checkpoint(7))]),
    )
    elsewhere = restore_chains(reapply=3)
    add(
        "restore-reapplied-elsewhere",
        "RECEIPT_MISMATCH, ERASED: the receipt at seq 6 names the journal's "
        "erasure by its receipt id but erases entry 3, which the journal "
        "ledger.restored carries does not list",
        bundle(entries_of(elsewhere, hosts={})),
        [F.RECEIPT_MISMATCH, N.ERASED],
        Options(checkpoints=[note_of(elsewhere.checkpoint(7))]),
    )
    twice = restored_twice()
    add(
        "restored-twice",
        "RESTORE_MISMATCH: restore detection starts incarnation 2 at seq 4, "
        "ledger.restored at 5 explains it, and a second ledger.restored at 6 "
        "explains it again instead of starting an incarnation",
        bundle(entries_of(twice, hosts={})),
        [F.RESTORE_MISMATCH],
        Options(checkpoints=[note_of(twice.checkpoint(6))]),
    )
    displaced = displaced_checkpoint()
    add(
        "displaced-checkpoint",
        "ANCHORED, UNANCHORED_TAIL: entry 7 alone; checkpoints.jsonl holds the "
        "newest checkpoint recorded before the scope, unsigned, and the newest "
        "trusted one, of size 4, which anchors the bundle",
        bundle(
            entries_of(
                displaced,
                first=7,
                hosts={},
                listed=[
                    (
                        "chain",
                        seq,
                        LedgerCheckpoint.from_note(
                            displaced.entries[seq - 1].attributes["note"]
                        ),
                    )
                    for seq in (5, 6)
                ],
            )
        ),
        [N.UNANCHORED_TAIL],
    )
    # Rules an independent verifier must apply as this one does.
    upper, options = built_with(good.replace(b"-000000001006", b"-00000000ABCD"))
    add(
        "id-uppercase",
        "NON_CANONICAL: entry 6's body id is a UUID in uppercase; the finding "
        "names it in lowercase",
        bundle(entries_of(upper)),
        [F.NON_CANONICAL],
        options,
    )
    twice, options = built_with(
        good.replace(b"-000000001006", b"-00000000ABCD").replace(b'"n":3', b'"n": 3')
    )
    add(
        "non-canonical-twice",
        "NON_CANONICAL: entry 6's body has a space and an id in uppercase, two "
        "reasons for one finding: a report holds each finding once",
        bundle(entries_of(twice)),
        [F.NON_CANONICAL],
        options,
    )
    fraction, options = built_with(
        good.replace(b'"type_version":1', b'"type_version":1.0')
    )
    add(
        "type-version-fraction",
        "MALFORMED_ENTRY: entry 6's type_version is 1.0, a number that is not "
        "an integer; the finding names the body's id, which can be read",
        bundle(entries_of(fraction)),
        [F.MALFORMED_ENTRY],
        options,
    )
    offset, options = built_with(good.replace(b'.000000Z"', b'.000000+00:00"'))
    add(
        "declared-at-offset",
        "MALFORMED_ENTRY: entry 6's declared_at ends in +00:00, not Z: not a "
        "timestamp, whatever time it names",
        bundle(entries_of(offset)),
        [F.MALFORMED_ENTRY],
        options,
    )
    no_fraction, options = built_with(good.replace(b':00.000000Z"', b':00Z"'))
    add(
        "declared-at-no-fraction",
        "MALFORMED_ENTRY: entry 6's declared_at has no fraction digits: not a "
        "timestamp, whatever time it names",
        bundle(entries_of(no_fraction)),
        [F.MALFORMED_ENTRY],
        options,
    )
    unencodable, options = built_with(good.replace(b'"n":3', b'"n":"\\u0000"'))
    add(
        "no-encoding",
        "NON_CANONICAL: entry 6's attributes hold U+0000, which has no "
        "canonical encoding; a bundle carries no columns, so nothing else",
        bundle(entries_of(unencodable)),
        [F.NON_CANONICAL],
        options,
    )
    add(
        "seq-gap-middle",
        "SEQ_GAP, TRUNCATED: entry 3 is missing; the run stops at the gap, "
        "verified to 2, so the checkpoint given of size 6 is above it",
        bundle(drop_lines(bare, "entries.jsonl", {3})),
        [F.SEQ_GAP, F.TRUNCATED],
        at_last,
        Anchor.UNANCHORED,
    )
    add(
        "entry-after-scope",
        "Malformed: the scope ends at 5 and entries.jsonl holds entry 6",
        bundle(
            {
                **entries_of(chain, last=5, hosts={}),
                "entries.jsonl": bare["entries.jsonl"],
            }
        ),
        malformed=True,
    )
    erased_whole = entries_of(erased, hosts={})
    spaced_context = erased_whole["context.jsonl"].replace(
        b'{"appended_at":', b'{"appended_at": '
    )
    add(
        "context-whitespace",
        "Malformed: the context.jsonl line of entry 2, in scope, differs from "
        "its entries.jsonl line by a space only",
        bundle({**erased_whole, "context.jsonl": spaced_context}),
        malformed=True,
    )

    def spaced_time(item: dict[str, Any]) -> None:
        item["appended_at"] = " " + item["appended_at"]

    add(
        "appended-at-space",
        "Malformed: entry 6's appended_at starts with a space",
        bundle(edit_line(whole, "entries.jsonl", 6, spaced_time)),
        malformed=True,
    )

    reserved_note = str(
        sign_note(
            chain.checkpoint(6, signers=()).text + "SQLAlchemy-Audit-Trail/x\n",
            [SEALER],
        )
    )
    reserved = entries_of(chain, listed=[("given", None, chain.checkpoint(6))])
    records = [json.loads(line) for line in reserved["checkpoints.jsonl"].splitlines()]
    records[0]["note"] = reserved_note
    add(
        "checkpoint-reserved-line",
        "Malformed: the checkpoint in checkpoints.jsonl has an extension line "
        "starting with the package's reserved prefix in another case",
        bundle({**reserved, "checkpoints.jsonl": lines(records)}),
        malformed=True,
    )

    def short_time(item: dict[str, Any]) -> None:
        item["appended_at"] = item["appended_at"].replace(".000000Z", ".000Z")

    add(
        "appended-at-short-fraction",
        "Malformed: entry 6's appended_at has three fraction digits, not six",
        bundle(edit_line(whole, "entries.jsonl", 6, short_time)),
        malformed=True,
    )
    at_erased = Options(checkpoints=[note_of(erased.checkpoint(7))])
    add(
        "receipt-target-missing",
        "RECEIPT_MISMATCH, PAYLOAD_MISSING: context.jsonl lacks entry 2, which "
        "the receipt at seq 4 erases, though entries.jsonl holds it",
        bundle(drop_lines(erased_whole, "context.jsonl", {2})),
        [F.RECEIPT_MISMATCH, F.PAYLOAD_MISSING],
        at_erased,
    )
    add(
        "erased-before-scope",
        "ERASED: entries 3 to 7; the receipt at seq 4 erases entry 2, before "
        "the scope, which is noted all the same",
        bundle(entries_of(erased, first=3, hosts={})),
        [N.ERASED],
        at_erased,
    )
    late_receipt = Chain()
    late_receipt.add(CHAIN_STARTED, CONFIG.as_dict())
    late_receipt.add("note.added", {"n": 1}, {"name": "Ann"})
    late_receipt.add("note.added", {"n": 2})
    late_receipt.erase(2)
    late_receipt.add(
        CHECKPOINT, {"note": late_receipt.checkpoint(3, journal=True).to_note()}
    )
    add(
        "journal-receipt-after-size",
        "ERASED: the checkpoint of size 3 recorded at seq 5 commits to the "
        "empty journal: the receipt at seq 4 erases entry 2, below the size, "
        "but is itself above it",
        bundle(entries_of(late_receipt, hosts={})),
        [N.ERASED],
        Options(checkpoints=[note_of(late_receipt.checkpoint(5))]),
    )
    two_hosts = {"host/b.txt": b"second\n", "host/a.txt": b"first\n"}
    in_zip_order = base(host=two_hosts)
    add(
        "host-files-zip-order",
        "VALID: two host files, host/b.txt before host/a.txt in the zip, "
        "anchored by a ledger.bundle_manifest entry of their digest in that "
        "order",
        bundle(entries_of(in_zip_order, hosts=two_hosts)),
        options=Options(checkpoints=[note_of(in_zip_order.checkpoint(6))]),
    )
    add_reference_rules(add, chain, built_with, good, erased_whole, at_erased)
    add_settled_rules(add)
    return found


def add_reference_rules(
    add: Callable[..., None],
    chain: Chain,
    built_with: Callable[[bytes], tuple[Chain, Options]],
    good: bytes,
    erased_whole: dict[str, bytes],
    at_erased: Options,
) -> None:
    """Vectors of rules where an independent verifier differed from this one."""
    F, N = LedgerFailure, LedgerNote
    named, options = built_with(
        good.replace(
            b'"commitments":{}',
            b'"commitments":{"Name":"%s"}' % b64(bytes(32)).encode(),
        )
    )
    add(
        "commitment-not-group",
        "MALFORMED_ENTRY: entry 6's body commits to Name, which is not a group name",
        bundle(entries_of(named)),
        [F.MALFORMED_ENTRY],
        options,
    )
    unsigned_restore = restore_chains(signers=())
    add(
        "restore-unsigned-no-keys",
        "RESTORE_MISMATCH, ERASED: the restored chain under an unsigned "
        "checkpoint, verified with an empty set of trusted keys: a bundle "
        "verifier is always given trusted keys, so this is as with keys",
        bundle(entries_of(unsigned_restore, hosts={})),
        [F.RESTORE_MISMATCH, N.ERASED],
        Options(
            keys=[],
            checkpoints=[note_of(unsigned_restore.checkpoint(7, signers=()))],
        ),
    )
    upgraded = Chain()
    upgraded.add(CHAIN_STARTED, CONFIG.as_dict())
    upgraded.add(
        CLUSTER_CHANGED,
        {
            "from": {**IDENTITY, "system_identifier": "-7320000000000000001"},
            "to": {
                **IDENTITY,
                "server_major": 18,
                "system_identifier": "-7320000000000000002",
            },
        },
    )
    upgraded.add(
        UPGRADE_CONFIRMED,
        {"entry_id": str(upgraded.entries[1].entry_id), "incarnation": 2, "seq": 2},
    )
    upgraded.confirm(2)
    add(
        "upgrade-confirmed-after-failed",
        "MALFORMED_ENTRY, CLUSTER_CHANGED: a pg_upgrade recorded at seq 2 "
        "between identities with negative system identifiers; the "
        "ledger.upgrade_confirmed entry at seq 3 names another incarnation "
        "and fails, so the one at seq 4 still confirms it",
        bundle(entries_of(upgraded, hosts={})),
        [F.MALFORMED_ENTRY, N.CLUSTER_CHANGED],
        Options(checkpoints=[note_of(upgraded.checkpoint(4))]),
    )
    late = Chain()
    late.add(CHAIN_STARTED, CONFIG.as_dict())
    late.add("note.added", {"n": 1}, {"name": "Ann"})
    late.add("note.added", {"n": 2})
    late.entries[1] = dataclasses.replace(late.entries[1], payload=())
    late.add(
        ERASED,
        {
            "entry_id": str(late.entries[1].entry_id),
            "incarnation": 1,
            "reason_code": "RETENTION",
            "seq": 3,
        },
    )
    add(
        "out-of-scope-receipt-id",
        "OUT_OF_SCOPE: entries 1 to 3; the receipt at seq 4, after the scope, "
        "names entry 2 by its entry id and seq 3: a receipt after the scope "
        "is matched by entry id alone",
        bundle(entries_of(late, last=3, hosts={})),
        [N.OUT_OF_SCOPE],
        Options(checkpoints=[note_of(late.checkpoint(3))]),
    )
    add(
        "context-in-scope-after-gap",
        "SEQ_GAP, TRUNCATED: entries.jsonl lacks entry 2, which context.jsonl "
        "holds in scope; not malformed, the run stops at the gap",
        bundle(drop_lines(erased_whole, "entries.jsonl", {2})),
        [F.SEQ_GAP, F.TRUNCATED],
        at_erased,
        Anchor.UNANCHORED,
    )
    blank_note = str(sign_note(chain.checkpoint(6, signers=()).text + " \n", [SEALER]))
    blank = entries_of(chain, listed=[("given", None, chain.checkpoint(6))])
    records = [json.loads(line) for line in blank["checkpoints.jsonl"].splitlines()]
    records[0]["note"] = blank_note
    add(
        "checkpoint-blank-line",
        "Malformed: the checkpoint in checkpoints.jsonl has an extension line "
        "of a space only, which a writer refuses and so a ledger reader does",
        bundle({**blank, "checkpoints.jsonl": lines(records)}),
        malformed=True,
    )
    whole = entries_of(chain)
    header = json.loads(whole["header.json"])
    header["scope"]["last"] = 2**64
    add(
        "scope-beyond-64-bits",
        "Malformed: the scope's last is 2^64, which does not fit a signed "
        "64-bit integer",
        bundle({**whole, "header.json": canonical(header)}),
        malformed=True,
    )
    big = Chain()
    big.add(CHAIN_STARTED, CONFIG.as_dict())
    big.add("note.added", {"n": 1})
    attributes = {
        "entry_id": str(big.entries[1].entry_id),
        "incarnation": 1,
        "reason_code": "RETENTION",
        "seq": 2,
    }
    body = canonical(
        {
            "actor": None,
            "attributes": {**attributes, "seq": 2**64},
            "commitments": {},
            "declared_at": rfc3339(T0 + timedelta(minutes=3)),
            "id": str(uuid.UUID(int=0x1003)),
            "type": ERASED,
            "type_version": 1,
        }
    )
    big.add(ERASED, attributes, body=body)
    add(
        "receipt-seq-beyond-64-bits",
        "MALFORMED_ENTRY: the receipt at seq 3 names seq 2^64, an integer "
        "that does not fit a signed 64-bit integer",
        bundle(entries_of(big, hosts={})),
        [F.MALFORMED_ENTRY],
        Options(checkpoints=[note_of(big.checkpoint(3))]),
    )


def add_settled_rules(add: Callable[..., None]) -> None:
    """Vectors of rules settled after an independent verifier was written."""
    F, N = LedgerFailure, LedgerNote
    braced = Chain()
    braced.add(CHAIN_STARTED, CONFIG.as_dict())
    braced.add("note.added", {"n": 1}, {"name": "Ann"})
    braced.add("note.added", {"n": 2})
    braced.entries[1] = dataclasses.replace(braced.entries[1], payload=())
    braced.add(
        ERASED,
        {
            "entry_id": "{" + str(braced.entries[1].entry_id) + "}",
            "incarnation": 1,
            "reason_code": "RETENTION",
            "seq": 2,
        },
    )
    add(
        "out-of-scope-receipt-braced-id",
        "PAYLOAD_MISSING: entries 1 to 3; the receipt at seq 4, after the "
        "scope, names entry 2 by its entry id in braces, which is not a UUID "
        "as the spec writes one, so it explains nothing",
        bundle(entries_of(braced, last=3, hosts={})),
        [F.PAYLOAD_MISSING],
        Options(checkpoints=[note_of(braced.checkpoint(3))]),
    )
    twice = restored_twice()
    add(
        "restored-twice-range",
        "RESTORE_MISMATCH: entry 6 alone of the restored-twice chain; the "
        "ledger.restored at 5, in context.jsonl, explains incarnation 2 "
        "already, so the one at 6 may not",
        bundle(entries_of(twice, first=6, hosts={})),
        [F.RESTORE_MISMATCH],
        Options(checkpoints=[note_of(twice.checkpoint(6))]),
    )
    started = restored_twice(detected=False)
    add(
        "restored-after-restored-start",
        "RESTORE_MISMATCH: ledger.restored at 4 starts incarnation 2 itself, "
        "and a second ledger.restored at 5 explains it, which only an "
        "incarnation restore detection started allows",
        bundle(entries_of(started, hosts={})),
        [F.RESTORE_MISMATCH],
        Options(checkpoints=[note_of(started.checkpoint(5))]),
    )
    upgraded = {**IDENTITY, "server_major": 18}
    moved = Chain()
    moved.add(CHAIN_STARTED, CONFIG.as_dict())
    moved.add(
        CLUSTER_CHANGED,
        {
            "from": IDENTITY,
            "to": {**upgraded, "system_identifier": "7320000000000000001"},
            "via": "pg_upgrade",
        },
    )
    moved.add(
        CLUSTER_CHANGED,
        {
            "from": IDENTITY,
            "to": {**upgraded, "system_identifier": "7320000000000000002"},
        },
    )
    add(
        "identity-after-malformed",
        "MALFORMED_ENTRY, CLUSTER_CHANGED, UNCONFIRMED_UPGRADE: the "
        "ledger.cluster_changed at seq 2 has an attribute too many and fails; "
        "the one at 3, from the identity seq 2 names as its from, is not "
        "compared with the to of seq 2",
        bundle(entries_of(moved, hosts={})),
        [F.MALFORMED_ENTRY, N.CLUSTER_CHANGED, N.UNCONFIRMED_UPGRADE],
        Options(checkpoints=[note_of(moved.checkpoint(3))]),
    )


def restore_chains(
    *,
    lost_range: list[int] | None = None,
    signers: Iterable[Signer] = (SEALER,),
    reapply: int = 2,
) -> Chain:
    """A chain after a restore, with ``ledger.restored``.

    Before the restore: a config, two notes with payload, a note, the
    receipt erasing entry 2 at seq 5 and a note at seq 6, under a checkpoint
    of size 6, signed by ``signers``, that commits to the journal. The
    restore brings the chain back to size 4; ``ledger.restored`` starts
    incarnation 2, carrying the journal, with the consistency proof from
    size 3 to 6 the host kept, and the receipt after it re-applies the
    erasure of entry 2, naming entry ``reapply``.
    """

    def opening(built: Chain) -> Chain:
        built.add(CHAIN_STARTED, CONFIG.as_dict())
        built.add("note.added", {"n": 1}, {"name": "Ann"})
        built.add("note.added", {"n": 2}, {"name": "Bob"})
        built.add("note.added", {"n": 3})
        return built

    lost = opening(Chain())
    lost.erase(2)
    lost.add("note.added", {"n": 4})
    signed = lost.checkpoint(6, signers, journal=True)
    receipt = journal_erasure(lost.entries[4])
    assert receipt is not None
    journal = LedgerJournal(CHAIN, 6, (receipt,))
    proof = _merkle.consistency_proof(3, 6, lost.get)
    after = opening(Chain())
    after.incarnation = 2
    after.add(
        RESTORED,
        {
            "checkpoint": signed.to_note(),
            "incarnation": 2,
            "journal": journal.to_json(),
            "lost": [5, 6] if lost_range is None else lost_range,
            "proof": [
                {"path": [b64(h) for h in proof], "root": b64(signed.root), "size": 6}
            ],
            "proven": {"root": b64(after.root(3)), "size": 3},
            "reapplied": 1,
            "restored_size": 4,
        },
        actor="ops",
        entry_id=uuid.UUID(int=0x2005),
    )
    after.erase(
        reapply, reapplies=lost.entries[4].entry_id, entry_id=uuid.UUID(int=0x2006)
    )
    after.add("note.added", {"n": 5}, entry_id=uuid.UUID(int=0x2007))
    return after


def forged_restore() -> Chain:
    """A restore at or below the restored size, under a checkpoint whose
    journal line commits to a journal made up for it.

    A config, two notes with payload and a note; ``ledger.restored`` at 5
    starts incarnation 2 with a restored size of 4 and a checkpoint of size
    4, signed by a trusted key, whose journal lists an erasure of entry 2 by
    a receipt the chain never held; the receipt at 6 re-applies it.
    """
    built = Chain()
    built.add(CHAIN_STARTED, CONFIG.as_dict())
    built.add("note.added", {"n": 1}, {"name": "Ann"})
    built.add("note.added", {"n": 2}, {"name": "Bob"})
    built.add("note.added", {"n": 3})
    made_up = uuid.UUID(int=0xDEAD)
    journal = LedgerJournal(
        CHAIN,
        4,
        (JournalErasure(3, made_up, built.entries[1].entry_id, 1, 2, "RETENTION"),),
    )
    checkpoint = dataclasses.replace(
        built.checkpoint(4, signers=()), journal=journal.commitment
    ).signed([SEALER])
    built.incarnation = 2
    built.add(
        RESTORED,
        {
            "checkpoint": checkpoint.to_note(),
            "incarnation": 2,
            "journal": None,
            "lost": None,
            "proof": [],
            "proven": {"root": b64(checkpoint.root), "size": 4},
            "reapplied": 1,
            "restored_size": 4,
        },
        actor="ops",
        entry_id=uuid.UUID(int=0x2005),
    )
    built.erase(2, reapplies=made_up, entry_id=uuid.UUID(int=0x2006))
    return built


def restored_twice(*, detected: bool = True) -> Chain:
    """Two ``ledger.restored`` entries in one incarnation.

    A config and two notes, under a signed checkpoint of size 3 with a
    journal line; ``ledger.incarnation_started`` at 4 starts incarnation 2,
    and ``ledger.restored`` at 5 and at 6 each name the checkpoint, a
    restored size of 3 and nothing lost. The first explains the
    incarnation; the second may not, as it holds one already.

    Not ``detected``: no ``ledger.incarnation_started``; the first
    ``ledger.restored``, at 4, starts incarnation 2 itself, and the second,
    at 5, may not explain it.
    """
    built = Chain()
    built.add(CHAIN_STARTED, CONFIG.as_dict())
    built.add("note.added", {"n": 1})
    built.add("note.added", {"n": 2})
    checkpoint = built.checkpoint(3, journal=True)
    built.incarnation = 2
    if detected:
        built.add(
            INCARNATION_STARTED,
            {
                "cause": "new_timeline",
                "from": IDENTITY,
                "to": {**IDENTITY, "timeline": 2},
            },
        )
    for seq in (5, 6) if detected else (4, 5):
        built.add(
            RESTORED,
            {
                "checkpoint": checkpoint.to_note(),
                "incarnation": 2,
                "journal": None,
                "lost": None,
                "proof": [],
                "proven": {"root": b64(checkpoint.root), "size": 3},
                "reapplied": 0,
                "restored_size": 3,
            },
            actor="ops",
            entry_id=uuid.UUID(int=0x2000 + seq),
        )
    return built


def displaced_checkpoint() -> Chain:
    """A signed checkpoint of size 4 recorded at 5, then an unsigned one of
    size 5, recorded at 6 as the application role can, and a note."""
    built = Chain()
    built.add(CHAIN_STARTED, CONFIG.as_dict())
    built.add("note.added", {"n": 1})
    built.add("note.added", {"n": 2})
    built.add("note.added", {"n": 3})
    built.add(CHECKPOINT, {"note": built.checkpoint(4).to_note()})
    built.add(CHECKPOINT, {"note": built.checkpoint(5, signers=()).to_note()})
    built.add("note.added", {"n": 4})
    return built


def build() -> dict[str, bytes]:
    """Every vector file, by name: ``<name>.zip`` and ``<name>.json``."""
    files: dict[str, bytes] = {}
    for vector in vectors():
        options = dataclasses.asdict(vector.options)
        outcome: dict[str, Any]
        if vector.malformed:
            try:
                run(vector.data, options)
            except BundleError:
                outcome = {"malformed": True}
            else:
                raise AssertionError(f"vector {vector.name} is read as a bundle")
        else:
            report = run(vector.data, options)
            shown = report.kinds()
            if shown != vector.shows or report.anchor is not vector.anchor:
                raise AssertionError(
                    f"vector {vector.name} shows {sorted(shown)} {report.anchor}, "
                    f"built to show {sorted(vector.shows)} {vector.anchor}"
                )
            outcome = expected(report)
        document = {
            "description": vector.description,
            "bundle": f"{vector.name}.zip",
            "options": options,
            "expected": outcome,
        }
        files[f"{vector.name}.zip"] = vector.data
        files[f"{vector.name}.json"] = (
            json.dumps(document, indent=2, ensure_ascii=False) + "\n"
        ).encode()
    return files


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
