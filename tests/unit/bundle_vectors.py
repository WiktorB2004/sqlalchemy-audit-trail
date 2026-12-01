"""The vector bundles of ``docs/spec/bundle-v1.md``, built deterministically.

Every input is fixed: Ed25519 keys from fixed seeds (Ed25519 signatures are
deterministic), salts derived from the row and group, timestamps, and zip
entries stored uncompressed with a fixed time, so the same code gives the
same bytes on every machine. Each vector is a bundle (``<name>.zip``) and a
JSON file (``<name>.json``) with the options to verify it with and the
findings expected; the expected findings are those ``verify_bundle`` gives,
checked here against the kinds each vector is built to show.

Regenerate after a deliberate change with::

    uv run python -m tests.unit.bundle_vectors

``tests/unit/test_bundle_spec_vectors.py`` fails when the files on disk are
not what this module builds.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import io
import json
import zipfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from audit_trail.integrity import _bundle
from audit_trail.integrity._block import (
    SealedSegment,
    Segment,
    SegmentBuilder,
    ack_body,
    activity_leaf_row,
    activity_stream,
    block_hash,
    checkpoint_body,
    fork_body,
    genesis_body,
    parse_body,
    retire_body,
    seal_body,
    transaction_leaf_row,
)
from audit_trail.integrity._bundle_verify import verify_bundle
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._codec import b64
from audit_trail.integrity._commit import (
    activity_groups,
    commitment,
    transaction_groups,
)
from audit_trail.integrity._ed25519 import Ed25519Signer
from audit_trail.integrity._history import KeyHistory, KeyWindow
from audit_trail.integrity._keys import KeyVerifier
from audit_trail.integrity._merkle import merkle_root
from audit_trail.integrity._sign import Signer, sign_block
from audit_trail.integrity._verify import (
    FailureKind,
    Finding,
    NoteKind,
    StoredBlock,
    VerificationReport,
    pin,
)

ROOT = Path(__file__).parents[2]
DIRECTORY = ROOT / "docs" / "spec" / "vectors" / "bundle"

SEALER = Ed25519Signer.from_seed("audit.example/sealer", bytes(range(32)))
ARCHIVE = Ed25519Signer.from_seed("audit.example/archive", bytes(range(32, 64)))
OTHER = Ed25519Signer.from_seed("audit.example/other", bytes(range(64, 96)))
TRUSTED = [SEALER.vkey, ARCHIVE.vkey]

CHAIN = "00000000-0000-4000-8000-000000000001"
T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
CREATED_AT = "2026-03-02T00:00:00.000000Z"
TRANSACTIONS = "audit_transaction_p2026_03"
ACTIVITIES = "audit_activity_info_p2026_03"
SYSTEM_ACTIVITIES = "audit_activity_system_p2026_03"
INFO = 20
SYSTEM = 30
SCRUB_XID = 115
ERASED = "[erased]"

_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


# -- rows ------------------------------------------------------------------------


def salt(table: str, row_id: int, group: str) -> bytes:
    """A fixed salt per row and group; real salts are random."""
    return hashlib.sha256(f"vector-salt/{table}/{row_id}/{group}".encode()).digest()[
        :16
    ]


def seal_columns(
    table: str, row_id: int, groups: Mapping[str, object]
) -> dict[str, Any]:
    commitments: dict[str, str] = {}
    salts: dict[str, str] = {}
    for group, value in groups.items():
        if value is None:
            continue
        drawn = salt(table, row_id, group)
        commitments[group] = b64(commitment(group, drawn, value))
        salts[group] = b64(drawn)
    return {"seal_commitments": commitments, "seal_salts": salts, "seal_erased": None}


def transaction(row_id: int, xid: int, **columns: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": row_id,
        "issued_at": T0 + timedelta(seconds=row_id),
        "actor_type": "user",
        "actor_id": "ann",
        "method": "POST",
        "path": "/docs",
        "channel": "api",
        "auth_method": None,
        "request_id": f"00000000-0000-4000-8000-{row_id:012d}",
        "correlation_id": None,
        "xid": xid,
        "actor_label": "Ann",
        "remote_addr": "192.0.2.7",
        "user_agent": None,
        "meta": None,
    }
    row.update(columns)
    row.update(seal_columns("transaction", row_id, transaction_groups(row)))
    return row


def activity(
    row_id: int, xid: int, data: dict[str, Any], **columns: Any
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": row_id,
        "transaction_id": row_id,
        "verb": "doc.noted",
        "severity": INFO,
        "object_type": "Doc",
        "object_id": "1",
        "object_label": "Doc one",
        "target_type": None,
        "target_id": None,
        "actor_id": "ann",
        "scope_id": None,
        "correlation_id": None,
        "created_at": T0 + timedelta(seconds=row_id),
        "data": data,
        "xid": xid,
    }
    row.update(columns)
    row.update(
        seal_columns(
            "activity", row_id, activity_groups(row["object_label"], row["data"])
        )
    )
    return row


def noted(row_id: int, xid: int) -> dict[str, Any]:
    """An activity row with a label, a payload and actor context."""
    data = {
        "v": 1,
        "context": {"actor_type": "user", "actor_label": "Ann"},
        "payload": {"n": row_id},
    }
    return activity(row_id, xid, data)


def changed(row_id: int, xid: int) -> dict[str, Any]:
    """An activity row with changes and no actor fields in its context."""
    data = {"v": 1, "context": {"actor_type": "user"}, "changes": {"t": [1, 2]}}
    return activity(row_id, xid, data)


def scrubbed(row: dict[str, Any], xid: int) -> dict[str, Any]:
    """``row`` after ``privacy.scrub`` in transaction ``xid``: label, changes
    and payload erased, their salts deleted, all three stamped."""
    out = dict(row)
    data = dict(out["data"])
    if isinstance(data.get("payload"), dict):
        data["payload"] = dict.fromkeys(data["payload"], ERASED)
    if isinstance(data.get("changes"), dict):
        data["changes"] = {key: [ERASED, ERASED] for key in data["changes"]}
    out["data"] = data
    out["object_label"] = None
    out["seal_salts"] = {
        group: value
        for group, value in out["seal_salts"].items()
        if group not in ("label", "changes", "payload")
    }
    out["seal_erased"] = {group: str(xid) for group in ("label", "changes", "payload")}
    return out


def scrub_record(row_id: int, xid: int, rows: int) -> dict[str, Any]:
    """The ``audit.scrubbed`` record of a scrub that stamped ``rows`` rows."""
    payload = {
        "operation": "scrub",
        "object_type": "Doc",
        "object_id": "1",
        "include_targets": False,
        "since": None,
        "scope_ids": None,
        "activity_rows": rows,
        "stamped_activity_rows": rows,
    }
    data = {"v": 1, "payload": payload, "context": {"actor_type": "system"}}
    return activity(
        row_id,
        xid,
        data,
        verb="audit.scrubbed",
        severity=SYSTEM,
        object_label=None,
        actor_id=None,
    )


# -- the chain -------------------------------------------------------------------


@dataclass
class Chain:
    """Blocks and the rows they seal, as bundle records."""

    blocks: list[StoredBlock] = field(default_factory=list)
    rows: list[dict[str, Any]] = field(default_factory=list)

    @property
    def head(self) -> StoredBlock:
        return self.blocks[-1]

    def block(self, seq: int) -> StoredBlock:
        return self.blocks[seq - 1]

    def append(self, kind: str, body: bytes, signer: Signer | None = SEALER) -> None:
        prev = self.blocks[-1].block_hash if self.blocks else bytes(32)
        self.blocks.append(stored(len(self.blocks) + 1, kind, body, prev, signer))

    def seal(
        self,
        xid_from: int,
        xid_to: int,
        rows: Iterable[tuple[str, str, dict[str, Any]]],
        signer: Signer | None = SEALER,
    ) -> None:
        """Seal ``(table, partition, row)`` triples into the next block."""
        seq = len(self.blocks) + 1
        builder = SegmentBuilder()
        records = []
        for table, partition, row in sorted(
            rows,
            key=lambda item: (item[0] != "transaction", item[2]["xid"], item[2]["id"]),
        ):
            if table == "transaction":
                builder.add("transaction", partition, transaction_leaf_row(row))
            else:
                builder.add(
                    activity_stream(row["severity"]), partition, activity_leaf_row(row)
                )
            records.append(record(seq, table, partition, row))
        body = seal_body(CHAIN, seq, xid_from, xid_to, builder.segments())
        self.append("seal", body, signer)
        self.rows.extend(records)

    def segments(self, partition: str) -> list[SealedSegment]:
        found = []
        for block in self.blocks:
            if block.kind != "seal":
                continue
            for item in parse_body(block.body)["segments"]:
                if item["partition"] == partition:
                    root = base64.b64decode(item["root"])
                    found.append(
                        SealedSegment(
                            block.seq,
                            Segment(item["stream"], partition, item["rows"], root),
                        )
                    )
        return found

    def retire(
        self, table: str, partition: str, streams: list[str], signer: Signer | None
    ) -> None:
        seq = len(self.blocks) + 1
        body = retire_body(
            CHAIN,
            seq,
            table=table,
            partition=partition,
            streams=streams,
            upper_bound=T0,
            retention=None,
            segments=self.segments(partition),
        )
        self.append("retire", body, signer)


def stored(
    seq: int, kind: str, body: bytes, prev: bytes, signer: Signer | None
) -> StoredBlock:
    digest = block_hash(prev, body)
    signature = key_id = alg = None
    if signer is not None:
        signature, key_id, alg = sign_block(signer, digest)
    return StoredBlock(
        seq,
        kind,
        body,
        prev,
        digest,
        T0 + timedelta(minutes=seq),
        signature,
        key_id,
        alg,
    )


def record(
    seq: int | None, table: str, partition: str, row: Mapping[str, Any]
) -> dict[str, Any]:
    """A row as ``rows.jsonl`` and ``scrubs.jsonl`` hold it."""
    stream = (
        "transaction" if table == "transaction" else activity_stream(row["severity"])
    )
    return {
        "seq": seq,
        "table": table,
        "stream": stream,
        "partition": partition,
        "id": row["id"],
        "xid": row["xid"],
        "leaf": _bundle._leaf_text(table, row),
        "groups": _bundle._group_texts(table, row),
        "nulls": _bundle._nulls(table, row),
        "salts": row.get("seal_salts"),
        "erased": row.get("seal_erased"),
    }


def base(signer: Signer | None = SEALER) -> Chain:
    """Genesis, then two seal blocks of one transaction and one activity row
    each."""
    built = Chain()
    built.append("genesis", genesis_body(CHAIN, 100), signer)
    built.seal(
        100,
        110,
        [
            ("transaction", TRANSACTIONS, transaction(1, 101)),
            ("activity", ACTIVITIES, noted(1, 101)),
        ],
        signer,
    )
    built.seal(
        110,
        120,
        [
            ("transaction", TRANSACTIONS, transaction(2, 111)),
            ("activity", ACTIVITIES, changed(2, 111)),
        ],
        signer,
    )
    return built


def with_scrub(recorded: int = 1) -> tuple[Chain, dict[str, Any]]:
    """A chain whose first activity row was scrubbed at ``SCRUB_XID``, the
    scrub's record sealed in block 3; and that record as a bundle record."""
    built = Chain()
    built.append("genesis", genesis_body(CHAIN, 100))
    built.seal(
        100,
        110,
        [
            ("transaction", TRANSACTIONS, transaction(1, 101)),
            ("activity", ACTIVITIES, scrubbed(noted(1, 101), SCRUB_XID)),
        ],
    )
    scrub = scrub_record(3, SCRUB_XID, recorded)
    built.seal(
        110,
        120,
        [
            ("transaction", TRANSACTIONS, transaction(2, 111)),
            ("activity", ACTIVITIES, changed(2, 111)),
            (
                "transaction",
                TRANSACTIONS,
                transaction(
                    3,
                    SCRUB_XID,
                    actor_type="system",
                    actor_id=None,
                    actor_label=None,
                    remote_addr=None,
                ),
            ),
            ("activity", SYSTEM_ACTIVITIES, scrub),
        ],
    )
    return built, record(3, "activity", SYSTEM_ACTIVITIES, scrub)


def checkpoint(
    built: Chain,
    seq: int,
    signer: Signer | None = ARCHIVE,
    block_hash: bytes | None = None,
) -> Checkpoint:
    block = built.block(seq)
    statement = Checkpoint(
        CHAIN,
        seq,
        block.block_hash if block_hash is None else block_hash,
        120,
        block.sealed_at,
    )
    return statement if signer is None else statement.signed([signer])


# -- bundles ---------------------------------------------------------------------


def entries(
    built: Chain,
    *,
    first: int = 1,
    last: int | None = None,
    through: int | None = None,
    rows: Iterable[dict[str, Any]] | None = None,
    retired: Iterable[StoredBlock] = (),
    scrubs: Iterable[dict[str, Any]] | None = None,
    checkpoints: Iterable[Checkpoint] = (),
    recorded: Iterable[tuple[int, Checkpoint]] = (),
    hosts: Mapping[str, bytes] | None = None,
    key_ids: Iterable[str] = (),
    history: Mapping[str, Any] | None = None,
) -> dict[str, bytes]:
    """The entries of a bundle of blocks ``first`` to ``last``, in order.

    ``through`` is the last block written to ``blocks.jsonl`` when it is not
    ``last``. ``rows`` defaults to every row the seal blocks in scope seal;
    ``scrubs`` to the records of those rows' stamps that ``rows`` hold.
    """
    last = built.head.seq if last is None else last
    through = last if through is None else through
    previous = first - 1 if first > 1 else None
    blocks = built.blocks[(previous or first) - 1 : through]
    if rows is None:
        rows = [r for r in built.rows if first <= r["seq"] <= last]
    rows = list(rows)
    if scrubs is None:
        stamps = {int(x) for r in rows for x in (r["erased"] or {}).values()}
        scrubs = [
            r
            for r in rows
            if r["table"] == "activity"
            and '"verb":"audit.scrubbed"' in (r["leaf"] or "")
            and r["xid"] in stamps
        ]
    signed = {b.key_id for b in (*blocks, *retired) if b.key_id is not None}
    recorded = list(recorded)
    for given in (*checkpoints, *(c for _seq, c in recorded)):
        signed.update(s.key_id for s in given.signatures)
    found: dict[str, bytes] = {
        "header.json": canonical(
            {
                "bundle_version": 1,
                "stream_type": "audit",
                "chain": CHAIN,
                "scope": {
                    "first": first,
                    "last": last,
                    "previous": previous,
                    "time": None,
                },
                "tables": ["activity", "transaction"],
                "created_at": CREATED_AT,
            }
        ),
        "blocks.jsonl": lines(_bundle._block_record(b) for b in blocks),
        "retired.jsonl": lines(_bundle._block_record(b) for b in retired),
        "rows.jsonl": lines(rows),
        "scrubs.jsonl": lines(sorted(scrubs, key=lambda r: (r["xid"], r["id"]))),
        "checkpoints.jsonl": lines(
            [
                *(
                    {"source": "given", "block": None, "note": c.to_note()}
                    for c in checkpoints
                ),
                *(
                    {"source": "chain", "block": seq, "note": c.to_note()}
                    for seq, c in recorded
                ),
            ]
        ),
        "keys.json": canonical(
            {"key_ids": sorted({*signed, *key_ids}), "history": history}
        ),
    }
    for name, data in (hosts or {}).items():
        found[f"host/{name}"] = data
    return found


def lines(records: Iterable[Mapping[str, Any]]) -> bytes:
    return b"".join(canonical(r) + b"\n" for r in records)


def manifest(found: Mapping[str, bytes], signer: Signer | None = None) -> str:
    listed = [
        (name, hashlib.sha256(data).digest(), len(data)) for name, data in found.items()
    ]
    return _bundle._manifest(CHAIN, listed, signer)


def pack(found: Mapping[str, bytes], note: str) -> bytes:
    """A zip of the entries and the manifest note, byte for byte the same on
    every run: stored, not deflated, with fixed times and attributes."""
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
    """Pack the entries with a manifest over them."""
    return pack(found, manifest(found, signer))


def jsonl(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in data.splitlines()]


# -- vectors ---------------------------------------------------------------------


@dataclass(frozen=True)
class Options:
    """What a vector is verified with, as its JSON file holds it."""

    keys: list[str] = field(default_factory=lambda: list(TRUSTED))
    checkpoints: list[str] = field(default_factory=list)
    key_history: dict[str, dict[str, int | None]] | None = None
    retention: dict[str, int | None] | None = None
    transaction_retention: int | None = None
    system_severity: int | None = None
    require_signatures: bool = False
    manifest_sha256: str | None = None


@dataclass(frozen=True)
class Vector:
    name: str
    description: str
    data: bytes
    options: Options
    shows: frozenset[FailureKind | NoteKind]


def run(data: bytes, options: Mapping[str, Any]) -> VerificationReport:
    """``verify_bundle`` with the options of a vector's JSON file."""
    history = options["key_history"]
    retention = options["retention"]
    transaction_retention = options["transaction_retention"]
    return verify_bundle(
        io.BytesIO(data),
        verifier=KeyVerifier(options["keys"]),
        key_history=None
        if history is None
        else KeyHistory({k: KeyWindow(**w) for k, w in history.items()}),
        checkpoints=options["checkpoints"],
        retention=None
        if retention is None
        else {
            int(severity): None if limit is None else timedelta(seconds=limit)
            for severity, limit in retention.items()
        },
        transaction_retention=None
        if transaction_retention is None
        else timedelta(seconds=transaction_retention),
        system_severity=options["system_severity"],
        require_signatures=options["require_signatures"],
        manifest_sha256=options["manifest_sha256"],
    )


def finding(item: Finding) -> dict[str, Any]:
    """A finding as a vector expects it: its kind and where, not its detail."""
    return {
        key: str(value) if key in ("kind", "waived") else value
        for key, value in dataclasses.asdict(item).items()
        if key != "detail" and value is not None
    }


def expected(report: VerificationReport) -> dict[str, Any]:
    return {
        "status": str(report.status),
        "anchor": str(report.anchor),
        "verified_to": report.verified_to,
        "failures": [finding(f) for f in report.failures],
        "notes": [finding(f) for f in report.notes],
    }


def file_name(kind: FailureKind | NoteKind) -> str:
    """The vector named for a finding kind: ``ROW_COUNT_MISMATCH`` is
    ``row-count-mismatch``."""
    return str(kind).lower().replace("_", "-")


def _drop(
    rows: Iterable[dict[str, Any]], test: Callable[[dict[str, Any]], bool]
) -> list[dict[str, Any]]:
    return [r for r in rows if not test(r)]


def vectors() -> list[Vector]:
    F, N = FailureKind, NoteKind
    found: list[Vector] = []

    def add(
        name: str,
        description: str,
        data: bytes,
        shows: Iterable[FailureKind | NoteKind] = (),
        **options: Any,
    ) -> None:
        found.append(
            Vector(name, description, data, Options(**options), frozenset(shows))
        )

    built = base()
    head = checkpoint(built, 3)
    add(
        "valid",
        "A bundle from the genesis block, every block signed, a trusted checkpoint "
        "of the last block in checkpoints.jsonl, a host file and a manifest signed "
        "by a trusted key.",
        bundle(
            entries(
                built, checkpoints=[head], hosts={"case/request.txt": b"request\n"}
            ),
            ARCHIVE,
        ),
        require_signatures=True,
    )
    add(
        "valid-range",
        "A bundle of block 3 alone: blocks.jsonl starts with block 2, the block "
        "before the scope, and the verifier resumes from it.",
        bundle(entries(built, first=3)),
    )

    # -- the chain --

    moved = base()
    third = moved.block(3)
    moved.blocks[2] = stored(3, "seal", third.body, bytes([1]) * 32, SEALER)
    add(
        file_name(F.PREV_MISMATCH),
        "Block 3's prev_hash is not block 2's block_hash; its block_hash and "
        "signature were made over the wrong link.",
        bundle(entries(moved)),
        [F.PREV_MISMATCH],
    )

    rehashed = base()
    third = rehashed.block(3)
    rehashed.blocks[2] = dataclasses.replace(
        third, block_hash=bytes([2]) * 32, signature=None, key_id=None, alg=None
    )
    add(
        file_name(F.HASH_MISMATCH),
        "Block 3's stored block_hash is not the hash of its prev_hash and body "
        "(block 3 is unsigned).",
        bundle(entries(rehashed)),
        [F.HASH_MISMATCH],
    )

    bent = base()
    bent.append("seal", seal_body(CHAIN, 4, 125, 130, []))
    add(
        file_name(F.MALFORMED_BLOCK),
        "Block 4 is a seal block that does not start where block 3 ended.",
        bundle(entries(bent)),
        [F.MALFORMED_BLOCK],
    )

    add(
        file_name(F.TRUNCATED),
        "The header's scope ends at block 3; blocks.jsonl ends at block 2.",
        bundle(
            entries(
                built,
                through=2,
                rows=[r for r in built.rows if r["seq"] <= 2],
            )
        ),
        [F.TRUNCATED],
    )

    add(
        file_name(F.CHAIN_MISMATCH),
        "A trusted checkpoint, given as an option, names block 3 with another hash.",
        bundle(entries(built)),
        [F.CHAIN_MISMATCH],
        checkpoints=[checkpoint(built, 3, block_hash=bytes([3]) * 32).to_note()],
    )

    # -- signatures and keys --

    forged = base()
    third = forged.block(3)
    forged.blocks[2] = dataclasses.replace(third, signature=bytes(64))
    add(
        file_name(F.BAD_SIGNATURE),
        "Block 3's signature, by a trusted key, does not verify.",
        bundle(entries(forged)),
        [F.BAD_SIGNATURE],
    )

    stranger = base()
    third = stranger.block(3)
    stranger.blocks[2] = stored(3, "seal", third.body, third.prev_hash, OTHER)
    add(
        file_name(F.UNKNOWN_KEY),
        "Block 3 is signed by a key the verifier does not know.",
        bundle(entries(stranger)),
        [F.UNKNOWN_KEY],
    )

    window = {"valid_from": 2, "retired_at": None, "compromised_from": None}
    add(
        file_name(F.KEY_NOT_VALID),
        "The key history lets the sealer key sign from block 2; it signed block 1.",
        bundle(entries(built)),
        [F.KEY_NOT_VALID],
        key_history={SEALER.key_id: window},
    )
    add(
        file_name(F.KEY_COMPROMISED),
        "The key history marks the sealer key compromised from block 3, which it "
        "signed.",
        bundle(entries(built)),
        [F.KEY_COMPROMISED],
        key_history={
            SEALER.key_id: {"valid_from": 1, "retired_at": None, "compromised_from": 3}
        },
    )

    # -- rows --

    rows = jsonl(entries(built)["rows.jsonl"])
    rows[0]["leaf"] = rows[0]["leaf"].replace('"path":"/docs"', '"path":"/doc"')
    add(
        file_name(F.ROOT_MISMATCH),
        "The leaf text of transaction row 1 was changed: block 2's transaction "
        "segment no longer has its root.",
        bundle(entries(built, rows=rows)),
        [F.ROOT_MISMATCH],
    )

    add(
        file_name(F.ROW_COUNT_MISMATCH),
        "Activity row 2, sealed by block 3, is missing from rows.jsonl.",
        bundle(
            entries(
                built,
                rows=_drop(
                    built.rows, lambda r: r["table"] == "activity" and r["id"] == 2
                ),
            )
        ),
        [F.ROW_COUNT_MISMATCH],
    )

    add(
        file_name(F.SEGMENT_MISSING),
        "No row of the transaction partition is in rows.jsonl, and no retire block "
        "explains it.",
        bundle(
            entries(
                built, rows=_drop(built.rows, lambda r: r["table"] == "transaction")
            )
        ),
        [F.SEGMENT_MISSING],
    )

    rows = jsonl(entries(built)["rows.jsonl"])
    rows[3]["groups"]["changes"] = '{"t":[1,3]}'
    add(
        file_name(F.COMMITMENT_MISMATCH),
        "The changes group of activity row 2 is not the value its commitment was "
        "made to.",
        bundle(entries(built, rows=rows)),
        [F.COMMITMENT_MISMATCH],
    )

    bare = Chain()
    bare.append("genesis", genesis_body(CHAIN, 100))
    unsealed = transaction(1, 101)
    unsealed["seal_commitments"] = unsealed["seal_salts"] = None
    bare.seal(100, 110, [("transaction", TRANSACTIONS, unsealed)])
    add(
        file_name(F.COMMITMENT_MISSING),
        "Block 2 seals a transaction row whose seal_commitments is null.",
        bundle(entries(bare)),
        [F.COMMITMENT_MISSING],
    )

    rows = jsonl(entries(built)["rows.jsonl"])
    del rows[1]["salts"]["payload"]
    add(
        file_name(F.ERASURE_UNEXPLAINED),
        "The salt of activity row 1's payload group is gone, with no erasure stamp.",
        bundle(entries(built, rows=rows)),
        [F.ERASURE_UNEXPLAINED],
    )

    # -- scrubs --

    erased, _ = with_scrub()
    add(
        file_name(N.ERASED),
        "Activity row 1 was scrubbed; its record, sealed in block 3, accounts for "
        "the one row stamped.",
        bundle(entries(erased)),
        [N.ERASED],
    )

    miscounted, _ = with_scrub(recorded=0)
    add(
        file_name(F.SCRUB_COUNT_MISMATCH),
        "The scrub's record counts no row; one row in scope carries its stamp.",
        bundle(entries(miscounted)),
        [F.SCRUB_COUNT_MISMATCH, N.ERASED],
    )

    receipt, _ = with_scrub()
    receipt.retire("activity", SYSTEM_ACTIVITIES, [activity_stream(SYSTEM)], SEALER)
    add(
        file_name(N.ERASED_RECEIPT_RETIRED),
        "The partition holding the scrub's record was retired (block 4), so the "
        "record is gone; the system severity is given.",
        bundle(
            entries(
                receipt,
                rows=_drop(receipt.rows, lambda r: r["partition"] == SYSTEM_ACTIVITIES),
            )
        ),
        [N.ERASED, N.RETIRED, N.ERASED_RECEIPT_RETIRED],
        system_severity=SYSTEM,
    )

    outside, record_3 = with_scrub()
    add(
        file_name(N.OUT_OF_SCOPE),
        "A bundle of block 2: the scrub's record, sealed in block 3, is in "
        "scrubs.jsonl only; a trusted checkpoint names block 3, which the bundle "
        "does not hold.",
        bundle(entries(outside, last=2, scrubs=[record_3])),
        [N.OUT_OF_SCOPE, N.ERASED],
        checkpoints=[checkpoint(outside, 3).to_note()],
    )

    # -- retire blocks --

    retired = base()
    retired.retire("transaction", TRANSACTIONS, ["transaction"], SEALER)
    without = _drop(retired.rows, lambda r: r["table"] == "transaction")
    add(
        file_name(N.RETIRED),
        "Block 4 retires the transaction partition, whose rows are gone.",
        bundle(entries(retired, rows=without)),
        [N.RETIRED],
    )
    add(
        file_name(F.RETIRED_EARLY),
        "As retired, with a retention of 365 days for severity 20: the partition "
        "was retired while still inside it.",
        bundle(entries(retired, rows=without)),
        [F.RETIRED_EARLY, N.RETIRED],
        retention={str(INFO): 365 * 86400},
    )

    # -- forks and acks --

    for name, signer, shows in (
        (file_name(N.FORKED), SEALER, [N.FORKED]),
        (file_name(N.FORKED_UNSIGNED), None, [N.FORKED, N.FORKED_UNSIGNED]),
    ):
        forked = base()
        genesis = forked.block(1)
        forked.append(
            "fork",
            fork_body(
                CHAIN,
                4,
                incarnation=2,
                reason="restored from a backup",
                prior_seq=1,
                prior_hash=genesis.block_hash,
                xid_at_fork=120,
                id_floor=None,
                id_count=None,
            ),
            signer,
        )
        forked.seal(
            120,
            130,
            [
                ("transaction", TRANSACTIONS, transaction(4, 121)),
                ("activity", ACTIVITIES, noted(4, 121)),
            ],
        )
        add(
            name,
            "Block 4 is a fork block that starts incarnation 2 "
            + ("signed by a trusted key." if signer else "and is not signed."),
            bundle(entries(forked)),
            shows,
        )

    acked = base()
    gone = Finding(
        F.ROW_COUNT_MISMATCH,
        "",
        seq=2,
        table="activity",
        partition=ACTIVITIES,
        stream=activity_stream(INFO),
        count=0,
        root=b64(merkle_root([])),
    )
    acked.append(
        "ack",
        ack_body(
            CHAIN,
            4,
            failure=str(F.ROW_COUNT_MISMATCH),
            scope={"seq": 2, "partition": ACTIVITIES},
            waives=[pin(gone)],
            reason="row deleted by an operator, see the incident report",
        ),
    )
    add(
        file_name(N.ACKNOWLEDGED),
        "Activity row 1 is missing; block 4, an ack block, waives that "
        "ROW_COUNT_MISMATCH as it was pinned.",
        bundle(
            entries(
                acked,
                rows=_drop(
                    acked.rows, lambda r: r["table"] == "activity" and r["id"] == 1
                ),
            )
        ),
        [N.ACKNOWLEDGED],
    )

    # -- checkpoints, the manifest and host files --

    noted_head = base()
    head_note = checkpoint(noted_head, 3)
    noted_head.append("checkpoint", checkpoint_body(CHAIN, 4, 120, head_note.to_note()))
    add(
        "recorded-checkpoint-before-scope",
        "A bundle of block 4, a checkpoint block that records a checkpoint of "
        "block 3, the block before the scope, signed by a trusted key; the note "
        "is also in checkpoints.jsonl and anchors the bundle at block 3.",
        bundle(entries(noted_head, first=4, recorded=[(4, head_note)])),
        [N.UNANCHORED_TAIL],
    )

    add(
        file_name(N.UNANCHORED_TAIL),
        "A trusted checkpoint names block 2; block 3 comes after it.",
        bundle(entries(built)),
        [N.UNANCHORED_TAIL],
        checkpoints=[checkpoint(built, 2).to_note()],
    )

    hosted = entries(built, hosts={"case/request.txt": b"request\n"})
    add(
        file_name(N.UNANCHORED),
        "A host file under an unsigned manifest, without a manifest_sha256.",
        bundle(hosted),
        [N.UNANCHORED],
    )

    signed = entries(
        built, hosts={"case/request.txt": b"request\n"}, key_ids=[ARCHIVE.key_id]
    )
    changed_host = dict(signed, **{"host/case/request.txt": b"another request\n"})
    add(
        file_name(F.MANIFEST_MISMATCH),
        "The host file was changed after the manifest, signed by a trusted key, "
        "was written.",
        pack(changed_host, manifest(signed, ARCHIVE)),
        [F.MANIFEST_MISMATCH],
    )
    return found


def build() -> dict[str, bytes]:
    """Every vector file, by name: ``<name>.zip`` and ``<name>.json``."""
    files: dict[str, bytes] = {}
    for vector in vectors():
        options = dataclasses.asdict(vector.options)
        report = run(vector.data, options)
        shown = report.kinds()
        if shown != vector.shows:
            raise AssertionError(
                f"vector {vector.name} shows {sorted(shown)}, built to show "
                f"{sorted(vector.shows)}"
            )
        document = {
            "description": vector.description,
            "bundle": f"{vector.name}.zip",
            "options": options,
            "expected": expected(report),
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
