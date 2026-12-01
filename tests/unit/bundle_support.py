"""Small bundles built without a database, with the exporter's own encoders.

A chain of a genesis block and seal blocks over a few transaction and
activity rows, as ``export_bundle`` would write it. Tests change the entries
before packing (a consistent forgery, the manifest rebuilt over it) or the
packed bytes (an entry that no longer matches the manifest).
"""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from audit_trail.integrity import _bundle
from audit_trail.integrity._block import (
    SegmentBuilder,
    activity_leaf_row,
    activity_stream,
    block_hash,
    genesis_body,
    seal_body,
    transaction_leaf_row,
)
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._commit import (
    activity_groups,
    seal_columns,
    transaction_groups,
)
from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._sign import Signer
from audit_trail.integrity._verify import StoredBlock

SEALER = Ed25519Signer.from_seed("audit.example/sealer", bytes(range(32)))
ARCHIVE = Ed25519Signer.from_seed("audit.example/archive", bytes(range(32, 64)))
OTHER = Ed25519Signer.from_seed("audit.example/other", bytes(range(64, 96)))
KEYS = Ed25519Verifier([SEALER.vkey, ARCHIVE.vkey])

CHAIN = "4b6f6e2d-0000-4000-8000-000000000001"
T0 = datetime(2026, 3, 1, 12, 0, tzinfo=UTC)
TRANSACTIONS = "audit_transaction_p2026_03"
ACTIVITIES = "audit_activity_info_p2026_03"
INFO = 20


def transaction(row_id: int, xid: int, **actor: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": row_id,
        "issued_at": T0 + timedelta(seconds=row_id),
        "actor_type": "user",
        "actor_id": "ann",
        "method": "POST",
        "path": "/docs",
        "channel": "api",
        "auth_method": None,
        "request_id": f"r{row_id}",
        "correlation_id": None,
        "xid": xid,
        "actor_label": "Ann",
        "remote_addr": "192.0.2.7",
        "user_agent": None,
        "meta": None,
        **actor,
    }
    row.update(seal_columns(transaction_groups(row)))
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
        **columns,
    }
    row.update(seal_columns(activity_groups(row["object_label"], row["data"])))
    return row


DATA = {"context": {"actor_type": "user", "actor_label": "Ann"}, "payload": {"n": 1}}


@dataclass
class Chain:
    """Blocks and the rows they seal, as bundle records."""

    blocks: list[StoredBlock] = field(default_factory=list)
    rows: list[dict[str, Any]] = field(default_factory=list)

    @property
    def head(self) -> StoredBlock:
        return self.blocks[-1]

    def append(self, kind: str, body: bytes, signer: Signer | None = None) -> None:
        prev = self.blocks[-1].block_hash if self.blocks else bytes(32)
        digest = block_hash(prev, body)
        signature = key_id = alg = None
        if signer is not None:
            from audit_trail.integrity._sign import sign_block

            signature, key_id, alg = sign_block(signer, digest)
        seq = len(self.blocks) + 1
        self.blocks.append(
            StoredBlock(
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
        )

    def seal(
        self,
        xid_from: int,
        xid_to: int,
        transactions: Iterable[dict[str, Any]] = (),
        activities: Iterable[dict[str, Any]] = (),
        signer: Signer | None = None,
    ) -> None:
        seq = len(self.blocks) + 1
        builder = SegmentBuilder()
        records = []
        for table, partition, rows in (
            ("transaction", TRANSACTIONS, transactions),
            ("activity", ACTIVITIES, activities),
        ):
            for row in sorted(rows, key=lambda r: (r["xid"], r["id"])):
                if table == "transaction":
                    stream, leaf = "transaction", transaction_leaf_row(row)
                else:
                    stream, leaf = (
                        activity_stream(row["severity"]),
                        activity_leaf_row(row),
                    )
                builder.add(stream, partition, leaf)
                records.append(record(seq, table, partition, row))
        self.append(
            "seal", seal_body(CHAIN, seq, xid_from, xid_to, builder.segments()), signer
        )
        self.rows.extend(records)


def record(
    seq: int | None, table: str, partition: str, row: Mapping[str, Any]
) -> dict[str, Any]:
    """A row as ``rows.jsonl`` holds it."""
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


def chain(signer: Signer | None = SEALER) -> Chain:
    """Genesis, then two seal blocks of a transaction and an activity row each."""
    built = Chain()
    built.append("genesis", genesis_body(CHAIN, 100), signer)
    built.seal(100, 110, [transaction(1, 101)], [activity(1, 101, dict(DATA))], signer)
    built.seal(
        110,
        120,
        [transaction(2, 111)],
        [
            activity(
                2, 111, {"context": {"actor_type": "user"}, "changes": {"t": [1, 2]}}
            )
        ],
        signer,
    )
    return built


def checkpoint(built: Chain, seq: int, signer: Signer | None = SEALER) -> Checkpoint:
    block = built.blocks[seq - 1]
    statement = Checkpoint(CHAIN, seq, block.block_hash, 120, block.sealed_at)
    return statement if signer is None else statement.signed([signer])


def entries(
    built: Chain,
    *,
    first: int = 1,
    last: int | None = None,
    checkpoints: Iterable[dict[str, Any]] = (),
    hosts: Mapping[str, bytes] | None = None,
    retired: Iterable[StoredBlock] = (),
    scrubs: Iterable[dict[str, Any]] = (),
) -> dict[str, bytes]:
    """The entries of a bundle of blocks ``first`` to ``last``, in order."""
    last = built.head.seq if last is None else last
    previous = first - 1 if first > 1 else None
    blocks = built.blocks[(previous or first) - 1 : last]
    rows = [r for r in built.rows if first <= r["seq"] <= last]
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
                "created_at": "2026-03-02T00:00:00.000000Z",
            }
        ),
        "blocks.jsonl": lines(_bundle._block_record(b) for b in blocks),
        "retired.jsonl": lines(_bundle._block_record(b) for b in retired),
        "rows.jsonl": lines(rows),
        "scrubs.jsonl": lines(scrubs),
        "checkpoints.jsonl": lines(checkpoints),
        "keys.json": canonical({"key_ids": [SEALER.key_id], "history": None}),
    }
    for name, data in (hosts or {}).items():
        found[f"host/{name}"] = data
    return found


def lines(records: Iterable[Mapping[str, Any]]) -> bytes:
    return b"".join(canonical(r) + b"\n" for r in records)


def jsonl(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(line) for line in data.splitlines()]


def pack(
    found: Mapping[str, bytes],
    *,
    signer: Signer | None = None,
    manifest: str | None = None,
) -> bytes:
    """A zip of the entries and a manifest over them (or the one given)."""
    import hashlib

    if manifest is None:
        listed = [
            (name, hashlib.sha256(data).digest(), len(data))
            for name, data in found.items()
        ]
        manifest = _bundle._manifest(CHAIN, listed, signer)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in found.items():
            archive.writestr(name, data)
        archive.writestr("manifest.note", manifest.encode())
    return out.getvalue()


def manifest_of(data: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return archive.read("manifest.note").decode()


def replace(data: bytes, name: str, content: bytes) -> bytes:
    """The bundle with one entry's bytes replaced, the manifest kept."""
    out = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data)) as source,
        zipfile.ZipFile(out, "w") as archive,
    ):
        for info in source.infolist():
            archive.writestr(
                info.filename, content if info.filename == name else source.read(info)
            )
    return out.getvalue()
