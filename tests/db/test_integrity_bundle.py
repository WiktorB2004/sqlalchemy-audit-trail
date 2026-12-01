"""``export_bundle`` on PostgreSQL.

The rows of a bundle are fed back to the verifier core, which must find
them to hash to the roots of the blocks in it: a bundle verifies without
the database.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tracemalloc
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, cast

import pytest
from sqlalchemy import Engine, MetaData, update
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from audit_trail import (
    AuditContext,
    Audited,
    AuditEvent,
    AuditOptions,
    Severity,
    event,
    migrations,
)
from audit_trail.integrity import (
    BlockRange,
    BundleResult,
    KeyHistory,
    KeyWindow,
    TimeRange,
    aexport_bundle,
    export_bundle,
    export_checkpoint,
    prepare_checkpoint,
    record_checkpoint,
)
from audit_trail.integrity._block import parse_body, retire_body
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._note import parse_note, verify_note
from audit_trail.integrity._options import Integrity
from audit_trail.integrity._seal import block_table, insert_block, last_block
from audit_trail.integrity._verify import (
    ACTIVITY,
    TRANSACTION,
    NoteKind,
    Partition,
    Status,
    StoredBlock,
    Verifier,
)
from tests.db.listener_support import Env, make_env

pytestmark = pytest.mark.filterwarnings("ignore:Did not recognize type 'xid8'")

SEALER = Ed25519Signer.from_seed("audit.example/sealer-2026", bytes(range(32)))
HOST = Ed25519Signer.from_seed("audit.example/archive-2026", bytes(range(32, 64)))
KEYS = Ed25519Verifier([SEALER.vkey, HOST.vkey])

ANN = AuditContext(
    actor_type="user",
    actor_id="ann",
    actor_label="Ann",
    remote_addr="192.0.2.7",
    user_agent="Firefox",
)
ADMIN = AuditContext(actor_type="user", actor_id="admin", actor_label="Admin")

ENTRIES = [
    "header.json",
    "blocks.jsonl",
    "retired.jsonl",
    "rows.jsonl",
    "scrubs.jsonl",
    "checkpoints.jsonl",
    "keys.json",
]


class BundleEvent(AuditEvent):
    NOTED = event("bundle_test.noted", Severity.INFO)


@dataclass
class Models:
    Doc: Any


@pytest.fixture
def models(engine: Engine, schema: str) -> Models:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Doc(Base, Audited):
        __tablename__ = "doc"
        id: Mapped[int] = mapped_column(primary_key=True)
        title: Mapped[str] = mapped_column(default="")

        __audit__ = AuditOptions(label=lambda doc: doc.title)

    Base.metadata.create_all(engine)
    return Models(Doc)


@pytest.fixture
def env(engine: Engine, schema: str, models: Models) -> Iterator[Env]:
    """Integrity on; entries written, scrubbed and sealed over signed blocks."""
    built = make_env(
        engine,
        schema,
        events=[BundleEvent],
        severities=Severity,
        integrity=Integrity(),
        allow_scrub=True,
    )
    with engine.begin() as conn:
        migrations.write_genesis(conn, built.trail.tables)
    with built.trail.context(ANN), built.factory() as session:
        session.add(models.Doc(id=1, title="One"))
        session.commit()
        doc = session.get(models.Doc, 1)
        assert doc is not None
        doc.title = "Two"
        built.trail.log(session, BundleEvent.NOTED, obj=doc, payload={"n": 1.5})
        session.commit()
    seal(built)
    with built.trail.context(ADMIN):
        built.trail.scrub("Doc", "1")
        built.trail.scrub_actor("ann")
    with built.trail.context(ANN), built.factory() as session:
        session.add(models.Doc(id=2, title="Three"))
        session.commit()
    seal(built)
    yield built
    built.trail.dispose()


def seal(env: Env) -> None:
    result = env.trail.maintenance.seal(signer=SEALER)
    assert result.skipped is None


def head(env: Env) -> int:
    block = block_table(env.trail.tables)
    with env.engine.connect() as conn:
        last = last_block(conn, block)
    return int(last.seq)


@dataclass
class Bundle:
    names: list[str]
    files: dict[str, bytes]

    def json(self, name: str) -> Any:
        return json.loads(self.files[name])

    def lines(self, name: str) -> list[dict[str, Any]]:
        return [json.loads(line) for line in self.files[name].splitlines()]


def read(source: Path | bytes) -> Bundle:
    data = source if isinstance(source, bytes) else source.read_bytes()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        return Bundle(names, {name: archive.read(name) for name in names})


def export(env: Env, tmp_path: Path, scope: Any, **options: Any) -> Bundle:
    path = tmp_path / "bundle.zip"
    export_bundle(env.engine, env.trail.tables, path, scope, **options)
    return read(path)


def stored(record: dict[str, Any]) -> StoredBlock:
    def raw(name: str) -> bytes | None:
        value = record[name]
        return None if value is None else base64.b64decode(value)

    return StoredBlock(
        record["seq"],
        record["kind"],
        base64.b64decode(record["body"]),
        base64.b64decode(record["prev_hash"]),
        base64.b64decode(record["block_hash"]),
        datetime.fromisoformat(record["sealed_at"]),
        raw("signature"),
        record["key_id"],
        record["alg"],
    )


def row_of(record: dict[str, Any]) -> dict[str, Any]:
    """The stored row again, from its leaf text and its groups."""
    row: dict[str, Any] = json.loads(record["leaf"])
    groups = {name: json.loads(text) for name, text in record["groups"].items()}
    if record["table"] == TRANSACTION:
        actor = groups.get("actor") or {}
        for name in ("actor_label", "remote_addr", "user_agent", "meta"):
            row[name] = actor.get(name)
    else:
        row["object_label"] = groups.get("label")
        data = row["data"]
        for name in ("changes", "payload"):
            if name in groups:
                data[name] = groups[name]
        if "actor" in groups:
            data.setdefault("context", {}).update(groups["actor"])
    row["seal_salts"] = record["salts"]
    row["seal_erased"] = record["erased"]
    return row


def check_with_the_verifier_core(bundle: Bundle) -> Verifier:
    """Feed the blocks and rows of a bundle from the genesis block on."""
    blocks = [stored(record) for record in bundle.lines("blocks.jsonl")]
    assert blocks[0].kind == "genesis"
    verifier = Verifier(blocks)
    seals = [b for b in blocks if b.kind == "seal"]
    sealed_to = parse_body(seals[-1].body)["xid_to"]
    verifier.set_horizon(sealed_to, sealed_to)
    by_partition: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for record in bundle.lines("rows.jsonl"):
        key = (record["table"], record["partition"])
        by_partition.setdefault(key, []).append(row_of(record))
    for (table, partition), rows in sorted(by_partition.items()):
        rows.sort(key=lambda row: (row["xid"], row["id"]))
        verifier.check_partition(Partition(table, partition), rows)
    return verifier


# -- content -----------------------------------------------------------------


def test_the_rows_of_a_bundle_hash_to_the_roots_of_its_blocks(
    env: Env, tmp_path: Path
) -> None:
    last = head(env)
    bundle = export(env, tmp_path, BlockRange(1, last))
    assert bundle.names == [*ENTRIES, "manifest.note"]
    report = check_with_the_verifier_core(bundle).report()
    assert report.failures == []
    assert {finding.kind for finding in report.notes} == {NoteKind.ERASED}
    assert report.status is Status.VALID_WITH_NOTES
    assert report.verified_to == last
    rows = bundle.lines("rows.jsonl")
    assert len(rows) == len(env.transactions()) + len(env.activities())
    assert [row["seq"] for row in rows] == sorted(row["seq"] for row in rows)


def test_rows_carry_their_canonical_text(env: Env, tmp_path: Path) -> None:
    bundle = export(env, tmp_path, BlockRange(1, head(env)))
    for record in bundle.lines("rows.jsonl"):
        # The exact bytes the leaf hashes, as the sealer encoded them.
        assert canonical(json.loads(record["leaf"])).decode() == record["leaf"]
        for text in record["groups"].values():
            assert canonical(json.loads(text)).decode() == text
    (noted,) = [
        r
        for r in bundle.lines("rows.jsonl")
        if '"verb":"bundle_test.noted"' in r["leaf"]
    ]
    # The payload was erased by the scrub: only the commitment and the stamp.
    assert noted["groups"]["payload"] == '{"n":"[erased]"}'
    assert noted["nulls"] == []
    assert set(noted["erased"]) == {"label", "changes", "payload", "actor"}
    assert "payload" not in noted["salts"]


def test_the_scrub_records_the_stamps_point_to(env: Env, tmp_path: Path) -> None:
    bundle = export(env, tmp_path, BlockRange(1, 2))
    # Block 2 seals the rows before the scrub; the stamps are on them.
    stamps = {
        int(xid)
        for record in bundle.lines("rows.jsonl")
        for xid in (record["erased"] or {}).values()
    }
    records = bundle.lines("scrubs.jsonl")
    assert len(stamps) == 2
    assert {r["xid"] for r in records} == stamps
    assert all('"verb":"audit.scrubbed"' in r["leaf"] for r in records)
    assert {r["seq"] for r in records} == {3}
    payloads = [json.loads(r["groups"]["payload"]) for r in records]
    assert {p["operation"] for p in payloads} == {"scrub", "scrub_actor"}


def test_the_header_and_the_block_before_the_scope(env: Env, tmp_path: Path) -> None:
    last = head(env)
    bundle = export(env, tmp_path, BlockRange(3, last))
    header = bundle.json("header.json")
    genesis = parse_body(stored(bundle.lines("blocks.jsonl")[0]).body)
    assert header == {
        "bundle_version": 1,
        "stream_type": "audit",
        "chain": genesis["chain"],
        "scope": {"first": 3, "last": last, "previous": 2, "time": None},
        "tables": ["activity", "transaction"],
        "created_at": header["created_at"],
    }
    blocks = [stored(r) for r in bundle.lines("blocks.jsonl")]
    assert [b.seq for b in blocks] == list(range(2, last + 1))
    assert {r["seq"] for r in bundle.lines("rows.jsonl")} == {3}
    # The genesis block holds no rows and has no block before it.
    first = export(env, tmp_path, BlockRange(1, 1))
    assert first.json("header.json")["scope"]["previous"] is None
    assert first.lines("rows.jsonl") == []


def test_only_the_tables_asked_for(env: Env, tmp_path: Path) -> None:
    scope = BlockRange(1, head(env))
    for include, tables, records in (
        ("transaction", {TRANSACTION}, 1),
        ("activity", {ACTIVITY}, 2),
        ("both", {TRANSACTION, ACTIVITY}, 2),
    ):
        bundle = export(env, tmp_path, scope, include=include)
        assert {r["table"] for r in bundle.lines("rows.jsonl")} == tables
        assert bundle.json("header.json")["tables"] == sorted(tables)
        # Scrub records are activity rows; a transaction row's stamp names
        # the scrub_actor record.
        assert len(bundle.lines("scrubs.jsonl")) == records
    with pytest.raises(ValueError, match="include"):
        export(env, tmp_path, scope, include="ledger")


def test_a_time_range_maps_to_whole_blocks(env: Env, tmp_path: Path) -> None:
    block = block_table(env.trail.tables)
    with env.engine.begin() as conn:
        # Spread the blocks one day apart.
        start = datetime(2026, 1, 1, tzinfo=UTC)
        for seq in range(1, head(env) + 1):
            conn.execute(
                update(block)
                .where(block.c.seq == seq)
                .values(sealed_at=start + timedelta(days=seq))
            )
    window = TimeRange(start + timedelta(days=1, hours=1), start + timedelta(days=3))
    bundle = export(env, tmp_path, window)
    assert bundle.json("header.json")["scope"] == {
        "first": 2,
        "last": 2,
        "previous": 1,
        "time": {
            "start": "2026-01-02T01:00:00.000000Z",
            "end": "2026-01-04T00:00:00.000000Z",
        },
    }
    with pytest.raises(ValueError, match="no block"):
        export(env, tmp_path, TimeRange(start - timedelta(days=2), start))


def test_scopes_are_checked(env: Env, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="ends before"):
        BlockRange(3, 2)
    with pytest.raises(ValueError, match="at least 1"):
        BlockRange(0, 2)
    with pytest.raises(ValueError, match="aware"):
        TimeRange(datetime(2026, 1, 1), datetime(2026, 1, 2))
    with pytest.raises(ValueError, match="ends before"):
        TimeRange(datetime(2026, 1, 2, tzinfo=UTC), datetime(2026, 1, 1, tzinfo=UTC))
    with pytest.raises(ValueError, match="chain ends at block"):
        export(env, tmp_path, BlockRange(1, head(env) + 1))
    assert not (tmp_path / "bundle.zip").exists()
    with pytest.raises(ValueError, match="chunk_rows"):
        export(env, tmp_path, BlockRange(1, 2), chunk_rows=0)


def test_retire_blocks_of_partitions_in_scope(env: Env, tmp_path: Path) -> None:
    bundle = export(env, tmp_path, BlockRange(1, 2))
    seal_body = parse_body(stored(bundle.lines("blocks.jsonl")[1]).body)
    partition = seal_body["segments"][0]["partition"]
    block = block_table(env.trail.tables)
    with env.engine.begin() as conn:
        chain = seal_body["chain"]
        for name in (partition, "audit_other_p2000_01"):
            last = last_block(conn, block)
            seq = int(last.seq) + 1
            body = retire_body(
                chain,
                seq,
                table="transaction",
                partition=name,
                streams=["transaction"],
                upper_bound=datetime(2000, 2, 1, tzinfo=UTC),
                retention=None,
                segments=[],
            )
            insert_block(
                conn,
                block,
                seq,
                "retire",
                bytes(last.block_hash),
                body,
                retired_partition=name,
            )
    bundle = export(env, tmp_path, BlockRange(1, 2))
    (retired,) = bundle.lines("retired.jsonl")
    assert parse_body(base64.b64decode(retired["body"]))["partition"] == partition


# -- checkpoints, keys and the manifest --------------------------------------


def test_checkpoints_given_and_recorded(env: Env, tmp_path: Path) -> None:
    with env.engine.connect() as conn:
        exported = export_checkpoint(conn, env.trail.tables, signer=SEALER)
        statement = prepare_checkpoint(conn, env.trail.tables, verify={})
        recorded = record_checkpoint(
            conn, env.trail.tables, statement.signed([HOST]), verifier=KEYS
        )
    last = head(env)
    history = KeyHistory({SEALER.key_id: KeyWindow(), HOST.key_id: KeyWindow(2)})
    bundle = export(
        env,
        tmp_path,
        BlockRange(1, last),
        checkpoints=[exported.to_note()],
        key_history=history,
    )
    found = bundle.lines("checkpoints.jsonl")
    assert found == [
        {"source": "given", "block": None, "note": exported.to_note()},
        {
            "source": "chain",
            "block": recorded.seq,
            "note": recorded.checkpoint.to_note(),
        },
    ]
    assert Checkpoint.from_note(found[1]["note"]).verify(KEYS) == [HOST.key_id]
    keys = bundle.json("keys.json")
    assert keys["key_ids"] == sorted([SEALER.key_id, HOST.key_id])
    assert keys["history"] == {
        SEALER.key_id: {"valid_from": 1, "retired_at": None, "compromised_from": None},
        HOST.key_id: {"valid_from": 2, "retired_at": None, "compromised_from": None},
    }
    # A recorded checkpoint naming a block outside the bundle is left out.
    early = export(env, tmp_path, BlockRange(1, 2))
    assert early.lines("checkpoints.jsonl") == []


def test_the_manifest_lists_every_file_and_is_signed(env: Env, tmp_path: Path) -> None:
    source = tmp_path / "report.pdf"
    source.write_bytes(b"%PDF-1.7 example")
    path = tmp_path / "bundle.zip"
    result = export_bundle(
        env.engine,
        env.trail.tables,
        path,
        BlockRange(1, head(env)),
        host_files={"notes/case.txt": b"case 17", "report.pdf": source},
        signer=HOST,
    )
    bundle = read(path)
    assert bundle.names == [
        *ENTRIES,
        "host/notes/case.txt",
        "host/report.pdf",
        "manifest.note",
    ]
    assert bundle.files["host/report.pdf"] == b"%PDF-1.7 example"
    manifest = bundle.files["manifest.note"].decode()
    assert manifest == result.manifest
    note = parse_note(manifest)
    assert verify_note(note, KEYS) == [HOST.key_id]
    header, statement = note.text.splitlines()
    assert header == "sqlalchemy-audit-trail/bundle-manifest/v1"
    listed = json.loads(statement)
    assert listed["bundle_version"] == 1
    assert [f["name"] for f in listed["files"]] == bundle.names[:-1]
    for item in listed["files"]:
        data = bundle.files[item["name"]]
        assert base64.b64decode(item["sha256"]) == hashlib.sha256(data).digest()
        assert item["size"] == len(data)
        assert result.files[item["name"]] == hashlib.sha256(data).hexdigest()
    assert HOST.key_id in bundle.json("keys.json")["key_ids"]


def test_an_unsigned_manifest_is_the_text_alone(env: Env, tmp_path: Path) -> None:
    sink = io.BytesIO()
    result = export_bundle(env.engine, env.trail.tables, sink, BlockRange(1, 2))
    bundle = read(sink.getvalue())
    assert parse_note(result.manifest).signatures == ()
    assert bundle.files["manifest.note"].decode() == result.manifest


@pytest.mark.parametrize(
    "name", ["", "../escape", "a//b", "./a", "a/..", "with space", "a\\b", "x" * 201]
)
def test_host_file_names_are_checked(env: Env, tmp_path: Path, name: str) -> None:
    with pytest.raises(ValueError, match="host file name"):
        export(env, tmp_path, BlockRange(1, 2), host_files={name: b""})


# -- streaming ---------------------------------------------------------------


PAD = "x" * 200


class _Sink:
    """A file object that can only be written to, like a pipe."""

    def __init__(self) -> None:
        self.size = 0

    def write(self, data: bytes) -> int:
        self.size += len(data)
        return len(data)

    def flush(self) -> None:
        pass


def test_memory_stays_flat_over_many_rows(env: Env, models: Models) -> None:
    def write(count: int) -> None:
        with env.trail.context(ANN), env.factory() as session:
            doc = session.get(models.Doc, 2)
            for n in range(count):
                env.trail.log(
                    session,
                    BundleEvent.NOTED,
                    obj=doc,
                    payload={"n": n, "pad": "x" * 200},
                )
            session.commit()
        seal(env)

    def peak(scope: BlockRange) -> tuple[int, BundleResult]:
        sink = cast(BinaryIO, _Sink())
        tracemalloc.start()
        try:
            result = export_bundle(
                env.engine, env.trail.tables, sink, scope, chunk_rows=50
            )
            return tracemalloc.get_traced_memory()[1], result
        finally:
            tracemalloc.stop()

    write(200)
    small_seq = head(env)
    write(4_000)
    large_seq = head(env)
    peak(BlockRange(small_seq, small_seq))  # warm the statement caches
    small, small_result = peak(BlockRange(small_seq, small_seq))
    large, large_result = peak(BlockRange(large_seq, large_seq))
    assert small_result.rows >= 200
    assert large_result.rows >= 4_000
    # Twenty times the rows; held in memory, they would need megabytes more.
    assert large < small + 512 * 1024, (small, large)


async def test_aexport_bundle_on_an_async_engine(
    env: Env, async_engine: AsyncEngine, tmp_path: Path
) -> None:
    path = tmp_path / "bundle.zip"
    tables = env.trail.tables
    result = await aexport_bundle(async_engine, tables, path, BlockRange(1, head(env)))
    assert result.rows == len(read(path).lines("rows.jsonl"))
    assert result.previous is None
    with pytest.raises(TypeError, match="use aexport_bundle"):
        export_bundle(async_engine, tables, path, BlockRange(1, 2))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="use export_bundle"):
        await aexport_bundle(env.engine, tables, path, BlockRange(1, 2))  # type: ignore[arg-type]


def test_an_unstarted_chain_is_refused(
    engine: Engine, schema: str, tmp_path: Path
) -> None:
    built = make_env(engine, schema, integrity=Integrity())
    try:
        with pytest.raises(ValueError, match="no genesis block"):
            export_bundle(engine, built.trail.tables, io.BytesIO(), BlockRange(1, 1))
    finally:
        built.trail.dispose()


def test_rows_of_one_block_are_paged(env: Env, tmp_path: Path) -> None:
    whole = export(env, tmp_path, BlockRange(1, head(env)))
    paged = export(env, tmp_path, BlockRange(1, head(env)), chunk_rows=1)
    assert paged.files["rows.jsonl"] == whole.files["rows.jsonl"]
    assert paged.files["scrubs.jsonl"] == whole.files["scrubs.jsonl"]


@pytest.mark.parametrize("body", [b'{"v":1,"kind":"genesis"}', b"\xff"])
def test_a_genesis_block_without_a_chain_is_refused(
    env: Env, tmp_path: Path, body: bytes
) -> None:
    block = block_table(env.trail.tables)
    with env.engine.begin() as conn:
        conn.execute(update(block).where(block.c.seq == 1).values(body=body))
    with pytest.raises(ValueError, match="the genesis block names no chain"):
        export_bundle(env.engine, env.trail.tables, io.BytesIO(), BlockRange(1, 1))
