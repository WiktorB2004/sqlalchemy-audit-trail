"""Ledger bundles on PostgreSQL: export a chain, check it offline.

A bundle of a clean chain must give the findings ``verify`` gives, and so
must a bundle of a tampered one: tampering the database and exporting, or
exporting and tampering the bundle the same way, gives the same findings as
``verify`` of the tampered database, but for the kinds a bundle cannot
report (stored columns, nodes and state) and the ones only a bundle reports
(the manifest and the anchoring).
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import ledger
from audit_trail.integrity import Anchor, Status, verify_bundle
from audit_trail.integrity._bundle_verify import BundleError
from audit_trail.integrity._ed25519 import Ed25519Signer
from audit_trail.integrity._history import KeyHistory, KeyWindow
from audit_trail.integrity._keys import KeyVerifier
from audit_trail.ledger import (
    ChainConfig,
    Entry,
    EntryRange,
    LedgerFailure,
    LedgerNote,
    LedgerReport,
    LedgerTables,
    _migrations,
    _schema,
)
from audit_trail.ledger._bundle_verify import kinds_not_reported
from audit_trail.ledger._entry import encode_entry
from tests.db.test_ledger_incarnations import OLD, UPGRADED, observe
from tests.db.test_ledger_verify import entry_at, erase, forge, rebuild

CHAIN = "box-1"
ORIGIN = "audit.example.org/ledger"
CONFIG = ChainConfig(reason_codes=("RETENTION",))

ED = Ed25519Signer.from_seed("audit.example.org/officer", bytes(range(32)))
OTHER = Ed25519Signer.from_seed("audit.example.org/other", bytes(range(32, 64)))
KEYS = KeyVerifier([ED.vkey])
HISTORY = KeyHistory({ED.key_id: KeyWindow()})
HOST = {"report.pdf": b"%PDF-1.7 the report", "notes/readme.txt": b"hello"}

BUNDLE_ONLY = frozenset(
    {
        LedgerFailure.MANIFEST_MISMATCH,
        LedgerFailure.UNKNOWN_KEY,
        LedgerNote.OUT_OF_SCOPE,
        LedgerNote.UNANCHORED,
        LedgerNote.UNANCHORED_TAIL,
    }
)


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
        observe(conn, built, OLD)
    return built


def checkpoint(engine: Engine, tables: LedgerTables, *, journal: bool = False) -> int:
    with engine.connect() as conn:
        prepared = ledger.prepare_checkpoint(
            conn, tables, CHAIN, origin=ORIGIN, verify={}, journal=journal
        )
    note = prepared.checkpoint.signed([ED]).to_note()
    with engine.begin() as conn:
        recorded = ledger.record_checkpoint(
            conn, tables, CHAIN, note, verifier=KEYS, key_history=HISTORY
        )
    return recorded.seq


@pytest.fixture
def chain(engine: Engine, tables: LedgerTables) -> None:
    """19 entries: 11 with payload, two erased, a checkpoint with a journal
    at 15 (of size 14), the host files recorded at 18 and a checkpoint of
    size 18 at 19."""
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, CHAIN, CONFIG)
        ledger.append_many(
            conn,
            tables,
            CHAIN,
            [
                Entry("note.added", attributes={"n": n}, payload={"name": f"u{n}"})
                for n in range(11)
            ],
        )
    with engine.begin() as conn:
        erase(conn, tables, 3)
        erase(conn, tables, 6)
    assert checkpoint(engine, tables, journal=True) == 15
    with engine.begin() as conn:
        ledger.append_many(
            conn, tables, CHAIN, [Entry("note.added"), Entry("note.added")]
        )
        head = ledger.record_bundle_manifest(conn, tables, CHAIN, HOST)
    assert head.seq == 18
    assert checkpoint(engine, tables) == 19


def export(engine: Engine, tables: LedgerTables, **options: Any) -> bytes:
    out = io.BytesIO()
    options.setdefault("host_files", HOST)
    ledger.export_bundle(engine, tables, CHAIN, out, **options)
    return out.getvalue()


def check(data: bytes, **options: Any) -> LedgerReport:
    options.setdefault("verifier", KEYS)
    options.setdefault("key_history", HISTORY)
    report = verify_bundle(io.BytesIO(data), **options)
    assert isinstance(report, LedgerReport)
    return report


def run(engine: Engine, tables: LedgerTables) -> LedgerReport:
    with engine.connect() as conn:
        return ledger.verify(conn, tables, CHAIN, verifier=KEYS, key_history=HISTORY)


def findings(
    report: LedgerReport, leave_out: frozenset[Any] = frozenset()
) -> list[tuple[str, int | None, str | None, str | None]]:
    """The findings, where they are, without their sentences."""
    return sorted(
        (str(f.kind), f.seq, None if f.entry_id is None else str(f.entry_id), f.group)
        for f in (*report.failures, *report.notes)
        if f.kind not in leave_out
    )


def same(bundle: LedgerReport, database: LedgerReport) -> None:
    assert findings(bundle, BUNDLE_ONLY) == findings(database, kinds_not_reported())
    assert (bundle.status is Status.FAILED) == bool(
        [f for f in database.failures if f.kind not in kinds_not_reported()]
    )


def kinds(report: LedgerReport) -> set[LedgerFailure | LedgerNote]:
    return report.kinds()


# --- round trips ------------------------------------------------------------


def test_a_whole_chain_round_trips(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    result = io.BytesIO()
    written = ledger.export_bundle(engine, tables, CHAIN, result, host_files=HOST)
    data = result.getvalue()
    assert (written.first, written.last, written.entries) == (1, 19, 19)
    # The entries the receipts erase, which the run reads out of order.
    assert (written.context, written.nodes) == (2, 0)
    report = check(data)
    assert report.status is Status.VALID_WITH_NOTES
    assert report.anchor is Anchor.ANCHORED
    assert report.verified_to == 19
    assert report.since is None
    assert kinds(report) == {LedgerNote.ERASED, LedgerNote.UNANCHORED_TAIL}
    tail = next(n for n in report.notes if n.kind is LedgerNote.UNANCHORED_TAIL)
    assert (tail.seq, tail.count) == (19, 1)
    same(report, run(engine, tables))
    with engine.connect() as conn:
        assert report.head == ledger.verify(conn, tables, CHAIN).head
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
        header = json.loads(archive.read("header.json"))
    assert names == [
        "header.json",
        "entries.jsonl",
        "context.jsonl",
        "nodes.jsonl",
        "checkpoints.jsonl",
        "keys.json",
        "host/notes/readme.txt",
        "host/report.pdf",
        "manifest.note",
    ]
    assert header["stream_type"] == "ledger"
    assert header["scope"] == {"first": 1, "last": 19}
    assert (
        written.manifest_sha256 == hashlib.sha256(written.manifest.encode()).hexdigest()
    )


def test_a_ledger_bundle_is_checked_by_the_ledgers_verify_bundle(
    engine: Engine, tables: LedgerTables, chain: None, tmp_path: Path
) -> None:
    path = tmp_path / "chain.zip"
    ledger.export_bundle(engine, tables, CHAIN, path, chunk_rows=3)
    report = ledger.verify_bundle(path, verifier=KEYS)
    assert report.anchor is Anchor.ANCHORED
    assert kinds(report) == {LedgerNote.ERASED, LedgerNote.UNANCHORED_TAIL}
    with pytest.raises(ValueError, match="retention"):
        verify_bundle(path, verifier=KEYS, system_severity=30)
    with pytest.raises(ValueError, match="ledger checkpoints"):
        verify_bundle(path, verifier=KEYS, checkpoints=[object()])  # type: ignore[list-item]


def test_export_on_a_connection_in_its_transaction(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    out = io.BytesIO()
    with engine.begin() as conn:
        written = ledger.export_bundle(conn, tables, CHAIN, out)
        assert conn.in_transaction()
    assert written.last == 19
    assert check(out.getvalue()).anchor is Anchor.ANCHORED


@pytest.mark.parametrize(
    ("first", "last", "expected", "anchor"),
    [
        pytest.param(
            8,
            19,
            {LedgerNote.ERASED, LedgerNote.UNANCHORED_TAIL},
            Anchor.ANCHORED,
            id="from-8",
        ),
        pytest.param(
            16, 19, {LedgerNote.UNANCHORED_TAIL}, Anchor.ANCHORED, id="after-checkpoint"
        ),
        pytest.param(
            19, 19, {LedgerNote.UNANCHORED_TAIL}, Anchor.ANCHORED, id="last-only"
        ),
        pytest.param(
            2, 10, {LedgerNote.OUT_OF_SCOPE}, Anchor.UNANCHORED, id="before-receipts"
        ),
        pytest.param(5, 5, set(), Anchor.UNANCHORED, id="one-entry"),
        pytest.param(5, 14, {LedgerNote.ERASED}, Anchor.ANCHORED, id="to-a-checkpoint"),
    ],
)
def test_a_range(
    engine: Engine,
    tables: LedgerTables,
    chain: None,
    first: int,
    last: int,
    expected: set[Any],
    anchor: Anchor,
) -> None:
    data = export(engine, tables, scope=EntryRange(first, last))
    report = check(data)
    assert not report.failures, report.failures
    assert kinds(report) - {LedgerNote.UNANCHORED} == expected, report.notes
    assert report.anchor is anchor
    assert report.since == (first - 1 or None)
    assert report.verified_to == last
    with engine.connect() as conn:
        proof = ledger.consistency_proof(conn, tables, CHAIN, last)
    assert report.head.root == proof.old_root


def test_a_range_ending_before_an_erasure_notes_the_later_receipt(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    report = check(export(engine, tables, scope=EntryRange(2, 10)))
    out = [n for n in report.notes if n.kind is LedgerNote.OUT_OF_SCOPE]
    assert sorted((n.seq, n.entry_id) for n in out) == [
        (3, entry_id(engine, tables, 3)),
        (6, entry_id(engine, tables, 6)),
    ]


def entry_id(engine: Engine, tables: LedgerTables, seq: int) -> Any:
    with engine.connect() as conn:
        return entry_at(conn, tables, seq).entry_id


def upgrade(engine: Engine, tables: LedgerTables, *, confirm: bool) -> None:
    """A pg_upgrade after the chain: ``ledger.cluster_changed`` at 20, a note
    at 21, the confirmation at 22 when ``confirm``, and a note after it."""
    with engine.begin() as conn:
        observe(conn, tables, UPGRADED)
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
        assert entry_at(conn, tables, 20).type == ledger.CLUSTER_CHANGED
        if confirm:
            assert ledger.confirm_upgrade(conn, tables, CHAIN, 20).seq == 22
        ledger.append(conn, tables, CHAIN, Entry("note.added"))


def test_an_unconfirmed_upgrade_is_noted_in_a_bundle(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    upgrade(engine, tables, confirm=False)
    report = check(export(engine, tables))
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    (note,) = [n for n in report.notes if n.kind is LedgerNote.UNCONFIRMED_UPGRADE]
    assert (note.seq, note.entry_id) == (20, entry_id(engine, tables, 20))
    same(report, run(engine, tables))


@pytest.mark.parametrize(
    ("first", "last", "expected"),
    [
        pytest.param(
            1,
            23,
            {LedgerNote.ERASED, LedgerNote.CLUSTER_CHANGED},
            id="whole",
        ),
        pytest.param(
            16,
            21,
            {LedgerNote.CLUSTER_CHANGED, LedgerNote.OUT_OF_SCOPE},
            id="confirmed-after-scope",
        ),
        pytest.param(22, 23, set(), id="change-before-scope"),
    ],
)
def test_a_confirmed_upgrade_in_a_bundle(
    engine: Engine,
    tables: LedgerTables,
    chain: None,
    first: int,
    last: int,
    expected: set[Any],
) -> None:
    upgrade(engine, tables, confirm=True)
    report = check(export(engine, tables, scope=EntryRange(first, last)))
    assert not report.failures, report.failures
    assert (
        kinds(report) - {LedgerNote.UNANCHORED, LedgerNote.UNANCHORED_TAIL} == expected
    ), report.notes
    if first == 1:
        same(report, run(engine, tables))
    if LedgerNote.OUT_OF_SCOPE in expected:
        (note,) = [n for n in report.notes if n.kind is LedgerNote.OUT_OF_SCOPE]
        assert (note.seq, note.entry_id) == (20, entry_id(engine, tables, 20))


def test_a_range_needs_a_trusted_checkpoint_to_be_anchored(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    data = export(engine, tables, scope=EntryRange(2, 10))
    unsigned = KeyVerifier([OTHER.vkey])
    report = check(data, verifier=unsigned, key_history=None)
    assert report.anchor is Anchor.UNANCHORED
    # A checkpoint given of a size in scope anchors it, unsigned too.
    with engine.connect() as conn:
        prepared = ledger.prepare_checkpoint(
            conn, tables, CHAIN, origin=ORIGIN, verify={}
        )
    later = check(data, verifier=unsigned, key_history=None)
    assert later.anchor is Anchor.UNANCHORED
    given = check(
        data,
        verifier=unsigned,
        key_history=None,
        checkpoints=[prepared.checkpoint.to_note()],
    )
    out = [n for n in given.notes if n.kind is LedgerNote.OUT_OF_SCOPE]
    assert 19 in [n.seq for n in out]


def test_a_given_checkpoint_of_another_root_fails(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    data = export(engine, tables)
    with engine.connect() as conn:
        prepared = ledger.prepare_checkpoint(
            conn, tables, CHAIN, origin=ORIGIN, verify={}
        )
    forged = ledger.LedgerCheckpoint(
        prepared.checkpoint.origin, 12, bytes(32)
    ).to_note()
    report = check(data, checkpoints=[forged])
    assert LedgerFailure.CHAIN_MISMATCH in kinds(report)
    other = ledger.LedgerCheckpoint(f"{ORIGIN}/box-2/i1", 12, bytes(32))
    report = check(data, checkpoints=[other.signed([OTHER]).to_note()])
    assert LedgerFailure.UNKNOWN_KEY in kinds(report)


def record_unsigned(engine: Engine, tables: LedgerTables) -> int:
    """Record an unsigned checkpoint of the head, as the application role
    can: the function checks no signature."""
    with engine.connect() as conn:
        prepared = ledger.prepare_checkpoint(
            conn, tables, CHAIN, origin=ORIGIN, verify={}
        )
    body = encode_entry(
        Entry(ledger.CHECKPOINT, attributes={"note": prepared.checkpoint.to_note()}),
        package=True,
    ).body
    function = _migrations.function_name(tables, _schema.RECORD_CHECKPOINT_FUNCTION)
    with engine.begin() as conn:
        return int(
            conn.execute(
                text(
                    f"SELECT seq FROM {function}(CAST(:chain AS text), "
                    "CAST(:body AS bytea))"
                ),
                {"chain": CHAIN, "body": body},
            ).scalar_one()
        )


@pytest.mark.parametrize(
    "keys",
    [{}, {"key_history": HISTORY}, {"verifier": KEYS, "key_history": HISTORY}],
    ids=["signed", "history", "verifier"],
)
def test_unsigned_checkpoints_do_not_push_the_signed_one_out_of_a_range(
    engine: Engine, tables: LedgerTables, chain: None, keys: dict[str, Any]
) -> None:
    """The signed checkpoint recorded at 19 stays in ``checkpoints.jsonl``
    of a range after unsigned ones recorded later, and anchors it."""
    recorded = []
    for _ in range(2):
        with engine.begin() as conn:
            ledger.append(conn, tables, CHAIN, Entry("note.added"))
        recorded.append(record_unsigned(engine, tables))
    with engine.begin() as conn:
        last = ledger.append(conn, tables, CHAIN, Entry("note.added")).seq
    data = export(engine, tables, scope=EntryRange(last, last), **keys)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        lines = archive.read("checkpoints.jsonl").decode().splitlines()
    assert [json.loads(line)["seq"] for line in lines] == [19, recorded[-1]]
    report = check(data)
    assert report.anchor is Anchor.ANCHORED
    assert not report.failures


def test_the_checkpoints_listed_carry_the_proofs_between_them(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    with engine.connect() as conn:
        root = ledger.consistency_proof(conn, tables, CHAIN, 10, 14).old_root
        between = ledger.consistency_proof(conn, tables, CHAIN, 14, 18)
    given = ledger.LedgerCheckpoint(f"{ORIGIN}/{CHAIN}/i1", 10, root)
    forged = ledger.LedgerCheckpoint(f"{ORIGIN}/{CHAIN}/i1", 12, bytes(32))
    data = export(engine, tables, scope=EntryRange(16, 18), checkpoints=[given, forged])
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        content = archive.read("checkpoints.jsonl")
    records = [json.loads(line) for line in content.splitlines()]
    sizes = [ledger.LedgerCheckpoint.from_note(r["note"]).size for r in records]
    assert sizes == [10, 12, 14, 18]
    proofs = [r["proof"] for r in records]
    assert proofs[:2] == [None, None]
    assert proofs[2]["from"] == 0
    assert proofs[3] == {"from": 2, "path": [b64(h) for h in between.path]}
    report = check(data)
    assert not report.failures, report.failures

    records[3]["proof"]["path"][0] = b64(bytes(32))
    tampered = b"".join(
        json.dumps(r, separators=(",", ":"), sort_keys=True).encode() + b"\n"
        for r in records
    )
    report = check(rewrite(data, "checkpoints.jsonl", tampered))
    assert [(f.kind, f.seq) for f in report.failures if f.seq is not None] == [
        (LedgerFailure.CHAIN_MISMATCH, 18)
    ]


# --- the manifest and the host files -----------------------------------------


def test_host_files_are_anchored_by_the_logged_manifest(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    assert LedgerNote.UNANCHORED not in kinds(check(export(engine, tables)))
    other = {**HOST, "report.pdf": b"another report"}
    report = check(export(engine, tables, host_files=other))
    unanchored = [n for n in report.notes if n.kind is LedgerNote.UNANCHORED]
    assert len(unanchored) == 2
    assert "no ledger.bundle_manifest entry" in unanchored[0].detail
    signed = check(export(engine, tables, host_files=other, signer=ED))
    assert LedgerNote.UNANCHORED not in kinds(signed)
    result = io.BytesIO()
    written = ledger.export_bundle(engine, tables, CHAIN, result, host_files=other)
    hashed = check(result.getvalue(), manifest_sha256=written.manifest_sha256)
    assert LedgerNote.UNANCHORED not in kinds(hashed)
    wrong = check(result.getvalue(), manifest_sha256="00" * 32)
    assert LedgerFailure.MANIFEST_MISMATCH in kinds(wrong)


def test_a_logged_manifest_needs_a_checkpoint_over_it(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    # The checkpoint after it is not trusted: nothing covers the entry.
    data = export(engine, tables)
    report = check(data, verifier=KeyVerifier([OTHER.vkey]), key_history=None)
    unanchored = [n for n in report.notes if n.kind is LedgerNote.UNANCHORED]
    assert len(unanchored) == 2
    assert "not covered by a trusted checkpoint" in unanchored[0].detail


def test_a_changed_host_file_is_a_manifest_mismatch(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    data = rewrite(export(engine, tables), "host/report.pdf", b"changed")
    report = check(data)
    assert LedgerFailure.MANIFEST_MISMATCH in kinds(report)
    assert LedgerNote.UNANCHORED in kinds(report)


def test_verify_checks_a_bundle_manifest_entry(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    assert not run(engine, tables).failures
    with engine.begin() as conn:
        forge(conn, tables, Entry(ledger.BUNDLE_MANIFEST, attributes={"sha256": "x"}))
    report = run(engine, tables)
    assert {f.kind for f in report.failures} >= {LedgerFailure.MALFORMED_ENTRY}


def test_record_bundle_manifest_refuses_bad_input(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    with engine.begin() as conn:
        with pytest.raises(ValueError, match="no host files"):
            ledger.record_bundle_manifest(conn, tables, CHAIN, {})
        with pytest.raises(ValueError, match="host file name"):
            ledger.record_bundle_manifest(conn, tables, CHAIN, {"../x": b""})
        with pytest.raises(TypeError, match="actor"):
            ledger.record_bundle_manifest(
                conn,
                tables,
                CHAIN,
                HOST,
                actor=1,  # type: ignore[arg-type]
            )
    with engine.begin() as conn, pytest.raises(ValueError, match="no ledger chain"):
        ledger.record_bundle_manifest(conn, tables, "box-9", HOST)


def test_export_refuses_bad_arguments(
    engine: Engine, tables: LedgerTables, chain: None, tmp_path: Path
) -> None:
    path = tmp_path / "x.zip"
    with pytest.raises(ValueError, match="ends at seq 19"):
        ledger.export_bundle(engine, tables, CHAIN, path, EntryRange(1, 20))
    assert not path.exists()
    with pytest.raises(ValueError, match="chunk_rows"):
        ledger.export_bundle(engine, tables, CHAIN, path, chunk_rows=0)
    with pytest.raises(ValueError, match="no ledger chain"):
        ledger.export_bundle(engine, tables, "box-9", path)
    with pytest.raises(ValueError, match="entry range"):
        EntryRange(0, 1)
    with pytest.raises(ValueError, match="ends before"):
        EntryRange(3, 2)


async def test_async_export(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables, chain: None
) -> None:
    out = io.BytesIO()
    written = await ledger.aexport_bundle(
        async_engine, tables, CHAIN, out, scope=EntryRange(4, 19)
    )
    assert written.first == 4
    assert check(out.getvalue()).anchor is Anchor.ANCHORED
    async with async_engine.connect() as conn:
        again = io.BytesIO()
        await ledger.aexport_bundle(conn, tables, CHAIN, again)
    assert check(again.getvalue()).anchor is Anchor.ANCHORED
    with pytest.raises(TypeError, match="async"):
        ledger.export_bundle(async_engine, tables, CHAIN, out)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="sync"):
        await ledger.aexport_bundle(engine, tables, CHAIN, out)  # type: ignore[arg-type]
    async with async_engine.begin() as conn:
        head = await ledger.arecord_bundle_manifest(conn, tables, CHAIN, HOST)
    assert head.seq == 20


# --- the same tamper in the database and in a bundle ------------------------


def rewrite(data: bytes, name: str, content: bytes) -> bytes:
    """The bundle with one entry replaced, its manifest left as it was."""
    out = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data)) as source,
        zipfile.ZipFile(out, "w") as target,
    ):
        for info in source.infolist():
            target.writestr(
                info, content if info.filename == name else source.read(info)
            )
    return out.getvalue()


def edit_entry(data: bytes, seq: int, change: Any) -> bytes:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        lines = archive.read("entries.jsonl").decode().splitlines()
    records = [json.loads(line) for line in lines]
    for record in records:
        if record["seq"] == seq:
            change(record)
    text = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records)
    return rewrite(data, "entries.jsonl", text.encode())


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def change_value(record: dict[str, Any]) -> None:
    record["payload"][0]["value"] = b64(b'"someone else"')


def drop_payload(record: dict[str, Any]) -> None:
    record["payload"] = []


def change_leaf(record: dict[str, Any]) -> None:
    record["leaf_hash"] = b64(bytes(32))


def change_time(record: dict[str, Any]) -> None:
    record["appended_at"] = "2001-01-01T00:00:00.000000Z"


@pytest.mark.parametrize(
    ("seq", "in_bundle", "in_database"),
    [
        pytest.param(
            4,
            change_value,
            lambda conn, tables: conn.execute(
                update(tables.payload)
                .where(tables.payload.c.seq == 4)
                .values(value=b'"someone else"')
            ),
            id="payload-value",
        ),
        pytest.param(
            5,
            drop_payload,
            lambda conn, tables: conn.execute(
                delete(tables.payload).where(tables.payload.c.seq == 5)
            ),
            id="payload-deleted",
        ),
        pytest.param(
            7,
            change_leaf,
            lambda conn, tables: conn.execute(
                update(tables.entry)
                .where(tables.entry.c.seq == 7)
                .values(leaf_hash=bytes(32))
            ),
            id="leaf-hash",
        ),
    ],
)
def test_the_same_tamper_gives_the_same_findings(
    engine: Engine,
    tables: LedgerTables,
    chain: None,
    seq: int,
    in_bundle: Any,
    in_database: Any,
) -> None:
    clean = export(engine, tables)
    with engine.begin() as conn:
        in_database(conn, tables)
    database = run(engine, tables)
    assert database.failures
    exported = check(export(engine, tables))
    same(exported, database)
    tampered = check(edit_entry(clean, seq, in_bundle))
    same(tampered, database)
    assert LedgerFailure.MANIFEST_MISMATCH in kinds(tampered)


def test_a_changed_append_time_breaks_the_tree(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    clean = export(engine, tables)
    with engine.begin() as conn:
        conn.execute(
            update(tables.entry)
            .where(tables.entry.c.seq == 9)
            .values(appended_at=datetime(2001, 1, 1, tzinfo=UTC))
        )
        rebuild(conn, tables)
    database = run(engine, tables)
    assert LedgerFailure.CHECKPOINT_MISMATCH in {f.kind for f in database.failures}
    exported = check(export(engine, tables))
    same(exported, database)
    assert exported.anchor is Anchor.UNANCHORED
    tampered = check(edit_entry(clean, 9, change_time))
    assert LedgerFailure.CHECKPOINT_MISMATCH in kinds(tampered)
    assert tampered.anchor is Anchor.UNANCHORED


def test_a_tampered_context_entry_fails(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    data = export(engine, tables, scope=EntryRange(8, 19))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        lines = archive.read("context.jsonl").decode().splitlines()
    records = [json.loads(line) for line in lines]
    assert [r["seq"] for r in records] == [1, 3, 6, 7]
    records[3]["appended_at"] = "2001-01-01T00:00:00.000000Z"
    text = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records)
    report = check(rewrite(data, "context.jsonl", text.encode()))
    mismatch = [f for f in report.failures if f.kind is LedgerFailure.CHAIN_MISMATCH]
    assert [f.seq for f in mismatch] == [7]


def test_a_bundle_missing_its_frontier_is_malformed(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    data = export(engine, tables, scope=EntryRange(8, 19))
    with pytest.raises(BundleError, match="frontier"):
        check(rewrite(data, "nodes.jsonl", b""))
    with pytest.raises(BundleError, match="entry before the scope"):
        check(rewrite(data, "context.jsonl", b""))


def test_the_app_role_can_record_a_bundle_manifest(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    with engine.connect() as conn:
        rows = conn.execute(
            select(tables.entry.c.attributes).where(
                tables.entry.c.type == ledger.BUNDLE_MANIFEST
            )
        ).all()
    assert len(rows) == 1
    assert set(rows[0].attributes) == {"sha256"}
