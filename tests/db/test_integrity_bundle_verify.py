"""``verify_bundle`` against ``verify``: the same findings for a bundle's scope.

Each tamper case of ``test_integrity_verify`` is made on the database, which
is then verified and exported; the bundle, verified without the database,
must give the same failures and notes. Where a bundle cannot see what the
database shows, the test pins the documented difference.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, MetaData, insert, select, text, update
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from audit_trail import Audited, AuditOptions, Severity, migrations
from audit_trail.integrity import (
    BlockRange,
    FailureKind,
    Finding,
    NoteKind,
    Status,
    TimeRange,
    VerificationReport,
    _seal,
    export_bundle,
    export_checkpoint,
    verify,
    verify_bundle,
)
from audit_trail.integrity._anchor import (
    declare_fork,
    prepare_checkpoint,
    record_checkpoint,
)
from audit_trail.integrity._block import (
    ack_body,
    block_hash,
    parse_body,
    retire_body,
    seal_body,
)
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._options import Integrity
from tests.db import test_integrity_anchor as anchor
from tests.db import test_integrity_verify as base
from tests.db.listener_support import Env, make_env
from tests.db.test_integrity_verify import (
    ADMIN,
    ANN,
    FAR_FUTURE,
    FLIP_FIRST_BYTE,
    LONG_AGO,
    OPTIONS,
    RETENTION,
    VerifyEvent,
    append_block,
    detach,
    execute,
    first_id,
    forge_record,
    retire,
    seal,
    sealed_to,
    table_name,
    transaction_partition,
    write_docs,
    write_without_integrity,
)

pytestmark = pytest.mark.filterwarnings("ignore:Did not recognize type 'xid8'")

SIGNER = Ed25519Signer.from_seed("audit.example/sealer", bytes(range(32)))
KEYS = Ed25519Verifier([SIGNER.vkey])


@pytest.fixture
def models(engine: Engine, schema: str) -> base.Models:
    class Base(DeclarativeBase):
        metadata = MetaData(schema=schema)

    class Doc(Base, Audited):
        __tablename__ = "doc"
        id: Mapped[int] = mapped_column(primary_key=True)
        title: Mapped[str] = mapped_column(default="")

        __audit__ = AuditOptions(label=lambda doc: doc.title)

    Base.metadata.create_all(engine)
    return base.Models(Doc)


@pytest.fixture
def env(engine: Engine, schema: str, models: base.Models) -> Iterator[Env]:
    """As ``test_integrity_verify``: the chain started, entries sealed."""
    built = make_env(engine, schema, **OPTIONS)
    with engine.begin() as conn:
        migrations.write_genesis(conn, built.trail.tables)
    write_docs(built, models)
    seal(built)
    yield built
    built.trail.dispose()


def head(env: Env) -> int:
    with env.engine.connect() as conn:
        last = _seal.last_block(conn, _seal.block_table(env.trail.tables))
    return int(last.seq)


def key(finding: Finding) -> tuple[Any, ...]:
    return (
        str(finding.kind),
        finding.seq,
        finding.table,
        finding.partition,
        finding.stream,
        finding.id,
        finding.xid,
        finding.group,
        finding.count,
        finding.root,
        finding.waived,
        finding.ack,
    )


def keys(findings: list[Finding]) -> Counter[tuple[Any, ...]]:
    return Counter(key(f) for f in findings)


def both(
    env: Env, tmp_path: Path, scope: Any = None, **options: Any
) -> tuple[VerificationReport, VerificationReport]:
    """``verify`` on the database, and ``verify_bundle`` on its export."""
    options.setdefault("verifier", KEYS)
    db = verify(env.engine, env.trail.tables, **options)
    path = tmp_path / "bundle.zip"
    export_bundle(env.engine, env.trail.tables, path, scope or BlockRange(1, head(env)))
    report = verify_bundle(path, **options)
    assert isinstance(report, VerificationReport)
    return db, report


def bundle_only(report: VerificationReport) -> list[Finding]:
    return [f for f in report.notes if f.kind is NoteKind.OUT_OF_SCOPE]


def assert_same(db: VerificationReport, offline: VerificationReport) -> None:
    assert keys(offline.failures) == keys(db.failures)
    notes = [f for f in offline.notes if f.kind is not NoteKind.OUT_OF_SCOPE]
    assert keys(notes) == keys(db.notes)
    if not bundle_only(offline):
        assert offline.status is db.status
    assert offline.anchor is db.anchor
    assert offline.verified_to == db.verified_to


# -- the same findings -----------------------------------------------------------


def change_sealed_column(env: Env) -> None:
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} SET object_id = '9' WHERE id = :id",
        id=first_id(env, "entity.created"),
    )


def delete_row(env: Env) -> None:
    execute(
        env,
        f"DELETE FROM {table_name(env, 'activity')} WHERE id = :id",
        id=first_id(env, "verify_test.noted"),
    )


def insert_row(env: Env) -> None:
    (row,) = env.transactions()[:1]
    with env.engine.begin() as conn:
        conn.execute(
            insert(env.trail.tables.transaction).values(
                {c: row[c] for c in row if c != "id"}
            )
        )


def change_erasable_value(env: Env) -> None:
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} "
        "SET data = jsonb_set(data, '{payload,n}', '2') WHERE id = :id",
        id=first_id(env, "verify_test.noted"),
    )


def add_value_without_commitment(env: Env) -> None:
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} "
        'SET data = data || \'{"changes": {"x": [1, 2]}}\' WHERE id = :id',
        id=first_id(env, "verify_test.noted"),
    )


def remove_salt(env: Env) -> None:
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} "
        "SET seal_salts = seal_salts - 'payload' WHERE id = :id",
        id=first_id(env, "verify_test.noted"),
    )


def scrub(env: Env) -> None:
    with env.trail.context(ADMIN):
        env.trail.scrub("Doc", "1")
        env.trail.scrub_actor("ann")
    seal(env)


def unerase_stamped_value(env: Env) -> None:
    scrub(env)
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} "
        "SET data = jsonb_set(data, '{payload,n}', '5') WHERE id = :id",
        id=first_id(env, "verify_test.noted"),
    )


def null_an_erased_payload(env: Env) -> None:
    # Stored as JSON null, not absent: not the erased form.
    scrub(env)
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} "
        "SET data = jsonb_set(data, '{payload}', 'null') WHERE id = :id",
        id=first_id(env, "verify_test.noted"),
    )


def null_an_erased_actor_field(env: Env) -> None:
    scrub(env)
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} "
        "SET data = jsonb_set(data, '{context,actor_label}', 'null') WHERE id = :id",
        id=first_id(env, "verify_test.noted"),
    )


def forge_record_without_operation(env: Env) -> None:
    forge_record(env, {"activity_rows": 0})
    seal(env)


def drop_partition(env: Env) -> None:
    partition = transaction_partition(env)
    detach(env, partition)
    schema = env.trail.tables.transaction.schema
    execute(env, f'DROP TABLE "{schema}"."{partition}"')


def change_block_hash(env: Env) -> None:
    block = _seal.block_table(env.trail.tables)
    with env.engine.begin() as conn:
        conn.execute(
            update(block)
            .where(block.c.seq == 2)
            .values(block_hash=text(FLIP_FIRST_BYTE))
        )


def relink_block(env: Env) -> None:
    block = _seal.block_table(env.trail.tables)
    with env.engine.begin() as conn:
        body = bytes(
            conn.execute(select(block.c.body).where(block.c.seq == 2)).scalar_one()
        )
        forged = bytes(31) + b"\x01"
        conn.execute(
            update(block)
            .where(block.c.seq == 2)
            .values(prev_hash=forged, block_hash=block_hash(forged, body))
        )


def change_block_kind(env: Env) -> None:
    seq = append_block(
        env,
        "ack",
        lambda chain, seq: ack_body(
            chain,
            seq,
            failure="COMMITMENT_MISSING",
            scope={"xid": 1},
            waives=[{"table": "activity", "id": 1}],
            reason="x",
        ),
    )
    block = _seal.block_table(env.trail.tables)
    with env.engine.begin() as conn:
        conn.execute(update(block).where(block.c.seq == seq).values(kind="checkpoint"))


def retire_inside_retention(env: Env) -> None:
    retire(env, FAR_FUTURE)


def retire_and_drop(env: Env) -> None:
    retire(env, LONG_AGO)
    drop_partition(env)


def write_without_integrity_and_ack(env: Env) -> None:
    xid = write_without_integrity(env)
    seal(env)
    base.ack(env, FailureKind.COMMITMENT_MISSING, {"xid_from": xid, "xid_to": xid + 1})


def tamper_after_an_ack(env: Env) -> None:
    change_sealed_column(env)
    base.ack(env, FailureKind.ROOT_MISMATCH, {"seq": 2})
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} SET object_id = '8' WHERE id = :id",
        id=first_id(env, "entity.created"),
    )


SAME: dict[str, tuple[Any, set[FailureKind | NoteKind]]] = {
    "untouched": (lambda env: None, set()),
    "scrubbed": (scrub, {NoteKind.ERASED}),
    "a changed sealed column": (change_sealed_column, {FailureKind.ROOT_MISMATCH}),
    "a deleted row": (delete_row, {FailureKind.ROW_COUNT_MISMATCH}),
    "a row inserted into a sealed range": (
        insert_row,
        {FailureKind.ROW_COUNT_MISMATCH},
    ),
    "a changed erasable value": (
        change_erasable_value,
        {FailureKind.COMMITMENT_MISMATCH},
    ),
    "a value without a commitment": (
        add_value_without_commitment,
        {FailureKind.COMMITMENT_MISMATCH},
    ),
    "a removed salt": (remove_salt, {FailureKind.ERASURE_UNEXPLAINED}),
    "a stamped value not erased": (
        unerase_stamped_value,
        {FailureKind.ERASURE_UNEXPLAINED, NoteKind.ERASED},
    ),
    "an erased payload stored as null": (
        null_an_erased_payload,
        {FailureKind.ERASURE_UNEXPLAINED, NoteKind.ERASED},
    ),
    "an erased actor field stored as null": (
        null_an_erased_actor_field,
        {FailureKind.ERASURE_UNEXPLAINED, NoteKind.ERASED},
    ),
    "a record without an operation": (
        forge_record_without_operation,
        {FailureKind.SCRUB_COUNT_MISMATCH},
    ),
    "a dropped partition": (drop_partition, {FailureKind.SEGMENT_MISSING}),
    "a changed block hash": (change_block_hash, {FailureKind.HASH_MISMATCH}),
    "a relinked block": (relink_block, {FailureKind.PREV_MISMATCH}),
    "a changed block kind": (change_block_kind, {FailureKind.MALFORMED_BLOCK}),
    "a retire inside the retention": (
        retire_inside_retention,
        {FailureKind.RETIRED_EARLY},
    ),
    "a retired partition that is gone": (retire_and_drop, {NoteKind.RETIRED}),
    "a writer without integrity, acknowledged": (
        write_without_integrity_and_ack,
        {NoteKind.ACKNOWLEDGED},
    ),
    "tampering after an ack": (tamper_after_an_ack, {FailureKind.ROOT_MISMATCH}),
}


@pytest.mark.parametrize("case", sorted(SAME))
def test_a_bundle_finds_what_verify_finds(env: Env, tmp_path: Path, case: str) -> None:
    tamper, expected = SAME[case]
    tamper(env)
    db, offline = both(env, tmp_path, retention=RETENTION)
    assert db.kinds() == expected
    assert_same(db, offline)
    assert bundle_only(offline) == []


# -- what a bundle cannot see ------------------------------------------------------


def as_note(finding: Finding) -> tuple[Any, ...]:
    return (finding.table, finding.xid, finding.group, finding.count)


def test_a_record_counting_more_rows_than_stamped_is_a_note(
    env: Env, tmp_path: Path
) -> None:
    # The other rows may be outside a bundle's scope, so it cannot fail it.
    forge_record(
        env,
        {
            "operation": "scrub",
            "object_type": "Doc",
            "object_id": "1",
            "activity_rows": 3,
        },
    )
    seal(env)
    db, offline = both(env, tmp_path)
    assert db.kinds() == {FailureKind.SCRUB_COUNT_MISMATCH}
    assert offline.failures == []
    assert sorted(map(as_note, bundle_only(offline))) == sorted(
        map(as_note, db.failures)
    )
    assert offline.status is Status.VALID_WITH_NOTES


def test_a_moved_pointer_fails_on_the_stamp(env: Env, tmp_path: Path) -> None:
    with env.trail.context(ADMIN):
        env.trail.scrub("Doc", "1")
    seal(env)
    row_id = first_id(env, "verify_test.noted")
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} SET seal_erased = "
        "jsonb_set(seal_erased, '{changes}', '\"3\"') WHERE id = :id",
        id=row_id,
    )
    db, offline = both(env, tmp_path)
    stamp = [f for f in db.failures if f.id == row_id]
    count = [f for f in db.failures if f.id is None]
    assert len(stamp) == len(count) == 1
    assert keys(offline.failures) == keys(stamp)
    assert [as_note(f) for f in bundle_only(offline)] == [as_note(count[0])]


def test_a_detached_partition_is_segment_missing(env: Env, tmp_path: Path) -> None:
    partition = transaction_partition(env)
    detach(env, partition)
    db, offline = both(env, tmp_path)
    assert db.kinds() == {FailureKind.DETACHED_PARTITION}
    (finding,) = offline.failures
    assert (finding.kind, finding.partition) == (FailureKind.SEGMENT_MISSING, partition)


def test_the_live_horizon_is_not_checked(env: Env, tmp_path: Path) -> None:
    lower = sealed_to(env)
    append_block(
        env,
        "seal",
        lambda chain, seq: seal_body(chain, seq, lower, lower + 10_000_000, []),
    )
    db, offline = both(env, tmp_path)
    assert db.kinds() == {FailureKind.XID_REWIND}
    assert offline.status is Status.VALID


# -- scopes --------------------------------------------------------------------------


def write_more(env: Env, n: int) -> None:
    with env.trail.context(ANN), env.factory() as session:
        env.trail.log(session, VerifyEvent.NOTED, payload={"n": n})
        session.commit()
    seal(env)


def test_a_scope_after_the_genesis_block(env: Env, tmp_path: Path) -> None:
    write_more(env, 2)  # block 3
    write_more(env, 3)  # block 4
    change_sealed_column(env)  # a row of block 2, before the scope
    execute(
        env,
        f"UPDATE {table_name(env, 'activity')} "
        "SET data = jsonb_set(data, '{payload,n}', '7') WHERE id = :id",
        id=max(int(r["id"]) for r in env.activities()),
    )
    db, offline = both(env, tmp_path, BlockRange(3, 4))
    in_scope = [f for f in db.failures if f.seq is not None and 3 <= f.seq <= 4]
    assert {f.seq for f in db.failures} == {2, 4}
    assert keys(offline.failures) == keys(in_scope)
    assert offline.verified_to == 4
    # Block 2 does not name its incarnation, so the report has no head.
    assert offline.head is None


def test_scrub_records_outside_the_scope_are_counted(env: Env, tmp_path: Path) -> None:
    scrub(env)  # the records are sealed in block 3
    db, offline = both(env, tmp_path, BlockRange(1, 2))
    assert db.failures == []
    assert offline.failures == []
    notes = bundle_only(offline)
    assert {(f.seq, f.table) for f in notes} == {(3, "activity")}
    assert all("outside the scope" in f.detail for f in notes)


def test_a_time_range_scope(env: Env, tmp_path: Path) -> None:
    write_more(env, 2)
    block = _seal.block_table(env.trail.tables)
    start = datetime(2026, 1, 1, tzinfo=UTC)
    with env.engine.begin() as conn:
        for seq in range(1, head(env) + 1):
            conn.execute(
                update(block)
                .where(block.c.seq == seq)
                .values(sealed_at=start + timedelta(days=seq))
            )
    window = TimeRange(start + timedelta(days=2), start + timedelta(days=4))
    _db, offline = both(env, tmp_path, window)
    assert offline.status is Status.VALID
    assert offline.verified_to == 3


def test_checkpoints_outside_the_scope_are_notes(env: Env, tmp_path: Path) -> None:
    with env.engine.connect() as conn:
        note = export_checkpoint(conn, env.trail.tables).to_note()
    db, offline = both(env, tmp_path, BlockRange(1, 2), checkpoints=[note])
    assert db.anchor == "ANCHORED"
    assert offline.anchor == "UNANCHORED"
    (found,) = bundle_only(offline)
    assert found.seq == head(env)
    db, offline = both(env, tmp_path, checkpoints=[note])
    assert_same(db, offline)


def test_a_signed_chain_with_a_later_retire_block(
    engine: Engine, schema: str, models: base.Models, tmp_path: Path
) -> None:
    built = make_env(engine, schema, **OPTIONS)
    try:
        with engine.begin() as conn:
            migrations.write_genesis(conn, built.trail.tables, signer=SIGNER)
        write_docs(built, models)
        assert built.trail.maintenance.seal(signer=SIGNER).skipped is None
        partition = transaction_partition(built)
        segments = base.sealed_segments(built, partition)
        block = _seal.block_table(built.trail.tables)
        with engine.begin() as conn:
            last = _seal.last_block(conn, block)
            chain = parse_body(
                bytes(
                    conn.execute(
                        select(block.c.body).where(block.c.seq == 1)
                    ).scalar_one()
                )
            )["chain"]
            seq = int(last.seq) + 1
            _seal.insert_block(
                conn,
                block,
                seq,
                "retire",
                bytes(last.block_hash),
                retire_body(
                    chain,
                    seq,
                    table="transaction",
                    partition=partition,
                    streams=["transaction"],
                    upper_bound=LONG_AGO,
                    retention=None,
                    segments=segments,
                ),
                SIGNER,
                retired_partition=partition,
            )
        drop_partition(built)
        db, offline = both(built, tmp_path, BlockRange(1, 2), require_signatures=True)
        assert db.failures == offline.failures == []
        assert NoteKind.RETIRED in offline.kinds()
        assert bundle_only(offline) == []
    finally:
        built.trail.dispose()


def test_signatures_and_forks(engine: Engine, schema: str, tmp_path: Path) -> None:
    built = make_env(
        engine,
        schema,
        events=[anchor.AnchorEvent],
        severities=Severity,
        integrity=Integrity(),
    )
    try:
        with engine.begin() as conn:
            migrations.write_genesis(conn, built.trail.tables, signer=anchor.OLD)
        anchor.write(built, 3)
        anchor.seal(built, anchor.OLD)
        good, lost = anchor.pitr(built)
        with engine.connect() as conn:
            fork = declare_fork(
                conn, built.trail.tables, good, reason="PITR", signer=anchor.OLD
            )
        anchor.write(built, 2)
        anchor.seal(built, anchor.OLD)
        given: dict[str, Any] = {"checkpoints": [good, lost], "verifier": anchor.BOTH}
        db, offline = both(built, tmp_path, **given)
        assert db.kinds() == {NoteKind.FORKED, NoteKind.UNANCHORED_TAIL}
        assert db.anchor == "ANCHORED"
        assert_same(db, offline)
        # From the good checkpoint on: the fork names the block before the
        # scope as its prior checkpoint, which the bundle holds.
        first = Checkpoint.from_note(good).seq + 1
        db, offline = both(built, tmp_path, BlockRange(first, head(built)), **given)
        assert offline.failures == []
        assert NoteKind.FORKED in offline.kinds()
        assert offline.anchor == "ANCHORED"
        # After the fork: the bundle knows the incarnation from its block.
        db, offline = both(
            built, tmp_path, BlockRange(fork.seq + 1, head(built)), **given
        )
        assert offline.failures == []
        assert offline.head is not None
        assert offline.head.incarnation == 2
        block = _seal.block_table(built.trail.tables)
        with engine.begin() as conn:
            conn.execute(
                block.update().where(block.c.seq == 2).values(signature=bytes(64))
            )
        db, offline = both(built, tmp_path, **given)
        assert db.kinds() >= {FailureKind.BAD_SIGNATURE}
        assert_same(db, offline)
    finally:
        built.trail.dispose()


def test_a_recorded_checkpoint_of_the_block_before_the_scope(
    env: Env, tmp_path: Path
) -> None:
    # Block 3 records a checkpoint of block 2; a scope starting at block 3
    # holds block 2 only as the block before it, whose hash is checked.
    with env.engine.connect() as conn:
        statement = prepare_checkpoint(conn, env.trail.tables, verify={})
        recorded = record_checkpoint(
            conn, env.trail.tables, statement.signed([SIGNER]), verifier=KEYS
        )
    assert (statement.seq, recorded.seq) == (2, 3)
    write_more(env, 2)  # block 4
    note = statement.signed([SIGNER]).to_note()
    for first in (1, 2, 3, 4):
        db, offline = both(
            env, tmp_path, BlockRange(first, head(env)), checkpoints=[note]
        )
        assert db.failures == offline.failures == []
        assert NoteKind.OUT_OF_SCOPE not in offline.kinds() or first == 4
        assert (offline.anchor == "ANCHORED") is (first <= 3)
