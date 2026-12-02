"""``ledger.verify`` and the proofs on PostgreSQL.

Each tamper runs as the table owner, then ``rebuild`` recomputes the leaves,
nodes and state from the rows as they now are, so that a test sees only the
finding it is about. Entries of package types the package cannot write yet
are appended through the inner append function, as the owner.
"""

from __future__ import annotations

import base64
import dataclasses
import uuid
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import ledger
from audit_trail.integrity import _merkle
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._verify import Status
from audit_trail.ledger import (
    ChainConfig,
    Entry,
    Head,
    LedgerFailure,
    LedgerNote,
    LedgerReport,
    LedgerTables,
)
from audit_trail.ledger._entry import encode_entry
from audit_trail.ledger._schema import is_reserved
from audit_trail.ledger._verify import commitment_of

CHAIN = "box-1"
CONFIG = ChainConfig(reason_codes=("RETENTION",), protected_types=("doc.signed",))


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
    return built


@pytest.fixture
def heads(engine: Engine, tables: LedgerTables) -> dict[int, Head]:
    """A chain of 20 entries, some with payload, and the heads appends gave."""
    with engine.begin() as conn:
        first = ledger.create_chain(conn, tables, CHAIN, CONFIG)
    out = {1: first}
    for batch in (1, 2, 3, 5, 7):
        with engine.begin() as conn:
            appended = ledger.append_many(
                conn,
                tables,
                CHAIN,
                [
                    Entry(
                        "note.added",
                        attributes={"n": n, "x": [1.5, "ż"]},
                        payload={"name": f"user {n}"} if n % 2 == 0 else {},
                        actor="u1",
                    )
                    for n in range(batch)
                ],
            )
        out.update((h.seq, h) for h in appended)
    with engine.begin() as conn:
        signed = ledger.append(
            conn, tables, CHAIN, Entry("doc.signed", payload={"name": "Ada"})
        )
    out[signed.seq] = signed
    assert sorted(out) == list(range(1, 21))
    return out


def run(engine: Engine, tables: LedgerTables, **kwargs: Any) -> LedgerReport:
    with engine.connect() as conn:
        return ledger.verify(conn, tables, CHAIN, **kwargs)


def rebuild(conn: Connection, tables: LedgerTables, chain: str = CHAIN) -> None:
    """Recompute every leaf, node and the state from the rows, as the owner."""
    entry, node, state = tables.entry, tables.node, tables.state
    rows = conn.execute(
        select(entry).where(entry.c.chain == chain).order_by(entry.c.seq)
    ).all()
    frontier = _merkle.Frontier()
    nodes: list[_merkle.Node] = []
    for row in rows:
        leaf = ledger.entry_leaf_hash(
            chain, row.incarnation, row.seq, row.appended_at, row.body
        )
        conn.execute(
            update(entry)
            .where(entry.c.chain == chain, entry.c.seq == row.seq)
            .values(leaf_hash=leaf)
        )
        frontier, closed = _merkle.append(frontier, leaf)
        nodes.extend(n for n in closed if n.level > 0)
    conn.execute(delete(node).where(node.c.chain == chain))
    if nodes:
        conn.execute(
            node.insert(),
            [
                {"chain": chain, "level": n.level, "index": n.index, "hash": n.hash}
                for n in nodes
            ],
        )
    conn.execute(
        update(state)
        .where(state.c.chain == chain)
        .values(
            size=rows[-1].seq,
            root=_merkle.root(frontier),
            frontier=list(frontier.hashes),
            last_appended_at=rows[-1].appended_at,
            incarnation=rows[-1].incarnation,
        )
    )


def append_package(
    conn: Connection, tables: LedgerTables, entries: Sequence[Entry]
) -> list[Head]:
    """Append package entries through the inner function, as its owner."""
    encoded = [encode_entry(e, package=is_reserved(e.type)) for e in entries]
    payload = [
        (index, row)
        for index, item in enumerate(encoded, start=1)
        for row in item.payload
    ]
    rows = conn.execute(
        text(
            f'SELECT * FROM "{tables.schema}".audit_ledger_append_entries('
            "CAST(:chain AS text), CAST(:bodies AS bytea[]), "
            "CAST(:entries AS integer[]), CAST(:groups AS text[]), "
            "CAST(:salts AS bytea[]), CAST(:values AS bytea[]))"
        ),
        {
            "chain": CHAIN,
            "bodies": [e.body for e in encoded],
            "entries": [i for i, _ in payload],
            "groups": [r.group for _, r in payload],
            "salts": [r.salt for _, r in payload],
            "values": [r.value for _, r in payload],
        },
    ).all()
    return [Head(*row) for row in rows]


def call_append(
    conn: Connection,
    tables: LedgerTables,
    body: bytes,
    payload: Sequence[tuple[str, bytes, bytes]] = (),
) -> None:
    """Call the host append function directly, as the app role could."""
    conn.execute(
        text(
            f'SELECT * FROM "{tables.schema}".audit_ledger_append('
            "CAST(:chain AS text), CAST(:bodies AS bytea[]), "
            "CAST(:entries AS integer[]), CAST(:groups AS text[]), "
            "CAST(:salts AS bytea[]), CAST(:values AS bytea[]))"
        ),
        {
            "chain": CHAIN,
            "bodies": [body],
            "entries": [1 for _ in payload],
            "groups": [p[0] for p in payload],
            "salts": [p[1] for p in payload],
            "values": [p[2] for p in payload],
        },
    )


def entry_at(conn: Connection, tables: LedgerTables, seq: int) -> Any:
    entry = tables.entry
    return conn.execute(
        select(entry).where(entry.c.chain == CHAIN, entry.c.seq == seq)
    ).one()


def receipt(target: Any, reason: str = "RETENTION", **changes: Any) -> Entry:
    attributes = {
        "entry_id": str(target.entry_id),
        "incarnation": target.incarnation,
        "seq": target.seq,
        "reason": reason,
        **changes,
    }
    return Entry("ledger.erased", attributes=attributes)


def erase(conn: Connection, tables: LedgerTables, at: int, **changes: Any) -> None:
    """Erase as the RFC says ``erase`` does: delete the payload, append a receipt."""
    target = entry_at(conn, tables, at)
    payload = tables.payload
    conn.execute(delete(payload).where(payload.c.chain == CHAIN, payload.c.seq == at))
    append_package(conn, tables, [receipt(target, **changes)])


def failures(report: LedgerReport) -> set[LedgerFailure | LedgerNote]:
    return {f.kind for f in report.failures}


# --- a clean chain and the proofs -------------------------------------------


def test_a_clean_chain_verifies(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    report = run(engine, tables)
    assert report.status is Status.VALID, report.failures + report.notes
    assert report.failures == report.notes == []
    assert report.entries == 20
    assert report.since is None
    last = heads[20]
    assert report.head == ledger.LedgerHead(CHAIN, 1, 20, last.root)


@pytest.mark.parametrize("chunk_rows", [1, 3, 7])
def test_small_chunks_read_the_same(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], chunk_rows: int
) -> None:
    assert run(engine, tables, chunk_rows=chunk_rows) == run(engine, tables)


def test_verify_in_the_callers_transaction(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
        report = ledger.verify(conn, tables, CHAIN, chunk_rows=4)
        assert report.status is Status.VALID
        assert report.head.size == 21


def test_the_app_role_can_verify_and_serve_proofs(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    role = f"ledger_app_{uuid.uuid4().hex[:8]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        for statement in ledger.ledger_grant_statements(tables, role):
            conn.execute(text(statement))
    try:
        with engine.begin() as conn:
            conn.execute(text(f'SET LOCAL ROLE "{role}"'))
            assert ledger.verify(conn, tables, CHAIN).status is Status.VALID
            proof = ledger.inclusion_proof(conn, tables, CHAIN, 5)
            assert proof.root == heads[20].root
    finally:
        with engine.begin() as conn:
            conn.execute(text(f'DROP OWNED BY "{role}"'))
            conn.execute(text(f'DROP ROLE "{role}"'))


def test_inclusion_proofs_check_against_every_head(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.connect() as conn:
        for size, head in heads.items():
            for seq in range(1, size + 1):
                proof = ledger.inclusion_proof(conn, tables, CHAIN, seq, size)
                assert (proof.seq, proof.size) == (seq, size)
                assert proof.leaf_hash == heads[seq].leaf_hash
                assert proof.root == head.root
                assert _merkle.verify_inclusion(
                    heads[seq].leaf_hash, seq - 1, size, list(proof.path), head.root
                )
        current = ledger.inclusion_proof(conn, tables, CHAIN, 7)
        assert current.size == 20
        assert current.root == heads[20].root


def test_consistency_proofs_check_between_every_pair_of_heads(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.connect() as conn:
        for new_size, new in heads.items():
            for old_size in range(new_size + 1):
                old_root = heads[old_size].root if old_size else _merkle.EMPTY_ROOT
                proof = ledger.consistency_proof(
                    conn, tables, CHAIN, old_size, new_size
                )
                assert (proof.old_root, proof.new_root) == (old_root, new.root)
                assert _merkle.verify_consistency(
                    old_size, new_size, old_root, new.root, list(proof.path)
                )
        assert ledger.consistency_proof(conn, tables, CHAIN, 3).new_size == 20


@pytest.mark.parametrize(
    ("call", "error"),
    [
        (lambda c, t: ledger.inclusion_proof(c, t, CHAIN, 0), ValueError),
        (lambda c, t: ledger.inclusion_proof(c, t, CHAIN, 21), ValueError),
        (lambda c, t: ledger.inclusion_proof(c, t, CHAIN, 5, 4), ValueError),
        (lambda c, t: ledger.inclusion_proof(c, t, CHAIN, 5, 21), ValueError),
        (lambda c, t: ledger.inclusion_proof(c, t, CHAIN, True), TypeError),
        (lambda c, t: ledger.inclusion_proof(c, t, "nope", 1), ValueError),
        (lambda c, t: ledger.consistency_proof(c, t, CHAIN, -1), ValueError),
        (lambda c, t: ledger.consistency_proof(c, t, CHAIN, 5, 4), ValueError),
        (lambda c, t: ledger.consistency_proof(c, t, CHAIN, 5, 21), ValueError),
        (lambda c, t: ledger.consistency_proof(c, t, CHAIN, "1"), TypeError),  # type: ignore[arg-type]
    ],
)
def test_proofs_refuse_bad_bounds(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    call: Any,
    error: type[Exception],
) -> None:
    with engine.connect() as conn, pytest.raises(error):
        call(conn, tables)


def test_a_proof_needing_a_missing_node_is_refused(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    node = tables.node
    with engine.begin() as conn:
        conn.execute(delete(node).where(node.c.level == 4))
    with engine.connect() as conn, pytest.raises(ValueError, match=r"node \(4, 0\)"):
        ledger.inclusion_proof(conn, tables, CHAIN, 1)


def test_verify_refuses_bad_arguments(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    clean = run(engine, tables)
    failed = dataclasses.replace(
        clean,
        failures=[ledger.LedgerFinding(LedgerFailure.ROOT_MISMATCH, "x")],
        status=Status.FAILED,
    )
    other = dataclasses.replace(clean, chain="box-2")
    with engine.connect() as conn:
        with pytest.raises(ValueError, match="no ledger chain"):
            ledger.verify(conn, tables, "box-2")
        with pytest.raises(ValueError, match="chunk_rows"):
            ledger.verify(conn, tables, CHAIN, chunk_rows=0)
        with pytest.raises(ValueError, match="failures"):
            ledger.verify(conn, tables, CHAIN, since=failed)
        with pytest.raises(ValueError, match="chain"):
            ledger.verify(conn, tables, CHAIN, since=other)
        with pytest.raises(ValueError, match="LedgerReport"):
            ledger.verify(conn, tables, CHAIN, since="report")  # type: ignore[arg-type]


# --- a tamper per failure ---------------------------------------------------


def set_body(conn: Connection, tables: LedgerTables, seq: int, body: bytes) -> None:
    entry = tables.entry
    conn.execute(
        update(entry)
        .where(entry.c.chain == CHAIN, entry.c.seq == seq)
        .values(body=body)
    )


def edit_body(
    conn: Connection, tables: LedgerTables, seq: int, old: str, new: str
) -> None:
    body = bytes(entry_at(conn, tables, seq).body).decode()
    assert body.count(old) == 1, body
    set_body(conn, tables, seq, body.replace(old, new).encode())


def only(report: LedgerReport, kind: LedgerFailure) -> None:
    assert report.status is Status.FAILED
    assert failures(report) == {kind}, report.failures


def test_seq_gap(engine: Engine, tables: LedgerTables, heads: dict[int, Head]) -> None:
    entry, payload = tables.entry, tables.payload
    with engine.begin() as conn:
        conn.execute(delete(payload).where(payload.c.seq.in_([8, 9])))
        conn.execute(delete(entry).where(entry.c.seq.in_([8, 9])))
    report = run(engine, tables)
    assert LedgerFailure.SEQ_GAP in failures(report)
    gap = next(f for f in report.failures if f.kind is LedgerFailure.SEQ_GAP)
    assert gap.seq == 8
    assert "from seq 8 to 9" in gap.detail
    # The missing tail is a gap too.
    with engine.begin() as conn:
        conn.execute(delete(payload).where(payload.c.seq == 20))
        conn.execute(delete(entry).where(entry.c.seq == 20))
    tail = [f for f in run(engine, tables).failures if f.kind is LedgerFailure.SEQ_GAP]
    assert [f.seq for f in tail] == [8, 20]


def test_leaf_mismatch(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    entry = tables.entry
    with engine.begin() as conn:
        conn.execute(update(entry).where(entry.c.seq == 4).values(leaf_hash=bytes(32)))
    report = run(engine, tables)
    only(report, LedgerFailure.LEAF_MISMATCH)
    assert report.failures[0].seq == 4
    assert report.failures[0].entry_id == heads_entry_id(engine, tables, 4)


def heads_entry_id(engine: Engine, tables: LedgerTables, seq: int) -> uuid.UUID:
    with engine.connect() as conn:
        value: uuid.UUID = entry_at(conn, tables, seq).entry_id
    return value


@pytest.mark.parametrize(
    "body",
    [
        b"[1]",
        b"not json",
        b"\xff",
        b'{"actor":null}',
    ],
)
def test_malformed_entry(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], body: bytes
) -> None:
    with engine.begin() as conn:
        set_body(conn, tables, 3, body)
        rebuild(conn, tables)
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert report.failures[0].seq == 3


def test_a_malformed_field_is_named(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        edit_body(conn, tables, 3, '"type_version":1', '"type_version":true')
        rebuild(conn, tables)
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert "type_version" in report.failures[0].detail


def body_with(**changes: Any) -> dict[str, Any]:
    return {
        "actor": None,
        "attributes": {},
        "commitments": {},
        "declared_at": "2026-12-02T10:00:00.000000Z",
        "id": str(uuid.uuid4()),
        "type": "note.added",
        "type_version": 1,
        **changes,
    }


def edited(old: str, new: str, **changes: Any) -> bytes:
    encoded = canonical(body_with(**changes)).decode()
    assert encoded.count(old) == 1
    return encoded.replace(old, new).encode()


@pytest.fixture
def app_role(engine: Engine, tables: LedgerTables) -> Iterator[str]:
    role = f"ledger_app_{uuid.uuid4().hex[:8]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        for statement in ledger.ledger_grant_statements(tables, role):
            conn.execute(text(statement))
    yield role
    with engine.begin() as conn:
        conn.execute(text(f'DROP OWNED BY "{role}"'))
        conn.execute(text(f'DROP ROLE "{role}"'))


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(edited('"attributes":{}', '"attributes":{"a": 1}'), id="space"),
        pytest.param(
            edited('"attributes":{}', '"attributes":{"b":1,"a":2}'), id="key-order"
        ),
        pytest.param(edited('"attributes":{}', '"attributes":{"a":1e0}'), id="1e0"),
        pytest.param(edited('"attributes":{}', '"attributes":{"a":1.50}'), id="1.50"),
        pytest.param(
            edited('"attributes":{}', '"attributes":{"a":1,"a":2}'), id="key-twice"
        ),
        pytest.param(
            edited('"attributes":{}', '"attributes":{"a":"\\u0041"}'), id="escape"
        ),
        pytest.param(
            edited('"attributes":{}', '"attributes":{"a":{"c":1,"b":2}}'),
            id="nested-key-order",
        ),
        pytest.param(edited('"actor":null', '"actor":"\\u0041"'), id="actor-escape"),
    ],
)
def test_the_app_role_can_store_a_non_canonical_body_and_verify_fails(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    app_role: str,
    raw: bytes,
) -> None:
    with engine.begin() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app_role}"'))
        call_append(conn, tables, raw)
    report = run(engine, tables)
    only(report, LedgerFailure.NON_CANONICAL)
    assert report.failures[0].seq == 21


def test_a_non_canonical_payload_value_fails(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], app_role: str
) -> None:
    salt, value = bytes(16), b' "Ada"'
    digest = base64.b64encode(commitment_of("name", salt, value)).decode()
    with engine.begin() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app_role}"'))
        call_append(
            conn,
            tables,
            canonical(body_with(commitments={"name": digest})),
            [("name", salt, value)],
        )
    report = run(engine, tables)
    only(report, LedgerFailure.NON_CANONICAL)
    assert (report.failures[0].seq, report.failures[0].group) == (21, "name")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        pytest.param("10:00:00.000000Z", "10:00:00Z", id="no-fraction"),
        pytest.param("10:00:00.000000Z", "10:00:00.000000+00:00Z", id="offset"),
        pytest.param("10:00:00.000000Z", "23:59:60.000000Z", id="leap-second"),
        pytest.param('"type_version":1', '"type_version":1e0', id="version-1e0"),
        pytest.param('"id":"', '"id":"{', id="id-braces"),
    ],
)
def test_non_canonical_header_fields_written_by_the_owner(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    app_role: str,
    old: str,
    new: str,
) -> None:
    with engine.begin() as conn:
        call_append(conn, tables, canonical(body_with()))
        body = bytes(entry_at(conn, tables, 21).body).decode()
        if new.startswith('"id":"{'):
            body = body.replace('"id":"', '"id":"{', 1).replace(
                '","type"', '}","type"', 1
            )
        else:
            body = body.replace(old, new, 1)
        set_body(conn, tables, 21, body.encode())
        rebuild(conn, tables)
    report = run(engine, tables)
    assert LedgerFailure.NON_CANONICAL in failures(report), report.failures
    assert failures(report) <= {
        LedgerFailure.NON_CANONICAL,
        LedgerFailure.COLUMN_MISMATCH,
    }
    assert {f.seq for f in report.failures} == {21}


def test_a_commitment_with_whitespace_fails(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        body = bytes(entry_at(conn, tables, 3).body).decode()
        start = body.index('"commitments":{"name":"') + len('"commitments":{"name":"')
        set_body(
            conn, tables, 3, (body[: start + 20] + " " + body[start + 20 :]).encode()
        )
        rebuild(conn, tables)
    report = run(engine, tables)
    only(report, LedgerFailure.NON_CANONICAL)
    assert "commitment" in report.failures[0].detail


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("type", "note.removed"),
        ("type_version", 2),
        ("actor", "u2"),
        ("declared_at", datetime(2000, 1, 1, tzinfo=UTC)),
        ("attributes", {"n": 1}),
        ("entry_id", uuid.uuid4()),
    ],
)
def test_column_mismatch(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    column: str,
    value: Any,
) -> None:
    entry = tables.entry
    with engine.begin() as conn:
        conn.execute(update(entry).where(entry.c.seq == 5).values({column: value}))
    report = run(engine, tables)
    only(report, LedgerFailure.COLUMN_MISMATCH)
    assert column in report.failures[0].detail


@pytest.mark.parametrize(
    ("values", "group"),
    [
        ({"value": canonical("someone else")}, "name"),
        ({"salt": bytes(16)}, "name"),
        ({"group_name": "other"}, "other"),
    ],
)
def test_commitment_mismatch(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    values: dict[str, Any],
    group: str,
) -> None:
    payload = tables.payload
    with engine.begin() as conn:
        conn.execute(update(payload).where(payload.c.seq == 3).values(values))
    report = run(engine, tables)
    kinds = failures(report)
    assert LedgerFailure.COMMITMENT_MISMATCH in kinds
    mismatch = next(
        f for f in report.failures if f.kind is LedgerFailure.COMMITMENT_MISMATCH
    )
    assert (mismatch.seq, mismatch.group) == (3, group)
    # A renamed group also leaves the committed one without a row.
    assert kinds <= {LedgerFailure.COMMITMENT_MISMATCH, LedgerFailure.PAYLOAD_MISSING}


def test_payload_missing(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    payload = tables.payload
    with engine.begin() as conn:
        conn.execute(delete(payload).where(payload.c.seq == 3))
    report = run(engine, tables)
    only(report, LedgerFailure.PAYLOAD_MISSING)
    assert report.failures[0].seq == 3
    assert "name" in report.failures[0].detail


def replace_entry(conn: Connection, tables: LedgerTables, seq: int, new: Entry) -> None:
    """Put another entry at ``seq``, its columns copying its body."""
    body = encode_entry(new, package=is_reserved(new.type)).body
    entry = tables.entry
    conn.execute(
        update(entry)
        .where(entry.c.chain == CHAIN, entry.c.seq == seq)
        .values(
            body=body,
            entry_id=new.entry_id,
            type=new.type,
            type_version=new.type_version,
            declared_at=new.declared_at,
            actor=new.actor,
            attributes=dict(new.attributes),
        )
    )


def test_chain_start_missing(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        replace_entry(conn, tables, 1, Entry("note.added"))
        rebuild(conn, tables)
    report = run(engine, tables)
    # Without its first entry, the chain has no recorded config either.
    assert failures(report) == {
        LedgerFailure.CHAIN_START_MISSING,
        LedgerFailure.CONFIG_MISMATCH,
    }
    start = next(
        f for f in report.failures if f.kind is LedgerFailure.CHAIN_START_MISSING
    )
    assert start.seq == 1


def test_a_second_chain_start_is_malformed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        append_package(
            conn, tables, [Entry("ledger.chain_started", attributes=CONFIG.as_dict())]
        )
        conn.execute(update(tables.config).values(recorded_seq=21))
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert report.failures[0].seq == 21


@pytest.mark.parametrize("incarnation", [0, 2])
def test_incarnation_mismatch(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], incarnation: int
) -> None:
    entry = tables.entry
    with engine.begin() as conn:
        conn.execute(
            update(entry).where(entry.c.seq >= 15).values(incarnation=incarnation)
        )
        rebuild(conn, tables)
    report = run(engine, tables)
    only(report, LedgerFailure.INCARNATION_MISMATCH)
    assert report.failures[0].seq == 15


def test_the_state_rows_incarnation_must_be_the_last_entrys(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        conn.execute(update(tables.state).values(incarnation=3))
    only(run(engine, tables), LedgerFailure.INCARNATION_MISMATCH)


def test_a_chain_must_start_in_the_first_incarnation(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        conn.execute(update(tables.entry).values(incarnation=2))
        rebuild(conn, tables)
    report = run(engine, tables)
    only(report, LedgerFailure.INCARNATION_MISMATCH)
    assert [f.seq for f in report.failures] == [1]


@pytest.mark.parametrize("change", ["hash", "delete"])
def test_node_mismatch(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], change: str
) -> None:
    node = tables.node
    where = (node.c.level == 2) & (node.c["index"] == 1)
    with engine.begin() as conn:
        if change == "hash":
            conn.execute(update(node).where(where).values(hash=bytes(32)))
        else:
            conn.execute(delete(node).where(where))
    report = run(engine, tables)
    only(report, LedgerFailure.NODE_MISMATCH)
    assert (report.failures[0].level, report.failures[0].index) == (2, 1)


def test_root_mismatch(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        conn.execute(update(tables.state).values(root=bytes(32)))
    only(run(engine, tables), LedgerFailure.ROOT_MISMATCH)


@pytest.mark.parametrize(
    "values",
    [
        {"frontier": [bytes(32), bytes(32)]},
        {"last_appended_at": datetime(2000, 1, 1, tzinfo=UTC)},
    ],
)
def test_state_mismatch(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    values: dict[str, Any],
) -> None:
    with engine.begin() as conn:
        conn.execute(update(tables.state).values(values))
    only(run(engine, tables), LedgerFailure.STATE_MISMATCH)


@pytest.mark.parametrize(
    "values",
    [
        {"reason_codes": ["RETENTION", "OTHER"]},
        {"protected_types": []},
        {"precondition": "app.may_erase"},
        {"detect_restores": False},
        {"recorded_seq": 2},
    ],
)
def test_config_mismatch(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    values: dict[str, Any],
) -> None:
    with engine.begin() as conn:
        conn.execute(update(tables.config).values(values))
    only(run(engine, tables), LedgerFailure.CONFIG_MISMATCH)


def test_a_missing_config_row_is_a_config_mismatch(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        conn.execute(delete(tables.config))
    only(run(engine, tables), LedgerFailure.CONFIG_MISMATCH)


# --- package entries --------------------------------------------------------


def test_an_erased_entry_with_its_receipt_is_noted(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        erase(conn, tables, 3)
        erase(conn, tables, 7)
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    erased = [n for n in report.notes if n.kind is LedgerNote.ERASED]
    assert [n.seq for n in erased] == [3, 7]
    assert "seq 21" in erased[0].detail
    assert "name" in erased[0].detail


def test_an_erasure_after_the_verified_head_is_noted(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    """A run that read the state before an erase, and the entry after it."""
    with engine.begin() as conn:
        last_appended_at = entry_at(conn, tables, 20).appended_at
        erase(conn, tables, 3)
        # The state row as such a run read it: before the receipt.
        conn.execute(
            update(tables.state).values(
                size=20,
                root=heads[20].root,
                frontier=state_frontier(heads),
                last_appended_at=last_appended_at,
            )
        )
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    (note,) = report.notes
    assert (note.kind, note.seq) == (LedgerNote.ERASED, 3)
    assert "after the verified head" in note.detail


def state_frontier(heads: dict[int, Head]) -> list[bytes]:
    frontier = _merkle.Frontier()
    for seq in sorted(heads):
        frontier, _ = _merkle.append(frontier, heads[seq].leaf_hash)
    return list(frontier.hashes)


@pytest.mark.parametrize(
    ("seq", "changes", "detail"),
    [
        pytest.param(3, {"reason": "OTHER"}, "reason code", id="reason"),
        pytest.param(20, {}, "protected type", id="protected"),
        pytest.param(1, {}, "package's own", id="package-entry"),
        pytest.param(3, {"entry_id": str(uuid.uuid4())}, "entry id", id="entry-id"),
        pytest.param(3, {"incarnation": 2}, "incarnation", id="incarnation"),
        pytest.param(3, {"seq": 99}, "no earlier entry", id="seq"),
    ],
)
def test_receipt_mismatch(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    seq: int,
    changes: dict[str, Any],
    detail: str,
) -> None:
    with engine.begin() as conn:
        erase(conn, tables, seq, **changes)
    report = run(engine, tables)
    assert LedgerFailure.RECEIPT_MISMATCH in failures(report), report.failures
    mismatch = next(
        f for f in report.failures if f.kind is LedgerFailure.RECEIPT_MISMATCH
    )
    assert mismatch.seq == 21
    assert detail in mismatch.detail
    # A receipt that names no entry leaves the erased payload unexplained.
    assert failures(report) <= {
        LedgerFailure.RECEIPT_MISMATCH,
        LedgerFailure.PAYLOAD_MISSING,
    }


def test_a_receipt_whose_target_kept_its_payload(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        append_package(conn, tables, [receipt(entry_at(conn, tables, 3))])
    report = run(engine, tables)
    only(report, LedgerFailure.RECEIPT_MISMATCH)
    assert "payload" in report.failures[0].detail


def test_a_receipt_without_its_fields_is_malformed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        append_package(conn, tables, [Entry("ledger.erased", attributes={"seq": 3})])
    only(run(engine, tables), LedgerFailure.MALFORMED_ENTRY)


def test_a_config_change_is_followed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    changed = ChainConfig(reason_codes=("RETENTION", "LEGAL"))
    with engine.begin() as conn:
        append_package(
            conn, tables, [Entry("ledger.config_changed", attributes=changed.as_dict())]
        )
    # Not recorded in the config table yet.
    only(run(engine, tables), LedgerFailure.CONFIG_MISMATCH)
    with engine.begin() as conn:
        conn.execute(
            update(tables.config).values(
                reason_codes=["RETENTION", "LEGAL"],
                protected_types=[],
                recorded_seq=21,
            )
        )
        # Under the new config, the reason code and the type are allowed.
        erase(conn, tables, 20, reason="LEGAL")
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    assert report.kinds() == {LedgerNote.ERASED}


def test_a_config_entry_without_a_config_is_malformed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        append_package(
            conn,
            tables,
            [Entry("ledger.config_changed", attributes={"reason_codes": ["A"]})],
        )
    only(run(engine, tables), LedgerFailure.MALFORMED_ENTRY)


def start_incarnation(
    conn: Connection, tables: LedgerTables, cause: str = "new_cluster"
) -> list[Head]:
    """Start an incarnation as the append function will on a restore."""
    conn.execute(
        update(tables.state).values(incarnation=tables.state.c.incarnation + 1)
    )
    return append_package(
        conn, tables, [Entry("ledger.incarnation_started", attributes={"cause": cause})]
    )


def test_an_unexplained_incarnation_is_noted(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        (started,) = start_incarnation(conn, tables)
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
    assert started.incarnation == 2
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    (note,) = report.notes
    assert (note.kind, note.seq) == (LedgerNote.UNEXPLAINED_INCARNATION, 21)
    assert report.head.incarnation == 2


@pytest.mark.parametrize(
    "explanation",
    [
        Entry("ledger.maintenance", attributes={"reason": "UPGRADE"}),
        Entry("ledger.maintenance", attributes={"reason": "UPGRADE", "incarnation": 2}),
        Entry("ledger.restored", attributes={"incarnation": 2}),
    ],
)
def test_an_explained_incarnation_is_not_noted(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], explanation: Entry
) -> None:
    with engine.begin() as conn:
        start_incarnation(conn, tables, "new_timeline")
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
        append_package(conn, tables, [explanation])
    report = run(engine, tables)
    assert report.status is Status.VALID, report.failures + report.notes


def test_an_explanation_of_another_incarnation_explains_nothing(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        start_incarnation(conn, tables)
        append_package(
            conn,
            tables,
            [Entry("ledger.maintenance", attributes={"reason": "X", "incarnation": 1})],
        )
    assert run(engine, tables).kinds() == {LedgerNote.UNEXPLAINED_INCARNATION}


def test_an_incarnation_started_without_a_known_cause_is_malformed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        start_incarnation(conn, tables, "flood")
        append_package(
            conn, tables, [Entry("ledger.maintenance", attributes={"reason": "X"})]
        )
    only(run(engine, tables), LedgerFailure.MALFORMED_ENTRY)


def test_an_incarnation_started_in_the_same_incarnation_fails(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        append_package(
            conn,
            tables,
            [Entry("ledger.incarnation_started", attributes={"cause": "recreated"})],
        )
    only(run(engine, tables), LedgerFailure.INCARNATION_MISMATCH)


def test_a_cluster_change_and_an_unknown_package_type_are_noted(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        append_package(
            conn,
            tables,
            [
                Entry("ledger.cluster_changed", attributes={"old": {}, "new": {}}),
                Entry("ledger.from_the_future"),
            ],
        )
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    assert [(n.kind, n.seq) for n in report.notes] == [
        (LedgerNote.CLUSTER_CHANGED, 21),
        (LedgerNote.UNKNOWN_TYPE, 22),
    ]


def test_clock_back_is_a_note(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    entry = tables.entry
    with engine.begin() as conn:
        conn.execute(
            update(entry)
            .where(entry.c.seq == 10)
            .values(appended_at=entry.c.appended_at + timedelta(days=1))
        )
        rebuild(conn, tables)
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    (note,) = report.notes
    assert (note.kind, note.seq) == (LedgerNote.CLOCK_BACK, 11)


# --- since ------------------------------------------------------------------


def test_since_checks_only_the_entries_after_the_earlier_head(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    first = run(engine, tables)
    with engine.begin() as conn:
        ledger.append_many(
            conn,
            tables,
            CHAIN,
            [Entry("note.added", payload={"name": str(n)}) for n in range(13)],
        )
        erase(conn, tables, 3)  # an entry before the earlier head
    later = run(engine, tables, since=first)
    assert later.since == 20
    assert later.entries == 14
    assert later.head.size == 34
    assert later.status is Status.VALID_WITH_NOTES, later.failures
    assert [(n.kind, n.seq) for n in later.notes] == [(LedgerNote.ERASED, 3)]
    # A full run agrees; a run since the current head reads nothing.
    full = run(engine, tables)
    assert full.failures == []
    assert full.head == later.head
    assert run(engine, tables, since=later).entries == 0
    assert run(engine, tables, since=first, chunk_rows=2) == later


def test_since_does_not_read_again_what_the_earlier_run_checked(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    first = run(engine, tables)
    entry = tables.entry
    with engine.begin() as conn:
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
        conn.execute(update(entry).where(entry.c.seq == 4).values(actor="x"))
    assert run(engine, tables, since=first).failures == []
    assert failures(run(engine, tables)) == {LedgerFailure.COLUMN_MISMATCH}


def test_since_checks_the_new_entries(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    first = run(engine, tables)
    entry = tables.entry
    with engine.begin() as conn:
        ledger.append_many(conn, tables, CHAIN, [Entry("note.added") for _ in range(3)])
        conn.execute(update(entry).where(entry.c.seq == 22).values(actor="x"))
        erase(conn, tables, 3, reason="NOPE")
    report = run(engine, tables, since=first)
    assert failures(report) == {
        LedgerFailure.COLUMN_MISMATCH,
        LedgerFailure.RECEIPT_MISMATCH,
    }


def test_since_a_longer_head_is_truncated(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    first = run(engine, tables)
    entry, payload = tables.entry, tables.payload
    with engine.begin() as conn:
        conn.execute(delete(payload).where(payload.c.seq > 15))
        conn.execute(delete(entry).where(entry.c.seq > 15))
        rebuild(conn, tables)
    report = run(engine, tables, since=first)
    only(report, LedgerFailure.TRUNCATED)
    assert report.since == 20


@pytest.mark.parametrize("change", ["root", "node", "rewritten", "incarnation"])
def test_since_a_head_that_is_not_in_the_tree_is_a_chain_mismatch(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], change: str
) -> None:
    first = run(engine, tables)
    with engine.begin() as conn:
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
    since = first
    if change == "root":
        since = dataclasses.replace(
            first, head=dataclasses.replace(first.head, root=bytes(32))
        )
    elif change == "incarnation":
        since = dataclasses.replace(
            first, head=dataclasses.replace(first.head, incarnation=2)
        )
    with engine.begin() as conn:
        if change == "node":
            node = tables.node
            conn.execute(
                update(node)
                .where(node.c.level == 4, node.c["index"] == 0)
                .values(hash=bytes(32))
            )
        elif change == "rewritten":
            replace_entry(conn, tables, 5, Entry("note.added"))
            rebuild(conn, tables)
    report = run(engine, tables, since=since)
    only(report, LedgerFailure.CHAIN_MISMATCH)
    assert report.entries == 0


# --- async ------------------------------------------------------------------


async def test_async_forms(
    async_engine: AsyncEngine, schema: str, engine: Engine
) -> None:
    tables = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, tables)
    async with async_engine.begin() as conn:
        first = await ledger.acreate_chain(conn, tables, CHAIN)
        many = await ledger.aappend_many(
            conn, tables, CHAIN, [Entry("n.a") for _ in range(6)]
        )
    async with async_engine.connect() as conn:
        report = await ledger.averify(conn, tables, CHAIN, chunk_rows=2)
        assert report.status is Status.VALID
        again = await ledger.averify(conn, tables, CHAIN, since=report)
        assert again.since == 7
        inclusion = await ledger.ainclusion_proof(conn, tables, CHAIN, 1, 7)
        assert _merkle.verify_inclusion(
            first.leaf_hash, 0, 7, list(inclusion.path), many[-1].root
        )
        consistency = await ledger.aconsistency_proof(conn, tables, CHAIN, 1)
        assert _merkle.verify_consistency(
            1, 7, first.root, many[-1].root, list(consistency.path)
        )
