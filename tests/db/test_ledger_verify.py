"""``ledger.verify`` and the proofs on PostgreSQL.

Each tamper runs as the table owner, then ``rebuild`` recomputes the leaves,
nodes and state from the rows as they now are, so that a test sees only the
finding it is about. Package entries come from ``erase``, ``change_config``,
``record_maintenance`` and restore detection, under an identity set as in
``test_ledger_incarnations``; only tampers append them through the inner
append function, as the owner.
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
from audit_trail.ledger._entry import EncodedEntry, encode_entry
from audit_trail.ledger._schema import is_reserved
from audit_trail.ledger._verify import commitment_of
from tests.db.test_ledger_incarnations import NEW_SYSTEM, OLD, Identity, observe

CHAIN = "box-1"
CONFIG = ChainConfig(reason_codes=("RETENTION",), protected_types=("doc.signed",))


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
        observe(conn, built, OLD)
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


def receipt(target: Any, **changes: Any) -> Entry:
    attributes = {
        "entry_id": str(target.entry_id),
        "incarnation": target.incarnation,
        "reason_code": "RETENTION",
        "seq": target.seq,
        **changes,
    }
    return Entry("ledger.erased", attributes=attributes)


def erase(
    conn: Connection, tables: LedgerTables, at: int, reason: str = "RETENTION"
) -> None:
    """Erase the entry at ``at`` with ``ledger.erase``."""
    ledger.erase(conn, tables, CHAIN, entry_at(conn, tables, at).entry_id, reason)


def forge_erase(
    conn: Connection, tables: LedgerTables, at: int, **changes: Any
) -> None:
    """Delete the payload and append a receipt as the owner, past the checks
    of the erase function."""
    target = entry_at(conn, tables, at)
    payload = tables.payload
    conn.execute(delete(payload).where(payload.c.chain == CHAIN, payload.c.seq == at))
    append_package(conn, tables, [receipt(target, **changes)])


def forge(
    conn: Connection,
    tables: LedgerTables,
    entry: Entry,
    *,
    incarnation: int | None = None,
) -> int:
    """Append a package entry as the owner, declared at its append time as
    the functions write them, optionally in a new ``incarnation``."""
    if incarnation is not None:
        conn.execute(update(tables.state).values(incarnation=incarnation))
    (head,) = append_package(conn, tables, [entry])
    row = entry_at(conn, tables, head.seq)
    encoded = replace_entry(
        conn,
        tables,
        head.seq,
        dataclasses.replace(entry, entry_id=row.entry_id, declared_at=row.appended_at),
    )
    payload = tables.payload
    conn.execute(
        delete(payload).where(payload.c.chain == CHAIN, payload.c.seq == head.seq)
    )
    for item in encoded.payload:
        conn.execute(
            payload.insert().values(
                chain=CHAIN,
                seq=head.seq,
                group_name=item.group,
                salt=item.salt,
                value=item.value,
            )
        )
    rebuild(conn, tables)
    return head.seq


def restore(conn: Connection, tables: LedgerTables, identity: Identity) -> list[Head]:
    """Observe ``identity``, then append, which detects the change."""
    observe(conn, tables, identity)
    return ledger.append_many(conn, tables, CHAIN, [Entry("note.added")])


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
                assert proof.verify(head.root, heads[seq].leaf_hash)
                assert proof.verify(head.root)
                assert not proof.verify(bytes(32))
                assert not proof.verify(head.root, bytes(32))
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
                assert proof.verify(old_root, new.root)
                # The empty tree is consistent with every tree.
                assert proof.verify(old_root, bytes(32)) is (old_size == 0)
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
def test_malformed_header_fields_written_by_the_owner(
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
    # Not a timestamp, an integer or a UUID in the spec's forms: malformed,
    # so the body is not checked further, its columns neither.
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert {f.seq for f in report.failures} == {21}


def test_a_commitment_with_whitespace_is_malformed(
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
    only(report, LedgerFailure.MALFORMED_ENTRY)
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


def replace_entry(
    conn: Connection, tables: LedgerTables, seq: int, new: Entry
) -> EncodedEntry:
    """Put another entry at ``seq``, its columns copying its body."""
    encoded = encode_entry(new, package=is_reserved(new.type))
    body = encoded.body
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
    return encoded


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
        attributes = entry_at(conn, tables, 21).attributes
    assert set(attributes) == {"entry_id", "incarnation", "reason_code", "seq"}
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
        pytest.param(3, {"reason_code": "OTHER"}, "reason code", id="reason"),
        pytest.param(20, {}, "protected type", id="protected"),
        pytest.param(1, {}, "package's own", id="package-entry"),
        pytest.param(4, {}, "had no payload", id="no-payload"),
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
        forge_erase(conn, tables, seq, **changes)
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


def test_a_second_receipt_for_an_entry_fails(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        erase(conn, tables, 3)
        append_package(conn, tables, [receipt(entry_at(conn, tables, 3))])
    report = run(engine, tables)
    only(report, LedgerFailure.RECEIPT_MISMATCH)
    assert report.failures[0].seq == 22
    assert "seq 21 erased already" in report.failures[0].detail
    assert [(n.kind, n.seq) for n in report.notes] == [(LedgerNote.ERASED, 3)]
    # Also when the first receipt is before the earlier head.
    with engine.begin() as conn:
        conn.execute(delete(tables.entry).where(tables.entry.c.seq == 22))
        rebuild(conn, tables)
    first = run(engine, tables)
    assert first.failures == []
    with engine.begin() as conn:
        append_package(conn, tables, [receipt(entry_at(conn, tables, 3))])
    only(run(engine, tables, since=first), LedgerFailure.RECEIPT_MISMATCH)


def test_a_receipt_whose_target_kept_its_payload(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        append_package(conn, tables, [receipt(entry_at(conn, tables, 3))])
    report = run(engine, tables)
    only(report, LedgerFailure.RECEIPT_MISMATCH)
    assert "payload" in report.failures[0].detail


@pytest.mark.parametrize("change", ["only-seq", "reason", "extra"])
def test_a_receipt_without_its_fields_is_malformed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], change: str
) -> None:
    with engine.begin() as conn:
        attributes = dict(receipt(entry_at(conn, tables, 3)).attributes)
        if change == "only-seq":
            attributes = {"seq": 3}
        elif change == "reason":
            attributes["reason"] = attributes.pop("reason_code")
        else:
            attributes["note"] = "x"
        append_package(conn, tables, [Entry("ledger.erased", attributes=attributes)])
    only(run(engine, tables), LedgerFailure.MALFORMED_ENTRY)


def test_a_config_change_is_followed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    changed = ChainConfig(reason_codes=("RETENTION", "LEGAL"))
    with engine.begin() as conn:
        ledger.change_config(conn, tables, CHAIN, changed)
        # Under the new config, the reason code and the type are allowed.
        erase(conn, tables, 20, reason="LEGAL")
        recorded = conn.execute(select(tables.config.c.recorded_seq)).scalar_one()
    assert recorded == 21
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    assert report.kinds() == {LedgerNote.ERASED}


def test_a_config_change_not_in_the_config_table_fails(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    changed = ChainConfig(reason_codes=("RETENTION", "LEGAL"))
    with engine.begin() as conn:
        append_package(
            conn, tables, [Entry("ledger.config_changed", attributes=changed.as_dict())]
        )
    only(run(engine, tables), LedgerFailure.CONFIG_MISMATCH)


def test_a_config_change_of_detect_restores_is_malformed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    changed = dataclasses.replace(CONFIG, detect_restores=False)
    with engine.begin() as conn:
        append_package(
            conn, tables, [Entry("ledger.config_changed", attributes=changed.as_dict())]
        )
        conn.execute(
            update(tables.config).values(detect_restores=False, recorded_seq=21)
        )
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert "detect_restores" in report.failures[0].detail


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


@pytest.mark.parametrize(
    ("identity", "cause"),
    [
        pytest.param(dataclasses.replace(OLD, timeline=2), "new_timeline", id="pitr"),
        pytest.param(
            dataclasses.replace(OLD, system_identifier=NEW_SYSTEM),
            "new_cluster",
            id="new-cluster",
        ),
        pytest.param(
            dataclasses.replace(OLD, table_oid=24581), "recreated", id="recreated"
        ),
    ],
)
def test_an_unexplained_incarnation_is_noted(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    identity: Identity,
    cause: str,
) -> None:
    with engine.begin() as conn:
        (note,) = restore(conn, tables, identity)
        started = entry_at(conn, tables, 21)
    assert (note.seq, note.incarnation) == (22, 2)
    assert (started.type, started.incarnation) == ("ledger.incarnation_started", 2)
    assert started.attributes["cause"] == cause
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    (finding,) = report.notes
    assert (finding.kind, finding.seq) == (LedgerNote.UNEXPLAINED_INCARNATION, 21)
    assert report.head.incarnation == 2


@pytest.mark.parametrize("actor", [None, "ops"])
def test_an_explained_incarnation_is_not_noted(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], actor: str | None
) -> None:
    with engine.begin() as conn:
        restore(conn, tables, dataclasses.replace(OLD, timeline=2))
        ledger.record_maintenance(conn, tables, CHAIN, "UPGRADE", actor=actor)
    report = run(engine, tables)
    assert report.status is Status.VALID, report.failures + report.notes


def test_maintenance_before_a_restore_explains_nothing(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        ledger.record_maintenance(conn, tables, CHAIN, "UPGRADE")
        restore(conn, tables, dataclasses.replace(OLD, timeline=2))
    assert run(engine, tables).kinds() == {LedgerNote.UNEXPLAINED_INCARNATION}


@pytest.mark.parametrize(
    ("attributes", "detail"),
    [
        pytest.param(
            {"incarnation": 1, "reason": "UPGRADE"}, "naming incarnation 1", id="other"
        ),
        pytest.param({"reason": "UPGRADE"}, "attributes", id="no-incarnation"),
        pytest.param(
            {"incarnation": 2, "reason": "ledger.x"}, "attributes", id="reserved"
        ),
        pytest.param({"incarnation": 2, "reason": "1x"}, "attributes", id="pattern"),
        pytest.param(
            {"incarnation": 2, "reason": "UPGRADE", "note": "x"},
            "attributes",
            id="extra",
        ),
    ],
)
def test_a_malformed_maintenance_entry_explains_nothing(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    attributes: dict[str, Any],
    detail: str,
) -> None:
    with engine.begin() as conn:
        restore(conn, tables, dataclasses.replace(OLD, timeline=2))
        forge(conn, tables, Entry("ledger.maintenance", attributes=attributes))
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert report.failures[0].seq == 23
    assert detail in report.failures[0].detail
    assert report.kinds() == {
        LedgerFailure.MALFORMED_ENTRY,
        LedgerNote.UNEXPLAINED_INCARNATION,
    }


def identities(old: Identity, new: Identity) -> dict[str, Any]:
    return {"from": old.as_json(), "to": new.as_json()}


PITR = dataclasses.replace(OLD, timeline=2)
UPGRADE = dataclasses.replace(OLD, system_identifier=NEW_SYSTEM, server_major=18)


@pytest.mark.parametrize(
    ("attributes", "detail"),
    [
        pytest.param({"cause": "flood", **identities(OLD, PITR)}, "cause", id="flood"),
        pytest.param(
            {"cause": "recreated", **identities(OLD, PITR)},
            "not what its identities show",
            id="wrong-cause",
        ),
        pytest.param(
            {"cause": "new_timeline", **identities(OLD, OLD)},
            "not what its identities show",
            id="no-change",
        ),
        pytest.param({"cause": "new_timeline"}, "identities", id="no-identities"),
        pytest.param(
            {
                "cause": "new_timeline",
                "from": {**OLD.as_json(), "system_identifier": OLD.system_identifier},
                "to": PITR.as_json(),
            },
            "identities",
            id="number-system-identifier",
        ),
        pytest.param(
            {
                "cause": "new_timeline",
                "from": {**OLD.as_json(), "system_identifier": "07"},
                "to": PITR.as_json(),
            },
            "identities",
            id="leading-zero",
        ),
        pytest.param(
            {
                "cause": "new_timeline",
                "from": {k: v for k, v in OLD.as_json().items() if k != "timeline"},
                "to": PITR.as_json(),
            },
            "identities",
            id="missing-member",
        ),
    ],
)
def test_a_malformed_incarnation_start(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    attributes: dict[str, Any],
    detail: str,
) -> None:
    with engine.begin() as conn:
        forge(
            conn,
            tables,
            Entry("ledger.incarnation_started", attributes=attributes),
            incarnation=2,
        )
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert detail in report.failures[0].detail


@pytest.mark.parametrize(
    ("changes", "detail"),
    [
        pytest.param({"actor": "u1"}, "has an actor", id="actor"),
        pytest.param({"payload": {"name": "x"}}, "commits to payload", id="payload"),
        pytest.param({"type_version": 2}, "type_version", id="version"),
    ],
)
def test_a_package_entry_written_otherwise_is_malformed(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    changes: dict[str, Any],
    detail: str,
) -> None:
    entry = Entry(
        "ledger.incarnation_started",
        attributes={"cause": "new_timeline", **identities(OLD, PITR)},
        **changes,
    )
    with engine.begin() as conn:
        forge(conn, tables, entry, incarnation=2)
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert detail in report.failures[0].detail


def test_a_package_entry_declared_after_its_append_time_is_malformed(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        append_package(
            conn,
            tables,
            [
                Entry(
                    "ledger.maintenance",
                    attributes={"incarnation": 1, "reason": "X"},
                    declared_at=datetime.now(UTC) + timedelta(days=1),
                )
            ],
        )
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert "declared after its append time" in report.failures[0].detail


def test_an_incarnation_started_in_the_same_incarnation_fails(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        forge(
            conn,
            tables,
            Entry(
                "ledger.incarnation_started",
                attributes={"cause": "new_timeline", **identities(OLD, PITR)},
            ),
        )
    only(run(engine, tables), LedgerFailure.INCARNATION_MISMATCH)


def test_a_cluster_change_and_an_unknown_package_type_are_noted(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        (note,) = restore(conn, tables, UPGRADE)
        append_package(conn, tables, [Entry("ledger.from_the_future")])
        assert entry_at(conn, tables, 21).type == "ledger.cluster_changed"
    assert (note.seq, note.incarnation) == (22, 1)
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    assert [(n.kind, n.seq) for n in report.notes] == [
        (LedgerNote.CLUSTER_CHANGED, 21),
        (LedgerNote.UNKNOWN_TYPE, 23),
        (LedgerNote.UNCONFIRMED_UPGRADE, 21),
    ]
    (unconfirmed,) = [
        n for n in report.notes if n.kind is LedgerNote.UNCONFIRMED_UPGRADE
    ]
    assert unconfirmed.entry_id == heads_entry_id(engine, tables, 21)


def test_a_confirmed_cluster_change_is_noted_only_as_a_change(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        restore(conn, tables, UPGRADE)
    before = run(engine, tables)
    assert LedgerNote.UNCONFIRMED_UPGRADE in before.kinds()
    with engine.begin() as conn:
        confirmed = ledger.confirm_upgrade(conn, tables, CHAIN, 21, actor="ops")
        written = entry_at(conn, tables, 23)
    assert confirmed.seq == 23
    assert written.attributes == {
        "entry_id": str(heads_entry_id(engine, tables, 21)),
        "incarnation": 1,
        "seq": 21,
    }
    report = run(engine, tables)
    assert report.status is Status.VALID_WITH_NOTES, report.failures
    assert [(n.kind, n.seq) for n in report.notes] == [(LedgerNote.CLUSTER_CHANGED, 21)]
    # A run after the cluster change reads the entry it names from the table.
    later = run(engine, tables, since=before)
    assert later.entries == 1
    assert later.status is Status.VALID, later.failures + later.notes


def confirmation(target: Any, **changes: Any) -> Entry:
    attributes = {
        "entry_id": str(target.entry_id),
        "incarnation": target.incarnation,
        "seq": target.seq,
        **changes,
    }
    return Entry("ledger.upgrade_confirmed", attributes=attributes)


@pytest.mark.parametrize(
    ("changes", "at", "detail"),
    [
        pytest.param({}, 5, "not a ledger.cluster_changed", id="not-a-change"),
        pytest.param({"seq": 99}, 21, "no earlier entry", id="no-entry"),
        pytest.param(
            {"entry_id": str(uuid.UUID(int=7))}, 21, "another entry id", id="id"
        ),
        pytest.param({"incarnation": 2}, 21, "incarnation", id="incarnation"),
        pytest.param({"seq": "21"}, 21, "attributes", id="seq-text"),
        pytest.param({"note": "x"}, 21, "attributes", id="extra"),
        pytest.param({"entry_id": "NOT-A-UUID"}, 21, "attributes", id="entry-id-form"),
    ],
)
def test_a_confirmation_that_names_no_cluster_change_fails(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    changes: dict[str, Any],
    at: int,
    detail: str,
) -> None:
    with engine.begin() as conn:
        restore(conn, tables, UPGRADE)
        forge(conn, tables, confirmation(entry_at(conn, tables, at), **changes))
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert report.failures[0].seq == 23
    assert detail in report.failures[0].detail
    assert LedgerNote.UNCONFIRMED_UPGRADE in report.kinds()


def test_a_second_confirmation_fails(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head]
) -> None:
    with engine.begin() as conn:
        restore(conn, tables, UPGRADE)
        ledger.confirm_upgrade(conn, tables, CHAIN, 21)
        forge(conn, tables, confirmation(entry_at(conn, tables, 21)))
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert report.failures[0].seq == 24
    assert "confirmed already" in report.failures[0].detail
    assert report.kinds() == {
        LedgerFailure.MALFORMED_ENTRY,
        LedgerNote.CLUSTER_CHANGED,
    }


async def test_averify_reports_an_unconfirmed_upgrade(
    async_engine: AsyncEngine,
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
) -> None:
    with engine.begin() as conn:
        restore(conn, tables, UPGRADE)
    async with async_engine.connect() as conn:
        report = await ledger.averify(conn, tables, CHAIN)
    assert report.status is Status.VALID_WITH_NOTES
    assert report.kinds() == {
        LedgerNote.CLUSTER_CHANGED,
        LedgerNote.UNCONFIRMED_UPGRADE,
    }


@pytest.mark.parametrize(
    "attributes",
    [
        pytest.param(identities(OLD, PITR), id="not-an-upgrade"),
        pytest.param({"old": {}, "new": {}}, id="other-members"),
        pytest.param({"cause": "new_cluster", **identities(OLD, UPGRADE)}, id="cause"),
    ],
)
def test_a_malformed_cluster_change(
    engine: Engine,
    tables: LedgerTables,
    heads: dict[int, Head],
    attributes: dict[str, Any],
) -> None:
    with engine.begin() as conn:
        forge(conn, tables, Entry("ledger.cluster_changed", attributes=attributes))
    report = run(engine, tables)
    only(report, LedgerFailure.MALFORMED_ENTRY)
    assert report.kinds() == {
        LedgerFailure.MALFORMED_ENTRY,
        LedgerNote.CLUSTER_CHANGED,
        LedgerNote.UNCONFIRMED_UPGRADE,
    }


def made_up_restore() -> Entry:
    """A ``ledger.restored`` of its form explaining incarnation 2, under a
    made-up checkpoint, which fails it with ``RESTORE_MISMATCH``."""
    checkpoint = ledger.LedgerCheckpoint(f"host.example/{CHAIN}/i1", 3, bytes(32))
    return Entry(
        "ledger.restored",
        attributes={
            "checkpoint": checkpoint.to_note(),
            "incarnation": 2,
            "journal": None,
            "lost": None,
            "proof": [],
            "proven": {"root": base64.b64encode(bytes(32)).decode(), "size": 3},
            "reapplied": 0,
            "restored_size": 20,
        },
    )


HELD = "which holds a ledger.restored entry already"


@pytest.mark.parametrize("malformed", [False, True], ids=["read", "malformed"])
def test_a_second_restore_fails_alike_from_the_start_and_from_between(
    engine: Engine, tables: LedgerTables, heads: dict[int, Head], malformed: bool
) -> None:
    """Restore detection starts incarnation 2 at 21; ``ledger.restored`` at 23
    takes the incarnation, also when its body is malformed, so the one at 24
    may not explain it, in a whole run as in one from the head at 23."""
    with engine.begin() as conn:
        restore(conn, tables, PITR)
        assert forge(conn, tables, made_up_restore()) == 23
        if malformed:
            set_body(conn, tables, 23, b"{}")
            rebuild(conn, tables)
    # The head at 23, as a run that took its failures for settled reports it.
    between = dataclasses.replace(run(engine, tables), failures=[])
    with engine.begin() as conn:
        assert forge(conn, tables, made_up_restore()) == 24
    for report in (run(engine, tables), run(engine, tables, since=between)):
        (second,) = (
            f
            for f in report.failures
            if f.seq == 24 and f.kind is LedgerFailure.RESTORE_MISMATCH
        )
        assert HELD in second.detail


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
        forge_erase(conn, tables, 3, reason_code="NOPE")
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
        assert inclusion.verify(many[-1].root, first.leaf_hash)
        consistency = await ledger.aconsistency_proof(conn, tables, CHAIN, 1)
        assert consistency.verify(first.root, many[-1].root)
