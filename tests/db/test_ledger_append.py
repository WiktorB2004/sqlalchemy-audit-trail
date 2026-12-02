"""The ledger tables, ``create_chain`` and ``append`` on PostgreSQL."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import _pg, ledger
from audit_trail.integrity import _merkle
from audit_trail.integrity._canonical import canonical, loads_exact
from audit_trail.integrity._commit import commitment
from audit_trail.integrity._merkle import merkle_root
from audit_trail.ledger import ChainConfig, Entry, Head, LedgerTables
from audit_trail.ledger._entry import encode_entry

CHAIN = "box-1"


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
    return built


@pytest.fixture
def chain(engine: Engine, tables: LedgerTables) -> Head:
    with engine.begin() as conn:
        return ledger.create_chain(conn, tables, CHAIN, ChainConfig(("RETENTION",)))


def entries(count: int, **fields: Any) -> list[Entry]:
    return [Entry("note.added", attributes={"n": n}, **fields) for n in range(count)]


def leaves_of(conn: Connection, tables: LedgerTables, chain: str) -> list[bytes]:
    """Every leaf of a chain, recomputed from the stored rows, checked as read."""
    entry = tables.entry
    rows = conn.execute(
        select(entry).where(entry.c.chain == chain).order_by(entry.c.seq)
    ).all()
    leaves: list[bytes] = []
    for expected_seq, row in enumerate(rows, start=1):
        assert row.seq == expected_seq
        leaf = ledger.entry_leaf_hash(
            chain, row.incarnation, row.seq, row.appended_at, row.body
        )
        assert leaf == row.leaf_hash
        # The queryable columns are copies of the body's fields.
        body = loads_exact(row.body)
        assert canonical(body) == row.body
        assert body["id"] == str(row.entry_id)
        assert body["type"] == row.type
        assert body["type_version"] == row.type_version
        assert body["actor"] == row.actor
        assert datetime.fromisoformat(body["declared_at"]) == row.declared_at
        assert body["attributes"] == loads_exact(canonical(row.attributes))
        leaves.append(leaf)
    return leaves


def check_tree(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    heads: dict[int, Head] | None = None,
) -> list[bytes]:
    """Recompute the tree from the stored rows and compare it with what is stored."""
    leaves = leaves_of(conn, tables, chain)
    size = len(leaves)
    for head in (heads or {}).values():
        assert head.size == head.seq
        assert head.leaf_hash == leaves[head.seq - 1]
        assert head.root == merkle_root(leaves[: head.size])
    state = conn.execute(
        select(tables.state).where(tables.state.c.chain == chain)
    ).one()
    assert state.size == size
    assert state.root == merkle_root(leaves)
    # The frontier: one perfect subtree per set bit of the size, largest first.
    frontier: list[bytes] = []
    start = 0
    for bit in reversed(range(size.bit_length())):
        if size >> bit & 1:
            frontier.append(merkle_root(leaves[start : start + (1 << bit)]))
            start += 1 << bit
    assert state.frontier == frontier
    # Exactly the closed subtrees of level 1 and up are stored.
    node = tables.node
    stored = {
        (row.level, row._mapping["index"]): row.hash
        for row in conn.execute(select(node).where(node.c.chain == chain))
    }
    expected = {
        (level, index): merkle_root(leaves[index << level : (index + 1) << level])
        for level in range(1, size.bit_length())
        for index in range(size >> level)
    }
    assert stored == expected
    # The same tree through the stored-node code: replaying the leaves gives
    # the stored frontier and nodes, and proofs served from the stored nodes
    # check against every head.
    replayed = _merkle.Frontier()
    replayed_nodes: dict[tuple[int, int], bytes] = {}
    for leaf in leaves:
        replayed, closed = _merkle.append(replayed, leaf)
        replayed_nodes.update(((n.level, n.index), n.hash) for n in closed)
    assert list(replayed.hashes) == state.frontier
    assert _merkle.root(replayed) == state.root
    assert {k: v for k, v in replayed_nodes.items() if k[0] >= 1} == stored

    def get(level: int, index: int) -> bytes:
        return leaves[index] if level == 0 else stored[level, index]

    for head in (heads or {}).values():
        assert _merkle.verify_inclusion(
            head.leaf_hash,
            head.seq - 1,
            size,
            _merkle.inclusion_proof(head.seq - 1, size, get),
            state.root,
        )
        assert _merkle.verify_consistency(
            head.size,
            size,
            head.root,
            state.root,
            _merkle.consistency_proof(head.size, size, get),
        )
    return leaves


def test_create_chain_records_its_config_and_identity(
    engine: Engine, tables: LedgerTables
) -> None:
    config = ChainConfig(
        reason_codes=("RETENTION", "LEGAL_REQUEST"),
        protected_types=("LOG_CHECKPOINT",),
        precondition="app.may_erase",
    )
    with engine.begin() as conn:
        head = ledger.create_chain(conn, tables, CHAIN, config, actor="admin")
    assert (head.incarnation, head.seq, head.size) == (1, 1, 1)
    with engine.connect() as conn:
        entry = conn.execute(select(tables.entry)).one()
        assert entry.type == ledger.CHAIN_STARTED
        assert entry.actor == "admin"
        assert loads_exact(entry.body)["attributes"] == config.as_dict()
        stored = conn.execute(select(tables.config)).one()
        assert stored.reason_codes == ["RETENTION", "LEGAL_REQUEST"]
        assert stored.protected_types == ["LOG_CHECKPOINT"]
        assert stored.precondition == "app.may_erase"
        assert stored.detect_restores is True
        assert stored.recorded_seq == 1
        state = conn.execute(select(tables.state)).one()
        system_identifier, walfile, oid, version = conn.execute(
            text(
                "SELECT (SELECT system_identifier FROM pg_control_system()), "
                "pg_walfile_name(pg_current_wal_lsn()), "
                "to_regclass(:state)::oid, current_setting('server_version_num')"
            ),
            {"state": f'"{tables.schema}".audit_ledger_state'},
        ).one()
        assert state.system_identifier == system_identifier
        assert state.timeline == int(walfile[:8], 16)
        assert state.table_oid == oid
        assert state.server_major == int(version) // 10000
        assert state.incarnation == 1
        assert state.last_appended_at == entry.appended_at
        check_tree(conn, tables, CHAIN, {1: head})


def test_create_chain_without_restore_detection_stores_no_identity(
    engine: Engine, tables: LedgerTables
) -> None:
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, CHAIN, ChainConfig(detect_restores=False))
    with engine.connect() as conn:
        state = conn.execute(select(tables.state)).one()
        identity = (
            state.system_identifier,
            state.timeline,
            state.table_oid,
            state.server_major,
        )
        assert identity == (None, None, None, None)
        assert (
            conn.execute(select(tables.config.c.detect_restores)).scalar_one() is False
        )


def test_create_chain_refuses_an_existing_name(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with engine.connect() as conn, pytest.raises(ValueError, match="already"):
        ledger.create_chain(conn, tables, CHAIN)


def test_append_gives_gapless_seqs_and_heads_that_match_the_rows(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    heads = {1: chain}
    with engine.begin() as conn:
        head = ledger.append(conn, tables, CHAIN, Entry("note.added", actor="u1"))
        heads[head.seq] = head
    # Batches of every size up to 9 cross many subtree boundaries.
    for count in range(1, 10):
        with engine.begin() as conn:
            batch = ledger.append_many(conn, tables, CHAIN, entries(count))
        assert [h.seq for h in batch] == list(
            range(max(heads) + 1, max(heads) + 1 + count)
        )
        heads.update((h.seq, h) for h in batch)
    assert sorted(heads) == list(range(1, 48))
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN, heads)
        # One append time per call.
        times = conn.execute(
            text(
                f'SELECT count(DISTINCT appended_at) FROM "{tables.schema}".'
                "audit_ledger_entry"
            )
        ).scalar_one()
        assert times == 11


def test_a_rollback_frees_the_seq(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with engine.connect() as conn:
        first = ledger.append(conn, tables, CHAIN, Entry("note.added"))
        conn.rollback()
    with engine.begin() as conn:
        second = ledger.append(conn, tables, CHAIN, Entry("note.added"))
    assert first.seq == second.seq == 2
    assert first.leaf_hash != second.leaf_hash
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN, {2: second})


def test_chains_are_independent(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, "box-2")
        a = ledger.append_many(conn, tables, CHAIN, entries(3))
        b = ledger.append_many(conn, tables, "box-2", entries(2))
    assert [h.seq for h in a] == [2, 3, 4]
    assert [h.seq for h in b] == [2, 3]
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN)
        check_tree(conn, tables, "box-2")


def test_payload_is_committed_and_stored_apart(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    entry = Entry(
        "person.registered",
        attributes={"author": "u7", "subjects": [1, 2]},
        payload={"name": "Ada Lovelace", "notes": {"a": 1.5}, "empty": None},
    )
    with engine.begin() as conn:
        head = ledger.append(conn, tables, CHAIN, entry)
    with engine.connect() as conn:
        body = loads_exact(
            conn.execute(
                select(tables.entry.c.body).where(tables.entry.c.seq == head.seq)
            ).scalar_one()
        )
        rows = conn.execute(
            select(tables.payload)
            .where(tables.payload.c.seq == head.seq)
            .order_by(tables.payload.c.group_name)
        ).all()
    assert [row.group_name for row in rows] == ["name", "notes"]
    assert set(body["commitments"]) == {"name", "notes"}
    for row in rows:
        value = loads_exact(row.value)
        assert row.value == canonical(value)
        assert base64.b64decode(body["commitments"][row.group_name]) == commitment(
            row.group_name, row.salt, value
        )
    assert loads_exact(rows[0].value) == "Ada Lovelace"
    assert "Ada" not in body["attributes"].values()


def test_append_refuses_an_unknown_chain(engine: Engine, tables: LedgerTables) -> None:
    with engine.connect() as conn, pytest.raises(ValueError, match="no ledger chain"):
        ledger.append(conn, tables, "nope", Entry("note.added"))


def test_append_refuses_a_duplicate_entry_id(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    entry_id = uuid.uuid4()
    with engine.begin() as conn:
        ledger.append(conn, tables, CHAIN, Entry("note.added", entry_id=entry_id))
    with engine.connect() as conn, pytest.raises(DBAPIError, match="entry_id"):
        ledger.append(conn, tables, CHAIN, Entry("note.added", entry_id=entry_id))


def call_append(
    conn: Connection,
    tables: LedgerTables,
    bodies: list[bytes],
    payload: list[tuple[int, str, bytes, bytes]] = (),  # type: ignore[assignment]
    function: str = "audit_ledger_append",
) -> list[Any]:
    """Call an append function directly, as a role could without the package."""
    return list(
        conn.execute(
            text(
                f'SELECT * FROM "{tables.schema}".{function}(CAST(:chain AS text), '
                "CAST(:bodies AS bytea[]), CAST(:entries AS integer[]), "
                "CAST(:groups AS text[]), CAST(:salts AS bytea[]), "
                "CAST(:values AS bytea[]))"
            ),
            {
                "chain": CHAIN,
                "bodies": bodies,
                "entries": [p[0] for p in payload],
                "groups": [p[1] for p in payload],
                "salts": [p[2] for p in payload],
                "values": [p[3] for p in payload],
            },
        )
    )


def body(**changes: Any) -> dict[str, Any]:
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


@pytest.mark.parametrize(
    ("bodies", "message"),
    [
        pytest.param([body(type="ledger.erased")], "package", id="reserved-type"),
        pytest.param([body(type="LEDGER.erased")], "package", id="reserved-any-case"),
        pytest.param([body(extra=1)], "not an entry body", id="extra-key"),
        pytest.param([body(type_version=0)], "not an entry body", id="version"),
        pytest.param([body(id="not-a-uuid")], "not an entry body", id="id"),
        pytest.param(
            [body(declared_at="2026-12-02T10:00:00Z")],
            "not an entry body",
            id="declared-at",
        ),
        pytest.param([body(attributes=[1])], "not an entry body", id="attributes"),
        pytest.param([body(actor=5)], "not an entry body", id="actor"),
        pytest.param([[1, 2]], "not an entry body", id="not-an-object"),
        pytest.param(
            [body(commitments={"name": base64.b64encode(bytes(32)).decode()})],
            "commitments",
            id="commitment-without-payload",
        ),
    ],
)
def test_the_append_function_refuses_a_bad_body(
    engine: Engine,
    tables: LedgerTables,
    chain: Head,
    bodies: list[Any],
    message: str,
) -> None:
    with engine.connect() as conn, pytest.raises(DBAPIError, match=message):
        call_append(conn, tables, [canonical(b) for b in bodies])


def test_the_append_function_checks_payload_against_commitments(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    salt = bytes(16)
    value = canonical("Ada")
    good = base64.b64encode(commitment("name", salt, "Ada")).decode()
    with engine.connect() as conn:
        rows = call_append(
            conn,
            tables,
            [canonical(body(commitments={"name": good}))],
            [(1, "name", salt, value)],
        )
        assert len(rows) == 1
        conn.rollback()
        for payload in (
            [(1, "name", salt, canonical("Bob"))],  # another value
            [(1, "name", bytes(15), value)],  # a short salt
            [(2, "name", salt, value)],  # no such entry
            [(1, "other", salt, value)],  # another group
            [(1, "name", salt, value), (1, "name", salt, value)],  # twice
        ):
            with pytest.raises(DBAPIError):
                call_append(
                    conn, tables, [canonical(body(commitments={"name": good}))], payload
                )
            conn.rollback()


def test_lock_timeout_raises_ledger_busy(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with engine.connect() as holder, engine.connect() as waiter:
        ledger.append(holder, tables, CHAIN, Entry("note.added"))
        with pytest.raises(ledger.LedgerBusyError):
            ledger.append(
                waiter, tables, CHAIN, Entry("note.added"), lock_timeout="100ms"
            )
        waiter.rollback()
        # An empty batch takes no lock and runs no statement.
        assert ledger.append_many(waiter, tables, CHAIN, [], lock_timeout="1ms") == []
        assert not waiter.in_transaction()
        holder.rollback()


def test_lock_timeout_is_restored_after_the_call(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with engine.connect() as conn:
        conn.execute(text("SET LOCAL lock_timeout = '7s'"))
        ledger.append(conn, tables, CHAIN, Entry("note.added"), lock_timeout="1s")
        assert conn.execute(text("SHOW lock_timeout")).scalar_one() == "7s"
        conn.rollback()


def test_an_earlier_append_time_is_accepted(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    future = datetime(2999, 1, 1, tzinfo=UTC)
    with engine.begin() as conn:
        conn.execute(tables.state.update().values(last_appended_at=future))
    with engine.begin() as conn:
        head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
    with engine.connect() as conn:
        appended_at = conn.execute(
            select(tables.entry.c.appended_at).where(tables.entry.c.seq == head.seq)
        ).scalar_one()
        assert appended_at < future
        check_tree(conn, tables, CHAIN, {head.seq: head})


def test_concurrent_appenders_get_a_gapless_sequence(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    workers, per_worker = 6, 8
    heads: list[Head] = []
    errors: list[BaseException] = []
    lock = threading.Lock()
    start = threading.Barrier(workers)

    def work(worker: int) -> None:
        try:
            start.wait()
            for n in range(per_worker):
                with engine.begin() as conn:
                    batch = ledger.append_many(
                        conn,
                        tables,
                        CHAIN,
                        entries(1 + (worker + n) % 3),
                        lock_timeout="30s",
                    )
                with lock:
                    heads.extend(batch)
        except BaseException as exc:  # reported below
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(w,)) for w in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    seqs = sorted(head.seq for head in heads)
    assert seqs == list(range(2, 2 + len(seqs)))
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN, {head.seq: head for head in heads})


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


def test_the_app_role_appends_and_reads_but_cannot_write_the_tables(
    engine: Engine, tables: LedgerTables, chain: Head, app_role: str
) -> None:
    schema = tables.schema
    denied = [
        f'INSERT INTO "{schema}".audit_ledger_state (chain, incarnation, size, root, '
        "frontier) VALUES ('x', 1, 0, '', '{}')",
        f'UPDATE "{schema}".audit_ledger_state SET size = 0',
        f"UPDATE \"{schema}\".audit_ledger_entry SET type = 'x'",
        f'DELETE FROM "{schema}".audit_ledger_entry',
        f'DELETE FROM "{schema}".audit_ledger_node',
        f'DELETE FROM "{schema}".audit_ledger_payload',
        f"UPDATE \"{schema}\".audit_ledger_config SET reason_codes = '{{}}'",
        f"INSERT INTO \"{schema}\".audit_ledger_node VALUES ('{CHAIN}', 9, 0, '')",
        f"SELECT * FROM \"{schema}\".audit_ledger_create_chain('c', '{{}}', '')",
        f'TRUNCATE "{schema}".audit_ledger_entry',
    ]
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app_role}"'))
        heads = ledger.append_many(
            conn, tables, CHAIN, [Entry("note.added", payload={"name": "x"})]
        )
        assert heads[0].seq == 2
        assert conn.execute(select(tables.payload.c.group_name)).scalars().all() == [
            "name"
        ]
        for statement in denied:
            with (
                pytest.raises(ProgrammingError, match="permission denied"),
                conn.begin_nested(),
            ):
                conn.execute(text(statement))
        # Not even with the reserved types, through the inner function.
        with (
            pytest.raises(ProgrammingError, match="permission denied"),
            conn.begin_nested(),
        ):
            call_append(
                conn,
                tables,
                [canonical(body(type="ledger.erased"))],
                function="audit_ledger_append_entries",
            )
        conn.commit()
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN)


def test_create_ledger_tables_runs_twice(engine: Engine, tables: LedgerTables) -> None:
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, tables)
        ledger.create_chain(conn, tables, CHAIN)
    with engine.begin() as conn:
        ledger.drop_ledger_tables(conn, tables)
        assert (
            conn.execute(
                text("SELECT to_regclass(:name)"),
                {"name": f'"{tables.schema}".audit_ledger_entry'},
            ).scalar_one()
            is None
        )


async def test_async_forms(
    async_engine: AsyncEngine, schema: str, engine: Engine
) -> None:
    tables = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, tables)
    async with async_engine.begin() as conn:
        first = await ledger.acreate_chain(conn, tables, CHAIN)
        one = await ledger.aappend(
            conn, tables, CHAIN, Entry("note.added", payload={"name": "Ada"})
        )
        many = await ledger.aappend_many(conn, tables, CHAIN, entries(3))
        assert await ledger.aappend_many(conn, tables, CHAIN, []) == []
    assert [h.seq for h in (first, one, *many)] == [1, 2, 3, 4, 5]
    async with async_engine.connect() as holder, async_engine.connect() as waiter:
        await ledger.aappend(holder, tables, CHAIN, Entry("note.added"))
        with pytest.raises(ledger.LedgerBusyError):
            await ledger.aappend(
                waiter, tables, CHAIN, Entry("note.added"), lock_timeout="100ms"
            )
        await waiter.rollback()
        await holder.rollback()
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN, {h.seq: h for h in (first, one, *many)})


def test_leaf_input_matches_the_function(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with engine.begin() as conn:
        head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
    with engine.connect() as conn:
        row = conn.execute(
            select(tables.entry).where(tables.entry.c.seq == head.seq)
        ).one()
    micros = (row.appended_at - datetime(1970, 1, 1, tzinfo=UTC)) // (
        row.appended_at.resolution
    )
    expected = (
        b"sqlalchemy-audit-trail/ledger-entry/v1\n"
        + f"{CHAIN}\n1\n{head.seq}\n{micros}\n".encode()
        + row.body
    )
    assert ledger.leaf_input(CHAIN, 1, head.seq, row.appended_at, row.body) == expected
    assert hashlib.sha256(b"\x00" + expected).digest() == head.leaf_hash


def test_a_schema_name_that_needs_quoting(engine: Engine) -> None:
    schema = f"Ledger 'q' {uuid.uuid4().hex[:6]}"
    tables = ledger.build_ledger_tables(schema=schema)
    try:
        with engine.begin() as conn:
            ledger.create_ledger_tables(conn, tables)
            ledger.create_chain(conn, tables, CHAIN)
            head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
        assert head.seq == 2
        with engine.connect() as conn:
            assert conn.execute(select(tables.state.c.table_oid)).scalar_one()
            check_tree(conn, tables, CHAIN, {2: head})
    finally:
        with engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))


SALT = bytes(16)
GOOD = base64.b64encode(commitment("name", SALT, "Ada")).decode()
ADA = [(1, "name", SALT, canonical("Ada"))]


def edited(old: str, new: str, **changes: Any) -> bytes:
    """A canonical body with one piece of its text replaced."""
    encoded = canonical(body(**changes)).decode()
    assert encoded.count(old) == 1
    return encoded.replace(old, new).encode()


def padding_bits_set(value: str) -> str:
    """The same 32 bytes in base64, with a padding bit of the last digit set."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    last = alphabet.index(value[42])
    assert last % 4 == 0
    return value[:42] + alphabet[last + 1] + "="


@pytest.mark.parametrize(
    ("raw", "payload"),
    [
        pytest.param(
            edited('"type":"note.added"', '"type":"ledger.erased","type":"note.added"'),
            [],
            id="type-twice",
        ),
        pytest.param(
            edited('"attributes":{}', '"attributes":{},"type":"ledger.erased"'),
            [],
            id="type-hidden-after-attributes",
        ),
        pytest.param(
            b'{"type":"ledger.erased",' + canonical(body())[1:],
            [],
            id="type-first-and-last",
        ),
        pytest.param(
            edited('"attributes":{}', '"attributes":{},"actor":"root"'),
            [],
            id="actor-twice",
        ),
        pytest.param(
            edited('"attributes":{}', '"attributes":{},"a":1,"a":{}'),
            [],
            id="eighth-key",
        ),
        pytest.param(
            edited('"type_version":1', '"type_version":1e0'), [], id="version-1e0"
        ),
        pytest.param(
            edited('"type_version":1', '"type_version":1.0'), [], id="version-1.0"
        ),
        pytest.param(
            edited('"type_version":1', '"type_version":10E-1'), [], id="version-10E-1"
        ),
        pytest.param(
            edited("10:00:00.000000Z", "23:59:60.000000Z"), [], id="leap-second"
        ),
        pytest.param(edited("10:00:00.000000Z", "24:00:00.000000Z"), [], id="hour-24"),
        pytest.param(edited('{"actor"', '{ "actor"'), [], id="whitespace"),
        pytest.param(
            canonical(body(commitments={"name": GOOD[:20] + "\n" + GOOD[20:]})),
            ADA,
            id="commitment-line-break",
        ),
        pytest.param(
            canonical(body(commitments={"name": GOOD[:20] + " " + GOOD[20:]})),
            ADA,
            id="commitment-space",
        ),
        pytest.param(
            canonical(body(commitments={"name": padding_bits_set(GOOD)})),
            ADA,
            id="commitment-padding-bits",
        ),
        pytest.param(
            canonical(body(commitments={"name": GOOD[:-1]})),
            ADA,
            id="commitment-without-padding",
        ),
        pytest.param(
            edited(
                f'"commitments":{{"name":"{GOOD}"}}',
                f'"commitments":{{"name":"{GOOD}","name":"{GOOD}"}}',
                commitments={"name": GOOD},
            ),
            ADA,
            id="group-twice",
        ),
    ],
)
def test_the_app_role_cannot_append_a_non_canonical_body(
    engine: Engine,
    tables: LedgerTables,
    chain: Head,
    app_role: str,
    raw: bytes,
    payload: list[tuple[int, str, bytes, bytes]],
) -> None:
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app_role}"'))
        with pytest.raises(DBAPIError, match="not an entry body"):
            call_append(conn, tables, [raw], payload)


def test_the_body_checks_accept_bodies_that_look_like_their_layout(
    engine: Engine, tables: LedgerTables, chain: Head, app_role: str
) -> None:
    lookalike = {
        "commitments": {"name": GOOD},
        "declared_at": "2026-12-02T10:00:00.000000Z",
        "id": str(uuid.uuid4()),
        "type": "ledger.erased",
        "type_version": 1,
    }
    entry = Entry(
        "note.added",
        attributes={"b": {"a": 1, **lookalike}, "s": '","commitments":{}}'},
        payload={"name": "Ada", "other": [1]},
        actor='a "quoted" \\ żółw\n',
    )
    with engine.begin() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app_role}"'))
        head = ledger.append(conn, tables, CHAIN, entry)
        # A canonical body with a commitment, sent directly, is accepted too.
        call_append(conn, tables, [canonical(body(commitments={"name": GOOD}))], ADA)
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN, {head.seq: head})


def test_a_large_body_is_checked_quickly(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    entry = Entry("note.added", attributes={"x": ["a" * 100] * 20_000})
    with engine.begin() as conn:
        started = time.monotonic()
        ledger.append(conn, tables, CHAIN, entry)
        assert time.monotonic() - started < 10


def call_create(
    conn: Connection, tables: LedgerTables, config: dict[str, Any], name: str = CHAIN
) -> list[Any]:
    """Call the create function directly, as its owner could without the package."""
    encoded = encode_entry(Entry(ledger.CHAIN_STARTED, attributes=config), package=True)
    return list(
        conn.execute(
            text(
                f'SELECT * FROM "{tables.schema}".audit_ledger_create_chain('
                "CAST(:chain AS text), CAST(:config AS jsonb), CAST(:body AS bytea))"
            ),
            {"chain": name, "config": json.dumps(config), "body": encoded.body},
        )
    )


def config_dict(**changes: Any) -> dict[str, Any]:
    return {**ChainConfig(detect_restores=False).as_dict(), **changes}


@pytest.mark.parametrize(
    "config",
    [
        pytest.param(config_dict(reason_codes=["a b"]), id="reason-pattern"),
        pytest.param(config_dict(reason_codes=["x" * 65]), id="reason-length"),
        pytest.param(
            config_dict(reason_codes=["ledger.restore"]), id="reason-reserved"
        ),
        pytest.param(config_dict(reason_codes=["LEDGER.x"]), id="reason-reserved-case"),
        pytest.param(config_dict(reason_codes=["A", "B", "A"]), id="reason-twice"),
        pytest.param(config_dict(reason_codes=[1]), id="reason-number"),
        pytest.param(config_dict(protected_types=["x y"]), id="type-pattern"),
        pytest.param(config_dict(protected_types=["T", "T"]), id="type-twice"),
        pytest.param(config_dict(precondition="a.b.c"), id="precondition-pattern"),
        pytest.param(config_dict(precondition="f(); drop"), id="precondition-sql"),
        pytest.param(config_dict(precondition=5), id="precondition-number"),
        pytest.param(config_dict(detect_restores="true"), id="detect-string"),
        pytest.param(config_dict(detect_restores=None), id="detect-null"),
    ],
)
def test_the_create_function_refuses_a_bad_config(
    engine: Engine, tables: LedgerTables, config: dict[str, Any]
) -> None:
    with engine.connect() as conn, pytest.raises(DBAPIError, match="chain config"):
        call_create(conn, tables, config)


def test_the_create_function_takes_what_chain_config_takes(
    engine: Engine, tables: LedgerTables
) -> None:
    config = config_dict(
        reason_codes=["RETENTION", "x" * 64],
        protected_types=["ledger.erased", "LOG"],
        precondition="app.may_erase",
    )
    with engine.begin() as conn:
        assert len(call_create(conn, tables, config)) == 1
        assert len(call_create(conn, tables, config_dict(), name="box-2")) == 1


def test_autocommit_is_refused(engine: Engine, tables: LedgerTables) -> None:
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        with pytest.raises(ValueError, match="create_chain needs a transaction"):
            ledger.create_chain(conn, tables, CHAIN)
        with pytest.raises(ValueError, match="append_many needs a transaction"):
            ledger.append(conn, tables, CHAIN, Entry("note.added"))
        assert conn.execute(select(tables.state.c.chain)).all() == []


def test_concurrent_creates_of_one_name(engine: Engine, tables: LedgerTables) -> None:
    errors: list[BaseException] = []

    def second() -> None:
        try:
            with engine.begin() as conn:
                ledger.create_chain(conn, tables, CHAIN)
        except BaseException as exc:  # checked below
            errors.append(exc)

    with engine.connect() as first:
        ledger.create_chain(first, tables, CHAIN)
        thread = threading.Thread(target=second)
        thread.start()
        # Commit only once the second create waits for the first.
        with engine.connect() as probe:
            for _ in range(1000):
                waiting = probe.execute(
                    text(
                        "SELECT count(*) FROM pg_stat_activity "
                        "WHERE wait_event_type = 'Lock' "
                        "AND query LIKE '%audit_ledger_create_chain%'"
                    )
                ).scalar_one()
                probe.rollback()
                if waiting:
                    break
                time.sleep(0.01)
            else:
                pytest.fail("the second create never waited")
        first.commit()
        thread.join()
    assert len(errors) == 1
    assert isinstance(errors[0], ValueError)
    assert "already" in str(errors[0])
    with engine.connect() as conn:
        assert conn.execute(select(tables.state.c.chain)).scalars().all() == [CHAIN]


def test_append_under_repeatable_read_fails_after_a_concurrent_append(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with engine.connect().execution_options(
        isolation_level="REPEATABLE READ"
    ) as waiter:
        waiter.execute(text("SELECT 1"))  # takes the snapshot
        with engine.begin() as other:
            ledger.append(other, tables, CHAIN, Entry("note.added"))
        with pytest.raises(DBAPIError) as raised:
            ledger.append(waiter, tables, CHAIN, Entry("note.added"))
        assert _pg.sqlstate(raised.value) == "40001"
        waiter.rollback()


def test_a_schema_name_with_markers(engine: Engine) -> None:
    schema = f"@fn@@state@ {uuid.uuid4().hex[:6]}"
    tables = ledger.build_ledger_tables(schema=schema)
    try:
        with engine.begin() as conn:
            ledger.create_ledger_tables(conn, tables)
            ledger.create_chain(conn, tables, CHAIN)
            head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
        with engine.connect() as conn:
            check_tree(conn, tables, CHAIN, {2: head})
    finally:
        with engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE'))


@pytest.fixture
def other_role(engine: Engine, schema: str) -> Iterator[str]:
    role = f"ledger_other_{uuid.uuid4().hex[:8]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
    yield role
    with engine.begin() as conn:
        conn.execute(text(f'DROP OWNED BY "{role}"'))
        conn.execute(text(f'DROP ROLE "{role}"'))


def test_default_privileges_do_not_hand_over_the_inner_functions(
    engine: Engine, schema: str, other_role: str
) -> None:
    tables = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        conn.execute(
            text(
                f'ALTER DEFAULT PRIVILEGES IN SCHEMA "{schema}" '
                f'GRANT EXECUTE ON FUNCTIONS TO "{other_role}"'
            )
        )
        ledger.create_ledger_tables(conn, tables)
        ledger.create_chain(conn, tables, CHAIN)
        for statement in ledger.ledger_grant_statements(tables, other_role):
            conn.execute(text(statement))
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{other_role}"'))
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
        with (
            pytest.raises(ProgrammingError, match="permission denied"),
            conn.begin_nested(),
        ):
            call_append(
                conn,
                tables,
                [canonical(body(type="ledger.erased"))],
                function="audit_ledger_append_entries",
            )
        with (
            pytest.raises(ProgrammingError, match="permission denied"),
            conn.begin_nested(),
        ):
            call_create(conn, tables, config_dict(), name="box-2")
        conn.rollback()


def test_tables_another_role_created_are_refused(
    engine: Engine, schema: str, other_role: str
) -> None:
    tables = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        conn.execute(text(f'GRANT CREATE ON SCHEMA "{schema}" TO "{other_role}"'))
        conn.execute(text(f'SET LOCAL ROLE "{other_role}"'))
        conn.execute(text(f'CREATE TABLE "{schema}".audit_ledger_node (x integer)'))
    with engine.connect() as conn, pytest.raises(DBAPIError, match="owned by another"):
        ledger.create_ledger_tables(conn, tables)


def test_a_schema_another_role_owns_is_refused(
    engine: Engine, schema: str, other_role: str
) -> None:
    tables = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        conn.execute(text(f'ALTER SCHEMA "{schema}" OWNER TO "{other_role}"'))
    try:
        with (
            engine.connect() as conn,
            pytest.raises(
                DBAPIError, match=f"schema {schema} is owned by {other_role}"
            ),
        ):
            ledger.create_ledger_tables(conn, tables)
    finally:
        # Back to the owner the schema fixture drops it as.
        with engine.begin() as conn:
            conn.execute(text(f'ALTER SCHEMA "{schema}" OWNER TO CURRENT_USER'))


@pytest.mark.parametrize("grantee", ["other", "PUBLIC"])
def test_a_schema_another_role_may_create_in_is_refused(
    engine: Engine, schema: str, other_role: str, grantee: str
) -> None:
    tables = ledger.build_ledger_tables(schema=schema)
    name = "PUBLIC" if grantee == "PUBLIC" else other_role
    with engine.begin() as conn:
        conn.execute(text(f'GRANT USAGE, CREATE ON SCHEMA "{schema}" TO {name}'))
    with (
        engine.connect() as conn,
        pytest.raises(DBAPIError, match=f"CREATE on schema {schema}: {name}"),
    ):
        ledger.create_ledger_tables(conn, tables)
    # USAGE alone is what the grant statements give; it is no reason to refuse.
    with engine.begin() as conn:
        conn.execute(text(f'REVOKE CREATE ON SCHEMA "{schema}" FROM {name}'))
        ledger.create_ledger_tables(conn, tables)


def test_append_many_takes_at_most_max_batch_entries(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with (
        engine.connect() as conn,
        pytest.raises(ValueError, match=f"at most {ledger.MAX_BATCH} entries"),
    ):
        ledger.append_many(
            conn, tables, CHAIN, [Entry("note.added")] * (ledger.MAX_BATCH + 1)
        )


def test_the_append_function_takes_at_most_max_batch_bodies(
    engine: Engine, tables: LedgerTables, chain: Head, app_role: str
) -> None:
    """The app role calling the function itself cannot hold the lock for long."""
    bodies = [canonical(body()) for _ in range(ledger.MAX_BATCH + 1)]
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app_role}"'))
        with pytest.raises(DBAPIError, match=f"at most {ledger.MAX_BATCH} entries"):
            call_append(conn, tables, bodies)
        conn.rollback()


def test_an_actor_is_at_most_max_actor_length(
    engine: Engine, tables: LedgerTables, chain: Head, app_role: str
) -> None:
    longest = "a" * ledger.MAX_ACTOR_LENGTH
    with engine.begin() as conn:
        head = ledger.append(conn, tables, CHAIN, Entry("note.added", actor=longest))
    assert head.seq == 2
    with (
        engine.connect() as conn,
        pytest.raises(ValueError, match="actor is at most"),
    ):
        ledger.append(conn, tables, CHAIN, Entry("note.added", actor=longest + "a"))
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app_role}"'))
        with pytest.raises(DBAPIError, match="actor of body 1 is longer"):
            call_append(conn, tables, [canonical(body(actor=longest + "a"))])
        conn.rollback()


def test_the_identity_is_stored_whole_or_not_at_all(
    engine: Engine, tables: LedgerTables, chain: Head
) -> None:
    with engine.connect() as conn, pytest.raises(IntegrityError, match="identity"):
        conn.execute(tables.state.update().values(timeline=None))
