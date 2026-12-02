"""``erase`` and ``change_config`` on PostgreSQL."""

from __future__ import annotations

import dataclasses
import json
import uuid
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, func, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import ledger
from audit_trail.integrity._canonical import loads_exact
from audit_trail.integrity._codec import decode_strict
from audit_trail.integrity._commit import commitment
from audit_trail.ledger import ChainConfig, Entry, Head, LedgerTables
from audit_trail.ledger._entry import encode_entry
from tests.db.test_ledger_append import check_tree

CHAIN = "box-1"
CONFIG = ChainConfig(
    reason_codes=("RETENTION", "REQUEST"),
    protected_types=("custody.transfer",),
    detect_restores=False,
)


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
        ledger.create_chain(conn, built, CHAIN, CONFIG)
    return built


def add(engine: Engine, tables: LedgerTables, entry: Entry) -> uuid.UUID:
    with engine.begin() as conn:
        ledger.append(conn, tables, CHAIN, entry)
    return entry.entry_id


def note(**payload: Any) -> Entry:
    return Entry("note.added", attributes={"kind": "x"}, payload=payload or {"a": 1})


def payload_rows(conn: Connection, tables: LedgerTables) -> list[tuple[int, str]]:
    payload = tables.payload
    return [
        (row.seq, row.group_name)
        for row in conn.execute(
            select(payload.c.seq, payload.c.group_name).order_by(
                payload.c.seq, payload.c.group_name
            )
        )
    ]


def test_erase_deletes_the_payload_and_appends_a_receipt(
    engine: Engine, tables: LedgerTables
) -> None:
    keep = add(engine, tables, note(name="Bo"))
    target = add(engine, tables, note(name="Ada", email="ada@example.org"))
    with engine.connect() as conn:
        before = conn.execute(
            select(tables.entry.c.body).where(tables.entry.c.entry_id == target)
        ).scalar_one()
        assert payload_rows(conn, tables) == [(2, "name"), (3, "email"), (3, "name")]
    with engine.begin() as conn:
        head = ledger.erase(conn, tables, CHAIN, target, "REQUEST", actor="dpo")
    assert (head.seq, head.size, head.incarnation) == (4, 4, 1)
    with engine.connect() as conn:
        # Values and salts are gone with the rows; the other entry keeps its.
        assert payload_rows(conn, tables) == [(2, "name")]
        entry = tables.entry
        # The erased entry is as it was: its body still commits to the values.
        assert (
            conn.execute(
                select(entry.c.body).where(entry.c.entry_id == target)
            ).scalar_one()
            == before
        )
        receipt = conn.execute(select(entry).where(entry.c.seq == 4)).one()
        body = loads_exact(receipt.body)
        assert receipt.type == ledger.ERASED == body["type"]
        assert receipt.actor == "dpo"
        assert body["attributes"] == {
            "entry_id": str(target),
            "incarnation": 1,
            "reason_code": "REQUEST",
            "seq": 3,
        }
        assert body["commitments"] == {}
        assert keep != target
        check_tree(conn, tables, CHAIN, {head.seq: head})


def test_the_remaining_payload_still_matches_its_commitment(
    engine: Engine, tables: LedgerTables
) -> None:
    add(engine, tables, note(name="Bo"))
    target = add(engine, tables, note(name="Ada"))
    with engine.begin() as conn:
        ledger.erase(conn, tables, CHAIN, target, "RETENTION")
    with engine.connect() as conn:
        row = conn.execute(select(tables.payload)).one()
        body = conn.execute(
            select(tables.entry.c.body).where(tables.entry.c.seq == row.seq)
        ).scalar_one()
        committed = loads_exact(body)["commitments"]["name"]
        assert decode_strict(committed) == commitment(
            "name", row.salt, loads_exact(row.value)
        )


@pytest.mark.parametrize(
    ("entry", "reason", "error"),
    [
        pytest.param(note(), "OTHER", "not a reason code of chain", id="reason"),
        pytest.param(
            Entry("custody.transfer", payload={"a": 1}),
            "REQUEST",
            "protected",
            id="protected",
        ),
        pytest.param(Entry("note.added"), "REQUEST", "no payload", id="no-payload"),
    ],
)
def test_erase_refusals(
    engine: Engine, tables: LedgerTables, entry: Entry, reason: str, error: str
) -> None:
    target = add(engine, tables, entry)
    with (
        engine.connect() as conn,
        pytest.raises(ledger.ErasureRefusedError, match=error),
    ):
        ledger.erase(conn, tables, CHAIN, target, reason)
    with engine.connect() as conn:
        assert conn.execute(select(func.count()).select_from(tables.entry)).scalar_one()
        assert (
            ledger.ERASED
            not in conn.execute(select(tables.entry.c.type)).scalars().all()
        )


def test_erasing_twice_is_refused(engine: Engine, tables: LedgerTables) -> None:
    target = add(engine, tables, note())
    with engine.begin() as conn:
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")
    with (
        engine.connect() as conn,
        pytest.raises(ledger.ErasureRefusedError, match="erased already"),
    ):
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")


def test_package_entries_and_receipts_are_not_erased(
    engine: Engine, tables: LedgerTables
) -> None:
    target = add(engine, tables, note())
    with engine.begin() as conn:
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")
    with engine.connect() as conn:
        entry = tables.entry
        package = conn.execute(
            select(entry.c.entry_id, entry.c.type).where(entry.c.type.like("ledger.%"))
        ).all()
    assert {row.type for row in package} == {ledger.CHAIN_STARTED, ledger.ERASED}
    for row in package:
        with (
            engine.connect() as conn,
            pytest.raises(ledger.ErasureRefusedError, match="package's type"),
        ):
            ledger.erase(conn, tables, CHAIN, row.entry_id, "REQUEST")


def test_unknown_chains_and_entries(engine: Engine, tables: LedgerTables) -> None:
    target = add(engine, tables, note())
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, "box-2", CONFIG)
    with engine.connect() as conn, pytest.raises(ValueError, match="no entry"):
        ledger.erase(conn, tables, CHAIN, uuid.uuid4(), "REQUEST")
    # An entry of another chain is not found in this one.
    with engine.connect() as conn, pytest.raises(ValueError, match="no entry"):
        ledger.erase(conn, tables, "box-2", target, "REQUEST")
    with engine.connect() as conn, pytest.raises(ValueError, match="no entry"):
        ledger.erase(conn, tables, "box-3", target, "REQUEST")


def call_erase(
    conn: Connection,
    tables: LedgerTables,
    entry_id: uuid.UUID,
    reason: str,
    attributes: dict[str, Any],
    type_: str = ledger.ERASED,
) -> list[Any]:
    """Call the erase function directly, with a receipt of one's choosing."""
    receipt = encode_entry(Entry(type_, attributes=attributes), package=True)
    return list(
        conn.execute(
            text(
                f'SELECT * FROM "{tables.schema}".audit_ledger_erase('
                "CAST(:chain AS text), CAST(:id AS uuid), CAST(:reason AS text), "
                "CAST(:body AS bytea))"
            ),
            {
                "chain": CHAIN,
                "id": str(entry_id),
                "reason": reason,
                "body": receipt.body,
            },
        )
    )


@pytest.mark.parametrize(
    ("changes", "type_"),
    [
        pytest.param({"seq": 1}, ledger.ERASED, id="seq"),
        pytest.param({"incarnation": 2}, ledger.ERASED, id="incarnation"),
        pytest.param({"reason_code": "RETENTION"}, ledger.ERASED, id="reason"),
        pytest.param({"note": "free text"}, ledger.ERASED, id="free-text"),
        pytest.param({}, ledger.CONFIG_CHANGED, id="type"),
    ],
)
def test_the_erase_function_checks_the_receipt(
    engine: Engine, tables: LedgerTables, changes: dict[str, Any], type_: str
) -> None:
    target = add(engine, tables, note())
    attributes = {
        "entry_id": str(target),
        "incarnation": 1,
        "reason_code": "REQUEST",
        "seq": 2,
        **changes,
    }
    with engine.connect() as conn, pytest.raises(DBAPIError, match="not the ledger"):
        call_erase(conn, tables, target, "REQUEST", attributes, type_)
    with engine.connect() as conn:
        assert len(payload_rows(conn, tables)) == 1


PATH = "SET search_path = pg_catalog, pg_temp "
"""The search path clause a precondition function must have."""


@pytest.fixture
def precondition(engine: Engine, tables: LedgerTables) -> str:
    """A host table of entries under legal hold, and a function that reads it."""
    schema = tables.schema
    with engine.begin() as conn:
        conn.execute(text(f'CREATE TABLE "{schema}".hold (entry_id uuid PRIMARY KEY)'))
        conn.execute(
            text(
                f'CREATE FUNCTION "{schema}".may_erase(c text, e uuid, r text) '
                "RETURNS boolean LANGUAGE sql STABLE "
                "SET search_path = pg_catalog, pg_temp AS $$ SELECT NOT EXISTS "
                f'(SELECT FROM "{schema}".hold AS h WHERE h.entry_id = e) '
                "AND r <> 'RETENTION' $$"
            )
        )
    return f"{schema}.may_erase"


def configure(engine: Engine, tables: LedgerTables, **changes: Any) -> Head:
    config = dataclasses.replace(CONFIG, **changes)
    with engine.begin() as conn:
        return ledger.change_config(conn, tables, CHAIN, config)


def test_the_precondition_is_called_with_the_erasure(
    engine: Engine, tables: LedgerTables, precondition: str
) -> None:
    configure(engine, tables, precondition=precondition)
    held = add(engine, tables, note())
    free = add(engine, tables, note())
    with engine.begin() as conn:
        conn.execute(
            text(f'INSERT INTO "{tables.schema}".hold VALUES (:id)'), {"id": held}
        )
    for target, reason in ((held, "REQUEST"), (free, "RETENTION")):
        with (
            engine.connect() as conn,
            pytest.raises(ledger.ErasureRefusedError, match="refused the erasure"),
        ):
            ledger.erase(conn, tables, CHAIN, target, reason)
    with engine.begin() as conn:
        ledger.erase(conn, tables, CHAIN, free, "REQUEST")


def test_a_bare_precondition_name_is_in_the_ledger_schema(
    engine: Engine, tables: LedgerTables, precondition: str
) -> None:
    configure(engine, tables, precondition="may_erase")
    target = add(engine, tables, note())
    with engine.begin() as conn:
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")


@pytest.mark.parametrize(
    ("definition", "error"),
    [
        pytest.param(None, "no precondition function", id="missing"),
        pytest.param(
            "(c text, e uuid) RETURNS boolean LANGUAGE sql "
            + PATH
            + "AS $$ SELECT true $$",
            "no precondition function",
            id="signature",
        ),
        pytest.param(
            "(c text, e uuid, r text) RETURNS integer LANGUAGE sql "
            + PATH
            + "AS $$ SELECT 1 $$",
            "must return boolean",
            id="returns",
        ),
        pytest.param(
            "(c text, e uuid, r text) RETURNS boolean LANGUAGE sql "
            + PATH
            + "AS $$ SELECT null::boolean $$",
            "refused the erasure",
            id="null",
        ),
    ],
)
def test_a_precondition_that_cannot_pass(
    engine: Engine, tables: LedgerTables, definition: str | None, error: str
) -> None:
    if definition is not None:
        with engine.begin() as conn:
            conn.execute(text(f'CREATE FUNCTION "{tables.schema}".gate{definition}'))
    configure(engine, tables, precondition=f"{tables.schema}.gate")
    target = add(engine, tables, note())
    with (
        engine.connect() as conn,
        pytest.raises(ledger.ErasureRefusedError, match=error),
    ):
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")


def test_a_precondition_name_is_never_run_as_sql(
    engine: Engine, tables: LedgerTables
) -> None:
    # The config refuses anything but a name; written past it, a name made of
    # SQL is quoted as one identifier and not found.
    with engine.begin() as conn:
        conn.execute(
            tables.config.update().values(
                precondition="pg_catalog.pg_sleep(1); SELECT true"
            )
        )
    target = add(engine, tables, note())
    with (
        engine.connect() as conn,
        pytest.raises(ledger.ErasureRefusedError, match="no precondition function"),
    ):
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")


def hold_gate(engine: Engine, tables: LedgerTables, path: str) -> None:
    """A precondition reading the hold table by its bare name, under ``path``."""
    schema = tables.schema
    with engine.begin() as conn:
        conn.execute(
            text(f'CREATE TABLE IF NOT EXISTS "{schema}".hold (entry_id uuid)')
        )
        # Under some of the paths the bare name resolves to nothing yet.
        conn.execute(text("SET LOCAL check_function_bodies = off"))
        conn.execute(
            text(
                f'CREATE FUNCTION "{schema}".gate(c text, e uuid, r text) '
                f"RETURNS boolean LANGUAGE sql STABLE {path} AS $$ SELECT NOT EXISTS "
                "(SELECT FROM hold AS h WHERE h.entry_id = e) $$"
            )
        )


def held_entry(engine: Engine, tables: LedgerTables) -> uuid.UUID:
    target = add(engine, tables, note())
    with engine.begin() as conn:
        conn.execute(
            text(f'INSERT INTO "{tables.schema}".hold VALUES (:id)'), {"id": target}
        )
    return target


# Search paths under which a temporary table is found before the ledger's
# schema: pg_temp is searched first unless the path lists it.
UNSAFE_PATHS = [
    pytest.param("", id="none"),
    pytest.param('SET search_path = "{schema}"', id="schema-only"),
    pytest.param('SET search_path = pg_temp, "{schema}"', id="pg-temp-first"),
    pytest.param('SET search_path = "{schema}, pg_temp"', id="one-quoted-name"),
]


@pytest.mark.parametrize("path", UNSAFE_PATHS)
def test_a_temporary_table_cannot_answer_for_the_precondition(
    engine: Engine, tables: LedgerTables, path: str
) -> None:
    # The config is recorded before the function exists, so only the erase
    # function's own check stands between the eraser and the shadow table.
    configure(engine, tables, precondition=f"{tables.schema}.gate")
    with engine.begin() as conn:
        conn.execute(text(f'CREATE TABLE "{tables.schema}".hold (entry_id uuid)'))
    target = held_entry(engine, tables)
    hold_gate(engine, tables, path.format(schema=tables.schema))
    with engine.connect() as conn:
        conn.execute(text("CREATE TEMPORARY TABLE hold (entry_id uuid)"))
        with pytest.raises(ledger.ErasureRefusedError, match="search_path"):
            ledger.erase(conn, tables, CHAIN, target, "REQUEST")
        conn.rollback()
    with engine.connect() as conn:
        assert len(payload_rows(conn, tables)) == 1


@pytest.mark.parametrize("path", UNSAFE_PATHS)
def test_a_precondition_without_pg_temp_last_is_refused_in_the_config(
    engine: Engine, tables: LedgerTables, path: str
) -> None:
    hold_gate(engine, tables, path.format(schema=tables.schema))
    with engine.connect() as conn, pytest.raises(DBAPIError, match="search_path"):
        ledger.change_config(
            conn,
            tables,
            CHAIN,
            dataclasses.replace(CONFIG, precondition=f"{tables.schema}.gate"),
        )
    with engine.connect() as conn, pytest.raises(DBAPIError, match="search_path"):
        ledger.create_chain(
            conn, tables, "box-2", dataclasses.replace(CONFIG, precondition="gate")
        )


def test_a_precondition_with_pg_temp_last_reads_its_own_table(
    engine: Engine, tables: LedgerTables
) -> None:
    hold_gate(
        engine, tables, f'SET search_path = pg_catalog, "{tables.schema}", pg_temp'
    )
    configure(engine, tables, precondition="gate")
    held = held_entry(engine, tables)
    free = add(engine, tables, note())
    with engine.connect() as conn:
        conn.execute(text("CREATE TEMPORARY TABLE hold (entry_id uuid)"))
        with pytest.raises(ledger.ErasureRefusedError, match="refused the erasure"):
            ledger.erase(conn, tables, CHAIN, held, "REQUEST")
        conn.rollback()
    with engine.begin() as conn:
        ledger.erase(conn, tables, CHAIN, free, "REQUEST")


@pytest.fixture
def role(engine: Engine, tables: LedgerTables) -> Iterator[str]:
    name = f"ledger_role_{uuid.uuid4().hex[:8]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{name}" NOLOGIN'))
    yield name
    with engine.begin() as conn:
        conn.execute(text(f'DROP OWNED BY "{name}"'))
        conn.execute(text(f'DROP ROLE "{name}"'))


def test_a_precondition_another_role_owns_is_refused(
    engine: Engine, tables: LedgerTables, role: str
) -> None:
    schema = tables.schema
    with engine.begin() as conn:
        conn.execute(text(f'GRANT CREATE, USAGE ON SCHEMA "{schema}" TO "{role}"'))
        conn.execute(text(f'SET LOCAL ROLE "{role}"'))
        conn.execute(
            text(
                f'CREATE FUNCTION "{schema}".gate(c text, e uuid, r text) '
                f"RETURNS boolean LANGUAGE sql {PATH}AS $$ SELECT true $$"
            )
        )
    configure(engine, tables, precondition=f"{schema}.gate")
    target = add(engine, tables, note())
    gate = f'"{schema}".gate(text, uuid, text)'
    # Not even as SECURITY DEFINER: its owner could change that before the call.
    for alter in (
        "",
        f"ALTER FUNCTION {gate} SECURITY DEFINER",
    ):
        if alter:
            with engine.begin() as conn:
                conn.execute(text(alter))
        with (
            engine.connect() as conn,
            pytest.raises(ledger.ErasureRefusedError, match="be owned by"),
        ):
            ledger.erase(conn, tables, CHAIN, target, "REQUEST")
    with engine.begin() as conn:
        conn.execute(text(f"ALTER FUNCTION {gate} OWNER TO CURRENT_USER"))
    with engine.begin() as conn:
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")


def test_the_app_role_cannot_erase_or_delete_payloads_without_the_grant(
    engine: Engine, tables: LedgerTables, role: str
) -> None:
    with engine.begin() as conn:
        for statement in ledger.ledger_grant_statements(tables, role):
            conn.execute(text(statement))
    target = add(engine, tables, note())
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{role}"'))
        for statement in (
            f'DELETE FROM "{tables.schema}".audit_ledger_payload',
            f"UPDATE \"{tables.schema}\".audit_ledger_payload SET value = '\\x00'",
        ):
            with (
                pytest.raises(ProgrammingError, match="permission denied"),
                conn.begin_nested(),
            ):
                conn.execute(text(statement))
        calls: list[Callable[[], object]] = [
            lambda: ledger.erase(conn, tables, CHAIN, target, "REQUEST"),
            lambda: ledger.change_config(conn, tables, CHAIN, CONFIG),
        ]
        for call in calls:
            with (
                pytest.raises(ledger.LedgerPermissionError, match="permission denied"),
                conn.begin_nested(),
            ):
                call()
        conn.rollback()
    with engine.connect() as conn:
        assert len(payload_rows(conn, tables)) == 1


def test_the_app_role_erases_when_granted(
    engine: Engine, tables: LedgerTables, role: str
) -> None:
    with engine.begin() as conn:
        for statement in ledger.ledger_grant_statements(tables, role, erase=True):
            conn.execute(text(statement))
    target = add(engine, tables, note())
    with engine.begin() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{role}"'))
        head = ledger.erase(conn, tables, CHAIN, target, "REQUEST")
    assert head.seq == 3


def test_an_eraser_role_only_erases(
    engine: Engine, tables: LedgerTables, role: str
) -> None:
    with engine.begin() as conn:
        for statement in ledger.ledger_eraser_grant_statements(tables, role):
            conn.execute(text(statement))
    target = add(engine, tables, note())
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{role}"'))
        calls: list[Callable[[], object]] = [
            lambda: ledger.append(conn, tables, CHAIN, note()),
            lambda: ledger.change_config(conn, tables, CHAIN, CONFIG),
        ]
        for call in calls:
            with (
                pytest.raises(ledger.LedgerPermissionError, match="permission denied"),
                conn.begin_nested(),
            ):
                call()
        with (
            pytest.raises(ProgrammingError, match="permission denied"),
            conn.begin_nested(),
        ):
            conn.execute(text(f'DELETE FROM "{tables.schema}".audit_ledger_payload'))
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")
        conn.commit()
    with engine.connect() as conn:
        assert payload_rows(conn, tables) == []
        check_tree(conn, tables, CHAIN)


def test_change_config_records_the_whole_config(
    engine: Engine, tables: LedgerTables
) -> None:
    add(engine, tables, note())
    new = ChainConfig(
        reason_codes=("RETENTION",),
        protected_types=("custody.transfer", "note.added"),
        precondition="app.may_erase",
        detect_restores=False,
    )
    with engine.begin() as conn:
        head = ledger.change_config(conn, tables, CHAIN, new, actor="admin")
    assert head.seq == 3
    with engine.connect() as conn:
        entry = conn.execute(
            select(tables.entry).where(tables.entry.c.seq == head.seq)
        ).one()
        assert entry.type == ledger.CONFIG_CHANGED
        assert entry.actor == "admin"
        assert loads_exact(entry.body)["attributes"] == new.as_dict()
        config = conn.execute(select(tables.config)).one()
        assert config.reason_codes == ["RETENTION"]
        assert config.protected_types == ["custody.transfer", "note.added"]
        assert config.precondition == "app.may_erase"
        assert config.recorded_seq == head.seq
        check_tree(conn, tables, CHAIN, {head.seq: head})


def test_erase_runs_under_the_changed_config(
    engine: Engine, tables: LedgerTables
) -> None:
    target = add(engine, tables, note())
    configure(engine, tables, protected_types=("note.added",))
    with (
        engine.connect() as conn,
        pytest.raises(ledger.ErasureRefusedError, match="protected"),
    ):
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")
    configure(engine, tables, reason_codes=("LATER",))
    with (
        engine.connect() as conn,
        pytest.raises(ledger.ErasureRefusedError, match="reason code"),
    ):
        ledger.erase(conn, tables, CHAIN, target, "REQUEST")
    with engine.begin() as conn:
        ledger.erase(conn, tables, CHAIN, target, "LATER")


def test_change_config_refusals(engine: Engine, tables: LedgerTables) -> None:
    with engine.connect() as conn, pytest.raises(ValueError, match="detect_restores"):
        ledger.change_config(
            conn, tables, CHAIN, ChainConfig(CONFIG.reason_codes, detect_restores=True)
        )
    with engine.connect() as conn, pytest.raises(ValueError, match="no chain"):
        ledger.change_config(conn, tables, "box-9", CONFIG)
    # The function checks the config itself, as the create function does.
    bad = {**CONFIG.as_dict(), "reason_codes": ["ledger.x"]}
    receipt = encode_entry(Entry(ledger.CONFIG_CHANGED, attributes=bad), package=True)
    with engine.connect() as conn, pytest.raises(DBAPIError, match="chain config"):
        conn.execute(
            text(
                f'SELECT * FROM "{tables.schema}".audit_ledger_change_config('
                "CAST(:chain AS text), CAST(:config AS jsonb), CAST(:body AS bytea))"
            ),
            {"chain": CHAIN, "config": json.dumps(bad), "body": receipt.body},
        )


def test_erase_waits_for_the_chain_lock(engine: Engine, tables: LedgerTables) -> None:
    target = add(engine, tables, note())
    with engine.connect() as holder, engine.connect() as waiter:
        ledger.append(holder, tables, CHAIN, note())
        with pytest.raises(ledger.LedgerBusyError):
            ledger.erase(waiter, tables, CHAIN, target, "REQUEST", lock_timeout="100ms")
        waiter.rollback()
        holder.rollback()


async def test_async_forms(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables
) -> None:
    target = add(engine, tables, note())
    async with async_engine.begin() as conn:
        changed = await ledger.achange_config(
            conn, tables, CHAIN, ChainConfig(("LATER",), detect_restores=False)
        )
        erased = await ledger.aerase(conn, tables, CHAIN, target, "LATER")
    assert (changed.seq, erased.seq) == (3, 4)
    async with async_engine.connect() as conn:
        with pytest.raises(ledger.ErasureRefusedError, match="erased already"):
            await ledger.aerase(conn, tables, CHAIN, target, "LATER")
    with engine.connect() as conn:
        assert payload_rows(conn, tables) == []
        check_tree(conn, tables, CHAIN, {h.seq: h for h in (changed, erased)})


def test_default_privileges_do_not_hand_over_erase(
    engine: Engine, schema: str, role: str
) -> None:
    built = ledger.build_ledger_tables(schema=f"{schema}_dp")
    try:
        with engine.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{built.schema}"'))
            conn.execute(
                text(
                    f'ALTER DEFAULT PRIVILEGES IN SCHEMA "{built.schema}" '
                    f'GRANT EXECUTE ON FUNCTIONS TO "{role}"'
                )
            )
            ledger.create_ledger_tables(conn, built)
            ledger.create_chain(conn, built, CHAIN, CONFIG)
            ledger.append(conn, built, CHAIN, note())
            for statement in ledger.ledger_grant_statements(built, role):
                conn.execute(text(statement))
        with engine.connect() as conn:
            conn.execute(text(f'SET LOCAL ROLE "{role}"'))
            target = conn.execute(
                select(built.entry.c.entry_id).where(built.entry.c.seq == 2)
            ).scalar_one()
            calls: list[Callable[[], object]] = [
                lambda: ledger.erase(conn, built, CHAIN, target, "REQUEST"),
                lambda: ledger.change_config(conn, built, CHAIN, CONFIG),
            ]
            for call in calls:
                with (
                    pytest.raises(
                        ledger.LedgerPermissionError, match="permission denied"
                    ),
                    conn.begin_nested(),
                ):
                    call()
            conn.rollback()
    finally:
        with engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{built.schema}" CASCADE'))


TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)
TABLE_NAMES = (
    "audit_ledger_state",
    "audit_ledger_entry",
    "audit_ledger_payload",
    "audit_ledger_node",
    "audit_ledger_config",
)


def table_privileges(conn: Connection, schema: str, role: str) -> set[str]:
    """``table:privilege`` for every privilege the role has on a ledger table."""
    return {
        f"{name}:{privilege}"
        for name in TABLE_NAMES
        for privilege in TABLE_PRIVILEGES
        if conn.execute(
            text("SELECT has_table_privilege(:role, :table, :privilege)"),
            {"role": role, "table": f'"{schema}"."{name}"', "privilege": privilege},
        ).scalar_one()
    }


@pytest.mark.parametrize("eraser", [False, True], ids=["app", "eraser"])
def test_default_privileges_on_tables_are_revoked(
    engine: Engine, schema: str, role: str, eraser: bool
) -> None:
    built = ledger.build_ledger_tables(schema=f"{schema}_dt")
    try:
        with engine.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{built.schema}"'))
            conn.execute(
                text(
                    f'ALTER DEFAULT PRIVILEGES IN SCHEMA "{built.schema}" '
                    f'GRANT ALL ON TABLES TO "{role}"'
                )
            )
            ledger.create_ledger_tables(conn, built)
            ledger.create_chain(conn, built, CHAIN, CONFIG)
            statements = (
                ledger.ledger_eraser_grant_statements(built, role)
                if eraser
                else ledger.ledger_grant_statements(built, role)
            )
            for statement in statements:
                conn.execute(text(statement))
        with engine.connect() as conn:
            expected = (
                {"audit_ledger_entry:SELECT"}
                if eraser
                else {f"{name}:SELECT" for name in TABLE_NAMES}
            )
            assert table_privileges(conn, built.schema, role) == expected
            # A trigger on a ledger table would run inside the definer
            # functions, as their owner.
            conn.execute(text(f'SET LOCAL ROLE "{role}"'))
            with pytest.raises(ProgrammingError, match="permission denied"):
                conn.execute(
                    text(
                        f'CREATE TRIGGER t BEFORE INSERT ON "{built.schema}"'
                        ".audit_ledger_entry FOR EACH ROW EXECUTE FUNCTION "
                        "suppress_redundant_updates_trigger()"
                    )
                )
            conn.rollback()
    finally:
        with engine.begin() as conn:
            conn.execute(text(f'DROP SCHEMA IF EXISTS "{built.schema}" CASCADE'))
