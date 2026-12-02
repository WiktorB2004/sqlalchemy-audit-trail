"""``LedgerPermissionError`` on PostgreSQL: one test per row of the guide's table."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator

import pytest
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import ledger
from audit_trail.ledger import ChainConfig, Entry, LedgerTables
from audit_trail.ledger._permissions import GUIDE, permission_errors

CHAIN = "box-1"

Grant = Callable[[LedgerTables, str], list[str]]


def _app(tables: LedgerTables, role: str) -> list[str]:
    return ledger.ledger_grant_statements(tables, role)


def _usage(tables: LedgerTables, role: str) -> list[str]:
    return [f'GRANT USAGE ON SCHEMA "{tables.schema}" TO "{role}"']


def _nothing(tables: LedgerTables, role: str) -> list[str]:
    return []


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
        ledger.create_chain(conn, built, CHAIN, ChainConfig(("RETENTION",)))
    return built


@pytest.fixture
def make_role(engine: Engine, tables: LedgerTables) -> Iterator[Callable[[Grant], str]]:
    """Create a role with the grants given; dropped after the test."""
    made: list[str] = []

    def make(grant: Grant) -> str:
        role = f"ledger_role_{uuid.uuid4().hex[:8]}"
        with engine.begin() as conn:
            conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
            for statement in grant(tables, role):
                conn.execute(text(statement))
        made.append(role)
        return role

    yield make
    with engine.begin() as conn:
        for role in made:
            conn.execute(text(f'DROP OWNED BY "{role}"'))
            conn.execute(text(f'DROP ROLE "{role}"'))


def denied(
    engine: Engine, role: str, call: Callable[[Connection], object]
) -> ledger.LedgerPermissionError:
    """Run ``call`` as ``role``; return the error it raised."""
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{role}"'))
        with pytest.raises(ledger.LedgerPermissionError) as raised:
            call(conn)
        conn.rollback()
    assert isinstance(raised.value.__cause__, DBAPIError)
    assert str(raised.value).endswith(GUIDE)
    return raised.value


def test_appending_needs_the_application_grant(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(ledger.ledger_reader_grant_statements)
    error = denied(
        engine, role, lambda conn: ledger.append(conn, tables, CHAIN, Entry("note.a"))
    )
    assert str(error).startswith(
        "permission denied for function audit_ledger_append. "
        "Who may do it: the application role. "
        "Fix: run ledger_grant_statements() for the role, as the owner."
    )


def test_a_handler_of_the_sqlalchemy_error_still_catches_it(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(ledger.ledger_reader_grant_statements)
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{role}"'))
        try:
            ledger.append(conn, tables, CHAIN, Entry("note.a"))
        except ProgrammingError as caught:
            error = caught
        else:
            pytest.fail("the append was not denied")
        conn.rollback()
    assert isinstance(error, ledger.LedgerPermissionError)
    assert error.statement is not None
    assert "audit_ledger_append" in error.statement
    assert error.orig is not None
    assert getattr(error.orig, "sqlstate", None) == "42501"


def test_erasing_needs_the_eraser_grant(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(_app)
    entry = Entry("note.a", payload={"name": "x"})
    with engine.begin() as conn:
        ledger.append(conn, tables, CHAIN, entry)
    error = denied(
        engine,
        role,
        lambda conn: ledger.erase(conn, tables, CHAIN, entry.entry_id, "RETENTION"),
    )
    assert str(error).startswith(
        "permission denied for function audit_ledger_erase. "
        "Who may do it: the eraser role, or the application with erase=True. "
        "Fix: run ledger_eraser_grant_statements(), or "
        "ledger_grant_statements(..., erase=True)."
    )


def test_creating_a_chain_needs_the_owner(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(_app)
    error = denied(
        engine, role, lambda conn: ledger.create_chain(conn, tables, "box-2")
    )
    assert str(error).startswith(
        "permission denied for function audit_ledger_create_chain. "
        "Who may do it: the owner only. Fix: run the call as the ledger owner."
    )


def test_the_inner_functions_are_the_ledgers_own(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(_app)

    def call(conn: Connection) -> None:
        with permission_errors():
            conn.execute(
                text(f'SELECT "{tables.schema}".audit_ledger_detect_restore(:chain)'),
                {"chain": CHAIN},
            )

    error = denied(engine, role, call)
    assert str(error).startswith(
        "permission denied for function audit_ledger_detect_restore. "
        "Who may do it: only the other ledger functions. "
        "Fix: call the package, not the function."
    )


def test_the_schema_needs_usage(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(_nothing)
    error = denied(engine, role, lambda conn: ledger.verify(conn, tables, CHAIN))
    assert str(error).startswith(
        f"permission denied for schema {tables.schema}. "
        "Who may do it: every role that uses the ledger. "
        "Fix: run the grant helper for the role: each grants USAGE."
    )


def test_reading_a_table_needs_select(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(_usage)
    error = denied(engine, role, lambda conn: ledger.verify(conn, tables, CHAIN))
    assert str(error).startswith("permission denied for table audit_ledger_")
    assert (
        ". Who may do it: the application and reader roles; the eraser reads "
        "audit_ledger_entry only. Fix: run ledger_grant_statements() or "
        "ledger_reader_grant_statements(); an eraser reads the other tables "
        "only through a reader role."
    ) in str(error)


def test_writing_a_table_needs_the_owner(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(_app)

    def call(conn: Connection) -> None:
        with permission_errors():
            conn.execute(text(f'DELETE FROM "{tables.schema}".audit_ledger_entry'))

    error = denied(engine, role, call)
    assert str(error).startswith(
        "permission denied for table audit_ledger_entry. "
        "Who may do it: the owner only. Fix: write through the package's calls."
    )


def test_creating_the_schema_needs_create_on_the_database(
    engine: Engine, tables: LedgerTables, make_role: Callable[[Grant], str]
) -> None:
    role = make_role(_nothing)
    fresh = ledger.build_ledger_tables(schema=f"test_{uuid.uuid4().hex[:12]}")
    error = denied(engine, role, lambda conn: ledger.create_ledger_tables(conn, fresh))
    assert str(error).startswith("permission denied for database ")
    assert (
        ". Who may do it: the owner, with CREATE on the database. "
        "Fix: GRANT CREATE ON DATABASE ... to the owner."
    ) in str(error)


async def test_async_calls_on_each_driver(
    engine: Engine,
    async_engine: AsyncEngine,
    tables: LedgerTables,
    make_role: Callable[[Grant], str],
) -> None:
    reader = make_role(ledger.ledger_reader_grant_statements)
    usage = make_role(_usage)
    async with async_engine.connect() as conn:
        await conn.execute(text(f'SET LOCAL ROLE "{reader}"'))
        with pytest.raises(
            ledger.LedgerPermissionError,
            match=r"^permission denied for function audit_ledger_append\. "
            r"Who may do it: the application role\.",
        ) as raised:
            await ledger.aappend(conn, tables, CHAIN, Entry("note.a"))
        assert isinstance(raised.value.__cause__, DBAPIError)
        await conn.rollback()
        await conn.execute(text(f'SET LOCAL ROLE "{usage}"'))
        with pytest.raises(
            ledger.LedgerPermissionError,
            match=r"^permission denied for table audit_ledger_\w+\. "
            r"Who may do it: the application and reader roles",
        ):
            await ledger.averify(conn, tables, CHAIN)
        await conn.rollback()
