"""A read-only role with ``ledger_reader_grant_statements``, on PostgreSQL.

The reader connects through an engine of its own whose connections ``SET
ROLE`` to it, so that the reads that run outside a transaction, in short
``READ ONLY`` transactions of their own, run as the reader too.
"""

from __future__ import annotations

import io
import uuid
from collections.abc import Callable, Iterator
from functools import partial

import pytest
from sqlalchemy import Connection, Engine, create_engine, event, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from audit_trail import ledger
from audit_trail.integrity import Status, verify_bundle
from audit_trail.ledger import ChainConfig, Entry, LedgerTables
from tests.db.test_ledger_checkpoints import ED, HISTORY, KEYS, ORIGIN
from tests.db.test_ledger_verify import entry_at, erase

CHAIN = "box-1"
CONFIG = ChainConfig(reason_codes=("RETENTION",))
TABLE_NAMES = (
    "audit_ledger_state",
    "audit_ledger_entry",
    "audit_ledger_payload",
    "audit_ledger_node",
    "audit_ledger_config",
)
TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)


@pytest.fixture
def role(engine: Engine) -> Iterator[str]:
    name = f"ledger_reader_{uuid.uuid4().hex[:8]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{name}" NOLOGIN'))
    yield name
    with engine.begin() as conn:
        conn.execute(text(f'DROP OWNED BY "{name}"'))
        conn.execute(text(f'DROP ROLE "{name}"'))


@pytest.fixture(params=[False, True], ids=["plain", "default-privileges"])
def tables(
    request: pytest.FixtureRequest, engine: Engine, schema: str, role: str
) -> LedgerTables:
    """The ledger with a chain of 12 entries, two of them erased, and the
    reader's grants; with ``default-privileges``, the schema's default
    privileges first granted the reader everything on tables and
    functions."""
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        if request.param:
            for kind in ("TABLES", "FUNCTIONS"):
                conn.execute(
                    text(
                        f'ALTER DEFAULT PRIVILEGES IN SCHEMA "{schema}" '
                        f'GRANT ALL ON {kind} TO "{role}"'
                    )
                )
        ledger.create_ledger_tables(conn, built)
        ledger.create_chain(conn, built, CHAIN, CONFIG)
        ledger.append_many(
            conn,
            built,
            CHAIN,
            [
                Entry("note.added", attributes={"n": n}, payload={"name": f"u{n}"})
                for n in range(11)
            ],
        )
    with engine.begin() as conn:
        erase(conn, built, 3)
        erase(conn, built, 6)
        for statement in ledger.ledger_reader_grant_statements(built, role):
            conn.execute(text(statement))
    return built


@pytest.fixture
def reader(database_url: str, role: str) -> Iterator[Engine]:
    eng = create_engine(database_url, poolclass=NullPool)

    @event.listens_for(eng, "connect")
    def set_role(dbapi_connection: object, _record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute(f'SET ROLE "{role}"')
        cursor.close()
        dbapi_connection.commit()  # type: ignore[attr-defined]

    yield eng
    eng.dispose()


def test_the_reader_reads(
    engine: Engine, reader: Engine, tables: LedgerTables, role: str
) -> None:
    with reader.connect() as conn:
        assert conn.execute(text("SELECT current_user")).scalar_one() == role
        report = ledger.verify(conn, tables, CHAIN, verifier=KEYS, key_history=HISTORY)
        assert not report.failures
        assert report.head.size == 14
        inclusion = ledger.inclusion_proof(conn, tables, CHAIN, 5)
        consistency = ledger.consistency_proof(conn, tables, CHAIN, 7)
        assert inclusion.verify(report.head.root)
        assert consistency.verify(consistency.old_root, report.head.root)
        conn.rollback()
        prepared = ledger.prepare_checkpoint(
            conn, tables, CHAIN, origin=ORIGIN, verify={}, journal=True
        )
        assert prepared.checkpoint.size == 14
        assert ledger.erasure_journal(conn, tables, CHAIN, 14) == prepared.journal
        out = io.BytesIO()
        written = ledger.export_bundle(conn, tables, CHAIN, out)
        assert written.last == 14
    out.seek(0)
    assert verify_bundle(out, verifier=KEYS).status is not Status.FAILED
    # A checkpoint it prepared, signed elsewhere, the owner records.
    signed = prepared.checkpoint.signed([ED])
    with engine.begin() as conn:
        assert ledger.record_checkpoint(
            conn, tables, CHAIN, signed, verifier=KEYS, key_history=HISTORY
        ).created


def _execute(statement: str, conn: Connection) -> object:
    return conn.execute(text(statement))


def test_the_reader_holds_only_select(
    engine: Engine, tables: LedgerTables, role: str
) -> None:
    with engine.connect() as conn:
        functions = conn.execute(
            text(
                "SELECT p.proname FROM pg_proc p JOIN pg_namespace n "
                "ON n.oid = p.pronamespace WHERE n.nspname = :schema "
                "AND has_function_privilege(:role, p.oid, 'EXECUTE')"
            ),
            {"schema": tables.schema, "role": role},
        ).all()
        privileges = {
            (name, privilege)
            for name in TABLE_NAMES
            for privilege in TABLE_PRIVILEGES
            if conn.execute(
                text("SELECT has_table_privilege(:role, :table, :privilege)"),
                {
                    "role": role,
                    "table": f'"{tables.schema}"."{name}"',
                    "privilege": privilege,
                },
            ).scalar_one()
        }
    assert functions == []
    assert privileges == {(name, "SELECT") for name in TABLE_NAMES}


def test_the_reader_writes_nothing(
    engine: Engine, reader: Engine, tables: LedgerTables
) -> None:
    with engine.connect() as conn:
        target = entry_at(conn, tables, 2).entry_id
        conn.rollback()
        signed = ledger.prepare_checkpoint(
            conn, tables, CHAIN, origin=ORIGIN, verify={}
        ).checkpoint.signed([ED])
    calls: list[Callable[[Connection], object]] = [
        lambda conn: ledger.append(conn, tables, CHAIN, Entry("note.added")),
        lambda conn: ledger.create_chain(conn, tables, "box-2", CONFIG),
        lambda conn: ledger.erase(conn, tables, CHAIN, target, "RETENTION"),
        lambda conn: ledger.change_config(conn, tables, CHAIN, CONFIG),
        lambda conn: ledger.record_checkpoint(
            conn, tables, CHAIN, signed, verifier=KEYS, key_history=HISTORY
        ),
    ]
    schema = tables.schema
    for name in TABLE_NAMES:
        table = f'"{schema}".{name}'
        for statement in (
            f"INSERT INTO {table} SELECT * FROM {table} LIMIT 0",
            f"UPDATE {table} SET chain = chain WHERE false",
            f"DELETE FROM {table} WHERE false",
            f"TRUNCATE {table}",
        ):
            calls.append(partial(_execute, statement))
    with reader.connect() as conn:
        for call in calls:
            # The package's calls raise LedgerPermissionError, SQL the driver's.
            with (
                pytest.raises(
                    (ledger.LedgerPermissionError, DBAPIError),
                    match="permission denied",
                ),
                conn.begin(),
            ):
                call(conn)
    with Session(reader) as session:
        ledger.add(session, tables, CHAIN, Entry("note.added"))
        with pytest.raises(ledger.LedgerPermissionError, match="permission denied"):
            session.commit()
    with engine.connect() as conn:
        assert ledger.verify(conn, tables, CHAIN).head.size == 14
