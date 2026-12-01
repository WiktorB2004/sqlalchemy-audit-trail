"""Shared fixtures.

Tests under ``tests/db`` get the ``db`` marker and need PostgreSQL. They use
``AUDIT_TEST_DATABASE_URL`` when it is set (CI does this with a service
container); otherwise a throwaway container is started with testcontainers.
``AUDIT_TEST_PG_IMAGE`` picks its image (default ``postgres:18``). The
server needs ``max_prepared_transactions > 0`` for the tests that prepare a
transaction; they are skipped on a server without it.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import pytest
from sqlalchemy import Engine, create_engine, make_url, text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.pool import QueuePool

DB_TESTS = Path(__file__).parent / "db"

MAX_PREPARED_TRANSACTIONS = 10
"""``max_prepared_transactions`` of the test server; CI sets the same."""


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        if DB_TESTS in Path(str(item.path)).parents:
            item.add_marker(pytest.mark.db)


def with_driver(url: str, driver: str) -> str:
    """Return ``url`` with its driver replaced, e.g. ``psycopg`` -> ``asyncpg``."""
    return (
        make_url(url)
        .set(drivername=f"postgresql+{driver}")
        .render_as_string(hide_password=False)
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    """Sync (psycopg) URL of the test database."""
    url = os.environ.get("AUDIT_TEST_DATABASE_URL")
    if url:
        yield with_driver(url, "psycopg")
        return

    from testcontainers.community.postgres import PostgresContainer

    image = os.environ.get("AUDIT_TEST_PG_IMAGE", "postgres:18")
    container = PostgresContainer(image, driver="psycopg").with_command(
        # The integrity tests prepare transactions.
        f"postgres -c max_prepared_transactions={MAX_PREPARED_TRANSACTIONS}"
    )
    with container as pg:
        yield pg.get_connection_url()


@pytest.fixture(scope="session")
def engine(database_url: str) -> Iterator[Engine]:
    eng = create_engine(database_url)
    yield eng
    eng.dispose()


def session_settings(engine: Engine) -> list[str]:
    """Settings changed by ``SET`` on the idle connections of ``engine``'s pool.

    A session-level ``SET`` (``lock_timeout``, say) outlives the test that
    ran it: the pool hands the connection to a later test, which then fails
    on a lock wait it would otherwise ride out. The connections are reset
    after the check, so only the test that leaked a setting fails.
    """
    pool = engine.pool
    assert isinstance(pool, QueuePool)
    connections = [engine.connect() for _ in range(pool.checkedin())]
    leaked: list[str] = []
    try:
        for conn in connections:
            leaked += [
                f"{name} = {value}"
                for name, value in conn.execute(
                    text(
                        "SELECT name, setting FROM pg_settings "
                        "WHERE source = 'session' AND setting <> reset_val"
                    )
                )
            ]
            # RESET is transactional: commit it, or closing rolls it back.
            conn.execute(text("RESET ALL"))
            conn.commit()
    finally:
        for conn in connections:
            conn.close()
    return leaked


@pytest.fixture
def schema(engine: Engine) -> Iterator[str]:
    """A fresh, empty schema, dropped after the test.

    Fails the test if it left a session setting on a pooled connection.
    """
    name = f"test_{uuid.uuid4().hex[:12]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{name}"'))
    yield name
    with engine.begin() as conn:
        conn.execute(text(f'DROP SCHEMA "{name}" CASCADE'))
    leaked = session_settings(engine)
    assert not leaked, f"session settings left on pooled connections: {leaked}"


@pytest.fixture(params=["asyncpg", "psycopg"])
async def async_engine(
    request: pytest.FixtureRequest, database_url: str
) -> AsyncIterator[AsyncEngine]:
    """Async engine, once per async driver."""
    eng = create_async_engine(with_driver(database_url, request.param))
    yield eng
    await eng.dispose()
