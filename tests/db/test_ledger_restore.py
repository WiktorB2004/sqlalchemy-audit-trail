"""Restore detection on real clusters: dump and restore, promotion, ``pg_upgrade``.

Each test starts its own containers, on the test server's major version,
and appends to a chain before and after. Skipped without Docker, except in
CI (``AUDIT_TEST_EXPECT_PG`` set), where they fail.

The ``pg_upgrade`` test runs only when ``AUDIT_TEST_PG_UPGRADE`` names the
version pairs to check, comma-separated, such as ``14-to-18``: it uses the
``tianon/postgres-upgrade`` image of each pair, which holds both versions.
CI runs it in one job. To check by hand::

    AUDIT_TEST_PG_UPGRADE=14-to-18 pytest tests/db/test_ledger_restore.py -k upgrade
"""

from __future__ import annotations

import os
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from typing import Any, NoReturn

import pytest
from sqlalchemy import Connection, Engine, create_engine, make_url, select, text
from sqlalchemy.exc import DBAPIError

from audit_trail import ledger
from audit_trail.ledger import Entry, LedgerTables
from tests.db.test_ledger_append import check_tree

SCHEMA = "evidence"
CHAIN = "box-1"
TABLES = ledger.build_ledger_tables(schema=SCHEMA)
UPGRADES = [
    pair for pair in os.environ.get("AUDIT_TEST_PG_UPGRADE", "").split(",") if pair
]


def cannot_run(reason: str) -> NoReturn:
    if os.environ.get("AUDIT_TEST_EXPECT_PG"):
        pytest.fail(reason)
    pytest.skip(reason)


@pytest.fixture(scope="module")
def image(engine: Engine) -> str:
    with engine.connect() as conn:
        version = int(conn.execute(text("SHOW server_version_num")).scalar_one())
    return f"postgres:{version // 10000}"


@contextmanager
def postgres(image: str, *ports: int) -> Iterator[Any]:
    try:
        from testcontainers.community.postgres import PostgresContainer
    except ImportError:  # pragma: no cover
        cannot_run("testcontainers is not installed")
    container = PostgresContainer(image, driver="psycopg").with_exposed_ports(*ports)
    try:
        container.start()
    except Exception as exc:  # no Docker
        cannot_run(f"cannot start a container: {exc}")
    try:
        yield container
    finally:
        container.stop()


def run(container: Any, script: str) -> str:
    """Run a shell script in the container as the ``postgres`` user."""
    result = container.get_wrapped_container().exec_run(
        ["bash", "-c", f"set -e\n{script}"], user="postgres", workdir="/tmp"
    )
    output = str(result.output.decode(errors="replace"))
    assert result.exit_code == 0, output
    return output


def url_for(container: Any, port: int, database: str) -> str:
    return (
        make_url(container.get_connection_url())
        .set(
            host=container.get_container_host_ip(),
            port=int(container.get_exposed_port(port)),
            database=database,
        )
        .render_as_string(hide_password=False)
    )


@contextmanager
def connected(url: str) -> Iterator[Engine]:
    engine = create_engine(url)
    try:
        yield engine
    finally:
        engine.dispose()


def build(engine: Engine) -> None:
    """The ledger tables and a chain of three entries."""
    with engine.begin() as conn:
        conn.execute(text(f"CREATE SCHEMA {SCHEMA}"))
        ledger.create_ledger_tables(conn, TABLES)
        ledger.create_chain(conn, TABLES, CHAIN)
        ledger.append_many(conn, TABLES, CHAIN, [Entry("note.added") for _ in range(2)])


def identity(engine: Engine, tables: LedgerTables = TABLES) -> dict[str, Any]:
    with engine.connect() as conn:
        state = conn.execute(select(tables.state)).one()
    return {
        "server_major": state.server_major,
        "system_identifier": str(state.system_identifier),
        "table_oid": state.table_oid,
        "timeline": state.timeline,
    }


def append_after(
    engine: Engine, before: dict[str, Any], connection: Connection | None = None
) -> Any:
    """Append one entry; the package entry written first, checked."""
    with engine.connect() if connection is None else nullcontext(connection) as conn:
        head = ledger.append(conn, TABLES, CHAIN, Entry("note.added"))
        conn.commit()
    after = identity(engine)
    with engine.connect() as conn:
        entry = TABLES.entry
        package = conn.execute(select(entry).where(entry.c.seq == 4)).one()
        check_tree(conn, TABLES, CHAIN, {head.seq: head})
    assert head.seq == 5
    assert package.incarnation == head.incarnation
    attributes = dict(package.attributes)
    assert attributes.pop("from") == before
    assert attributes.pop("to") == after
    return package.type, attributes, head.incarnation, after


def test_a_dump_restored_into_the_same_or_a_new_cluster(image: str) -> None:
    with postgres(image) as source:
        with connected(source.get_connection_url()) as engine:
            build(engine)
            before = identity(engine)
        run(source, "pg_dump -U test -Fc -f /tmp/full.dump test")
        dump = source.get_wrapped_container().get_archive("/tmp/full.dump")[0]
        archive = b"".join(dump)

        # The same cluster, another database: only the OIDs change.
        run(
            source,
            "psql -U test -d test -c 'CREATE DATABASE same'\n"
            "pg_restore -U test -d same /tmp/full.dump",
        )
        with connected(url_for(source, 5432, "same")) as engine:
            kind, attributes, incarnation, after = append_after(engine, before)
        assert (kind, attributes, incarnation) == (
            ledger.INCARNATION_STARTED,
            {"cause": "recreated"},
            2,
        )
        assert after["system_identifier"] == before["system_identifier"]
        assert after["timeline"] == before["timeline"]
        assert after["table_oid"] != before["table_oid"]

    with postgres(image) as destination:
        destination.get_wrapped_container().put_archive("/tmp", archive)
        run(destination, "pg_restore -U test -d test /tmp/full.dump")
        with connected(destination.get_connection_url()) as engine:
            kind, attributes, incarnation, after = append_after(engine, before)
        assert (kind, attributes, incarnation) == (
            ledger.INCARNATION_STARTED,
            {"cause": "new_cluster"},
            2,
        )
        assert after["system_identifier"] != before["system_identifier"]


def wait_for(engine: Engine, query: str, expected: Any) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        with engine.connect() as conn:
            try:
                if conn.execute(text(query)).scalar() == expected:
                    return
            except DBAPIError:
                pass
        time.sleep(0.2)
    pytest.fail(f"{query!r} did not give {expected!r} within 60 s")


def test_a_promoted_standby_appends_in_a_new_incarnation(image: str) -> None:
    with postgres(image, 5433) as primary:
        with connected(primary.get_connection_url()) as engine:
            build(engine)
            before = identity(engine)
        run(
            primary,
            "pg_basebackup -h /var/run/postgresql -U test -D /tmp/standby "
            "-R -X stream\n"
            "pg_ctl -D /tmp/standby -l /tmp/standby.log "
            "-o \"-p 5433 -c listen_addresses='*'\" start -w",
        )
        with connected(url_for(primary, 5433, "test")) as standby:
            wait_for(standby, f"SELECT size FROM {SCHEMA}.audit_ledger_state", 3)
            with standby.connect() as early:
                # A standby cannot append.
                with pytest.raises(DBAPIError, match=r"read-only|recovery"):
                    ledger.append(early, TABLES, CHAIN, Entry("note.added"))
                early.rollback()
                with standby.connect().execution_options(
                    isolation_level="AUTOCOMMIT"
                ) as conn:
                    conn.execute(text("SELECT pg_promote(true, 60)"))
                wait_for(standby, "SELECT pg_is_in_recovery()", False)
                # A session opened before the promotion appends after it,
                # at once.
                kind, attributes, incarnation, after = append_after(
                    standby, before, early
                )
        assert (kind, attributes, incarnation) == (
            ledger.INCARNATION_STARTED,
            {"cause": "new_timeline"},
            2,
        )
        assert after["timeline"] == before["timeline"] + 1
        assert after["system_identifier"] == before["system_identifier"]
        assert after["table_oid"] == before["table_oid"]


@pytest.mark.parametrize(
    "pair",
    UPGRADES
    or [
        pytest.param(
            "", marks=pytest.mark.skip(reason="AUDIT_TEST_PG_UPGRADE is not set")
        )
    ],
)
def test_pg_upgrade_from_a_promoted_cluster_keeps_the_incarnation(pair: str) -> None:
    """``pg_upgrade`` keeps the OIDs, and gives ``ledger.cluster_changed``."""
    old, new = pair.split("-to-")
    try:
        from testcontainers.core.container import DockerContainer
    except ImportError:  # pragma: no cover
        cannot_run("testcontainers is not installed")
    container = DockerContainer(
        f"tianon/postgres-upgrade:{pair}", entrypoint="sleep", command="infinity"
    ).with_exposed_ports(5433)
    try:
        container.start()
    except Exception as exc:  # no Docker
        cannot_run(f"cannot start a container: {exc}")
    old_bin, new_bin = (f"/usr/lib/postgresql/{v}/bin" for v in (old, new))
    serve = (
        "echo \"listen_addresses='*'\" >> {0}/postgresql.conf\n"
        "echo \"unix_socket_directories='/tmp'\" >> {0}/postgresql.conf\n"
        "echo 'host all all all trust' >> {0}/pg_hba.conf\n"
    )
    try:
        # A primary, a standby of it promoted (timeline 2), the primary gone.
        run(
            container,
            f"{old_bin}/initdb -D /tmp/p -U test --auth=trust >/dev/null\n"
            + serve.format("/tmp/p")
            + f"{old_bin}/pg_ctl -D /tmp/p -l /tmp/p.log -o '-p 5432' start -w\n"
            f"{old_bin}/pg_basebackup -h /tmp -p 5432 -U test -D /tmp/s -R -X stream\n"
            f"{old_bin}/pg_ctl -D /tmp/s -l /tmp/s.log -o '-p 5433' start -w\n"
            f"{old_bin}/psql -h /tmp -p 5433 -U test -d postgres "
            "-c 'SELECT pg_promote(true, 60)' -c 'CHECKPOINT'\n"
            f"{old_bin}/pg_ctl -D /tmp/p stop -w",
        )
        url = (
            f"postgresql+psycopg://test@{container.get_container_host_ip()}:"
            f"{container.get_exposed_port(5433)}/postgres"
        )
        with connected(url) as engine:
            wait_for(engine, "SELECT pg_is_in_recovery()", False)
            build(engine)
            before = identity(engine)
        assert before["timeline"] == 2
        assert before["server_major"] == int(old)
        run(
            container,
            f"{old_bin}/pg_ctl -D /tmp/s stop -w\n"
            f"{new_bin}/initdb -D /tmp/new -U test --auth=trust "
            # From 18 on, initdb turns checksums on; the old cluster has none.
            f"{'--no-data-checksums' if int(new) >= 18 else ''} >/dev/null\n"
            f"{new_bin}/pg_upgrade -b {old_bin} -B {new_bin} -d /tmp/s -D /tmp/new "
            "-U test >/tmp/upgrade.log || { tail -40 /tmp/upgrade.log; exit 1; }\n"
            + serve.format("/tmp/new")
            + f"{new_bin}/pg_ctl -D /tmp/new -l /tmp/new.log -o '-p 5433' start -w",
        )
        with connected(url) as engine:
            kind, attributes, incarnation, after = append_after(engine, before)
        assert (kind, attributes, incarnation) == (ledger.CLUSTER_CHANGED, {}, 1)
        assert after["table_oid"] == before["table_oid"]
        assert after["server_major"] == int(new)
        assert after["system_identifier"] != before["system_identifier"]
        assert after["timeline"] == 1
    finally:
        container.stop()
