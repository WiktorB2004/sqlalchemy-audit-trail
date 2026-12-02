"""Restore detection and ``record_maintenance``, with a simulated identity.

The rules see four observed values, and a test server cannot change most of
them at will. These tests replace the schema's
``audit_ledger_cluster_identity`` with one returning fixed values, as only
the owner of the ledger can. ``test_ledger_restore`` covers the real
restores, promotion and ``pg_upgrade``.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, select, text
from sqlalchemy.exc import DBAPIError, ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import ledger
from audit_trail.integrity._canonical import canonical, loads_exact
from audit_trail.ledger import ChainConfig, Entry, Head, LedgerTables
from tests.db.test_ledger_append import check_tree

CHAIN = "box-1"


@dataclass(frozen=True)
class Identity:
    system_identifier: int = 7714018768440299536
    timeline: int = 1
    table_oid: int = 16385
    server_major: int = 16

    def as_json(self) -> dict[str, Any]:
        return {
            "server_major": self.server_major,
            "system_identifier": str(self.system_identifier),
            "table_oid": self.table_oid,
            "timeline": self.timeline,
        }


OLD = Identity()


def observe(conn: Connection, tables: LedgerTables, identity: Identity) -> None:
    """Make the schema's identity function return ``identity``."""
    conn.execute(
        text(
            f'CREATE OR REPLACE FUNCTION "{tables.schema}".'
            "audit_ledger_cluster_identity() RETURNS TABLE (system_identifier "
            "bigint, timeline bigint, "
            "table_oid bigint, server_major integer) LANGUAGE sql AS $$ SELECT "
            f"{identity.system_identifier}::bigint, {identity.timeline}::bigint, "
            f"{identity.table_oid}::bigint, {identity.server_major} $$"
        )
    )


def stored(conn: Connection, tables: LedgerTables) -> tuple[int, Identity]:
    state = conn.execute(
        select(tables.state).where(tables.state.c.chain == CHAIN)
    ).one()
    return state.incarnation, Identity(
        state.system_identifier, state.timeline, state.table_oid, state.server_major
    )


def rows(conn: Connection, tables: LedgerTables) -> list[Any]:
    entry = tables.entry
    return list(
        conn.execute(
            select(entry).where(entry.c.chain == CHAIN).order_by(entry.c.seq)
        ).all()
    )


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
        observe(conn, built, OLD)
    return built


@pytest.fixture
def chain(engine: Engine, tables: LedgerTables) -> list[Head]:
    """A chain of three entries, created and appended under ``OLD``."""
    with engine.begin() as conn:
        first = ledger.create_chain(conn, tables, CHAIN, ChainConfig(("RETENTION",)))
        return [first, *ledger.append_many(conn, tables, CHAIN, notes(2))]


def notes(count: int) -> list[Entry]:
    return [Entry("note.added", attributes={"n": n}) for n in range(count)]


NEW_SYSTEM = 7714019314291044401


@pytest.mark.parametrize(
    ("new", "expected"),
    [
        pytest.param(OLD, None, id="unchanged"),
        pytest.param(replace(OLD, timeline=2), "new_timeline", id="timeline"),
        pytest.param(
            replace(OLD, system_identifier=NEW_SYSTEM), "new_cluster", id="system"
        ),
        pytest.param(
            replace(OLD, system_identifier=NEW_SYSTEM, timeline=3),
            "new_cluster",
            id="system-timeline",
        ),
        pytest.param(
            replace(OLD, system_identifier=NEW_SYSTEM, server_major=18),
            "cluster_changed",
            id="pg_upgrade",
        ),
        pytest.param(
            # pg_upgrade from a promoted cluster: the timeline goes back to 1.
            replace(OLD, system_identifier=NEW_SYSTEM, server_major=18, timeline=1),
            "cluster_changed",
            id="pg_upgrade-timeline",
        ),
        pytest.param(
            replace(OLD, system_identifier=NEW_SYSTEM, server_major=15),
            "new_cluster",
            id="system-lower-major",
        ),
        pytest.param(replace(OLD, table_oid=24581), "recreated", id="oid"),
        pytest.param(
            replace(OLD, table_oid=24581, timeline=2), "recreated", id="oid-timeline"
        ),
        pytest.param(
            replace(OLD, table_oid=24581, system_identifier=NEW_SYSTEM),
            "new_cluster",
            id="oid-system",
        ),
        pytest.param(
            # The OID rule comes first: no pg_upgrade keeps the OIDs and
            # changes them.
            replace(
                OLD, table_oid=24581, system_identifier=NEW_SYSTEM, server_major=18
            ),
            "new_cluster",
            id="oid-system-higher-major",
        ),
        pytest.param(replace(OLD, server_major=17), None, id="major-only"),
    ],
)
def test_the_first_rule_that_matches_applies(
    engine: Engine,
    tables: LedgerTables,
    chain: list[Head],
    new: Identity,
    expected: str | None,
) -> None:
    with engine.begin() as conn:
        observe(conn, tables, new)
        heads = ledger.append_many(conn, tables, CHAIN, notes(2))
    with engine.connect() as conn:
        incarnation, identity = stored(conn, tables)
        assert identity == new
        written = rows(conn, tables)
        check_tree(conn, tables, CHAIN, {h.seq: h for h in [*chain, *heads]})
    if expected is None:
        assert incarnation == 1
        assert [h.seq for h in heads] == [4, 5]
        assert len(written) == 5
        return
    package = written[3]
    assert package.actor is None
    assert loads_exact(package.body)["commitments"] == {}
    assert package.declared_at <= package.appended_at
    if expected == "cluster_changed":
        assert package.type == ledger.CLUSTER_CHANGED
        assert package.attributes == {"from": OLD.as_json(), "to": new.as_json()}
        assert incarnation == 1
    else:
        assert package.type == ledger.INCARNATION_STARTED
        assert package.attributes == {
            "cause": expected,
            "from": OLD.as_json(),
            "to": new.as_json(),
        }
        assert incarnation == 2
    # The package entry comes first and gets no head; the tree goes on.
    assert package.seq == 4
    assert package.incarnation == incarnation
    assert [(h.seq, h.incarnation) for h in heads] == [
        (5, incarnation),
        (6, incarnation),
    ]
    assert [r.incarnation for r in written] == [1, 1, 1] + [incarnation] * 3


def test_the_identity_is_updated_in_the_same_call(
    engine: Engine, tables: LedgerTables, chain: list[Head]
) -> None:
    with engine.begin() as conn:
        observe(conn, tables, replace(OLD, timeline=2))
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
        head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
    with engine.begin() as conn:
        again = ledger.append(conn, tables, CHAIN, Entry("note.added"))
    assert (head.incarnation, head.seq) == (2, 6)
    assert (again.incarnation, again.seq) == (2, 7)
    with engine.connect() as conn:
        types = [r.type for r in rows(conn, tables)]
        assert types.count(ledger.INCARNATION_STARTED) == 1


def test_a_rollback_undoes_the_new_incarnation(
    engine: Engine, tables: LedgerTables, chain: list[Head]
) -> None:
    with engine.begin() as conn:
        observe(conn, tables, replace(OLD, timeline=2))
    with engine.connect() as conn:
        assert ledger.append(conn, tables, CHAIN, Entry("note.added")).incarnation == 2
        conn.rollback()
    with engine.connect() as conn:
        assert stored(conn, tables) == (1, OLD)
        assert len(rows(conn, tables)) == 3


def test_a_chain_with_only_its_first_entry_starts_no_incarnation(
    engine: Engine, tables: LedgerTables
) -> None:
    new = replace(OLD, table_oid=24581, system_identifier=NEW_SYSTEM)
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, CHAIN)
    with engine.begin() as conn:
        observe(conn, tables, new)
        head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
    assert (head.incarnation, head.seq) == (1, 2)
    with engine.connect() as conn:
        assert stored(conn, tables) == (1, new)
        assert [r.type for r in rows(conn, tables)] == [
            ledger.CHAIN_STARTED,
            "note.added",
        ]
    # From the second entry on, the rules apply.
    with engine.begin() as conn:
        observe(conn, tables, replace(new, timeline=2))
        head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
    assert (head.incarnation, head.seq) == (2, 4)


def test_without_detection_nothing_is_observed(
    engine: Engine, tables: LedgerTables
) -> None:
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, CHAIN, ChainConfig(detect_restores=False))
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
        # An identity function that fails is never called.
        conn.execute(
            text(
                f'CREATE OR REPLACE FUNCTION "{tables.schema}".'
                "audit_ledger_cluster_identity() RETURNS TABLE (system_identifier "
                "bigint, timeline bigint, table_oid bigint, server_major integer) "
                "LANGUAGE sql AS $$ SELECT 1/0, 1::bigint, 1::bigint, 1 $$"
            )
        )
        head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
    assert (head.incarnation, head.seq) == (1, 3)
    with engine.connect() as conn:
        state = conn.execute(select(tables.state)).one()
        assert state.system_identifier is None


def test_the_setting_is_read_under_the_lock(
    engine: Engine, tables: LedgerTables, chain: list[Head]
) -> None:
    """A change of the setting committed while an append waits is seen."""
    with engine.begin() as conn:
        observe(conn, tables, replace(OLD, timeline=2))
    heads: list[Head] = []

    def append() -> None:
        with engine.begin() as waiter:
            heads.append(ledger.append(waiter, tables, CHAIN, Entry("note.added")))

    with engine.connect() as holder:
        # The holder locks the chain, as a config change would, and turns
        # detection off while the waiter's append waits for the lock.
        holder.execute(
            select(tables.state.c.chain)
            .where(tables.state.c.chain == CHAIN)
            .with_for_update()
        )
        thread = threading.Thread(target=append)
        thread.start()
        deadline = time.monotonic() + 10
        while not waiting(engine) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert waiting(engine)
        holder.execute(tables.config.update().values(detect_restores=False))
        holder.commit()
        thread.join(10)
    assert [h.incarnation for h in heads] == [1]


def waiting(engine: Engine) -> bool:
    """Whether a backend waits for a row lock."""
    with engine.connect() as conn:
        return bool(
            conn.execute(
                text(
                    "SELECT count(*) FROM pg_stat_activity "
                    "WHERE wait_event_type = 'Lock' AND datname = current_database()"
                )
            ).scalar_one()
        )


def test_lock_timeout_covers_the_detection(
    engine: Engine, tables: LedgerTables, chain: list[Head]
) -> None:
    with engine.connect() as holder, engine.connect() as waiter:
        ledger.append(holder, tables, CHAIN, Entry("note.added"))
        with pytest.raises(ledger.LedgerBusyError):
            ledger.append(
                waiter, tables, CHAIN, Entry("note.added"), lock_timeout="100ms"
            )
        waiter.rollback()
        holder.rollback()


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


def test_the_app_role_appends_across_a_restore_but_calls_nothing_else(
    engine: Engine, tables: LedgerTables, chain: list[Head], app_role: str
) -> None:
    with engine.begin() as conn:
        observe(conn, tables, replace(OLD, table_oid=24581))
    schema = tables.schema
    denied = [
        f"SELECT \"{schema}\".audit_ledger_detect_restore('{CHAIN}')",
        f'SELECT * FROM "{schema}".audit_ledger_cluster_identity()',
        f"SELECT * FROM \"{schema}\".audit_ledger_record_maintenance('{CHAIN}', "
        "'UPGRADE', NULL)",
        f"SELECT * FROM \"{schema}\".audit_ledger_confirm_upgrade('{CHAIN}', 4, NULL)",
    ]
    with engine.connect() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app_role}"'))
        head = ledger.append(conn, tables, CHAIN, Entry("note.added"))
        assert (head.incarnation, head.seq) == (2, 5)
        for statement in denied:
            with (
                pytest.raises(ProgrammingError, match="permission denied"),
                conn.begin_nested(),
            ):
                conn.execute(text(statement))
        with (
            pytest.raises(ledger.LedgerPermissionError, match="permission denied"),
            conn.begin_nested(),
        ):
            ledger.record_maintenance(conn, tables, CHAIN, "UPGRADE")
        with pytest.raises(ledger.LedgerPermissionError, match="permission denied"):
            ledger.confirm_upgrade(conn, tables, CHAIN, 4)
        conn.rollback()


def test_record_maintenance_names_the_incarnation(
    engine: Engine, tables: LedgerTables, chain: list[Head]
) -> None:
    with engine.begin() as conn:
        head = ledger.record_maintenance(conn, tables, CHAIN, "BACKUP_TEST")
    assert (head.incarnation, head.seq) == (1, 4)
    with engine.begin() as conn:
        observe(conn, tables, replace(OLD, timeline=2))
        # The restore this call detects is the one it explains.
        explained = ledger.record_maintenance(
            conn, tables, CHAIN, "SWITCHOVER", actor="admin"
        )
    assert (explained.incarnation, explained.seq) == (2, 6)
    with engine.connect() as conn:
        written = rows(conn, tables)
        check_tree(conn, tables, CHAIN, {h.seq: h for h in [*chain, head, explained]})
    assert [(r.type, r.incarnation) for r in written[3:]] == [
        (ledger.MAINTENANCE, 1),
        (ledger.INCARNATION_STARTED, 2),
        (ledger.MAINTENANCE, 2),
    ]
    assert written[3].attributes == {"incarnation": 1, "reason": "BACKUP_TEST"}
    assert written[3].actor is None
    assert written[5].attributes == {"incarnation": 2, "reason": "SWITCHOVER"}
    assert written[5].actor == "admin"


@pytest.mark.parametrize(
    "actor",
    ['quote " and \\ back', "line\nbreak\ttab\x01\x1f\x7f", "żółw ☃ \U0001f600", ""],
)
def test_record_maintenance_encodes_the_actor_canonically(
    engine: Engine, tables: LedgerTables, chain: list[Head], actor: str
) -> None:
    with engine.begin() as conn:
        ledger.record_maintenance(conn, tables, CHAIN, "UPGRADE", actor=actor)
    with engine.connect() as conn:
        written = rows(conn, tables)[-1]
        # check_tree re-encodes every body and compares the bytes.
        check_tree(conn, tables, CHAIN)
    assert written.actor == actor
    assert canonical(actor) in written.body


@pytest.mark.parametrize(
    ("reason", "error"),
    [
        ("ledger.restore", "package's own"),
        ("LEDGER.x", "package's own"),
        ("free text", "must match"),
        ("", "must match"),
        ("x" * 65, "must match"),
    ],
)
def test_record_maintenance_refuses_a_reason_that_is_not_a_code(
    engine: Engine, tables: LedgerTables, chain: list[Head], reason: str, error: str
) -> None:
    with engine.connect() as conn:
        with pytest.raises(ValueError, match=error):
            ledger.record_maintenance(conn, tables, CHAIN, reason)
        # The function refuses it too.
        with pytest.raises(DBAPIError, match="reason code"):
            conn.execute(
                text(
                    f'SELECT * FROM "{tables.schema}".audit_ledger_record_maintenance('
                    "CAST(:chain AS text), CAST(:reason AS text), NULL)"
                ),
                {"chain": CHAIN, "reason": reason},
            )


def test_record_maintenance_refuses_an_unknown_chain(
    engine: Engine, tables: LedgerTables
) -> None:
    with engine.connect() as conn, pytest.raises(ValueError, match="no ledger chain"):
        ledger.record_maintenance(conn, tables, "nope", "UPGRADE")


def test_record_maintenance_takes_a_lock_timeout(
    engine: Engine, tables: LedgerTables, chain: list[Head]
) -> None:
    with engine.connect() as holder, engine.connect() as waiter:
        ledger.append(holder, tables, CHAIN, Entry("note.added"))
        with pytest.raises(ledger.LedgerBusyError):
            ledger.record_maintenance(
                waiter, tables, CHAIN, "UPGRADE", lock_timeout="100ms"
            )
        waiter.rollback()
        holder.rollback()


async def test_arecord_maintenance(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables, chain: list[Head]
) -> None:
    async with async_engine.begin() as conn:
        head = await ledger.arecord_maintenance(
            conn, tables, CHAIN, "UPGRADE", actor="admin"
        )
    assert (head.incarnation, head.seq) == (1, 4)
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN, {4: head})


# --- confirming an upgrade --------------------------------------------------

UPGRADED = replace(OLD, system_identifier=NEW_SYSTEM, server_major=18)


@pytest.fixture
def upgraded(engine: Engine, tables: LedgerTables, chain: list[Head]) -> list[Head]:
    """The chain after a pg_upgrade: ``ledger.cluster_changed`` at seq 4."""
    with engine.begin() as conn:
        observe(conn, tables, UPGRADED)
        heads = ledger.append_many(conn, tables, CHAIN, notes(1))
        assert rows(conn, tables)[3].type == ledger.CLUSTER_CHANGED
    return [*chain, *heads]


def test_confirm_upgrade_names_the_cluster_change(
    engine: Engine, tables: LedgerTables, upgraded: list[Head]
) -> None:
    with engine.begin() as conn:
        head = ledger.confirm_upgrade(conn, tables, CHAIN, 4, actor="ops")
    assert (head.incarnation, head.seq) == (1, 6)
    with engine.connect() as conn:
        written = rows(conn, tables)
        check_tree(conn, tables, CHAIN, {6: head})
    changed, confirmed = written[3], written[5]
    assert confirmed.type == ledger.UPGRADE_CONFIRMED
    assert confirmed.attributes == {
        "entry_id": str(changed.entry_id),
        "incarnation": 1,
        "seq": 4,
    }
    assert confirmed.actor == "ops"
    assert confirmed.declared_at <= confirmed.appended_at


@pytest.mark.parametrize(
    ("seq", "error"),
    [
        pytest.param(2, "is note.added, not ledger.cluster_changed", id="other-type"),
        pytest.param(1, "is ledger.chain_started", id="package-type"),
        pytest.param(99, "no entry at seq 99", id="missing"),
    ],
)
def test_confirm_upgrade_refuses_an_entry_that_is_not_a_cluster_change(
    engine: Engine, tables: LedgerTables, upgraded: list[Head], seq: int, error: str
) -> None:
    with engine.connect() as conn:
        with pytest.raises(ValueError, match=error), conn.begin_nested():
            ledger.confirm_upgrade(conn, tables, CHAIN, seq)
        # The function refuses it too.
        with pytest.raises(DBAPIError, match=error):
            conn.execute(
                text(
                    f'SELECT * FROM "{tables.schema}".audit_ledger_confirm_upgrade('
                    "CAST(:chain AS text), CAST(:seq AS bigint), NULL)"
                ),
                {"chain": CHAIN, "seq": seq},
            )


def test_confirm_upgrade_refuses_a_second_confirmation(
    engine: Engine, tables: LedgerTables, upgraded: list[Head]
) -> None:
    with engine.begin() as conn:
        ledger.confirm_upgrade(conn, tables, CHAIN, 4)
    with engine.connect() as conn, pytest.raises(ValueError, match="confirmed already"):
        ledger.confirm_upgrade(conn, tables, CHAIN, 4)
    with engine.connect() as conn:
        assert len(rows(conn, tables)) == 6


def test_confirm_upgrade_detects_first(
    engine: Engine, tables: LedgerTables, chain: list[Head]
) -> None:
    # The confirming call sees the upgrade itself: it writes the cluster
    # change first, then confirms it.
    with engine.begin() as conn:
        observe(conn, tables, UPGRADED)
        head = ledger.confirm_upgrade(conn, tables, CHAIN, 4)
    assert head.seq == 5
    with engine.connect() as conn:
        assert [r.type for r in rows(conn, tables)[3:]] == [
            ledger.CLUSTER_CHANGED,
            ledger.UPGRADE_CONFIRMED,
        ]


def test_confirm_upgrade_refuses_an_unknown_chain(
    engine: Engine, tables: LedgerTables
) -> None:
    with engine.connect() as conn, pytest.raises(ValueError, match="no chain named"):
        ledger.confirm_upgrade(conn, tables, "nope", 4)


def test_confirm_upgrade_takes_a_lock_timeout(
    engine: Engine, tables: LedgerTables, upgraded: list[Head]
) -> None:
    with engine.connect() as holder, engine.connect() as waiter:
        ledger.append(holder, tables, CHAIN, Entry("note.added"))
        with pytest.raises(ledger.LedgerBusyError):
            ledger.confirm_upgrade(waiter, tables, CHAIN, 4, lock_timeout="100ms")
        waiter.rollback()
        holder.rollback()


async def test_aconfirm_upgrade(
    async_engine: AsyncEngine,
    engine: Engine,
    tables: LedgerTables,
    upgraded: list[Head],
) -> None:
    async with async_engine.begin() as conn:
        head = await ledger.aconfirm_upgrade(conn, tables, CHAIN, 4, actor="admin")
    assert (head.incarnation, head.seq) == (1, 6)
    with engine.connect() as conn:
        check_tree(conn, tables, CHAIN, {6: head})
