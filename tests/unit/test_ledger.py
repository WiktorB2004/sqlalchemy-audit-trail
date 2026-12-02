"""The ledger's entries, config, tables and DDL, without a database."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, cast

import pytest
from sqlalchemy import Connection

from audit_trail import ledger
from audit_trail.integrity._canonical import CanonicalEncodingError, loads_exact
from audit_trail.integrity._codec import decode_strict
from audit_trail.integrity._commit import commitment
from audit_trail.ledger import ChainConfig, Entry
from audit_trail.ledger._entry import encode_entry

ENTRY_ID = uuid.UUID("00000000-0000-4000-8000-000000000001")
DECLARED = datetime(2026, 12, 2, 10, 30, 0, 123456, tzinfo=UTC)


def test_the_body_is_the_canonical_header_attributes_and_commitments() -> None:
    entry = Entry(
        "stock.moved",
        attributes={"to": "B", "qty": 2, "author": "u1"},
        actor="tablet-3",
        declared_at=DECLARED.astimezone(timezone(timedelta(hours=2))),
        type_version=3,
        entry_id=ENTRY_ID,
    )
    encoded = encode_entry(entry)
    assert encoded.body == (
        b'{"actor":"tablet-3","attributes":{"author":"u1","qty":2,"to":"B"},'
        b'"commitments":{},"declared_at":"2026-12-02T10:30:00.123456Z",'
        b'"id":"00000000-0000-4000-8000-000000000001","type":"stock.moved",'
        b'"type_version":3}'
    )
    assert encoded.payload == ()


def test_payload_groups_are_committed_with_fresh_salts() -> None:
    entry = Entry("person.added", payload={"name": "Ada", "phone": None, "b": [1]})
    first, second = encode_entry(entry), encode_entry(entry)
    body = loads_exact(first.body)
    assert [row.group for row in first.payload] == ["name", "b"]
    assert set(body["commitments"]) == {"name", "b"}
    for row in first.payload:
        assert decode_strict(body["commitments"][row.group], 32) == commitment(
            row.group, row.salt, loads_exact(row.value)
        )
    assert first.payload[0].value == b'"Ada"'
    assert first.payload[0].salt != second.payload[0].salt
    assert first.body != second.body


def test_leaf_input_and_hash() -> None:
    appended = datetime(1970, 1, 1, 0, 0, 1, 5, tzinfo=UTC)
    data = ledger.leaf_input("box-1", 2, 17, appended, b"{}")
    assert data == b"sqlalchemy-audit-trail/ledger-entry/v1\nbox-1\n2\n17\n1000005\n{}"
    assert (
        ledger.entry_leaf_hash("box-1", 2, 17, appended, b"{}")
        == hashlib.sha256(b"\x00" + data).digest()
    )


@pytest.mark.parametrize(
    ("appended", "written"),
    [
        (datetime(1970, 1, 1, tzinfo=UTC), b"0"),
        (datetime(1969, 12, 31, 23, 59, 59, 999999, tzinfo=UTC), b"-1"),
        (datetime(1, 1, 1, tzinfo=UTC), b"-62135596800000000"),
    ],
)
def test_the_append_time_has_a_sign_only_when_negative(
    appended: datetime, written: bytes
) -> None:
    data = ledger.leaf_input("box-1", 1, 1, appended, b"{}")
    assert data.split(b"\n")[4] == written


@pytest.mark.parametrize(
    ("entry", "error"),
    [
        (Entry("ledger.erased"), "package"),
        (Entry("Ledger.Erased"), "package"),
        (Entry("1abc"), "TYPE_PATTERN|must match"),
        (Entry("a b"), "must match"),
        (Entry("x" * 129), "must match"),
        (Entry("t", payload={"Name": 1}), "group"),
        (Entry("t", payload={"a-b": 1}), "group"),
        (Entry("t", type_version=0), "type_version"),
        (Entry("t", type_version=True), "type_version"),
        (Entry("t", declared_at=datetime(2026, 1, 1)), "naive"),
        (Entry("t", attributes={"a": float("nan")}), "non-finite"),
        (Entry("t", attributes=cast(Any, {1: 2})), "key"),
        (Entry("t", payload={"a": "\x00"}), "u0000"),
    ],
)
def test_entries_are_refused(entry: Entry, error: str) -> None:
    with pytest.raises(ValueError, match=error):
        encode_entry(entry)


@pytest.mark.parametrize(
    "entry",
    [
        Entry("t", attributes=cast(Any, [1])),
        Entry("t", actor=cast(Any, 5)),
        Entry("t", entry_id=cast(Any, "x")),
    ],
)
def test_entries_with_wrong_types_are_refused(entry: Entry) -> None:
    with pytest.raises(TypeError):
        encode_entry(entry)


def test_package_entries_need_the_reserved_prefix() -> None:
    encode_entry(Entry(ledger.CHAIN_STARTED), package=True)
    with pytest.raises(ValueError, match="package"):
        encode_entry(Entry("note"), package=True)


def test_chain_config() -> None:
    config = ChainConfig(("RETENTION",), ("LOG_KEY", "ledger.erased"), "app.ok")
    assert config.reason_codes == ("RETENTION",)
    assert config.as_dict() == {
        "detect_restores": True,
        "precondition": "app.ok",
        "protected_types": ["LOG_KEY", "ledger.erased"],
        "reason_codes": ["RETENTION"],
    }
    refused: list[tuple[dict[str, Any], str]] = [
        ({"reason_codes": ("ledger.restore_reapply",)}, "package"),
        ({"reason_codes": ("a b",)}, "must match"),
        ({"reason_codes": ("A", "A")}, "twice"),
        ({"protected_types": ("x y",)}, "must match"),
        ({"precondition": "a.b.c"}, "precondition"),
        ({"precondition": "f(); drop"}, "precondition"),
    ]
    for kwargs, error in refused:
        with pytest.raises(ValueError, match=error):
            ChainConfig(**kwargs)
    with pytest.raises(TypeError):
        ChainConfig(detect_restores=cast(Any, 1))


@pytest.mark.parametrize("chain", ["", "a/b", "a b", "a\nb", "-a", "x" * 65, "zó"])
def test_chain_names_are_restricted(chain: str) -> None:
    with pytest.raises(ValueError, match="chain name"):
        ledger.append_many(
            cast(Connection, None), ledger.build_ledger_tables(), chain, []
        )


@pytest.mark.parametrize(
    ("chain", "reason", "actor", "error"),
    [
        ("box 1", "UPGRADE", None, ValueError),
        ("box-1", "ledger.upgrade", None, ValueError),
        ("box-1", "two words", None, ValueError),
        ("box-1", "UPGRADE", 3, TypeError),
        ("box-1", "UPGRADE", "\x00", ValueError),
        ("box-1", "UPGRADE", "\ud800", ValueError),
    ],
)
def test_record_maintenance_checks_before_the_database(
    chain: str, reason: str, actor: Any, error: type[Exception]
) -> None:
    tables = ledger.build_ledger_tables()
    with pytest.raises(error):
        ledger.record_maintenance(
            cast(Connection, None), tables, chain, reason, actor=actor
        )


@pytest.mark.parametrize(
    ("chain", "seq", "actor", "error"),
    [
        ("box 1", 2, None, ValueError),
        ("box-1", 0, None, ValueError),
        ("box-1", -1, None, ValueError),
        ("box-1", True, None, ValueError),
        ("box-1", 2.0, None, ValueError),
        ("box-1", "2", None, ValueError),
        ("box-1", 2, 3, TypeError),
        ("box-1", 2, "\x00", ValueError),
        ("box-1", 2, "\ud800", ValueError),
    ],
)
def test_confirm_upgrade_checks_before_the_database(
    chain: str, seq: Any, actor: Any, error: type[Exception]
) -> None:
    tables = ledger.build_ledger_tables()
    with pytest.raises(error):
        ledger.confirm_upgrade(cast(Connection, None), tables, chain, seq, actor=actor)


def test_the_functions_write_the_package_types_and_detect_before_the_lock() -> None:
    tables = ledger.build_ledger_tables(schema="ev")
    sql = ledger.create_ledger_sql(tables)
    for kind in (
        ledger.INCARNATION_STARTED,
        ledger.CLUSTER_CHANGED,
        ledger.UPGRADE_CONFIRMED,
        ledger.MAINTENANCE,
    ):
        assert f"'{kind}'" in sql
    for cause in (ledger.NEW_CLUSTER, ledger.RECREATED, ledger.NEW_TIMELINE):
        assert f"'{cause}'" in sql
    # Every append detects first, under the chain's lock.
    append = next(
        s
        for s in ledger.create_ledger_statements(tables)
        if s.startswith("CREATE OR REPLACE FUNCTION ev.audit_ledger_append_entries(")
    )
    assert append.index("ev.audit_ledger_detect_restore(p_chain)") < append.index(
        "FOR UPDATE"
    )


def test_an_empty_batch_touches_no_connection() -> None:
    tables = ledger.build_ledger_tables()
    assert ledger.append_many(cast(Connection, None), tables, "box-1", []) == []


def test_build_ledger_tables() -> None:
    tables = ledger.build_ledger_tables(schema="evidence")
    assert tables.schema == "evidence"
    assert {t.fullname for t in tables.metadata.sorted_tables} == {
        f"evidence.audit_ledger_{name}"
        for name in ("entry", "state", "payload", "node", "config")
    }
    assert [c.name for c in tables.entry.primary_key] == ["chain", "seq"]
    assert [c.name for c in tables.node.primary_key] == ["chain", "level", "index"]
    with pytest.raises(ValueError, match="schema"):
        ledger.build_ledger_tables(schema="")
    with pytest.raises(ValueError, match="schema"):
        ledger.build_ledger_tables(schema="a$ledger$b")


def test_markers_in_a_schema_name_are_not_substituted() -> None:
    tables = ledger.build_ledger_tables(schema="@fn@@state@")
    statements = ledger.create_ledger_statements(tables)
    functions = [s for s in statements if s.startswith("CREATE OR REPLACE FUNCTION")]
    assert functions[0].startswith(
        'CREATE OR REPLACE FUNCTION "@fn@@state@".audit_ledger_append_entries('
    )
    assert '"@fn@@state@".audit_ledger_state' in functions[0]


def test_the_functions_run_as_definer_with_a_fixed_search_path() -> None:
    tables = ledger.build_ledger_tables(schema="ev")
    statements = ledger.create_ledger_statements(tables)
    functions = [s for s in statements if s.startswith("CREATE OR REPLACE FUNCTION")]
    assert len(functions) == 12
    for function in functions:
        assert "SECURITY DEFINER" in function
        assert "SET search_path = pg_catalog, pg_temp" in function
        assert "@" not in function
        # Every table and function the body names is schema-qualified.
        for match in re.finditer(r"(\S*)audit_ledger_\w+", function):
            assert match.group(1).endswith("ev."), match.group(0)
    revokes = [s for s in statements if s.startswith("REVOKE")]
    assert revokes == [
        "REVOKE ALL ON FUNCTION ev.audit_ledger_append_entries(text, bytea[], "
        "integer[], text[], bytea[], bytea[]) FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_append(text, bytea[], integer[], "
        "text[], bytea[], bytea[]) FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_create_chain(text, jsonb, bytea) "
        "FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_erase(text, uuid, text, bytea) "
        "FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_change_config(text, jsonb, bytea) "
        "FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_cluster_identity() FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_detect_restore(text) FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_record_maintenance(text, text, "
        "text) FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_record_checkpoint(text, bytea) "
        "FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_record_bundle_manifest(text, "
        "bytea, text) FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_record_restore(text, text, text, "
        "bigint, bigint, bytea, text, text) FROM PUBLIC",
        "REVOKE ALL ON FUNCTION ev.audit_ledger_confirm_upgrade(text, bigint, "
        "text) FROM PUBLIC",
    ]
    assert all("IF NOT EXISTS" in s for s in statements if s.startswith("CREATE TABLE"))
    assert ledger.create_ledger_sql(tables).count(";\n") >= len(statements)


REVOKES = [
    "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_append_entries(text, bytea[], "
    'integer[], text[], bytea[], bytea[]) FROM "app user"',
    "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_create_chain(text, jsonb, "
    'bytea) FROM "app user"',
    "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_change_config(text, jsonb, "
    'bytea) FROM "app user"',
    'REVOKE EXECUTE ON FUNCTION ev.audit_ledger_cluster_identity() FROM "app user"',
    'REVOKE EXECUTE ON FUNCTION ev.audit_ledger_detect_restore(text) FROM "app user"',
    "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_record_maintenance(text, "
    'text, text) FROM "app user"',
    "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_record_restore(text, text, text, "
    'bigint, bigint, bytea, text, text) FROM "app user"',
    "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_confirm_upgrade(text, bigint, "
    'text) FROM "app user"',
]
TABLES = (
    "ev.audit_ledger_state, ev.audit_ledger_entry, ev.audit_ledger_payload, "
    "ev.audit_ledger_node, ev.audit_ledger_config"
)
# Before any grant on them: what default privileges granted goes first.
REVOKE_TABLES = f'REVOKE ALL ON {TABLES} FROM "app user"'
GRANTS = [
    REVOKE_TABLES,
    'GRANT USAGE ON SCHEMA ev TO "app user"',
    "GRANT SELECT ON ev.audit_ledger_state, ev.audit_ledger_entry, "
    "ev.audit_ledger_payload, ev.audit_ledger_node, ev.audit_ledger_config "
    'TO "app user"',
    "GRANT EXECUTE ON FUNCTION ev.audit_ledger_append(text, bytea[], "
    'integer[], text[], bytea[], bytea[]) TO "app user"',
    "GRANT EXECUTE ON FUNCTION ev.audit_ledger_record_checkpoint(text, bytea) "
    'TO "app user"',
    "GRANT EXECUTE ON FUNCTION ev.audit_ledger_record_bundle_manifest(text, "
    'bytea, text) TO "app user"',
]
ERASE = 'ON FUNCTION ev.audit_ledger_erase(text, uuid, text, bytea) {} "app user"'


def test_grants() -> None:
    tables = ledger.build_ledger_tables(schema="ev")
    assert ledger.ledger_grant_statements(tables, "app user") == [
        *REVOKES,
        "REVOKE EXECUTE " + ERASE.format("FROM"),
        *GRANTS,
    ]
    assert ledger.ledger_grant_statements(tables, "app user", erase=True) == [
        *REVOKES,
        *GRANTS,
        "GRANT EXECUTE " + ERASE.format("TO"),
    ]
    assert ledger.ledger_eraser_grant_statements(tables, "app user") == [
        *REVOKES,
        "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_append(text, bytea[], "
        'integer[], text[], bytea[], bytea[]) FROM "app user"',
        "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_record_checkpoint(text, "
        'bytea) FROM "app user"',
        "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_record_bundle_manifest("
        'text, bytea, text) FROM "app user"',
        REVOKE_TABLES,
        'GRANT USAGE ON SCHEMA ev TO "app user"',
        'GRANT SELECT ON ev.audit_ledger_entry TO "app user"',
        "GRANT EXECUTE " + ERASE.format("TO"),
    ]
    assert ledger.ledger_reader_grant_statements(tables, "app user") == [
        *REVOKES,
        "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_append(text, bytea[], "
        'integer[], text[], bytea[], bytea[]) FROM "app user"',
        "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_record_checkpoint(text, "
        'bytea) FROM "app user"',
        "REVOKE EXECUTE ON FUNCTION ev.audit_ledger_record_bundle_manifest("
        'text, bytea, text) FROM "app user"',
        "REVOKE EXECUTE " + ERASE.format("FROM"),
        *GRANTS[:3],
    ]
    reader = ledger.ledger_reader_grant_statements(tables, "app user")
    revoked = [s for s in reader if s.startswith("REVOKE EXECUTE")]
    assert len(revoked) == len(ledger._migrations._FUNCTIONS)


def test_erase_and_change_config_check_their_arguments_first() -> None:
    tables = ledger.build_ledger_tables()
    none = cast(Connection, None)
    with pytest.raises(ValueError, match="chain name"):
        ledger.erase(none, tables, "a b", uuid.uuid4(), "RETENTION")
    with pytest.raises(ValueError, match="package's own"):
        ledger.erase(none, tables, "box-1", uuid.uuid4(), "ledger.restore")
    with pytest.raises(ValueError, match="reason code"):
        ledger.erase(none, tables, "box-1", uuid.uuid4(), "free text")
    with pytest.raises(TypeError, match="uuid"):
        ledger.erase(none, tables, "box-1", cast(uuid.UUID, "x"), "RETENTION")
    with pytest.raises(TypeError, match="ChainConfig"):
        ledger.change_config(none, tables, "box-1", cast(ChainConfig, {}))
    assert issubclass(ledger.ErasureRefusedError, ValueError)


def test_canonical_errors_are_value_errors() -> None:
    assert issubclass(CanonicalEncodingError, ValueError)


def test_the_integrity_names_a_ledger_caller_needs_are_re_exported() -> None:
    from audit_trail import integrity
    from audit_trail.integrity import _bundle_verify, _canonical, _note

    for name in ("Status", "Anchor", "KeyHistory", "KeyWindow"):
        assert getattr(ledger, name) is getattr(integrity, name)
        assert name in ledger.__all__
    assert ledger.NoteError is _note.NoteError
    assert ledger.BundleError is _bundle_verify.BundleError
    assert ledger.CanonicalEncodingError is _canonical.CanonicalEncodingError


def test_a_key_history_of_keys_never_rotated() -> None:
    from audit_trail.integrity.ed25519 import Ed25519Signer

    first = Ed25519Signer.from_seed("officer", b"\x01" * 32)
    second = Ed25519Signer.from_seed("archive", b"\x02" * 32)
    history = ledger.KeyHistory.from_vkeys([first.vkey, second.vkey])
    assert history == ledger.KeyHistory(
        {first.key_id: ledger.KeyWindow(), second.key_id: ledger.KeyWindow()}
    )
    assert history.check(first.key_id, 1) is None
    assert history.check(second.key_id, 10**9) is None
    assert history.check("other+00000000", 1) is not None
    with pytest.raises(ValueError, match="key"):
        ledger.KeyHistory.from_vkeys([first.key_id])


def test_results_with_hashes_have_a_readable_repr() -> None:
    from audit_trail.ledger._journal import JournalErasure
    from audit_trail.ledger._restore import RecordedRestore

    root = hashlib.sha256(b"root").digest()
    checkpoint = ledger.LedgerCheckpoint("audit.example.org/ledger/c/i1", 3, root)
    head = ledger.Head(2, 5, hashlib.sha256(b"leaf").digest(), 5, root)
    erasure = JournalErasure(4, ENTRY_ID, ENTRY_ID, 1, 2, "DATA_SUBJECT_REQUEST")
    restored = RecordedRestore(
        seq=5,
        incarnation=2,
        leaf_hash=head.leaf_hash,
        checkpoint=checkpoint,
        created=True,
        started=False,
        restored_size=4,
        lost=None,
        proven_size=3,
        reapplied=(erasure,),
        unproven=(),
        head=head,
    )
    text = repr(restored)
    assert "b'" not in text
    assert "\\x" not in text
    assert f"leaf_hash={head.leaf_hash.hex()}" in text
    assert f"root={root.hex()}" in text
    assert "origin='audit.example.org/ledger/c/i1'" in text
    assert "reason_code='DATA_SUBJECT_REQUEST'" in text
    signed = ledger.LedgerCheckpoint.from_note(checkpoint.to_note())
    assert repr(signed) == repr(checkpoint)
