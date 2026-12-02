"""Ledger checkpoints on PostgreSQL: prepare, sign, record, and verify them.

The chain runs under a simulated cluster identity, as in
``test_ledger_incarnations``, so that a restore can be made to start a new
incarnation. Verify tampers forge ``ledger.checkpoint`` entries as the
table owner, through the inner append function, as ``test_ledger_verify``
forges the other package entries.
"""

from __future__ import annotations

import base64
import dataclasses
import threading
import uuid
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import ledger
from audit_trail.integrity._ecdsa import EcdsaP256Signer
from audit_trail.integrity._ed25519 import Ed25519Signer
from audit_trail.integrity._history import KeyHistory, KeyWindow
from audit_trail.integrity._keys import KeyVerifier
from audit_trail.integrity._note import NoteError
from audit_trail.integrity._sign import Signer
from audit_trail.ledger import (
    ChainConfig,
    CheckpointRefusedError,
    Entry,
    LedgerCheckpoint,
    LedgerFailure,
    LedgerJournal,
    LedgerNote,
    LedgerReport,
    LedgerTables,
)
from audit_trail.ledger._entry import encode_entry
from tests.db.test_ledger_incarnations import NEW_SYSTEM, OLD, observe
from tests.db.test_ledger_verify import entry_at, erase, forge, forge_erase, rebuild

CHAIN = "box-1"
ORIGIN = "audit.example.org/ledger"
CONFIG = ChainConfig(reason_codes=("RETENTION",))

ED = Ed25519Signer.from_seed("audit.example.org/officer", bytes(range(32)))
P256 = EcdsaP256Signer.generate("audit.example.org/hsm")
OTHER = Ed25519Signer.from_seed("audit.example.org/other", bytes(range(32, 64)))
KEYS = KeyVerifier([ED.vkey, P256.vkey])
HISTORY = KeyHistory({ED.key_id: KeyWindow(), P256.key_id: KeyWindow()})


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
        observe(conn, built, OLD)
    return built


@pytest.fixture
def chain(engine: Engine, tables: LedgerTables) -> None:
    """A chain of 12 entries, two of them erased, so 14 with the receipts."""
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, CHAIN, CONFIG)
        ledger.append_many(
            conn,
            tables,
            CHAIN,
            [
                Entry("note.added", attributes={"n": n}, payload={"name": f"u{n}"})
                for n in range(11)
            ],
        )
    with engine.begin() as conn:
        erase(conn, tables, 3)
        erase(conn, tables, 6)


def append(engine: Engine, tables: LedgerTables, count: int = 1) -> None:
    with engine.begin() as conn:
        ledger.append_many(
            conn, tables, CHAIN, [Entry("note.added") for _ in range(count)]
        )


def prepare(
    engine: Engine, tables: LedgerTables, **options: Any
) -> ledger.PreparedCheckpoint:
    options.setdefault("origin", ORIGIN)
    if "verified" not in options:
        options.setdefault("verify", {})
    with engine.connect() as conn:
        prepared = ledger.prepare_checkpoint(conn, tables, CHAIN, **options)
        assert not conn.in_transaction()
    return prepared


def record(
    engine: Engine,
    tables: LedgerTables,
    note: LedgerCheckpoint | str,
    **options: Any,
) -> ledger.RecordedCheckpoint:
    options.setdefault("verifier", KEYS)
    options.setdefault("key_history", HISTORY)
    with engine.begin() as conn:
        return ledger.record_checkpoint(conn, tables, CHAIN, note, **options)


def run(engine: Engine, tables: LedgerTables, **options: Any) -> LedgerReport:
    with engine.connect() as conn:
        return ledger.verify(conn, tables, CHAIN, **options)


def checkpoints(engine: Engine, tables: LedgerTables) -> list[Any]:
    entry = tables.entry
    with engine.connect() as conn:
        return list(
            conn.execute(
                select(entry)
                .where(entry.c.chain == CHAIN, entry.c.type == ledger.CHECKPOINT)
                .order_by(entry.c.seq)
            ).all()
        )


def clean(report: LedgerReport) -> bool:
    """No failure, and no note but the chain's erasures."""
    return not report.failures and {n.kind for n in report.notes} <= {LedgerNote.ERASED}


# --- prepare, sign, record --------------------------------------------------


@pytest.mark.parametrize("signer", [ED, P256], ids=["ed25519", "p256"])
def test_prepare_sign_record_verify(
    engine: Engine, tables: LedgerTables, chain: None, signer: Signer
) -> None:
    prepared = prepare(engine, tables)
    unsigned = prepared.checkpoint
    assert clean(prepared.report)
    assert prepared.journal is None
    assert unsigned.signatures == ()
    assert (unsigned.origin, unsigned.size) == (f"{ORIGIN}/{CHAIN}/i1", 14)
    assert (unsigned.chain, unsigned.incarnation, unsigned.host_origin) == (
        CHAIN,
        1,
        ORIGIN,
    )
    assert unsigned.root == prepared.report.head.root
    lines = unsigned.text.split("\n")
    assert lines[:3] == [f"{ORIGIN}/{CHAIN}/i1", "14", lines[2]]
    assert lines[3:] == [""]
    note = unsigned.signed([signer]).to_note()
    recorded = record(engine, tables, note)
    assert recorded.created
    assert recorded.head is not None
    assert (recorded.seq, recorded.head.size) == (15, 15)
    (stored,) = checkpoints(engine, tables)
    assert stored.seq == 15
    assert stored.attributes == {"note": note}
    report = run(engine, tables, verifier=KEYS, key_history=HISTORY)
    assert clean(report), report.failures + report.notes


def test_two_signers_and_extension_lines(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    prepared = prepare(engine, tables, extensions=["example/assurance: high"])
    note = prepared.checkpoint.signed([ED, P256]).to_note()
    assert prepared.checkpoint.text.endswith("example/assurance: high\n")
    record(engine, tables, note)
    assert clean(run(engine, tables, verifier=KEYS))


def test_signing_holds_no_transaction_and_no_lock(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    with engine.connect() as conn:
        prepared = ledger.prepare_checkpoint(
            conn, tables, CHAIN, origin=ORIGIN, verify={}
        )
        assert not conn.in_transaction()
        # While the host signs, writers go on without waiting.
        with engine.begin() as other:
            ledger.append(
                other, tables, CHAIN, Entry("note.added"), lock_timeout="100ms"
            )
        note = prepared.checkpoint.signed([ED]).to_note()
    recorded = record(engine, tables, note)
    assert recorded.checkpoint.size == 14
    assert recorded.seq == 16
    assert clean(run(engine, tables, verifier=KEYS))


def test_prepare_from_a_kept_report(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    report = run(engine, tables)
    append(engine, tables, 3)
    prepared = prepare(engine, tables, verified=report)
    assert prepared.checkpoint.size == report.head.size == 14
    later = run(engine, tables, since=report)
    assert prepare(engine, tables, verified=later).checkpoint.size == 17


def test_prepare_refuses(engine: Engine, tables: LedgerTables, chain: None) -> None:
    with engine.connect() as conn:
        with pytest.raises(ValueError, match="either verify or verified"):
            ledger.prepare_checkpoint(conn, tables, CHAIN, origin=ORIGIN)
        with pytest.raises(ValueError, match="no argument nope"):
            ledger.prepare_checkpoint(
                conn, tables, CHAIN, origin=ORIGIN, verify={"nope": 1}
            )
        for origin in ("", "a b", "a+b", "a/", "x" * 201, "é"):
            with pytest.raises(ValueError, match="host origin"):
                ledger.prepare_checkpoint(conn, tables, CHAIN, origin=origin, verify={})
        with pytest.raises(ValueError, match="reserved"):
            ledger.prepare_checkpoint(
                conn,
                tables,
                CHAIN,
                origin=ORIGIN,
                verify={},
                extensions=["SQLAlchemy-Audit-Trail/ledger-journal/v1 x"],
            )
        with conn.begin(), pytest.raises(ValueError, match="own transaction"):
            ledger.prepare_checkpoint(conn, tables, CHAIN, origin=ORIGIN, verify={})
    failed = dataclasses.replace(
        run(engine, tables),
        failures=[ledger.LedgerFinding(LedgerFailure.SEQ_GAP, "x")],
    )
    with pytest.raises(CheckpointRefusedError, match="SEQ_GAP") as info:
        prepare(engine, tables, verified=failed)
    assert info.value.report is failed
    other = dataclasses.replace(run(engine, tables), chain="box-2")
    with pytest.raises(ValueError, match="of chain 'box-2'"):
        prepare(engine, tables, verified=other)
    forged = dataclasses.replace(
        run(engine, tables),
        head=ledger.LedgerHead(CHAIN, 1, 14, bytes(32)),
    )
    with pytest.raises(CheckpointRefusedError, match="not a head"):
        prepare(engine, tables, verified=forged)


# --- record refusals --------------------------------------------------------


def test_a_key_outside_its_window_is_refused(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    note = prepare(engine, tables).checkpoint.signed([ED]).to_note()
    for window in (
        KeyWindow(valid_from=15),
        KeyWindow(retired_at=14),
        KeyWindow(compromised_from=10),
    ):
        history = KeyHistory({ED.key_id: window})
        with pytest.raises(CheckpointRefusedError, match="outside a key window"):
            record(engine, tables, note, key_history=history)
    with pytest.raises(CheckpointRefusedError, match="no window"):
        record(engine, tables, note, key_history=KeyHistory({}))
    assert record(
        engine, tables, note, key_history=KeyHistory({ED.key_id: KeyWindow(14, 15)})
    ).created


def test_unsigned_and_badly_signed_notes_are_refused(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    unsigned = prepare(engine, tables).checkpoint
    with pytest.raises(CheckpointRefusedError, match="not signed"):
        record(engine, tables, unsigned.to_note())
    with pytest.raises(NoteError, match="UNKNOWN_KEY"):
        record(engine, tables, unsigned.signed([OTHER]))
    signed = unsigned.signed([ED])
    bad = replace(
        signed,
        signatures=(replace(signed.signatures[0], signature=bytes(64)),),
    )
    with pytest.raises(NoteError, match="BAD_SIGNATURE"):
        record(engine, tables, bad)
    with pytest.raises(NoteError, match="MALFORMED"):
        record(engine, tables, "not a note\n")
    assert checkpoints(engine, tables) == []


def signed_head(
    origin: str = f"{ORIGIN}/{CHAIN}/i1",
    size: int = 14,
    root: bytes | None = None,
    engine: Engine | None = None,
    tables: LedgerTables | None = None,
) -> LedgerCheckpoint:
    if root is None:
        assert engine is not None
        assert tables is not None
        with engine.connect() as conn:
            root = ledger.consistency_proof(conn, tables, CHAIN, size).old_root
    return LedgerCheckpoint(origin, size, root).signed([ED])


def test_a_wrong_root_is_refused(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    with pytest.raises(CheckpointRefusedError, match="root is not the root"):
        record(engine, tables, signed_head(root=bytes(32)))
    with engine.connect() as conn:
        root_12 = ledger.consistency_proof(conn, tables, CHAIN, 12).old_root
    # A real root, but of another size.
    with pytest.raises(CheckpointRefusedError, match="root is not the root"):
        record(engine, tables, signed_head(root=root_12))
    with pytest.raises(CheckpointRefusedError, match="above the chain's"):
        record(engine, tables, signed_head(size=15, root=root_12))
    assert record(engine, tables, signed_head(size=12, root=root_12)).created


def test_a_wrong_origin_is_refused(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    with pytest.raises(CheckpointRefusedError, match="names chain 'box-2'"):
        record(
            engine,
            tables,
            signed_head(f"{ORIGIN}/box-2/i1", engine=engine, tables=tables),
        )
    with pytest.raises(CheckpointRefusedError, match="incarnation 2"):
        record(
            engine,
            tables,
            signed_head(f"{ORIGIN}/{CHAIN}/i2", engine=engine, tables=tables),
        )
    # Another host origin is the signer's business: it still names the head.
    assert record(
        engine,
        tables,
        signed_head(f"other.example/{CHAIN}/i1", engine=engine, tables=tables),
    ).created


def start_incarnation(engine: Engine, tables: LedgerTables) -> None:
    """A restore into a new cluster, then an append, which detects it."""
    with engine.begin() as conn:
        observe(conn, tables, replace(OLD, system_identifier=NEW_SYSTEM))
        ledger.append(conn, tables, CHAIN, Entry("note.added"))


def test_a_head_from_before_an_incarnation_is_refused(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    report = run(engine, tables)
    prepared = prepare(engine, tables, verified=report)
    start_incarnation(engine, tables)
    with pytest.raises(CheckpointRefusedError, match="incarnation 1 at size 14"):
        record(engine, tables, prepared.checkpoint.signed([ED]))
    with pytest.raises(CheckpointRefusedError, match="before incarnation 2"):
        prepare(engine, tables, verified=report)
    # The origin cannot be relabelled either: the entry at 14 is in 1.
    with pytest.raises(CheckpointRefusedError, match="incarnation 2 at size 14"):
        record(
            engine,
            tables,
            signed_head(f"{ORIGIN}/{CHAIN}/i2", engine=engine, tables=tables),
        )
    current = prepare(engine, tables)
    assert current.checkpoint.origin == f"{ORIGIN}/{CHAIN}/i2"
    assert current.checkpoint.size == 16
    assert record(engine, tables, current.checkpoint.signed([ED])).created


# --- idempotency ------------------------------------------------------------


def test_the_same_note_is_recorded_once(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    signed = prepare(engine, tables).checkpoint.signed([ED])
    first = record(engine, tables, signed.to_note())
    append(engine, tables)
    again = record(engine, tables, signed)
    assert (again.seq, again.created, again.head) == (first.seq, False, None)
    assert again.leaf_hash == first.leaf_hash
    cosigned = signed.signed([P256])
    other = record(engine, tables, cosigned)
    assert other.created
    assert [c.seq for c in checkpoints(engine, tables)] == [first.seq, other.seq]


def test_concurrent_records_of_one_note_append_once(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    note = prepare(engine, tables).checkpoint.signed([ED]).to_note()
    results: list[ledger.RecordedCheckpoint] = []
    errors: list[BaseException] = []
    with engine.connect() as first:
        with first.begin():
            results.append(
                ledger.record_checkpoint(
                    first, tables, CHAIN, note, verifier=KEYS, key_history=HISTORY
                )
            )

            def second() -> None:
                try:
                    results.append(record(engine, tables, note))
                except BaseException as exc:  # pragma: no cover - reported below
                    errors.append(exc)

            thread = threading.Thread(target=second, daemon=True)
            thread.start()
            # The second waits for the chain's lock, held by the first.
            thread.join(0.5)
            assert thread.is_alive()
        thread.join(10)
    assert not errors
    assert [(r.seq, r.created) for r in results] == [(15, True), (15, False)]
    assert len(checkpoints(engine, tables)) == 1


# --- the journal ------------------------------------------------------------


def test_the_journal_round_trip(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    prepared = prepare(engine, tables, journal=True, extensions=["example/a: b"])
    journal = prepared.journal
    assert journal is not None
    assert (journal.chain, journal.size) == (CHAIN, 14)
    with engine.connect() as conn:
        targets = [entry_at(conn, tables, seq) for seq in (3, 6)]
        receipts = [entry_at(conn, tables, seq) for seq in (13, 14)]
    assert [
        (e.receipt, e.receipt_id, e.entry_id, e.incarnation, e.seq, e.reason_code)
        for e in journal.erasures
    ] == [
        (r.seq, r.entry_id, t.entry_id, 1, t.seq, "RETENTION")
        for r, t in zip(receipts, targets, strict=True)
    ]
    assert LedgerJournal.from_json(journal.to_json()) == journal
    checkpoint = prepared.checkpoint
    assert checkpoint.journal == journal.commitment
    lines = checkpoint.text.split("\n")
    assert lines[3].startswith("sqlalchemy-audit-trail/ledger-journal/v1 ")
    assert lines[4] == "example/a: b"
    note = checkpoint.signed([ED]).to_note()
    assert LedgerCheckpoint.from_note(note).journal == journal.commitment
    record(engine, tables, note)
    assert clean(run(engine, tables, verifier=KEYS))
    # The journal of a size stays the same as the chain grows.
    with engine.begin() as conn:
        erase(conn, tables, 9)
    with engine.connect() as conn:
        assert ledger.erasure_journal(conn, tables, CHAIN, 14) == journal
        assert len(ledger.erasure_journal(conn, tables, CHAIN).erasures) == 3


def test_each_checkpoint_comes_with_the_proof_from_the_one_before(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    first = prepare(engine, tables, journal=True)
    assert first.proof is None
    note = first.checkpoint.signed([ED]).to_note()
    recorded = record(engine, tables, note)
    assert (recorded.proof, recorded.journal) == (None, first.journal)
    assert recorded.kit == first.kit(note)
    assert recorded.kit.proof == ()

    append(engine, tables, 3)
    second = prepare(engine, tables, journal=True)
    proof = second.proof
    assert proof is not None
    assert (proof.chain, proof.old_size, proof.new_size) == (CHAIN, 14, 18)
    assert proof.verify(first.checkpoint.root, second.checkpoint.root)
    with pytest.raises(ValueError, match="not the prepared"):
        second.kit(note)
    note = second.checkpoint.signed([ED]).to_note()
    recorded = record(engine, tables, note)
    assert recorded.proof == proof
    assert recorded.journal == second.journal
    kit = recorded.kit
    assert kit == second.kit(note)
    assert kit.proof == (proof,)
    assert ledger.RestoreKit.from_json(kit.to_json()) == kit
    # Recorded again, the same note comes with the same proof.
    again = record(engine, tables, note)
    assert (again.created, again.proof) == (False, proof)

    # From another size; the checkpoint recorded at 19 is the newest now.
    since = prepare(engine, tables, since_size=3)
    assert since.proof is not None
    assert (since.proof.old_size, since.proof.new_size) == (3, 19)
    newest = prepare(engine, tables)
    assert newest.proof is not None
    assert newest.proof.old_size == 18
    signed = since.checkpoint.signed([ED])
    assert record(engine, tables, signed, since_size=3).proof == since.proof
    with pytest.raises(ValueError, match="not below"):
        prepare(engine, tables, since_size=20)
    for wrong in (0, "3", True):
        with pytest.raises(TypeError, match="since_size"):
            prepare(engine, tables, since_size=wrong)
        with pytest.raises(TypeError, match="since_size"):
            record(engine, tables, signed, since_size=wrong)


def test_a_checkpoint_without_a_journal_has_a_kit_without_one(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    prepared = prepare(engine, tables)
    note = prepared.checkpoint.signed([ED]).to_note()
    kit = record(engine, tables, note).kit
    assert (kit.journal, kit.proof) == (None, ())
    assert ledger.RestoreKit.from_json(kit.to_json()) == kit


def test_a_journal_that_does_not_match_is_refused(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    prepared = prepare(engine, tables, journal=True)
    assert prepared.journal is not None
    wrong = LedgerJournal(CHAIN, 14, prepared.journal.erasures[:1])
    forged = replace(prepared.checkpoint, journal=wrong.commitment).signed([ED])
    with pytest.raises(CheckpointRefusedError, match="journal line"):
        record(engine, tables, forged)


def test_an_empty_journal_and_no_journal(engine: Engine, tables: LedgerTables) -> None:
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, CHAIN, CONFIG)
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
    prepared = prepare(engine, tables, journal=True)
    assert prepared.journal == LedgerJournal(CHAIN, 2)
    assert prepared.checkpoint.journal == LedgerJournal(CHAIN, 2).commitment
    assert len(prepared.checkpoint.text.split("\n")) == 5
    assert len(prepare(engine, tables).checkpoint.text.split("\n")) == 4


# --- the function and the roles ---------------------------------------------


@pytest.fixture
def roles(engine: Engine, tables: LedgerTables) -> Iterator[tuple[str, str]]:
    app = f"ledger_app_{uuid.uuid4().hex[:8]}"
    eraser = f"ledger_eraser_{uuid.uuid4().hex[:8]}"
    with engine.begin() as conn:
        for role in (app, eraser):
            conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        for statement in ledger.ledger_grant_statements(tables, app):
            conn.execute(text(statement))
        for statement in ledger.ledger_eraser_grant_statements(tables, eraser):
            conn.execute(text(statement))
    yield app, eraser
    with engine.begin() as conn:
        for role in (app, eraser):
            conn.execute(text(f'DROP OWNED BY "{role}"'))
            conn.execute(text(f'DROP ROLE "{role}"'))


def call(conn: Any, tables: LedgerTables, note: str, **attributes: Any) -> Any:
    body = encode_entry(
        Entry(ledger.CHECKPOINT, attributes={"note": note, **attributes}),
        package=True,
    ).body
    return conn.execute(
        text(
            f'SELECT * FROM "{tables.schema}".audit_ledger_record_checkpoint('
            "CAST(:chain AS text), CAST(:body AS bytea))"
        ),
        {"chain": CHAIN, "body": body},
    ).one()


def test_the_app_role_records_and_the_eraser_cannot(
    engine: Engine, tables: LedgerTables, chain: None, roles: tuple[str, str]
) -> None:
    app, eraser = roles
    signed = prepare(engine, tables).checkpoint.signed([ED])
    with engine.begin() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app}"'))
        recorded = ledger.record_checkpoint(
            conn, tables, CHAIN, signed, verifier=KEYS, key_history=HISTORY
        )
        assert recorded.created
    with engine.begin() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{eraser}"'))
        with pytest.raises(DBAPIError, match="permission denied"):
            call(conn, tables, signed.to_note())


@pytest.mark.parametrize(
    ("note", "match"),
    [
        pytest.param("x\n", "not a checkpoint of chain", id="short"),
        pytest.param(
            f"{ORIGIN}/box-2/i1\n14\n{'A' * 43}=\n", "not a checkpoint", id="chain"
        ),
        pytest.param(f"{ORIGIN}/{CHAIN}/i1\n014\n{'A' * 43}=\n", "not a", id="size"),
        pytest.param(f"{ORIGIN}/{CHAIN}/i1\n14\n{'A' * 43}\n", "not a", id="root"),
    ],
)
def test_the_function_checks_the_note(
    engine: Engine, tables: LedgerTables, chain: None, note: str, match: str
) -> None:
    with engine.begin() as conn, pytest.raises(DBAPIError, match=match):
        call(conn, tables, note)


def true_head(engine: Engine, tables: LedgerTables) -> tuple[str, str]:
    """The size and base64 root lines of the chain's head, size 14."""
    root = signed_head(engine=engine, tables=tables).root
    return "14", base64.b64encode(root).decode()


JOURNAL = f"sqlalchemy-audit-trail/ledger-journal/v1 {'A' * 43}="
SIGNATURE = f"\u2014 audit.example.org/officer {'A' * 7}="


# Notes of the true head that the reader refuses: recorded, each would fail
# verify, and so stop prepare_checkpoint, for good.
@pytest.mark.parametrize(
    ("origin", "rest"),
    [
        pytest.param("ev il", "", id="host-space"),
        pytest.param("evil+host", "", id="host-plus"),
        pytest.param("evil\x01host", "", id="host-control"),
        pytest.param("audit\u2215example", "", id="host-non-ascii"),
        pytest.param("audit.example.org/", "", id="host-ends-in-slash"),
        pytest.param("a" * 201, "", id="host-too-long"),
        pytest.param(f"{ORIGIN}\r", "", id="crlf"),
        pytest.param(
            ORIGIN, "sqlalchemy-audit-trail/ledger-journal/v1 x\n", id="journal"
        ),
        pytest.param(ORIGIN, JOURNAL.upper() + "\n", id="journal-case"),
        pytest.param(ORIGIN, f"{JOURNAL}\nsqlalchemy-audit-trail/x\n", id="reserved"),
        pytest.param(ORIGIN, "x\nSQLAlchemy-Audit-Trail/x\n", id="reserved-case"),
        pytest.param(ORIGIN, "\u017fqlalchemy-audit-trail/x\n", id="reserved-folded"),
        pytest.param(ORIGIN, " \n", id="whitespace"),
        pytest.param(ORIGIN, "\u3000\u00a0\n", id="unicode-whitespace"),
        pytest.param(ORIGIN, "a\u0085b\n", id="c1-control"),
        pytest.param(ORIGIN, "a\u202eb\n", id="bidi-override"),
        pytest.param(ORIGIN, "a\ue000b\n", id="private-use"),
        pytest.param(ORIGIN, "a\u0378b\n", id="unassigned"),
        pytest.param(ORIGIN, "a\u3164b\n", id="invisible-letter"),
        pytest.param(ORIGIN, "a" * 1025 + "\n", id="too-long"),
        pytest.param(ORIGIN, "\n", id="blank-line-without-signature"),
        pytest.param(ORIGIN, "\nnot a signature\n", id="signature-dash"),
        pytest.param(ORIGIN, f"\n{SIGNATURE[:-4]}x\n", id="signature-base64"),
        pytest.param(ORIGIN, f"\n\u2014 key {'A' * 6}==\n", id="signature-4-bytes"),
        pytest.param(ORIGIN, f"\n\u2014 k+y {'A' * 7}=\n", id="signature-name"),
        pytest.param(ORIGIN, "\n" + f"{SIGNATURE}\n" * 101, id="signatures-101"),
    ],
)
def test_the_function_refuses_what_the_reader_refuses(
    engine: Engine,
    tables: LedgerTables,
    chain: None,
    roles: tuple[str, str],
    origin: str,
    rest: str,
) -> None:
    app, _eraser = roles
    size, root = true_head(engine, tables)
    note = f"{origin}/{CHAIN}/i1\n{size}\n{root}\n{rest}"
    with pytest.raises(NoteError, match="MALFORMED"):
        LedgerCheckpoint.from_note(note)
    with engine.begin() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app}"'))
        with pytest.raises(DBAPIError, match="not a checkpoint of chain"):
            call(conn, tables, note)
    assert checkpoints(engine, tables) == []
    assert clean(run(engine, tables))


@pytest.mark.parametrize(
    "rest",
    [
        pytest.param("", id="bare"),
        pytest.param(f"{JOURNAL}\n", id="journal"),
        pytest.param("Z\u00fcrich: gepr\u00fcft \u2713\n", id="extension"),
        pytest.param(f"x\n\n{SIGNATURE}\n", id="signed"),
        pytest.param("\n" + f"{SIGNATURE}\n" * 100, id="signatures-100"),
    ],
)
def test_the_function_takes_what_the_reader_takes(
    engine: Engine, tables: LedgerTables, chain: None, rest: str
) -> None:
    size, root = true_head(engine, tables)
    note = f"{ORIGIN}/{CHAIN}/i1\n{size}\n{root}\n{rest}"
    LedgerCheckpoint.from_note(note)
    with engine.begin() as conn:
        assert call(conn, tables, note).created


def test_the_function_checks_the_root_without_the_python_side(
    engine: Engine, tables: LedgerTables, chain: None, roles: tuple[str, str]
) -> None:
    """The app role calling the function itself cannot record a wrong head."""
    app, _eraser = roles
    wrong = LedgerCheckpoint(f"{ORIGIN}/{CHAIN}/i1", 14, bytes(32)).to_note()
    with engine.begin() as conn:
        conn.execute(text(f'SET LOCAL ROLE "{app}"'))
        with pytest.raises(DBAPIError, match="root is not the root"):
            call(conn, tables, wrong)
    with (
        engine.begin() as conn,
        pytest.raises(DBAPIError, match=r"not a ledger\.checkpoint entry"),
    ):
        call(conn, tables, wrong, extra=1)


# --- verify -----------------------------------------------------------------


def forged(engine: Engine, tables: LedgerTables, note: str, **attributes: Any) -> None:
    with engine.begin() as conn:
        forge(
            conn,
            tables,
            Entry(ledger.CHECKPOINT, attributes={"note": note, **attributes}),
        )


def only(report: LedgerReport, kind: Any) -> None:
    assert {f.kind for f in report.failures} == {kind}, report.failures


def head_note(
    engine: Engine,
    tables: LedgerTables,
    signers: tuple[Signer, ...] = (ED,),
    **changes: Any,
) -> str:
    checkpoint = signed_head(engine=engine, tables=tables)
    return replace(checkpoint, signatures=(), **changes).signed(signers).to_note()


@pytest.mark.parametrize(
    ("change", "detail"),
    [
        pytest.param({"root": bytes(32)}, "not the chain's at size 14", id="root"),
        pytest.param(
            {"origin": f"{ORIGIN}/box-2/i1"}, "names chain 'box-2'", id="chain"
        ),
        pytest.param(
            {"origin": f"{ORIGIN}/{CHAIN}/i2"}, "names incarnation 2", id="incarnation"
        ),
        pytest.param({"size": 15}, "not below its own seq", id="size"),
        pytest.param({"journal": bytes(32)}, "another journal", id="journal"),
    ],
)
def test_verify_a_checkpoint_that_does_not_match(
    engine: Engine,
    tables: LedgerTables,
    chain: None,
    change: dict[str, Any],
    detail: str,
) -> None:
    forged(engine, tables, head_note(engine, tables, **change))
    report = run(engine, tables, verifier=KEYS)
    only(report, LedgerFailure.CHECKPOINT_MISMATCH)
    assert detail in report.failures[0].detail
    assert report.failures[0].seq == 15


def test_verify_a_head_from_before_its_incarnation(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    note = head_note(engine, tables, origin=f"{ORIGIN}/{CHAIN}/i2")
    start_incarnation(engine, tables)
    forged(engine, tables, note)
    report = run(engine, tables, verifier=KEYS)
    only(report, LedgerFailure.CHECKPOINT_MISMATCH)
    assert "before its incarnation started at seq 15" in report.failures[0].detail


@pytest.mark.parametrize(
    "attributes",
    [
        pytest.param({"note": "not a note\n"}, id="note"),
        pytest.param({"note": 1}, id="type"),
        pytest.param({"note": "x\n", "more": 1}, id="keys"),
    ],
)
def test_verify_a_malformed_checkpoint_entry(
    engine: Engine, tables: LedgerTables, chain: None, attributes: dict[str, Any]
) -> None:
    with engine.begin() as conn:
        forge(conn, tables, Entry(ledger.CHECKPOINT, attributes=attributes))
    only(run(engine, tables), LedgerFailure.MALFORMED_ENTRY)


def unchecked_at(report: LedgerReport) -> list[int | None]:
    return [n.seq for n in report.notes if n.kind is LedgerNote.UNCHECKED_SIGNATURES]


def test_verify_the_signatures(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    good = head_note(engine, tables)
    checkpoint = LedgerCheckpoint.from_note(good)
    bad = replace(
        checkpoint,
        signatures=(replace(checkpoint.signatures[0], signature=bytes(64)),),
    ).to_note()
    forged(engine, tables, good)
    forged(engine, tables, bad)
    forged(engine, tables, head_note(engine, tables, (OTHER,)))
    forged(engine, tables, checkpoint.text)
    unchecked = run(engine, tables)
    assert unchecked.failures == []
    assert [
        n.seq for n in unchecked.notes if n.kind is LedgerNote.UNCHECKED_SIGNATURES
    ] == [
        15,
        16,
        17,
        18,
    ]
    report = run(engine, tables, verifier=KEYS)
    only(report, LedgerFailure.BAD_SIGNATURE)
    assert report.failures[0].seq == 16
    assert [
        n.seq for n in report.notes if n.kind is LedgerNote.UNCHECKED_SIGNATURES
    ] == [
        17,
        18,
    ]


@pytest.mark.parametrize(
    ("window", "kind"),
    [
        pytest.param(KeyWindow(valid_from=15), LedgerFailure.KEY_NOT_VALID, id="early"),
        pytest.param(KeyWindow(retired_at=14), LedgerFailure.KEY_NOT_VALID, id="late"),
        pytest.param(
            KeyWindow(compromised_from=14), LedgerFailure.KEY_COMPROMISED, id="lost"
        ),
    ],
)
def test_verify_the_key_windows(
    engine: Engine, tables: LedgerTables, chain: None, window: KeyWindow, kind: Any
) -> None:
    forged(engine, tables, head_note(engine, tables))
    history = KeyHistory({ED.key_id: window})
    only(run(engine, tables, verifier=KEYS, key_history=history), kind)
    assert run(engine, tables, verifier=KEYS, key_history=HISTORY).failures == []
    with pytest.raises(ValueError, match="needs a verifier"):
        run(engine, tables, key_history=HISTORY)


def test_verify_since_checks_checkpoints_of_earlier_heads(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    prepared = prepare(engine, tables, journal=True)
    report = run(engine, tables)
    append(engine, tables, 2)
    record(engine, tables, prepared.checkpoint.signed([ED]))
    later = run(engine, tables, since=report, verifier=KEYS)
    assert clean(later), later.failures + later.notes
    assert later.since == 14
    forged(engine, tables, head_note(engine, tables, journal=bytes(32)))
    after = run(engine, tables, since=report, verifier=KEYS)
    only(after, LedgerFailure.CHECKPOINT_MISMATCH)


# --- the verify follow-ups --------------------------------------------------


def test_since_finds_a_second_receipt_for_an_entry_erased_before_the_head(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    report = run(engine, tables)
    with engine.begin() as conn:
        forge_erase(conn, tables, 3)
        rebuild(conn, tables)
    later = run(engine, tables, since=report)
    only(later, LedgerFailure.RECEIPT_MISMATCH)
    assert "receipt at seq 13 erased already" in later.failures[0].detail


def test_an_identity_entry_must_follow_the_one_before(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    second = replace(OLD, system_identifier=NEW_SYSTEM)
    third = replace(second, timeline=2)
    start_incarnation(engine, tables)
    report = run(engine, tables)
    assert report.failures == []
    with engine.begin() as conn:
        forge(
            conn,
            tables,
            Entry(
                "ledger.incarnation_started",
                attributes={
                    "cause": "new_timeline",
                    "from": replace(second, server_major=15).as_json(),
                    "to": third.as_json(),
                },
            ),
            incarnation=3,
        )
    for since in (None, report):
        result = run(engine, tables, since=since)
        only(result, LedgerFailure.MALFORMED_ENTRY)
        assert "not the to identity of the entry at seq 15" in result.failures[0].detail


# --- verify(checkpoints=...) -----------------------------------------------


def findings(report: LedgerReport) -> list[tuple[Any, int | None]]:
    return [
        (f.kind, f.seq)
        for f in (*report.failures, *report.notes)
        if f.kind is not LedgerNote.ERASED
    ]


def test_verify_anchors_on_a_trusted_checkpoint(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    stored = signed_head(engine=engine, tables=tables)
    append(engine, tables, 2)
    assert run(engine, tables).anchor is ledger.Anchor.UNANCHORED
    for given in (stored, stored.to_note()):
        report = run(
            engine, tables, checkpoints=[given], verifier=KEYS, key_history=HISTORY
        )
        assert report.anchor is ledger.Anchor.ANCHORED
        assert findings(report) == [(LedgerNote.UNANCHORED_TAIL, 15)]
        tail = report.notes[-1]
        assert tail.count == 2
    at_head = signed_head(size=16, engine=engine, tables=tables)
    report = run(engine, tables, checkpoints=[stored, at_head])
    assert report.anchor is ledger.Anchor.ANCHORED
    assert clean(report)
    # Unsigned, it is taken on the caller's word.
    unsigned = LedgerCheckpoint(stored.origin, stored.size, stored.root)
    report = run(engine, tables, checkpoints=[unsigned], verifier=KEYS)
    assert report.anchor is ledger.Anchor.ANCHORED


def test_verify_fails_a_checkpoint_the_chain_does_not_hold(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    good = signed_head(engine=engine, tables=tables)
    cases = {
        LedgerFailure.TRUNCATED: signed_head(size=20, root=good.root),
        LedgerFailure.CHAIN_MISMATCH: signed_head(root=bytes(32)),
    }
    for kind, checkpoint in cases.items():
        report = run(engine, tables, checkpoints=[checkpoint])
        assert report.anchor is ledger.Anchor.UNANCHORED
        assert findings(report) == [(kind, checkpoint.size)]
    for origin in (f"{ORIGIN}/box-2/i1", f"{ORIGIN}/{CHAIN}/i2"):
        report = run(
            engine, tables, checkpoints=[signed_head(origin=origin, root=good.root)]
        )
        assert findings(report) == [(LedgerFailure.CHAIN_MISMATCH, 14)]
    # One that fails does not keep another from anchoring.
    report = run(engine, tables, checkpoints=[cases[LedgerFailure.TRUNCATED], good])
    assert report.anchor is ledger.Anchor.ANCHORED
    assert findings(report) == [(LedgerFailure.TRUNCATED, 20)]


def test_verify_checks_the_signatures_of_a_checkpoint_given(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    good = signed_head(engine=engine, tables=tables)
    plain = LedgerCheckpoint(good.origin, good.size, good.root)
    unknown = plain.signed([OTHER])
    report = run(engine, tables, checkpoints=[unknown], verifier=KEYS)
    assert report.anchor is ledger.Anchor.UNANCHORED
    assert findings(report) == [(LedgerFailure.UNKNOWN_KEY, 14)]
    late = KeyHistory({ED.key_id: KeyWindow(valid_from=20)})
    report = run(engine, tables, checkpoints=[good], verifier=KEYS, key_history=late)
    assert report.anchor is ledger.Anchor.UNANCHORED
    assert (LedgerFailure.KEY_NOT_VALID, 14) in findings(report)
    # Without a verifier, a signed checkpoint is taken on the caller's word.
    assert run(engine, tables, checkpoints=[unknown]).anchor is ledger.Anchor.ANCHORED
    with pytest.raises(NoteError):
        run(engine, tables, checkpoints=["not a note"])
    with pytest.raises(ValueError, match="list"):
        run(engine, tables, checkpoints=good.to_note())


def test_verify_since_still_checks_the_checkpoints_given(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    stored = signed_head(engine=engine, tables=tables)
    first = run(engine, tables)
    append(engine, tables, 3)
    report = run(engine, tables, since=first, checkpoints=[stored])
    assert report.since == 14
    assert report.anchor is ledger.Anchor.ANCHORED
    assert findings(report) == [(LedgerNote.UNANCHORED_TAIL, 15)]


def test_verify_can_require_signatures(
    engine: Engine, tables: LedgerTables, chain: None
) -> None:
    """With ``require_signatures``, a checkpoint given must be signed by a
    key the verifier knows, as ``verify_bundle`` requires; a recorded
    ``ledger.checkpoint`` entry is not relied on, so stays a note."""
    signed = signed_head(engine=engine, tables=tables)
    unsigned = LedgerCheckpoint(signed.origin, signed.size, signed.root)
    unknown = unsigned.signed([OTHER])
    forged(engine, tables, unsigned.text)
    strict = {"verifier": KEYS, "key_history": HISTORY, "require_signatures": True}
    report = run(engine, tables, checkpoints=[unsigned], **strict)
    assert report.anchor is ledger.Anchor.UNANCHORED
    assert findings(report) == [
        (LedgerFailure.BAD_SIGNATURE, 14),
        (LedgerNote.UNCHECKED_SIGNATURES, 15),
    ]
    report = run(engine, tables, checkpoints=[unknown], **strict)
    assert report.anchor is ledger.Anchor.UNANCHORED
    assert (LedgerFailure.UNKNOWN_KEY, 14) in findings(report)
    report = run(engine, tables, checkpoints=[signed], **strict)
    assert report.anchor is ledger.Anchor.ANCHORED
    assert findings(report) == [
        (LedgerNote.UNCHECKED_SIGNATURES, 15),
        (LedgerNote.UNANCHORED_TAIL, 15),
    ]
    # Without it, the unsigned one is taken on the caller's word.
    report = run(engine, tables, checkpoints=[unsigned], verifier=KEYS)
    assert report.anchor is ledger.Anchor.ANCHORED
    assert not report.failures
    with pytest.raises(ValueError, match="require_signatures needs a verifier"):
        run(engine, tables, require_signatures=True)


# --- async ------------------------------------------------------------------


async def test_async_forms(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables, chain: None
) -> None:
    async with async_engine.connect() as conn:
        prepared = await ledger.aprepare_checkpoint(
            conn,
            tables,
            CHAIN,
            origin=ORIGIN,
            verify={"chunk_rows": 3},
            journal=True,
            since_size=3,
        )
        assert not conn.in_transaction()
        journal = await ledger.aerasure_journal(conn, tables, CHAIN, 14)
        assert journal == prepared.journal
    note = prepared.checkpoint.signed([P256]).to_note()
    async with async_engine.begin() as conn:
        recorded = await ledger.arecord_checkpoint(
            conn,
            tables,
            CHAIN,
            note,
            verifier=KEYS,
            key_history=HISTORY,
            since_size=3,
        )
    assert recorded.created
    assert prepared.proof is not None
    assert (prepared.proof.old_size, prepared.proof.new_size) == (3, 14)
    assert recorded.proof == prepared.proof
    async with async_engine.connect() as conn:
        report = await ledger.averify(
            conn,
            tables,
            CHAIN,
            checkpoints=[note],
            verifier=KEYS,
            key_history=HISTORY,
        )
    assert report.anchor is ledger.Anchor.ANCHORED
    assert findings(report) == [(LedgerNote.UNANCHORED_TAIL, 15)]


async def test_async_verify_can_require_signatures(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables, chain: None
) -> None:
    signed = signed_head(engine=engine, tables=tables)
    unsigned = LedgerCheckpoint(signed.origin, signed.size, signed.root)
    async with async_engine.connect() as conn:
        refused = await ledger.averify(
            conn,
            tables,
            CHAIN,
            checkpoints=[unsigned],
            verifier=KEYS,
            require_signatures=True,
        )
        anchored = await ledger.averify(
            conn,
            tables,
            CHAIN,
            checkpoints=[signed],
            verifier=KEYS,
            require_signatures=True,
        )
        with pytest.raises(ValueError, match="require_signatures needs a verifier"):
            await ledger.averify(conn, tables, CHAIN, require_signatures=True)
    assert refused.anchor is ledger.Anchor.UNANCHORED
    assert findings(refused) == [(LedgerFailure.BAD_SIGNATURE, 14)]
    assert anchored.anchor is ledger.Anchor.ANCHORED
    assert clean(anchored)
