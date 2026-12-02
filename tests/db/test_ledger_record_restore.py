"""``record_restore`` on PostgreSQL, with simulated restores.

A backup here is a copy of the chain's rows, and a restore puts them back
as the table owner, under a simulated cluster identity
(``test_ledger_incarnations``): a new one when the restore is to be
detected, the same one when not. ``test_ledger_restore`` records restores
made with ``pg_dump``/``pg_restore`` and a standby promotion on real
clusters.

The history every test starts from: a chain of 12 entries with payload, two
of them erased (receipts at 13 and 14), backed up at size 14. After the
backup, entries 4 and 8 are erased (receipts at 15 and 16), two entries
appended, and a checkpoint of size 18 committing to the journal is signed
and recorded at 19; then the backup is restored.
"""

from __future__ import annotations

import dataclasses
import io
import uuid
from dataclasses import dataclass, replace
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, delete, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from audit_trail import ledger
from audit_trail.integrity._history import KeyHistory, KeyWindow
from audit_trail.integrity._note import NoteError
from audit_trail.ledger import (
    ConsistencyProof,
    Entry,
    JournalErasure,
    LedgerCheckpoint,
    LedgerFailure,
    LedgerJournal,
    LedgerNote,
    LedgerReport,
    LedgerTables,
    RestoreRefusedError,
    _migrations,
    _schema,
)
from audit_trail.ledger._read import read_positions
from audit_trail.ledger._tree import frontier_positions, tree_root
from tests.db.test_ledger_checkpoints import (
    CONFIG,
    ED,
    HISTORY,
    KEYS,
    ORIGIN,
    OTHER,
    P256,
    prepare,
    record,
)
from tests.db.test_ledger_incarnations import NEW_SYSTEM, OLD, Identity, observe
from tests.db.test_ledger_verify import entry_at, erase, forge

CHAIN = "box-1"
DETECTED = replace(OLD, system_identifier=NEW_SYSTEM)


@pytest.fixture
def tables(engine: Engine, schema: str) -> LedgerTables:
    built = ledger.build_ledger_tables(schema=schema)
    with engine.begin() as conn:
        ledger.create_ledger_tables(conn, built)
        observe(conn, built, OLD)
    return built


Backup = dict[str, list[dict[str, Any]]]


def back_up(conn: Connection, tables: LedgerTables) -> Backup:
    """Every row of the ledger tables."""
    return {
        table.name: [dict(row._mapping) for row in conn.execute(select(table))]
        for table in _tables(tables)
    }


def put_back(
    conn: Connection, tables: LedgerTables, saved: Backup, identity: Identity
) -> None:
    """Replace the ledger's rows with ``saved``, and observe ``identity``."""
    for table in reversed(_tables(tables)):
        conn.execute(delete(table))
    for table in _tables(tables):
        if saved[table.name]:
            conn.execute(table.insert(), saved[table.name])
    observe(conn, tables, identity)


def _tables(tables: LedgerTables) -> tuple[Any, ...]:
    return (tables.state, tables.entry, tables.payload, tables.node, tables.config)


@dataclass
class History:
    backup: Backup
    note: str
    journal: LedgerJournal
    proof: ConsistencyProof
    steps: list[ConsistencyProof]
    checkpoint: LedgerCheckpoint


@pytest.fixture
def history(engine: Engine, tables: LedgerTables) -> History:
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
        saved = back_up(conn, tables)
    with engine.begin() as conn:
        erase(conn, tables, 4)
        erase(conn, tables, 8)
        ledger.append_many(conn, tables, CHAIN, [Entry("note.added") for _ in range(2)])
    prepared = prepare(engine, tables, journal=True)
    assert prepared.journal is not None
    note = prepared.checkpoint.signed([ED]).to_note()
    record(engine, tables, note)
    with engine.connect() as conn:
        proof = ledger.consistency_proof(conn, tables, CHAIN, 14, 18)
        steps = [
            ledger.consistency_proof(conn, tables, CHAIN, 12, 16),
            ledger.consistency_proof(conn, tables, CHAIN, 16, 18),
        ]
    return History(saved, note, prepared.journal, proof, steps, prepared.checkpoint)


def restore(
    engine: Engine, tables: LedgerTables, history: History, *, detected: bool = True
) -> None:
    """Put the backup back; with ``detected``, an append then detects it."""
    with engine.begin() as conn:
        put_back(conn, tables, history.backup, DETECTED if detected else OLD)
        if detected:
            ledger.append(conn, tables, CHAIN, Entry("note.added"))


def record_restore(
    engine: Engine, tables: LedgerTables, history: History, **options: Any
) -> ledger.RecordedRestore:
    options.setdefault("journal", history.journal)
    options.setdefault("proof", history.proof)
    options.setdefault("verifier", KEYS)
    options.setdefault("key_history", HISTORY)
    note = options.pop("note", history.note)
    with engine.begin() as conn:
        return ledger.record_restore(conn, tables, CHAIN, note, **options)


def run(engine: Engine, tables: LedgerTables) -> LedgerReport:
    with engine.connect() as conn:
        return ledger.verify(conn, tables, CHAIN, verifier=KEYS, key_history=HISTORY)


def clean(report: LedgerReport) -> bool:
    return not report.failures and {n.kind for n in report.notes} <= {LedgerNote.ERASED}


def payload_seqs(engine: Engine, tables: LedgerTables) -> set[int]:
    payload = tables.payload
    with engine.connect() as conn:
        return set(conn.execute(select(payload.c.seq).distinct()).scalars())


def size(engine: Engine, tables: LedgerTables) -> int:
    with engine.connect() as conn:
        return int(conn.execute(select(tables.state.c.size)).scalar_one())


def targets(recorded: tuple[JournalErasure, ...]) -> list[int]:
    return [e.seq for e in recorded]


# --- recording a restore ----------------------------------------------------


def test_a_detected_restore_is_explained_and_its_erasures_applied_again(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    with engine.connect() as conn:
        assert entry_at(conn, tables, 15).type == ledger.INCARNATION_STARTED
    assert {4, 8} <= payload_seqs(engine, tables)

    recorded = record_restore(engine, tables, history, actor="admin")

    assert recorded.created
    assert not recorded.started
    assert (recorded.seq, recorded.incarnation) == (17, 2)
    assert recorded.restored_size == 14
    assert recorded.lost == (15, 18)
    assert recorded.proven_size == 14
    assert targets(recorded.reapplied) == [4, 8]
    assert recorded.unproven == ()
    assert recorded.head is not None
    assert recorded.head.size == 19
    assert not {3, 4, 6, 8} & payload_seqs(engine, tables)
    with engine.connect() as conn:
        restored = entry_at(conn, tables, 17)
        receipts = [entry_at(conn, tables, seq) for seq in (18, 19)]
    assert restored.type == ledger.RESTORED
    assert restored.actor == "admin"
    attributes = restored.attributes
    assert attributes["checkpoint"] == history.note
    assert attributes["incarnation"] == 2
    assert attributes["lost"] == [15, 18]
    assert attributes["restored_size"] == 14
    assert attributes["reapplied"] == 2
    assert attributes["proven"]["size"] == 14
    assert [step["size"] for step in attributes["proof"]] == [18]
    # Above the restored size, the entry carries the journal.
    assert attributes["journal"] == history.journal.to_json()
    by_target = {e.seq: e for e in history.journal.erasures}
    for receipt in receipts:
        assert receipt.type == ledger.ERASED
        assert receipt.incarnation == 2
        original = by_target[receipt.attributes["seq"]]
        assert receipt.attributes == {
            "entry_id": str(original.entry_id),
            "incarnation": 1,
            "reapplies": str(original.receipt_id),
            "reason_code": "RETENTION",
            "seq": original.seq,
        }
    report = run(engine, tables)
    assert clean(report), (report.failures, report.notes)
    # A journal taken now lists the re-applied receipts.
    with engine.connect() as conn:
        journal = ledger.erasure_journal(conn, tables, CHAIN)
    assert [(e.receipt, e.seq) for e in journal.erasures] == [
        (13, 3),
        (14, 6),
        (18, 4),
        (19, 8),
    ]
    # And a checkpoint of it records and verifies.
    note = prepare(engine, tables, journal=True).checkpoint.signed([ED]).to_note()
    record(engine, tables, note)
    assert clean(run(engine, tables))


def test_without_a_proof_nothing_above_the_restored_size_is_proven(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    recorded = record_restore(engine, tables, history, proof=())
    assert recorded.lost == (15, 18)
    assert recorded.proven_size == 0
    assert recorded.reapplied == ()
    assert targets(recorded.unproven) == [4, 8]
    assert {4, 8} <= payload_seqs(engine, tables)
    with engine.connect() as conn:
        attributes = entry_at(conn, tables, 17).attributes
    assert (attributes["proven"], attributes["proof"]) == (None, [])
    assert clean(run(engine, tables))


def test_a_proof_through_an_earlier_head_proves_up_to_its_start(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """A chain of proofs, such as one kept per checkpoint, from size 12."""
    restore(engine, tables, history)
    recorded = record_restore(engine, tables, history, proof=history.steps)
    assert recorded.proven_size == 12
    assert targets(recorded.reapplied) == [4, 8]
    assert clean(run(engine, tables))


def kit_of(history: History, *steps: ConsistencyProof) -> ledger.RestoreKit:
    checkpoint = LedgerCheckpoint.from_note(history.note)
    return ledger.RestoreKit(checkpoint, history.journal, steps or (history.proof,))


def test_a_restore_kit_gives_the_note_the_journal_and_the_proof(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    kit = kit_of(history)
    with engine.begin() as conn:
        recorded = ledger.record_restore(
            conn,
            tables,
            CHAIN,
            kit=kit.to_json(),
            verifier=KEYS,
            key_history=HISTORY,
        )
    assert recorded.checkpoint == kit.checkpoint
    assert recorded.proven_size == 14
    assert targets(recorded.reapplied) == [4, 8]
    assert recorded.unproven == ()
    assert clean(run(engine, tables))


def test_older_steps_go_before_a_kits_own(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """The kit's proof starts at 16, above the restored size 14; a step
    kept with an older checkpoint, from 12 to 16, goes before it."""
    restore(engine, tables, history)
    first, second = history.steps
    kit = kit_of(history, second)
    with (
        engine.begin() as conn,
        pytest.raises(RestoreRefusedError, match=r"16.*older kits through proof="),
    ):
        ledger.record_restore(
            conn, tables, CHAIN, kit=kit, verifier=KEYS, key_history=HISTORY
        )
    with engine.begin() as conn:
        recorded = ledger.record_restore(
            conn,
            tables,
            CHAIN,
            kit=kit,
            proof=first,
            verifier=KEYS,
            key_history=HISTORY,
        )
    assert recorded.proven_size == 12
    assert targets(recorded.reapplied) == [4, 8]


def test_a_proof_above_the_chain_points_to_older_kits(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """An undetected restore to 14, nothing appended: the kit's proof starts
    at 16, above the chain."""
    restore(engine, tables, history, detected=False)
    kit = kit_of(history, history.steps[1])
    with (
        engine.begin() as conn,
        pytest.raises(
            RestoreRefusedError, match=r"above the chain.s.*older kits through proof="
        ),
    ):
        ledger.record_restore(
            conn, tables, CHAIN, kit=kit, verifier=KEYS, key_history=HISTORY
        )


def test_a_kit_takes_the_place_of_the_note_and_the_journal(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    kit = kit_of(history)
    options: dict[str, Any] = {"verifier": KEYS, "key_history": HISTORY}
    with engine.connect() as conn:
        wrong: list[dict[str, Any]] = [
            {"checkpoint_note": history.note, "kit": kit},
            {"kit": kit, "journal": None},
            {},
            {"checkpoint_note": history.note},
            {"kit": 42},
        ]
        for keywords in wrong:
            with pytest.raises(TypeError):
                ledger.record_restore(conn, tables, CHAIN, **keywords, **options)
        with pytest.raises(RestoreRefusedError, match="not a restore kit"):
            ledger.record_restore(conn, tables, CHAIN, kit="{}", **options)
    assert size(engine, tables) == 16


def test_an_undetected_restore_starts_its_incarnation(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """A snapshot rollback: same identity, appends continue the old
    incarnation at the numbers the lost range used."""
    restore(engine, tables, history, detected=False)
    with engine.begin() as conn:
        ledger.append_many(conn, tables, CHAIN, [Entry("note.added") for _ in range(2)])
        assert entry_at(conn, tables, 16).incarnation == 1
    recorded = record_restore(engine, tables, history, restored_size=14)
    assert recorded.started
    assert (recorded.seq, recorded.incarnation) == (17, 2)
    assert (recorded.restored_size, recorded.lost, recorded.proven_size) == (
        14,
        (15, 18),
        14,
    )
    assert targets(recorded.reapplied) == [4, 8]
    report = run(engine, tables)
    assert clean(report), (report.failures, report.notes)


def test_an_undetected_restore_without_its_size_records_the_chains(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history, detected=False)
    recorded = record_restore(engine, tables, history, proof=())
    assert recorded.started
    assert (recorded.seq, recorded.incarnation, recorded.restored_size) == (15, 2, 14)
    assert clean(run(engine, tables))


def test_an_undetected_restore_appended_up_to_the_checkpoint_asks_for_its_size(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """A snapshot rollback to 14, then appends up to the checkpoint's size
    18: without restored_size the chain's size is taken, and the checkpoint
    is not of its tree there; the refusal says to pass restored_size."""
    restore(engine, tables, history, detected=False)
    with engine.begin() as conn:
        ledger.append_many(conn, tables, CHAIN, [Entry("note.added") for _ in range(4)])
    assert size(engine, tables) == 18
    with pytest.raises(RestoreRefusedError, match="pass restored_size"):
        record_restore(engine, tables, history)
    recorded = record_restore(engine, tables, history, restored_size=14)
    assert (recorded.proven_size, targets(recorded.reapplied)) == (14, [4, 8])


def test_a_checkpoint_the_restore_kept_is_proven_whole(
    engine: Engine, tables: LedgerTables
) -> None:
    with engine.begin() as conn:
        ledger.create_chain(conn, tables, CHAIN, CONFIG)
        ledger.append_many(
            conn,
            tables,
            CHAIN,
            [Entry("note.added", payload={"a": 1}) for _ in range(4)],
        )
        erase(conn, tables, 2)
    prepared = prepare(engine, tables, journal=True)
    note = prepared.checkpoint.signed([P256]).to_note()
    record(engine, tables, note)
    with engine.connect() as conn:
        saved = back_up(conn, tables)
    with engine.begin() as conn:
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
        put_back(conn, tables, saved, DETECTED)
    with engine.begin() as conn:
        recorded = ledger.record_restore(
            conn,
            tables,
            CHAIN,
            note,
            journal=prepared.journal,
            verifier=KEYS,
            key_history=HISTORY,
        )
    assert (recorded.restored_size, recorded.lost, recorded.proven_size) == (7, None, 6)
    with engine.connect() as conn:
        assert entry_at(conn, tables, recorded.seq).attributes["journal"] is None
    # Detected by this call itself, the first append since the restore.
    assert not recorded.started
    assert recorded.reapplied == ()
    assert clean(run(engine, tables))


def test_the_same_note_again_is_returned(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    first = record_restore(engine, tables, history)
    again = record_restore(engine, tables, history)
    assert not again.created
    assert again.head is None
    assert (again.seq, again.incarnation, again.restored_size) == (
        first.seq,
        first.incarnation,
        first.restored_size,
    )
    assert again.reapplied == ()
    assert size(engine, tables) == 19
    # Another note records another restore, in a new incarnation; the
    # erasures are applied already.
    cosigned = history.checkpoint.signed([P256]).to_note()
    with pytest.raises(RestoreRefusedError, match="not in incarnation 1"):
        # By default the restored size is the chain's: 18 is no longer the
        # checkpoint's entry.
        record_restore(engine, tables, history, note=cosigned)
    other = record_restore(engine, tables, history, note=cosigned, restored_size=14)
    assert other.created
    assert other.started
    assert other.incarnation == 3
    assert other.reapplied == ()
    assert clean(run(engine, tables))


# --- refusals ---------------------------------------------------------------


def test_an_untrusted_checkpoint_is_refused(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    unsigned = history.checkpoint.to_note()
    with pytest.raises(RestoreRefusedError, match="not signed"):
        record_restore(engine, tables, history, note=unsigned)
    with pytest.raises(NoteError, match=r"UNKNOWN_KEY|no signature"):
        record_restore(
            engine, tables, history, note=history.checkpoint.signed([OTHER]).to_note()
        )
    late = KeyHistory({ED.key_id: KeyWindow(valid_from=20)})
    with pytest.raises(RestoreRefusedError, match="key window"):
        record_restore(engine, tables, history, key_history=late)
    other_chain = dataclasses.replace(
        history.checkpoint, origin=f"{ORIGIN}/box-2/i1"
    ).signed([ED])
    with pytest.raises(RestoreRefusedError, match="names chain"):
        record_restore(engine, tables, history, note=other_chain.to_note())
    # A checkpoint of another tree at a size the chain holds.
    wrong_root = dataclasses.replace(
        history.checkpoint, size=12, root=bytes(32), journal=None
    ).signed([ED])
    with pytest.raises(RestoreRefusedError, match="root"):
        record_restore(
            engine, tables, history, note=wrong_root.to_note(), journal=None, proof=()
        )
    assert size(engine, tables) == 16


def test_a_journal_that_does_not_match_is_refused(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    short = LedgerJournal(CHAIN, 18, history.journal.erasures[:3])
    with pytest.raises(RestoreRefusedError, match="commits to"):
        record_restore(engine, tables, history, journal=short)
    with pytest.raises(RestoreRefusedError, match="not a ledger journal"):
        record_restore(engine, tables, history, journal="{}")
    bare = dataclasses.replace(history.checkpoint, journal=None).signed([ED])
    with pytest.raises(RestoreRefusedError, match="commits to no journal"):
        record_restore(engine, tables, history, note=bare.to_note())
    # A signed journal naming another entry than the proven prefix holds.
    first = history.journal.erasures[2]
    forged = LedgerJournal(
        CHAIN,
        18,
        (
            *history.journal.erasures[:2],
            replace(first, entry_id=uuid.uuid4()),
            history.journal.erasures[3],
        ),
    )
    lying = dataclasses.replace(history.checkpoint, journal=forged.commitment)
    with pytest.raises(RestoreRefusedError, match="does not hold"):
        record_restore(
            engine, tables, history, note=lying.signed([ED]).to_note(), journal=forged
        )
    assert {4, 8} <= payload_seqs(engine, tables)


def test_a_proof_that_does_not_lead_to_the_checkpoint_is_refused(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    proof = history.proof
    bent = replace(proof, path=(bytes(32), *proof.path[1:]))
    with pytest.raises(RestoreRefusedError, match="does not lead"):
        record_restore(engine, tables, history, proof=bent)
    with pytest.raises(RestoreRefusedError, match="ends at size"):
        record_restore(engine, tables, history, proof=replace(proof, new_size=17))
    with pytest.raises(RestoreRefusedError, match="of chain"):
        record_restore(engine, tables, history, proof=replace(proof, chain="box-2"))
    # From a size above the restored one: the chain's tree there is the new
    # incarnation's, which no proof from the old history leads from.
    above = replace(proof, old_size=16)
    with pytest.raises(RestoreRefusedError, match="does not lead"):
        record_restore(engine, tables, history, proof=above)


def forged_note(engine: Engine, tables: LedgerTables, at: int) -> tuple[str, str]:
    """A checkpoint of size 12, the chain's real root there, with a journal
    line committing to a made-up erasure of the entry at ``at``; unsigned."""
    with engine.connect() as conn:
        target = entry_at(conn, tables, at)
        positions = frontier_positions(12)
        stored = read_positions(conn, tables, CHAIN, positions)
    root = tree_root(lambda level, index: stored[level, index], 12)
    journal = LedgerJournal(
        CHAIN,
        12,
        (JournalErasure(11, uuid.uuid4(), target.entry_id, 1, at, "WHATEVER"),),
    )
    checkpoint = LedgerCheckpoint(f"{ORIGIN}/{CHAIN}/i1", 12, root, journal.commitment)
    return checkpoint.to_note(), journal.to_json()


def test_a_journal_at_or_below_the_restored_size_must_be_the_chains(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """A role that may call the function directly cannot erase with a note
    at or below the restored size whose journal the chain does not hold;
    nor can a trusted key's signature on such a note."""
    restore(engine, tables, history)
    note, journal = forged_note(engine, tables, 5)
    function = _migrations.function_name(tables, _schema.RECORD_RESTORE_FUNCTION)
    with engine.begin() as conn, pytest.raises(DBAPIError, match="another journal"):
        conn.execute(
            text(
                f"SELECT * FROM {function}(CAST(:chain AS text), "
                "CAST(:note AS text), CAST(:journal AS text), NULL, NULL, NULL, "
                "NULL, NULL)"
            ),
            {"chain": CHAIN, "note": note, "journal": journal},
        )
    signed = LedgerCheckpoint.from_note(note).signed([ED]).to_note()
    with pytest.raises(RestoreRefusedError, match="another journal"):
        record_restore(engine, tables, history, note=signed, journal=journal, proof=())
    assert 5 in payload_seqs(engine, tables)


def test_verify_fails_a_restore_under_an_untrusted_checkpoint(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """Given the keys to trust, a ledger.restored entry whose checkpoint is
    not signed fails, with or without a key history (record_restore never
    records one); without a verifier it is only noted."""
    restore(engine, tables, history)
    recorded = record_restore(engine, tables, history, proof=())
    with engine.connect() as conn:
        attributes = dict(entry_at(conn, tables, recorded.seq).attributes)
    with engine.begin() as conn:
        forged = forge(
            conn,
            tables,
            Entry(
                ledger.RESTORED,
                attributes={
                    **attributes,
                    "checkpoint": history.checkpoint.to_note(),
                    "incarnation": 3,
                },
            ),
            incarnation=3,
        )
    report = run(engine, tables)
    assert [(f.kind, f.seq) for f in report.failures] == [
        (LedgerFailure.RESTORE_MISMATCH, forged)
    ]
    assert "not signed" in report.failures[0].detail
    with engine.connect() as conn:
        keys_only = ledger.verify(conn, tables, CHAIN, verifier=KEYS)
        noted = ledger.verify(conn, tables, CHAIN)
    assert [(f.kind, f.seq) for f in keys_only.failures] == [
        (LedgerFailure.RESTORE_MISMATCH, forged)
    ]
    assert not noted.failures
    # Without a verifier, no checkpoint's signatures are checked: the
    # recorded restore's are noted too.
    assert [(n.kind, n.seq) for n in noted.notes if n.kind != LedgerNote.ERASED] == [
        (LedgerNote.UNCHECKED_SIGNATURES, recorded.seq),
        (LedgerNote.UNCHECKED_SIGNATURES, forged),
    ]


def forge_restore(
    engine: Engine, tables: LedgerTables, history: History, note: str
) -> tuple[int, int]:
    """Record the restore, then forge a second ``ledger.restored`` entry
    whose checkpoint is ``note``; the seqs of both."""
    restore(engine, tables, history)
    recorded = record_restore(engine, tables, history, proof=())
    with engine.connect() as conn:
        attributes = dict(entry_at(conn, tables, recorded.seq).attributes)
    with engine.begin() as conn:
        forged = forge(
            conn,
            tables,
            Entry(
                ledger.RESTORED,
                attributes={**attributes, "checkpoint": note, "incarnation": 3},
            ),
            incarnation=3,
        )
    return recorded.seq, forged


def test_verify_can_require_a_trusted_signature_on_a_restore(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """A restore's checkpoint signed only by a key the verifier does not
    know is noted without a key history; with ``require_signatures`` it
    fails, as ``verify_bundle(require_signatures=True)`` fails it."""
    note = history.checkpoint.signed([OTHER]).to_note()
    recorded, forged = forge_restore(engine, tables, history, note)
    with engine.connect() as conn:
        noted = ledger.verify(conn, tables, CHAIN, verifier=KEYS)
        required = ledger.verify(
            conn, tables, CHAIN, verifier=KEYS, require_signatures=True
        )
    assert not noted.failures
    assert (LedgerNote.UNCHECKED_SIGNATURES, forged) in [
        (n.kind, n.seq) for n in noted.notes
    ]
    assert [(f.kind, f.seq) for f in required.failures] == [
        (LedgerFailure.RESTORE_MISMATCH, forged)
    ]
    assert "no signature by a key the verifier knows" in required.failures[0].detail
    # The restore record_restore recorded, under a signed checkpoint, passes.
    assert recorded not in {f.seq for f in required.failures}


async def test_async_verify_can_require_a_trusted_signature_on_a_restore(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables, history: History
) -> None:
    unsigned = history.checkpoint.to_note()
    _recorded, forged = forge_restore(engine, tables, history, unsigned)
    async with async_engine.connect() as conn:
        report = await ledger.averify(
            conn, tables, CHAIN, verifier=KEYS, require_signatures=True
        )
    assert [(f.kind, f.seq) for f in report.failures] == [
        (LedgerFailure.RESTORE_MISMATCH, forged)
    ]


def test_verify_fails_a_re_applied_receipt_outside_the_journal(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    """A receipt that a restore announced, in its proven prefix, but whose
    erasure the journal its checkpoint commits to does not hold."""
    restore(engine, tables, history)
    recorded = record_restore(engine, tables, history)
    with engine.connect() as conn:
        attributes = dict(entry_at(conn, tables, recorded.seq).attributes)
        target = entry_at(conn, tables, 5)
    with engine.begin() as conn:
        forge(
            conn,
            tables,
            Entry(
                ledger.RESTORED,
                attributes={
                    **attributes,
                    "checkpoint": history.checkpoint.signed([P256]).to_note(),
                    "incarnation": 3,
                    "reapplied": 1,
                },
            ),
            incarnation=3,
        )
        payload = tables.payload
        conn.execute(delete(payload).where(payload.c.seq == 5))
        receipt = forge(
            conn,
            tables,
            Entry(
                ledger.ERASED,
                attributes={
                    "entry_id": str(target.entry_id),
                    "incarnation": 1,
                    "reapplies": str(history.journal.erasures[2].receipt_id),
                    "reason_code": "RETENTION",
                    "seq": 5,
                },
            ),
        )
    report = run(engine, tables)
    assert [(f.kind, f.seq) for f in report.failures] == [
        (LedgerFailure.RECEIPT_MISMATCH, receipt)
    ]
    assert "not in the journal" in report.failures[0].detail


def test_a_restored_size_against_detection_is_refused(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    with pytest.raises(RestoreRefusedError, match="detected at seq 15"):
        record_restore(engine, tables, history, restored_size=13)


def test_a_checkpoint_from_after_the_restore_is_refused(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    later = prepare(engine, tables, journal=True)
    with pytest.raises(RestoreRefusedError, match="not one from before"):
        record_restore(
            engine,
            tables,
            history,
            note=later.checkpoint.signed([ED]).to_note(),
            journal=later.journal,
            proof=(),
        )


def test_only_the_owner_may_call_the_function(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    role = f"ledger_app_{uuid.uuid4().hex[:8]}"
    with engine.begin() as conn:
        conn.execute(text(f'CREATE ROLE "{role}" NOLOGIN'))
        for statement in ledger.ledger_grant_statements(tables, role, erase=True):
            conn.execute(text(statement))
    try:
        restore(engine, tables, history)
        with engine.begin() as conn:
            conn.execute(text(f'SET LOCAL ROLE "{role}"'))
            with pytest.raises(ledger.LedgerPermissionError, match="permission denied"):
                ledger.record_restore(
                    conn,
                    tables,
                    CHAIN,
                    history.note,
                    journal=history.journal,
                    verifier=KEYS,
                    key_history=HISTORY,
                    proof=history.proof,
                )
    finally:
        with engine.begin() as conn:
            conn.execute(text(f'DROP OWNED BY "{role}"'))
            conn.execute(text(f'DROP ROLE "{role}"'))


# --- verify -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "detail"),
    [
        pytest.param({"lost": [15, 17]}, "lost range", id="lost"),
        pytest.param({"reapplied": 1}, "more re-applied receipts", id="short"),
        pytest.param({"restored_size": 20}, "restored size 20", id="restored"),
        pytest.param({"incarnation": 2}, "not its own", id="incarnation"),
    ],
)
def test_verify_a_restored_entry_that_does_not_match(
    engine: Engine,
    tables: LedgerTables,
    history: History,
    changes: dict[str, Any],
    detail: str,
) -> None:
    restore(engine, tables, history)
    recorded = record_restore(engine, tables, history, proof=())
    with engine.connect() as conn:
        attributes = dict(entry_at(conn, tables, recorded.seq).attributes)
    with engine.begin() as conn:
        forge(
            conn,
            tables,
            Entry(
                ledger.RESTORED,
                attributes={**attributes, "incarnation": 3, **changes},
            ),
            incarnation=3,
        )
    report = run(engine, tables)
    assert {f.kind for f in report.failures} == {LedgerFailure.RESTORE_MISMATCH}
    assert detail in report.failures[0].detail


def test_verify_counts_the_re_applied_receipts(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    record_restore(engine, tables, history)
    with engine.begin() as conn:
        # A receipt marked re-applied without a restore announcing it.
        target = entry_at(conn, tables, 5)
        payload = tables.payload
        conn.execute(delete(payload).where(payload.c.seq == 5))
        forge(
            conn,
            tables,
            Entry(
                ledger.ERASED,
                attributes={
                    "entry_id": str(target.entry_id),
                    "incarnation": 1,
                    "reapplies": str(uuid.uuid4()),
                    "reason_code": "RETENTION",
                    "seq": 5,
                },
            ),
        )
    report = run(engine, tables)
    assert [(f.kind, f.seq) for f in report.failures] == [
        (LedgerFailure.RECEIPT_MISMATCH, 20)
    ]


# --- bundles ----------------------------------------------------------------


def bundle_report(
    engine: Engine, tables: LedgerTables, scope: ledger.EntryRange | None = None
) -> LedgerReport:
    out = io.BytesIO()
    ledger.export_bundle(engine, tables, CHAIN, out, scope=scope)
    return ledger.verify_bundle(
        io.BytesIO(out.getvalue()), verifier=KEYS, key_history=HISTORY
    )


@pytest.mark.parametrize("detected", [True, False], ids=["detected", "undetected"])
def test_a_restored_chain_checks_offline_in_any_range(
    engine: Engine, tables: LedgerTables, history: History, detected: bool
) -> None:
    """``ledger.restored`` and its receipts check in a bundle as in the
    database, whether the scope cuts before, inside or after them."""
    restore(engine, tables, history, detected=detected)
    recorded = record_restore(engine, tables, history, proof=history.steps)
    assert recorded.proven_size == 12
    receipts = [recorded.seq + 1, recorded.seq + 2]
    with engine.begin() as conn:
        ledger.append(conn, tables, CHAIN, Entry("note.added"))
    last = size(engine, tables)
    database = run(engine, tables)
    assert clean(database), (database.failures, database.notes)
    whole = bundle_report(engine, tables)
    assert sorted((str(f.kind), f.seq) for f in whole.notes) == sorted(
        (str(f.kind), f.seq) for f in database.notes
    )
    assert not whole.failures
    scopes = [
        (13, last),  # the proven prefix, of size 12, ends before the scope
        (recorded.seq, last),
        (receipts[0], last),  # starts at the first re-applied receipt
        (receipts[1], last),
        (1, recorded.seq),  # ends before the receipts
        (1, receipts[0]),
        (recorded.seq, receipts[0]),
    ]
    for first, through in scopes:
        report = bundle_report(engine, tables, ledger.EntryRange(first, through))
        assert not report.failures, (first, through, report.failures)
        out = [n for n in report.notes if n.kind is LedgerNote.OUT_OF_SCOPE]
        if recorded.seq <= through < receipts[1]:
            assert any(n.seq == through + 1 for n in out), (first, through)


def test_a_bundle_finds_a_restored_entry_that_does_not_match(
    engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    recorded = record_restore(engine, tables, history, proof=())
    with engine.connect() as conn:
        attributes = dict(entry_at(conn, tables, recorded.seq).attributes)
    with engine.begin() as conn:
        forge(
            conn,
            tables,
            Entry(
                ledger.RESTORED,
                attributes={**attributes, "incarnation": 3, "lost": [15, 17]},
            ),
            incarnation=3,
        )
    found = run(engine, tables)
    whole = bundle_report(engine, tables)
    ranged = bundle_report(
        engine, tables, ledger.EntryRange(recorded.seq + 1, size(engine, tables))
    )
    for report in (found, whole, ranged):
        assert [f.kind for f in report.failures] == [LedgerFailure.RESTORE_MISMATCH]


# --- async ------------------------------------------------------------------


async def test_async_form(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    async with async_engine.begin() as conn:
        recorded = await ledger.arecord_restore(
            conn,
            tables,
            CHAIN,
            history.note,
            journal=history.journal.to_json(),
            verifier=KEYS,
            key_history=HISTORY,
            proof=[history.proof],
        )
    assert targets(recorded.reapplied) == [4, 8]
    assert clean(run(engine, tables))


async def test_async_form_with_a_kit(
    async_engine: AsyncEngine, engine: Engine, tables: LedgerTables, history: History
) -> None:
    restore(engine, tables, history)
    async with async_engine.begin() as conn:
        recorded = await ledger.arecord_restore(
            conn,
            tables,
            CHAIN,
            kit=kit_of(history),
            verifier=KEYS,
            key_history=HISTORY,
        )
    assert targets(recorded.reapplied) == [4, 8]
