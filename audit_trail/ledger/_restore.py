"""Recording a database restore in a chain: ``ledger.restored``.

After a database is restored from a backup, the chain is back at the size
the backup held, the *restored size*. A signed checkpoint kept off the
database may name a larger size: the entries above the restored size, up to
the checkpoint's, are the *lost range*. Their erasure receipts are lost
with them, and the restored payload rows bring back what those erasures
deleted. ``record_restore`` appends ``ledger.restored`` with the checkpoint,
the lost range and the incarnation it explains, and erases again what the
checkpoint's journal (``_journal``) says was erased, in the same
transaction. The operator runs it as the ledger owner, as a step of the
restore runbook. Appends may run between the restore and
``record_restore``.

The incarnation
---------------

When restore detection started the current incarnation
(``ledger.incarnation_started``) and it holds no ``ledger.restored`` yet,
that is the incarnation the restore explains, and the restored size is the
``seq`` before it started: the restore is where detection saw it. A
``ledger.maintenance`` entry recorded in it first does not change that: it
explains the incarnation too, and ``ledger.restored`` still explains it
rather than starting another. Otherwise (detection off, a restore it cannot
see, such as a snapshot rollback, or an incarnation that holds a
``ledger.restored`` already) ``ledger.restored`` starts a new incarnation
itself, as its first entry,
and the restored size is the chain's size before it, or ``restored_size``
when the host knows better. Entries appended after such a restore and
before ``record_restore`` stay in the old incarnation, at numbers the lost
range used too; with ``restored_size`` the entry records that, without it
the lost range understates the loss.

What the database can prove: the proven-shared prefix
-----------------------------------------------------

Erasing again is safe only for an entry known to be the one the journal
names: the same leaf at the same position of the tree the checkpoint
signed. The checkpoint gives a size ``C`` and a root. The stored nodes give
the root of the tree of any size the chain holds. What they can prove
against the checkpoint:

- **The checkpoint at or below the restored size.** The stored tree of size
  ``C`` must have the checkpoint's root, and the entry at ``C`` be in the
  incarnation the origin names; otherwise the checkpoint is not of this
  chain's history and is refused. Then the whole of ``1..C`` is proven, and
  nothing is lost.
- **The checkpoint above the restored size ``R``.** A consistency proof
  from any size ``m <= R`` to ``C`` needs the hashes of subtrees covering
  ``m+1..C``, at least one of which holds lost entries. Those nodes were
  lost with the entries: the restored database cannot prove that its first
  ``m`` entries are the first ``m`` of the checkpoint's tree, for any
  ``m``, not even ``R``. It holds the same entries only if the backup
  really is an earlier state of the same history, which is exactly what is
  in question after a restore.

So above the restored size the database proves nothing by itself, and the
proven-shared prefix is empty unless the host brings the missing hashes:
``proof``, consistency proofs taken before the restore, while the lost
nodes still existed. One proof from ``m`` to ``C``, or a chain of them
through intermediate heads (``m`` to ``s1``, ``s1`` to ``s2``, ..., to
``C``), such as the one ``prepare_checkpoint`` and ``record_checkpoint``
return with each checkpoint, from the checkpoint before it. A ``RestoreKit``
keeps it with the note and the journal; ``kit=`` takes it.
Each step is checked against the root the step before established,
starting from the root of the stored tree of size ``m``, and the last must
end at the checkpoint's root: then the first ``m`` entries are proven, and
``m`` must be at most ``R``. The root a proof carries is never trusted;
only the stored tree's root at ``m`` and the signed root at ``C`` are.

The checkpoint's other signed checkpoints recorded in the restored chain
prove nothing more: two checkpoints of one origin are consistent only if
the signer never signed a fork, which is trust in the signer, not a proof.

Erasing again
-------------

Only a checkpoint whose signatures are trusted (as ``record_checkpoint``
checks them: a known key, valid at the checkpoint's size) and a journal
whose commitment its journal line states are used; a checkpoint without a
journal line erases nothing again. At or below the restored size, the
chain still holds the receipts up to the checkpoint's size, so the journal
line must commit to their journal, which the function builds and checks:
nothing is erased again there that the chain does not show erased already.
Above it, ``ledger.restored`` carries the journal, so that ``verify`` can
check each re-applied receipt against it. Of the journal's erasures, those whose
target ``seq`` is in the proven-shared prefix must name the entry stored
there (id and incarnation), or the call is refused; each whose target still
has payload and no receipt names it is erased: its payload rows are deleted
and a ``ledger.erased`` receipt is appended, with the original reason code
and a ``reapplies`` attribute naming the original receipt's id. The chain's
current config and precondition are not asked again: the erasure was
checked when it was made, under the config of then, which the restore may
have lost too. Erasures whose target is outside the proven prefix are
returned as ``unproven`` when the entry is still in the chain with
payload, for the host to erase by hand, with ``erase``, if it decides to.
``erase`` checks the current config: when the lost range held a
``ledger.config_changed`` that the erasure's reason code or the
precondition relied on, run ``change_config`` again first.

An erasure made after the kit's checkpoint is in no journal, and its
receipt was lost: its payload is back, and nothing here reports it, not
even ``unproven``. The host keeps a log of erasures off the database, and
a new checkpoint and kit after erasures, and erases again by hand what the
log lists after the newest kit.

The receipts follow ``ledger.restored`` in the same call, so they are
consecutive and the entry counts them; a later journal lists them as
erasures of the chain.

Calling it again
----------------

The same note recorded again in the incarnation it explained returns the
entry holding it, with ``created`` false, and appends and erases nothing,
also when two transactions record it at once. Another note, or the same
note after another restore that detection saw, records another restore;
when the current incarnation holds a ``ledger.restored`` already, that
starts a new one. A ``ledger.maintenance`` entry does not count here.
So record the newest kit first, once (older kits' steps go in ``proof``):
a second call with another note records a second restore, and its
restored size is the chain's current size unless ``restored_size`` says
what the backup held.
"""

from __future__ import annotations

import enum
import hmac
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from sqlalchemy import Connection, select, text
from sqlalchemy.exc import DBAPIError

from audit_trail import _pg
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import b64, is_int
from audit_trail.integrity._history import KeyHistory
from audit_trail.integrity._sign import SignatureVerifier
from audit_trail.ledger import _migrations, _schema
from audit_trail.ledger._anchor import CheckpointRefusedError, trusted_checkpoint
from audit_trail.ledger._append import LedgerBusyError, _head, _lock_timeout
from audit_trail.ledger._checkpoint import LedgerCheckpoint
from audit_trail.ledger._display import readable_repr
from audit_trail.ledger._entry import ERASED, REAPPLIES, Head
from audit_trail.ledger._journal import JournalErasure, LedgerJournal
from audit_trail.ledger._kit import RestoreKit
from audit_trail.ledger._permissions import explains_permissions
from audit_trail.ledger._proof import ConsistencyProof
from audit_trail.ledger._read import read_positions, read_state
from audit_trail.ledger._schema import LedgerTables
from audit_trail.ledger._tree import frontier_positions, tree_root

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection

_NO_DATA_FOUND = "P0002"
_INVALID_PARAMETER_VALUE = "22023"

_OLDER_KITS = (
    "if the restore went below the size the proof starts at, pass the proof "
    "steps of older kits through proof=, ahead of this one's"
)


class _Unset(enum.Enum):
    UNSET = enum.auto()


_UNSET = _Unset.UNSET


class RestoreRefusedError(CheckpointRefusedError):
    """A restore was not recorded; nothing was written or erased.

    The message says why: the checkpoint is unsigned, signed outside a key
    window or of another chain, the journal is not the one it commits to,
    the proof does not lead to it, it is not of the chain's history from
    before the restore, or the journal names another entry than the proven
    prefix holds. When the function refused it, the transaction is aborted:
    roll it back.
    """


@dataclass(frozen=True)
class RecordedRestore:
    """What ``record_restore`` stored.

    Attributes:
        seq: The ``seq`` of the ``ledger.restored`` entry.
        incarnation: The incarnation it explains, its own.
        leaf_hash: Its leaf hash.
        checkpoint: The checkpoint, with its signatures.
        created: ``False`` when the same note explained this incarnation
            already and this is that entry; nothing was appended or erased.
        started: Whether the entry started its incarnation (detection was
            off or missed the restore), rather than explaining one that
            restore detection started.
        restored_size: The size the restore brought the chain back to.
        lost: The ``seq`` range ``(first, last)`` above the restored size
            that the checkpoint knew; ``None`` when it is not above it.
        proven_size: The proven-shared prefix: its entries are proven to be
            the checkpoint's; 0 when nothing is.
        reapplied: The journal's erasures applied again by this call.
        unproven: The journal's erasures whose target is in the chain with
            payload, outside the proven prefix: not applied again.
        head: The head after the last entry appended; ``None`` when nothing
            was.
    """

    seq: int
    incarnation: int
    leaf_hash: bytes
    checkpoint: LedgerCheckpoint
    created: bool
    started: bool
    restored_size: int
    lost: tuple[int, int] | None
    proven_size: int
    reapplied: tuple[JournalErasure, ...]
    unproven: tuple[JournalErasure, ...]
    head: Head | None

    def __repr__(self) -> str:
        return readable_repr(self)


@explains_permissions
def record_restore(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    checkpoint_note: LedgerCheckpoint | str | None = None,
    *,
    journal: LedgerJournal | str | _Unset | None = _UNSET,
    kit: RestoreKit | str | None = None,
    verifier: SignatureVerifier,
    key_history: KeyHistory,
    proof: ConsistencyProof | Iterable[ConsistencyProof] = (),
    restored_size: int | None = None,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> RecordedRestore:
    """Record a database restore in a chain, and erase again what it lost.

    The operator runs it as the ledger owner after a restore, as a step of
    the restore runbook, with the newest signed checkpoint kept off the
    database, its journal and its proof: its ``RestoreKit`` as ``kit``, or
    each as its own argument. Record the newest kit first: a second call
    with another note records a second restore (pass ``restored_size``).
    Appends before it are fine. Erasures made after the kit's checkpoint
    are not erased again or reported: erase them again from your own log.
    See ``audit_trail.ledger._restore`` for what is proven and what is
    erased again. Before it writes, it checks:

    - the note reads as a ledger checkpoint of this chain, signed, every
      signature of a key ``verifier`` knows verifies, and each such key is
      valid at the checkpoint's size in ``key_history``;
    - the journal, when given, is the one the checkpoint's journal line
      commits to, of this chain at the checkpoint's size;
    - each step of ``proof`` leads from the root the step before
      established, the first from the stored tree's root at its old size,
      and the last ends at the checkpoint's root.

    A role granted ``EXECUTE`` on the function can call it with any note;
    ``verify`` fails a ``ledger.restored`` entry whose checkpoint is not
    signed by a trusted key, given ``verifier`` and ``key_history``, and
    each re-applied receipt that is not in the journal the checkpoint
    commits to.

    Then ``audit_ledger_record_restore``, a ``SECURITY DEFINER`` function,
    takes the chain's lock (after restore detection, as an append does),
    works out the incarnation, the restored size and the proven prefix,
    checks what it can again in SQL, and appends ``ledger.restored`` and
    the re-applied receipts.

    Runs in the connection's current transaction; the caller commits. Only
    the owner of the ledger functions may call it, unless ``EXECUTE`` on
    ``audit_ledger_record_restore`` is granted separately: it deletes
    payload, and the function cannot check signatures.

    Args:
        conn: Connection to run on.
        tables: The ledger tables.
        chain: The chain.
        checkpoint_note: The signed checkpoint, or its note text; not with
            ``kit``.
        journal: The checkpoint's journal (``LedgerJournal`` or its
            ``to_json()`` text), or ``None`` to erase nothing again;
            required without ``kit``, not with it.
        kit: The checkpoint's ``RestoreKit``, or its ``to_json()`` text, in
            place of ``checkpoint_note`` and ``journal``: its note, its
            journal and its proof steps.
        verifier: Checks the note's signatures.
        key_history: The window of each key, by chain ``seq``.
        proof: Consistency proofs taken before the restore, from a size the
            chain still holds to the checkpoint's size, one or a chain of
            them in order; none proves nothing above the restored size.
            With ``kit``, the steps before the kit's own, such as an older
            kit's, when the restore went below where the kit's proof
            starts.
        restored_size: The size the restore brought the chain back to, when
            restore detection did not see it and appends followed it: without
            it, the chain's size is taken, and a checkpoint at or below that
            size is refused as not the chain's. When detection started the
            incarnation, it must be the size before.
        actor: The ``actor`` of the entries appended.
        lock_timeout: The ``lock_timeout`` for the call; ``None`` keeps the
            transaction's. It bounds each lock wait, not the whole call.

    Returns:
        The ``ledger.restored`` entry, what it records, and the erasures.

    Raises:
        NoteError: The note is not a ledger checkpoint (``MALFORMED``), a
            signature does not verify (``BAD_SIGNATURE``), or none is of a
            key the verifier knows (``UNKNOWN_KEY``).
        RestoreRefusedError: A check refused it, or the kit's text is not a
            restore kit.
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: The chain name is refused, the connection is in
            ``AUTOCOMMIT``, or there is no such chain.
        TypeError: An argument has the wrong type, or ``kit`` is given with
            ``checkpoint_note`` or ``journal``, or neither is given.
    """
    _schema.check_chain(chain)
    checkpoint_note, journal, proof = _arguments(checkpoint_note, journal, kit, proof)
    checkpoint = trusted_checkpoint(
        checkpoint_note, chain, verifier, key_history, RestoreRefusedError
    )
    kept = _journal_of(journal, checkpoint)
    steps = _steps(proof, chain, checkpoint)
    if restored_size is not None and (not is_int(restored_size) or restored_size < 1):
        raise TypeError("restored_size must be a positive int")
    if actor is not None and not isinstance(actor, str):
        raise TypeError("actor must be a str")
    _pg.check_transactional(conn, "record_restore")
    proven_size, proven_root, proof_json = _proven(
        conn, tables, chain, checkpoint, steps
    )
    function = _migrations.function_name(tables, _schema.RECORD_RESTORE_FUNCTION)
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root, created FROM "
        f"{function}(CAST(:chain AS text), CAST(:note AS text), "
        "CAST(:journal AS text), CAST(:restored AS bigint), "
        "CAST(:proven AS bigint), CAST(:proven_root AS bytea), "
        "CAST(:proof AS text), CAST(:actor AS text))"
    )
    parameters = {
        "chain": chain,
        "note": checkpoint.to_note(),
        "journal": None if kept is None else kept.to_json(),
        "restored": restored_size,
        "proven": proven_size,
        "proven_root": proven_root,
        "proof": proof_json,
        "actor": actor,
    }
    with _lock_timeout(conn, lock_timeout):
        try:
            rows = conn.execute(statement, parameters).all()
        except DBAPIError as exc:
            if _pg.is_sqlstate(exc, _pg.LOCK_NOT_AVAILABLE):
                raise LedgerBusyError(
                    f"ledger chain {chain!r} is busy: its lock was not granted "
                    "within lock_timeout"
                ) from exc
            if _pg.is_sqlstate(exc, _NO_DATA_FOUND):
                raise ValueError(f"there is no ledger chain named {chain!r}") from exc
            if _pg.is_sqlstate(
                exc, _pg.OBJECT_NOT_IN_PREREQUISITE_STATE
            ) or _pg.is_sqlstate(exc, _INVALID_PARAMETER_VALUE):
                raise RestoreRefusedError(_message(exc)) from exc
            raise
    return _recorded(conn, tables, chain, checkpoint, kept, rows)


@explains_permissions
async def arecord_restore(
    conn: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    checkpoint_note: LedgerCheckpoint | str | None = None,
    *,
    journal: LedgerJournal | str | _Unset | None = _UNSET,
    kit: RestoreKit | str | None = None,
    verifier: SignatureVerifier,
    key_history: KeyHistory,
    proof: ConsistencyProof | Iterable[ConsistencyProof] = (),
    restored_size: int | None = None,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> RecordedRestore:
    """Async ``record_restore``, on an ``AsyncConnection``; the same arguments."""
    return await conn.run_sync(
        lambda sync_conn: record_restore(
            sync_conn,
            tables,
            chain,
            checkpoint_note,
            journal=journal,
            kit=kit,
            verifier=verifier,
            key_history=key_history,
            proof=proof,
            restored_size=restored_size,
            actor=actor,
            lock_timeout=lock_timeout,
        )
    )


def _arguments(
    checkpoint_note: LedgerCheckpoint | str | None,
    journal: LedgerJournal | str | _Unset | None,
    kit: RestoreKit | str | None,
    proof: ConsistencyProof | Iterable[ConsistencyProof],
) -> tuple[
    LedgerCheckpoint | str,
    LedgerJournal | str | None,
    ConsistencyProof | Iterable[ConsistencyProof],
]:
    """The note, journal and proof, from a kit or from the arguments."""
    if kit is None:
        if checkpoint_note is None:
            raise TypeError("give checkpoint_note and journal, or kit")
        if journal is _UNSET:
            raise TypeError(
                "journal is required with checkpoint_note: the checkpoint's "
                "journal, or None to erase nothing again"
            )
        return checkpoint_note, journal, proof
    if checkpoint_note is not None or journal is not _UNSET:
        raise TypeError("kit holds the note and the journal; give neither with it")
    if isinstance(kit, str):
        try:
            kit = RestoreKit.from_json(kit)
        except ValueError as exc:
            raise RestoreRefusedError(str(exc)) from None
    if not isinstance(kit, RestoreKit):
        raise TypeError("kit must be a RestoreKit or its JSON text")
    before = (proof,) if isinstance(proof, ConsistencyProof) else tuple(proof)
    return kit.checkpoint, kit.journal, (*before, *kit.proof)


def _journal_of(
    journal: LedgerJournal | str | None, checkpoint: LedgerCheckpoint
) -> LedgerJournal | None:
    """The journal, checked against the checkpoint's commitment."""
    if journal is None:
        return None
    if isinstance(journal, str):
        try:
            journal = LedgerJournal.from_json(journal)
        except ValueError as exc:
            raise RestoreRefusedError(str(exc)) from None
    if not isinstance(journal, LedgerJournal):
        raise TypeError("journal must be a LedgerJournal, its JSON text, or None")
    if checkpoint.journal is None:
        raise RestoreRefusedError(
            "the checkpoint commits to no journal; give journal=None"
        )
    if journal.chain != checkpoint.chain or journal.size != checkpoint.size:
        raise RestoreRefusedError(
            f"the journal is of chain {journal.chain!r} at size {journal.size}, not "
            f"of the checkpoint's {checkpoint.chain!r} at {checkpoint.size}"
        )
    if not hmac.compare_digest(journal.commitment, checkpoint.journal):
        raise RestoreRefusedError(
            "the journal is not the one the checkpoint's journal line commits to"
        )
    return journal


def _steps(
    proof: ConsistencyProof | Iterable[ConsistencyProof],
    chain: str,
    checkpoint: LedgerCheckpoint,
) -> tuple[ConsistencyProof, ...]:
    """The proof steps, checked for shape: contiguous, up to the checkpoint."""
    steps = (proof,) if isinstance(proof, ConsistencyProof) else tuple(proof)
    if not steps:
        return ()
    if any(not isinstance(s, ConsistencyProof) for s in steps):
        raise TypeError("proof must be ConsistencyProof values")
    previous = steps[0].old_size
    if not is_int(previous) or previous < 1:
        raise RestoreRefusedError("the proof starts at a size below 1")
    for step in steps:
        if step.chain != chain:
            raise RestoreRefusedError(f"a proof step is of chain {step.chain!r}")
        if (
            step.old_size != previous
            or not is_int(step.new_size)
            or step.new_size <= previous
        ):
            raise RestoreRefusedError(
                "the proof steps do not go up from one size to the next"
            )
        previous = step.new_size
    if previous != checkpoint.size:
        raise RestoreRefusedError(
            f"the proof ends at size {previous}, not the checkpoint's {checkpoint.size}"
        )
    return steps


def _proven(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    checkpoint: LedgerCheckpoint,
    steps: Sequence[ConsistencyProof],
) -> tuple[int, bytes | None, str | None]:
    """The size, stored root and proof JSON the steps prove; ``(0, None,
    None)`` without steps.

    The stored tree's root at the first step's old size is the start; each
    step must lead from the root established before it to its new root, the
    last to the checkpoint's root. Stored nodes below a size the chain
    holds never change, so the function finds the same root under the lock.
    """
    if not steps:
        return 0, None, None
    size = steps[0].old_size
    if size > read_state(conn, tables, chain).size:
        raise RestoreRefusedError(
            f"the proof starts at size {size}, above the chain's; {_OLDER_KITS}"
        )
    positions = frontier_positions(size)
    stored = read_positions(conn, tables, chain, positions)
    if len(stored) != len(positions):
        raise RestoreRefusedError(
            f"chain {chain!r} lacks a stored node of its tree of size {size}"
        )
    start = tree_root(lambda level, index: stored[level, index], size)
    root = start
    out: list[dict[str, Any]] = []
    for number, step in enumerate(steps, start=1):
        new_root = checkpoint.root if number == len(steps) else step.new_root
        if not step.verify(root, new_root):
            raise RestoreRefusedError(
                f"the proof does not lead from the chain's tree of size {size} to "
                f"the checkpoint's root; {_OLDER_KITS}"
            )
        out.append(
            {
                "path": [b64(h) for h in step.path],
                "root": b64(new_root),
                "size": step.new_size,
            }
        )
        root = new_root
    return size, start, canonical(out).decode()


def _recorded(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    checkpoint: LedgerCheckpoint,
    journal: LedgerJournal | None,
    rows: Sequence[Any],
) -> RecordedRestore:
    first = rows[0]
    created = bool(first.created)
    entry = tables.entry
    seqs = [int(row.seq) for row in rows]
    stored = {
        int(row.seq): row
        for row in conn.execute(
            select(entry.c.seq, entry.c.type, entry.c.attributes).where(
                entry.c.chain == chain, entry.c.seq.in_(seqs)
            )
        )
    }
    attributes = stored[seqs[0]].attributes
    lost = attributes["lost"]
    proven = attributes["proven"]
    proven_size = 0 if proven is None else int(proven["size"])
    items = () if journal is None else journal.erasures
    by_receipt = {str(item.receipt_id): item for item in items}
    marks = [stored[seq].attributes.get(REAPPLIES) for seq in seqs[1:]]
    reapplied = tuple(by_receipt[mark] for mark in marks if mark in by_receipt)
    return RecordedRestore(
        seq=seqs[0],
        incarnation=int(first.incarnation),
        leaf_hash=bytes(first.leaf_hash),
        checkpoint=checkpoint,
        created=created,
        started=_started(conn, tables, chain, seqs[0], int(first.incarnation)),
        restored_size=int(attributes["restored_size"]),
        lost=None if lost is None else (int(lost[0]), int(lost[1])),
        proven_size=proven_size,
        reapplied=reapplied,
        unproven=_unproven(conn, tables, chain, items, proven_size),
        head=_head(tuple(rows[-1])[:5]) if created else None,
    )


def _started(
    conn: Connection, tables: LedgerTables, chain: str, seq: int, incarnation: int
) -> bool:
    """Whether the entry at ``seq`` is the first of its incarnation."""
    entry = tables.entry
    previous = conn.execute(
        select(entry.c.incarnation).where(
            entry.c.chain == chain, entry.c.seq == seq - 1
        )
    ).scalar_one_or_none()
    return previous is not None and int(previous) != incarnation


def _unproven(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    items: Iterable[JournalErasure],
    proven_size: int,
) -> tuple[JournalErasure, ...]:
    """The erasures outside the proven prefix whose target is in the chain,
    with payload, and named by no receipt."""
    outside = [item for item in items if item.seq > proven_size]
    if not outside:
        return ()
    entry, payload = tables.entry, tables.payload
    held = {
        (uuid.UUID(str(row.entry_id)), int(row.seq), int(row.incarnation))
        for row in conn.execute(
            select(entry.c.entry_id, entry.c.seq, entry.c.incarnation)
            .where(
                entry.c.chain == chain,
                entry.c.entry_id.in_([item.entry_id for item in outside]),
            )
            .where(
                select(payload.c.seq)
                .where(payload.c.chain == chain, payload.c.seq == entry.c.seq)
                .exists()
            )
        )
    }
    named = {
        str(value)
        for value in conn.execute(
            select(entry.c.attributes["entry_id"].astext).where(
                entry.c.chain == chain, entry.c.type == ERASED
            )
        ).scalars()
    }
    return tuple(
        item
        for item in outside
        if (item.entry_id, item.seq, item.incarnation) in held
        and str(item.entry_id) not in named
    )


def _message(exc: DBAPIError) -> str:
    """The server's message, without the driver's decorations."""
    diag = getattr(exc.orig, "diag", None)
    message = getattr(diag, "message_primary", None)
    return str(message) if message else str(exc.orig)
