"""Ledger checkpoints in two phases, so that signing holds no lock.

``prepare_checkpoint`` reads a committed head that verified (now, or in a
report the host kept) and returns its unsigned statement, leaving the
connection with no transaction open. The host signs it at its own pace, a
person typing a PIN, say. ``record_checkpoint`` then checks the signatures
against the key history and the head against the tree, and appends a
``ledger.checkpoint`` entry holding the note, once per note.

Entries appended between the two are not covered: the checkpoint names the
head as it was. A head from before an incarnation started is refused at
both steps, as integrity refuses a head from before a fork.

What to keep off the database
-----------------------------

Both steps return, besides the checkpoint, the consistency proof from the
newest checkpoint recorded before it (the newest ``ledger.checkpoint`` entry
at or below the checkpoint's size, by default) to the checkpoint. After a
restore to a size between the two checkpoints, the restored database lacks
the nodes such a proof needs (``_restore``), and without it the erasures the
restore lost come back as ``unproven``. So keep, for every checkpoint, the
signed note, its journal and this proof together, off the database: the
``RestoreKit`` of ``PreparedCheckpoint.kit(note)`` or
``RecordedCheckpoint.kit``, as ``to_json()``. ``record_restore(kit=...)``
reads it back.
"""

from __future__ import annotations

import hmac
import inspect
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from audit_trail import _pg
from audit_trail.integrity._checkpoint import check_extensions
from audit_trail.integrity._codec import is_int
from audit_trail.integrity._history import KeyHistory
from audit_trail.integrity._journal import check_idle
from audit_trail.integrity._note import NoteError
from audit_trail.integrity._sign import SignatureVerifier
from audit_trail.ledger import _entry, _migrations, _schema
from audit_trail.ledger._append import LedgerBusyError, _head, _lock_timeout
from audit_trail.ledger._checkpoint import (
    LedgerCheckpoint,
    check_host_origin,
    checkpoint_origin,
    split_origin,
)
from audit_trail.ledger._display import readable_repr
from audit_trail.ledger._entry import CHECKPOINT, ERASED, Entry, Head
from audit_trail.ledger._journal import LedgerJournal, journal_of
from audit_trail.ledger._kit import RestoreKit, kit_of
from audit_trail.ledger._permissions import explains_permissions
from audit_trail.ledger._proof import ConsistencyProof, serve_consistency
from audit_trail.ledger._read import (
    read_latest_of_types,
    read_of_type_after,
    read_state,
    reading,
)
from audit_trail.ledger._schema import LedgerTables
from audit_trail.ledger._verify import LedgerFinding, LedgerHead, LedgerReport
from audit_trail.ledger._verify_db import head_mismatch
from audit_trail.ledger._verify_db import verify as verify_chain

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection

_NO_DATA_FOUND = "P0002"
_READ_ROWS = 2_000


class CheckpointRefusedError(ValueError):
    """A checkpoint was not prepared or not recorded; nothing was written.

    Attributes:
        report: For ``prepare_checkpoint``, the verification that has
            failures or whose head is not a head of the chain as it is now;
            ``None`` otherwise.
    """

    def __init__(self, message: str, report: LedgerReport | None = None) -> None:
        super().__init__(message)
        self.report = report


@dataclass(frozen=True)
class PreparedCheckpoint:
    """What ``prepare_checkpoint`` returns.

    Attributes:
        checkpoint: The unsigned checkpoint: sign ``checkpoint.text`` with
            any C2SP note signer, or call ``checkpoint.signed([signer])``.
        journal: The erasure journal the checkpoint commits to, or ``None``.
            Keep its ``to_json()`` with the signed note, off the database.
        report: The verification the checkpoint rests on.
        proof: The consistency proof from the newest checkpoint recorded
            before (or ``since_size``) to this one, from the stored nodes;
            ``None`` when there is none. Keep it with the signed note.
    """

    checkpoint: LedgerCheckpoint
    journal: LedgerJournal | None
    report: LedgerReport
    proof: ConsistencyProof | None = None

    def __repr__(self) -> str:
        return readable_repr(self)

    def kit(self, signed_note: LedgerCheckpoint | str) -> RestoreKit:
        """The restore kit of the checkpoint once signed: the signed note,
        the journal and the proof. Keep its ``to_json()`` off the database.

        Args:
            signed_note: The checkpoint signed, or its note text.

        Raises:
            ValueError: The note is not this checkpoint (its text differs).
            NoteError: The note is not a ledger checkpoint.
        """
        signed = (
            signed_note
            if isinstance(signed_note, LedgerCheckpoint)
            else LedgerCheckpoint.from_note(signed_note)
        )
        if signed.text != self.checkpoint.text:
            raise ValueError("the signed note is not the prepared checkpoint")
        return kit_of(signed, self.journal, self.proof)


@dataclass(frozen=True)
class RecordedCheckpoint:
    """What ``record_checkpoint`` stored.

    Attributes:
        seq: The ``seq`` of the ``ledger.checkpoint`` entry holding the note.
        incarnation: That entry's incarnation.
        leaf_hash: That entry's leaf hash.
        checkpoint: The checkpoint, with its signatures.
        created: ``False`` when the same note was recorded before and this
            is the entry that holds it.
        head: The head after the entry, when this call appended it;
            ``None`` when it was recorded before.
        journal: The journal the checkpoint commits to, or ``None`` when it
            has no journal line.
        proof: The consistency proof from the newest checkpoint recorded
            before (or ``since_size``) to this one; ``None`` when there is
            none. ``prepare_checkpoint`` returns the same one.
    """

    seq: int
    incarnation: int
    leaf_hash: bytes
    checkpoint: LedgerCheckpoint
    created: bool
    head: Head | None
    journal: LedgerJournal | None = None
    proof: ConsistencyProof | None = None

    def __repr__(self) -> str:
        return readable_repr(self)

    @property
    def kit(self) -> RestoreKit:
        """The restore kit: the signed note, the journal and the proof.

        Keep its ``to_json()`` off the database, with the backups; after a
        restore, give it to ``record_restore(kit=...)``.
        """
        return kit_of(self.checkpoint, self.journal, self.proof)


def _verify_options(
    *,
    since: LedgerReport | None = None,
    chunk_rows: int | None = None,
    verifier: SignatureVerifier | None = None,
    key_history: KeyHistory | None = None,
) -> dict[str, Any]:
    """The arguments of ``verify`` that ``prepare_checkpoint(verify=...)`` takes."""
    options: dict[str, Any] = {
        "since": since,
        "verifier": verifier,
        "key_history": key_history,
    }
    if chunk_rows is not None:
        options["chunk_rows"] = chunk_rows
    return options


@explains_permissions
def prepare_checkpoint(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    *,
    origin: str,
    verify: Mapping[str, Any] | None = None,
    verified: LedgerReport | None = None,
    journal: bool = False,
    extensions: Iterable[str] = (),
    since_size: int | None = None,
) -> PreparedCheckpoint:
    """The unsigned checkpoint of a head of the chain that verified.

    The first half of a checkpoint whose signer takes its time: sign the
    result, then give the note to ``record_checkpoint``. Only committed data
    is read, in short ``READ ONLY`` transactions; nothing is written, no
    lock is taken, and the connection is left with no transaction open.

    Give exactly one of:

    - ``verify``: run ``verify`` now, with these keyword arguments of it
      (``{}`` for none), and prepare for the head it verified;
    - ``verified``: the report of an earlier ``verify``, such as a long run
      the host stored. It must have no failures, and its head must still be
      a head of the chain: the stored frontier of its size must give its
      root, and a consistency proof from the stored nodes must lead from it
      to the current root. The checkpoint is for that head, not a newer
      one; ``verify(since=report)`` brings a report up to date quickly.

    Either way the head must be in the chain's current incarnation: a head
    from before an incarnation started is refused.

    Args:
        conn: A connection that can read the ledger tables, not in a
            transaction.
        tables: The ledger tables.
        chain: The chain.
        origin: The host origin, a schema-less URL such as
            ``audit.example.org/ledger``: 1 to 200 printable ASCII
            characters without space or ``+``, not ending in ``/``. The
            checkpoint's origin is ``<origin>/<chain>/i<incarnation>``.
        verify: Keyword arguments for ``verify``: ``since``, ``chunk_rows``,
            ``verifier`` and ``key_history``.
        verified: The report of an earlier ``verify`` of this chain.
        journal: Commit to the erasure journal at the head's size: every
            ``ledger.erased`` receipt up to it (``LedgerJournal``). It is
            returned with the checkpoint; keep it with the signed note.
        extensions: The host's lines after the statement, signed with it,
            as integrity's checkpoints take them.
        since_size: The size the returned consistency proof starts from, in
            ``[1, size)``; by default the size of the newest checkpoint
            recorded at or below the head's size, and no proof when there
            is none.

    Returns:
        The unsigned checkpoint, the journal, the report and the proof.
        Sign the checkpoint, then keep ``kit(note).to_json()`` off the
        database: see "What to keep off the database" in
        ``audit_trail.ledger._anchor``.

    Raises:
        CheckpointRefusedError: The verification has failures, or its head
            is not a head of the chain as it is now, or is from before an
            incarnation started (``report`` holds the report).
        ValueError: Both or neither of ``verify`` and ``verified``, an
            unknown ``verify`` argument, an invalid origin or extension
            line, a report of another chain, a connection in a transaction,
            or as ``verify``.
    """
    _schema.check_chain(chain)
    check_host_origin(origin)
    lines = check_extensions(extensions)
    if not isinstance(journal, bool):
        raise TypeError("journal must be a bool")
    _check_since(since_size)
    if (verify is None) == (verified is None):
        raise ValueError("give either verify or verified")
    check_idle(conn, "prepare_checkpoint")
    if verify is not None:
        allowed = inspect.signature(_verify_options).parameters
        unknown = sorted(set(verify) - set(allowed))
        if unknown:
            raise ValueError(f"verify takes no argument {', '.join(unknown)}")
        report = verify_chain(conn, tables, chain, **_verify_options(**verify))
    else:
        if not isinstance(verified, LedgerReport):
            raise ValueError("verified is a LedgerReport")
        report = verified
    if report.chain != chain:
        raise ValueError(f"the report is of chain {report.chain!r}, not {chain!r}")
    if report.failures:
        kinds = ", ".join(sorted({str(f.kind) for f in report.failures}))
        raise CheckpointRefusedError(
            f"the verification has {len(report.failures)} failures ({kinds})", report
        )
    head = report.head
    if head.size < 1:  # pragma: no cover - a chain starts with one entry
        raise CheckpointRefusedError("the report's head is empty", report)
    with _pg.read_only(conn):
        state = read_state(conn, tables, chain)
        found = head_mismatch(conn, tables, chain, state, head, False)
        if isinstance(found, LedgerFinding):
            raise CheckpointRefusedError(
                f"the report's head (size {head.size}) is not a head of the chain "
                "as it is now",
                report,
            )
        if state.incarnation != head.incarnation:
            raise CheckpointRefusedError(
                _before_incarnation(head, state.incarnation), report
            )
        built = (
            read_journal(conn, tables, chain, head.size, own=False) if journal else None
        )
        proof = restore_proof(conn, tables, chain, head.size, since_size)
    checkpoint = LedgerCheckpoint(
        checkpoint_origin(origin, chain, head.incarnation),
        head.size,
        head.root,
        journal=None if built is None else built.commitment,
        extensions=lines,
    )
    return PreparedCheckpoint(checkpoint, built, report, proof)


def _before_incarnation(head: LedgerHead, incarnation: int) -> str:
    return (
        f"the head (size {head.size}) is in incarnation {head.incarnation}, "
        f"from before incarnation {incarnation} started; a checkpoint of it "
        "cannot be taken now"
    )


@explains_permissions
async def aprepare_checkpoint(
    conn: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    *,
    origin: str,
    verify: Mapping[str, Any] | None = None,
    verified: LedgerReport | None = None,
    journal: bool = False,
    extensions: Iterable[str] = (),
    since_size: int | None = None,
) -> PreparedCheckpoint:
    """Async ``prepare_checkpoint``, on an ``AsyncConnection``; the same arguments."""
    return await conn.run_sync(
        lambda sync_conn: prepare_checkpoint(
            sync_conn,
            tables,
            chain,
            origin=origin,
            verify=verify,
            verified=verified,
            journal=journal,
            extensions=extensions,
            since_size=since_size,
        )
    )


@explains_permissions
def record_checkpoint(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    signed_note: LedgerCheckpoint | str,
    *,
    verifier: SignatureVerifier,
    key_history: KeyHistory,
    actor: str | None = None,
    lock_timeout: str | None = None,
    since_size: int | None = None,
) -> RecordedCheckpoint:
    """Append a signed checkpoint to its chain as ``ledger.checkpoint``, once.

    The second half of ``prepare_checkpoint``. Before it writes, it checks:

    - the note reads as a ledger checkpoint, and is signed;
    - every signature of a key ``verifier`` knows verifies, at least one
      does, and each of those keys is valid at the checkpoint's size in
      ``key_history`` (windows are in chain ``seq``);
    - the origin names this chain;
    - a journal line states the commitment of the journal of the chain's
      receipts up to the size.

    Then ``audit_ledger_record_checkpoint``, a ``SECURITY DEFINER``
    function, takes the chain's lock (after restore detection, as an append
    does) and checks again what it can in SQL: that the size is at most the
    chain's, that the origin's incarnation is the chain's and the entry at
    the size is in it (a head from before an incarnation started is
    refused), and that the root is the root of the tree of that size, from
    the stored nodes. It appends the entry, whose ``attributes`` are
    ``{"note": <the note>}``.

    The same note, byte for byte, recorded again returns the entry holding
    it and appends nothing, also when two transactions record it at once:
    the second waits for the chain's lock and then finds the first's entry.
    The same head with other signatures (a cosignature added) is another
    note, and another entry.

    Runs in the connection's current transaction, under the chain's lock,
    as ``append_many`` does; the caller commits. The application role may
    call it (``ledger_grant_statements``).

    Args:
        conn: Connection to run on.
        tables: The ledger tables.
        chain: The chain.
        signed_note: The signed checkpoint, or its note text.
        verifier: Checks the note's signatures.
        key_history: The window of each key, by chain ``seq``.
        actor: The ``actor`` of the entry.
        lock_timeout: The ``lock_timeout`` for the call; ``None`` keeps the
            transaction's.
        since_size: As ``prepare_checkpoint``'s: where the returned proof
            starts.

    Returns:
        The entry holding the note, whether this call appended it, the
        journal and the consistency proof from the checkpoint before. Keep
        ``kit.to_json()`` off the database.

    Raises:
        NoteError: The note is not a ledger checkpoint (``MALFORMED``), a
            signature does not verify (``BAD_SIGNATURE``), or none is of a
            key the verifier knows (``UNKNOWN_KEY``).
        CheckpointRefusedError: The note is unsigned, a key is outside its
            window, the origin names another chain or incarnation, the head
            is above the chain's size, from before an incarnation started
            or has another root, or the journal does not match (the
            transaction is then aborted when the function refused it).
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: The chain name is refused, the connection is in
            ``AUTOCOMMIT``, or there is no such chain.
    """
    _schema.check_chain(chain)
    _check_since(since_size)
    checkpoint = trusted_checkpoint(signed_note, chain, verifier, key_history)
    _pg.check_transactional(conn, "record_checkpoint")
    note = checkpoint.to_note()
    built: LedgerJournal | None = None
    if checkpoint.journal is not None:
        current = read_state(conn, tables, chain).size
        if checkpoint.size <= current:
            built = read_journal(conn, tables, chain, checkpoint.size, own=False)
            if not hmac.compare_digest(built.commitment, checkpoint.journal):
                raise CheckpointRefusedError(
                    "the checkpoint's journal line does not commit to the chain's "
                    f"receipts up to size {checkpoint.size}"
                )
    body = _entry.encode_entry(
        Entry(_entry.CHECKPOINT, attributes={"note": note}, actor=actor),
        package=True,
    ).body
    function = _migrations.function_name(tables, _schema.RECORD_CHECKPOINT_FUNCTION)
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root, created FROM "
        f"{function}(CAST(:chain AS text), CAST(:body AS bytea))"
    )
    with _lock_timeout(conn, lock_timeout):
        try:
            row = conn.execute(statement, {"chain": chain, "body": body}).one()
        except DBAPIError as exc:
            if _pg.is_sqlstate(exc, _pg.LOCK_NOT_AVAILABLE):
                raise LedgerBusyError(
                    f"ledger chain {chain!r} is busy: its lock was not granted "
                    "within lock_timeout"
                ) from exc
            if _pg.is_sqlstate(exc, _NO_DATA_FOUND):
                raise ValueError(f"there is no ledger chain named {chain!r}") from exc
            if _pg.is_sqlstate(exc, _pg.OBJECT_NOT_IN_PREREQUISITE_STATE):
                raise CheckpointRefusedError(_message(exc)) from exc
            raise
    created = bool(row.created)
    return RecordedCheckpoint(
        seq=int(row.seq),
        incarnation=int(row.incarnation),
        leaf_hash=bytes(row.leaf_hash),
        checkpoint=checkpoint,
        created=created,
        head=_head(tuple(row)[:5]) if created else None,
        journal=built,
        proof=restore_proof(conn, tables, chain, checkpoint.size, since_size),
    )


@explains_permissions
async def arecord_checkpoint(
    conn: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    signed_note: LedgerCheckpoint | str,
    *,
    verifier: SignatureVerifier,
    key_history: KeyHistory,
    actor: str | None = None,
    lock_timeout: str | None = None,
    since_size: int | None = None,
) -> RecordedCheckpoint:
    """Async ``record_checkpoint``, on an ``AsyncConnection``; the same arguments."""
    return await conn.run_sync(
        lambda sync_conn: record_checkpoint(
            sync_conn,
            tables,
            chain,
            signed_note,
            verifier=verifier,
            key_history=key_history,
            actor=actor,
            lock_timeout=lock_timeout,
            since_size=since_size,
        )
    )


def _check_since(since_size: object) -> None:
    if since_size is not None and (not is_int(since_size) or since_size < 1):
        raise TypeError("since_size must be a positive int or None")


def restore_proof(
    conn: Connection,
    tables: LedgerTables,
    chain: str,
    size: int,
    since_size: int | None,
) -> ConsistencyProof | None:
    """The consistency proof a checkpoint of ``size`` is kept with, in the
    caller's transaction: from ``since_size``, or from the size of the
    newest ``ledger.checkpoint`` entry at or below ``size``; ``None`` when
    there is none.

    Raises:
        ValueError: ``since_size`` is not below ``size``.
    """
    if since_size is None:
        newest = read_latest_of_types(
            conn, tables, chain, (CHECKPOINT,), through=size, own=False
        )
        attributes = newest.attributes if newest is not None else None
        note = attributes.get("note") if isinstance(attributes, dict) else None
        try:
            found = LedgerCheckpoint.from_note(note) if isinstance(note, str) else None
        except NoteError:
            found = None
        if found is None or not 1 <= found.size < size:
            return None
        since = found.size
    elif since_size >= size:
        raise ValueError(
            f"since_size {since_size} is not below the checkpoint's size {size}"
        )
    else:
        since = since_size
    return serve_consistency(conn, tables, chain, since, size)


def trusted_checkpoint(
    signed_note: LedgerCheckpoint | str,
    chain: str,
    verifier: SignatureVerifier,
    key_history: KeyHistory,
    refused: type[CheckpointRefusedError] = CheckpointRefusedError,
) -> LedgerCheckpoint:
    """The checkpoint of a note whose signatures are trusted, of ``chain``.

    The note reads as a ledger checkpoint and is signed; every signature of
    a key ``verifier`` knows verifies, at least one does, and each of those
    keys is valid at the checkpoint's size in ``key_history``; the origin
    names ``chain``.

    Raises:
        NoteError: Not a ledger checkpoint, a bad signature, or none of a
            known key.
        CheckpointRefusedError: As ``refused``: unsigned, a key outside its
            window, or another chain.
        TypeError: ``key_history`` is not a ``KeyHistory``.
    """
    if not isinstance(key_history, KeyHistory):
        raise TypeError("key_history must be a KeyHistory")
    checkpoint = (
        signed_note
        if isinstance(signed_note, LedgerCheckpoint)
        else LedgerCheckpoint.from_note(signed_note)
    )
    if not checkpoint.signatures:
        raise refused("the checkpoint is not signed; sign it first")
    for key_id in checkpoint.verify(verifier):
        found = key_history.check(key_id, checkpoint.size)
        if found is not None:
            raise refused(f"the checkpoint is signed outside a key window: {found[1]}")
    _host, named, _incarnation = split_origin(checkpoint.origin)
    if named != chain:
        raise refused(f"the checkpoint's origin names chain {named!r}, not {chain!r}")
    return checkpoint


def _message(exc: DBAPIError) -> str:
    """The server's message, without the driver's decorations."""
    diag = getattr(exc.orig, "diag", None)
    message = getattr(diag, "message_primary", None)
    return str(message) if message else str(exc.orig)


def read_journal(
    conn: Connection, tables: LedgerTables, chain: str, size: int, *, own: bool
) -> LedgerJournal:
    """The journal at ``size``, from the stored receipts."""
    receipts = []
    for receipt in read_of_type_after(
        conn, tables, chain, ERASED, after=0, chunk_rows=_READ_ROWS, own=own
    ):
        if receipt.seq > size:
            break
        receipts.append(receipt)
    return journal_of(chain, size, receipts)


@explains_permissions
def erasure_journal(
    conn: Connection, tables: LedgerTables, chain: str, size: int | None = None
) -> LedgerJournal:
    """The erasure journal of a chain at ``size``.

    The same journal ``prepare_checkpoint(..., journal=True)`` commits to:
    every ``ledger.erased`` receipt with a ``seq`` up to ``size``. Use it to
    get the journal of a checkpoint again, before a restore. It reads in
    short ``READ ONLY`` transactions, or in the connection's when it has
    one.

    Args:
        conn: The connection; a role that can read the ledger tables.
        tables: The ledger tables.
        chain: The chain.
        size: The checkpoint's size; the chain's current size by default.

    Returns:
        The journal.

    Raises:
        ValueError: There is no such chain, or ``size`` is negative or above
            the chain's size.
        TypeError: ``size`` is not an int.
    """
    _schema.check_chain(chain)
    own = not conn.in_transaction()
    with reading(conn, own):
        current = read_state(conn, tables, chain).size
    if size is None:
        size = current
    if not is_int(size):
        raise TypeError("size must be an int")
    if not 0 <= size <= current:
        raise ValueError(f"size {size} is not in [0, {current}]")
    return read_journal(conn, tables, chain, size, own=own)


@explains_permissions
async def aerasure_journal(
    conn: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    size: int | None = None,
) -> LedgerJournal:
    """Async ``erasure_journal``, on an ``AsyncConnection``; the same arguments."""
    return await conn.run_sync(
        lambda sync_conn: erasure_journal(sync_conn, tables, chain, size)
    )
