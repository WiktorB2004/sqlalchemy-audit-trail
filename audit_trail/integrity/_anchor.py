"""Checkpoints and forks against the database.

``export_checkpoint`` appends a ``checkpoint`` block, so the chain records
that an anchor was taken, and returns the checkpoint naming it. Storing it
off the database host is the caller's job: S3 Object Lock in compliance
mode, an RFC 3161 timestamp, or a printed sheet. With
``require_replicated`` it first waits until the synchronous standbys have
flushed the block, so that a failover that loses the newest blocks is not
mistaken for an attack.

``prepare_checkpoint`` and ``record_checkpoint`` split an export in two,
so that signing holds no lock and no transaction: a person may take
seconds to type a PIN. ``prepare_checkpoint`` returns the unsigned
statement of a head that verified (now, or in a report kept from an earlier
run) and leaves the connection idle; the caller signs it at its own pace;
``record_checkpoint`` checks the signatures and the head against the chain,
and appends a ``checkpoint`` block holding the note, once per note.

``declare_fork`` starts a new incarnation of the chain after a restore,
before any writer runs. How it is used depends on how the database came
back:

- PITR, or a base backup started as a primary: transaction ids carry on
  (repeating some, harmlessly, since the blocks after the restore point are
  gone too). The fork has no id window.
- ``pg_dump`` / ``pg_restore`` with ``pg_resetwal --epoch`` (self-hosted):
  the epoch moves the ids above every stored one, so again no id window.
- ``pg_dump`` / ``pg_restore`` on a managed service: ids start low again
  (``XID_REWIND``), and the fork records an id window. Every incarnation's
  blocks select by ``xid`` range and ``id_floor[i] < id <= id_floor[i+1]``.

A fork first seals what the old incarnation left unsealed (the closing
seal), and needs the last good checkpoint, which must still be in the
chain. ``verify`` reports a fork as a ``FORKED`` note, and given a
checkpoint taken after the fork's own but before the fork (in an earlier
incarnation), explains the divergence only when the fork block is signed by
a key it knows. A checkpoint taken after the fork is never explained by it.
"""

from __future__ import annotations

import inspect
import re
import time
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import TYPE_CHECKING, Any, Literal

from sqlalchemy import Connection, Table, desc, func, select, text
from sqlalchemy.exc import OperationalError

from audit_trail import _pg
from audit_trail.integrity import _schema
from audit_trail.integrity._block import (
    TRANSACTION_STREAM,
    SegmentBuilder,
    activity_stream,
    checkpoint_body,
    fork_body,
    parse_body,
    seal_body,
)
from audit_trail.integrity._checkpoint import Checkpoint, check_extensions
from audit_trail.integrity._history import KeyHistory
from audit_trail.integrity._journal import (
    ErasureJournal,
    check_idle,
    check_journal,
)
from audit_trail.integrity._read import read_blocks
from audit_trail.integrity._seal import (
    SealRefusedError,
    block_table,
    current_window,
    future_xid,
    insert_block,
    last_block,
    leaf_rows,
    sealed_horizon,
    sequence_value,
    window_clauses,
)
from audit_trail.integrity._sign import SignatureVerifier, Signer
from audit_trail.integrity._verify import VerificationReport
from audit_trail.integrity._verify_db import (
    clean_head,
    run_verification,
    verify_options,
)
from audit_trail.tables import AuditTables

if TYPE_CHECKING:
    # Sync-only hosts lack greenlet; only the async variants need asyncio.
    from sqlalchemy.ext.asyncio import AsyncConnection

DEFAULT_REPLICATION_TIMEOUT = timedelta(seconds=30)
"""Default wait for the synchronous standbys in ``export_checkpoint``."""

ANCHOR_KINDS = ("genesis", "checkpoint", "fork")
"""Blocks a fork can name as its last good checkpoint, besides the head of a
recorded checkpoint (``record_checkpoint``)."""

NO_STANDBY_GRACE = timedelta(seconds=2)
"""How long ``require_replicated`` waits for a configured synchronous standby
that is not connected (one reconnecting) before ``NO_SYNC_STANDBY``."""

ReplicationProblem = Literal["NO_SYNC_STANDBY", "NOT_REPLICATED", "CHECK_FAILED"]

SyncRule = tuple[Literal["FIRST", "ANY"], int]
"""``(method, num_sync)`` of ``synchronous_standby_names``."""


class ReplicationError(Exception):
    """The checkpoint block was not confirmed by the synchronous standbys.

    The block is in the chain already; no checkpoint was returned. A later
    export, once the standbys are back, writes a new one.

    Attributes:
        reason: ``NO_SYNC_STANDBY``: ``synchronous_standby_names`` is empty,
            or ``pg_stat_replication`` lists fewer standbys with
            ``sync_state`` ``sync`` (``FIRST n``) or ``quorum`` (``ANY n``)
            than it asks for, for longer than a grace of two seconds
            (capped by ``replication_timeout``), or the role cannot see them
            (reading the view needs ``pg_monitor``). An empty setting raises
            at once.
            ``NOT_REPLICATED``: they are listed, but not as many as it asks
            for flushed the block's WAL within the timeout; or the block's
            ``COMMIT``, waiting for them under ``synchronous_commit``, was
            cut off (its backend was terminated) after the block was
            written. ``CHECK_FAILED``: reading the WAL position or the
            standbys failed, or such a cut-off ``COMMIT`` could not be
            checked; the cause is chained.
        seq: The checkpoint block.
        lsn: The WAL position the standbys had to reach; empty when reading
            it failed.
    """

    def __init__(
        self, reason: ReplicationProblem, message: str, *, seq: int, lsn: str
    ) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason: ReplicationProblem = reason
        self.seq = seq
        self.lsn = lsn


def export_checkpoint(
    connection: Connection,
    tables: AuditTables,
    *,
    signer: Signer | None = None,
    require_replicated: bool = False,
    replication_timeout: timedelta = DEFAULT_REPLICATION_TIMEOUT,
    extensions: Iterable[str] = (),
    journal: ErasureJournal | None = None,
) -> Checkpoint:
    """Append a checkpoint block and return the checkpoint that names it.

    Takes the sealer's advisory lock (waiting for a running
    sealer) in a ``READ COMMITTED`` transaction of its own, appends a
    ``checkpoint`` block after the last block, and commits. The statement is
    ``{v, chain, seq, block_hash, xid_to, sealed_at, incarnation}`` of that
    block, framed as a C2SP signed note by ``Checkpoint.to_note``.

    With ``require_replicated``, after the commit it reads
    ``pg_current_wal_insert_lsn()``, at or past the block's commit record,
    and polls ``pg_stat_replication`` until as many synchronous standbys as
    ``synchronous_standby_names`` asks for have flushed that far: the ``n``
    with ``sync_state = 'sync'`` for ``FIRST n`` (or a plain list, ``FIRST
    1``), ``n`` of those with ``quorum`` for ``ANY n``. ``flush_lsn``, not
    ``replay_lsn``: the block is safe once it is on the standby's disk. With
    ``synchronous_commit = on`` and a synchronous standby the commit already
    waited for it; the check matters with ``local`` or ``off``, and with
    quorum setups.

    Args:
        connection: A connection that may insert into the block table, not
            in a transaction and not in ``AUTOCOMMIT`` mode.
        tables: Audit tables built with integrity.
        signer: Signs the block and the note; ``None`` exports the
            statement unsigned (keep it where it cannot be changed).
        require_replicated: Return the checkpoint only once the synchronous
            standbys have flushed the block.
        replication_timeout: How long to wait for that.
        extensions: The application's own lines, added after the statement
            and signed with it; ``Checkpoint.extensions`` gives them back.
            Each is at most 1024 bytes of UTF-8 and reads as what it says
            (``check_extension``): not only whitespace, without control,
            format, private-use or unassigned characters, blank-looking
            letters or line breaks, and not starting with
            ``sqlalchemy-audit-trail/`` in any case. They are not stored in
            the block: keep them with the checkpoint.
        journal: An erasure journal (``erasure_journal``) to commit to: the
            statement becomes version 2, with its commitment. Each block it
            states must be in the chain, with that hash, at or before the
            checkpoint's. Keep the journal with the checkpoint.

    Returns:
        The checkpoint, signed by ``signer`` if given.

    Raises:
        ValueError: The tables were built without integrity, the connection
            is in a transaction or in ``AUTOCOMMIT`` mode, the server is in
            recovery, an extension line is not valid (checked before
            anything is written), or the journal does not match the chain
            (nothing is written).
        SealRefusedError: ``NO_GENESIS``.
        ReplicationError: ``require_replicated``, and the synchronous
            standbys did not confirm the block, or checking them failed;
            any error after the commit is one, with ``seq`` and ``lsn``.
            Also, whatever ``require_replicated``, when the connection is
            lost during the ``COMMIT`` (a terminated backend that waited for
            a synchronous standby): ``NOT_REPLICATED`` with ``seq`` and
            ``lsn`` when the block is written, ``CHECK_FAILED`` with ``seq``
            alone when that cannot be read. A ``COMMIT`` that wrote nothing
            raises its own error.
    """
    lines = check_extensions(extensions)
    block = block_table(tables)
    _pg.check_transactional(connection, "export_checkpoint")
    check_idle(connection, "export_checkpoint")
    committing = False
    try:
        with connection.begin():
            _lock(connection, block)
            seq, digest = _append_checkpoint(connection, block, signer)
            statement = head_at(connection, block, seq)
            assert statement is not None  # just written
            if journal is not None:
                check_journal(connection, block, journal, statement)
                statement = replace(statement, journal=journal.commitment)
            committing = True  # only the COMMIT is left
    except OperationalError as exc:
        if not committing:
            raise
        problem = _cut_commit(connection, block, seq, digest)
        if problem is None:
            raise
        raise problem from exc
    if require_replicated:
        wait_replicated(connection, seq, replication_timeout)
    checkpoint = replace(statement, extensions=lines)
    return checkpoint if signer is None else checkpoint.signed([signer])


async def aexport_checkpoint(
    connection: AsyncConnection,
    tables: AuditTables,
    *,
    signer: Signer | None = None,
    require_replicated: bool = False,
    replication_timeout: timedelta = DEFAULT_REPLICATION_TIMEOUT,
    extensions: Iterable[str] = (),
    journal: ErasureJournal | None = None,
) -> Checkpoint:
    """Async ``export_checkpoint``, on an ``AsyncConnection``; the same arguments.

    Runs ``export_checkpoint`` through ``run_sync``, so ``signer`` runs on
    the event loop: for a signer that waits (a person, a remote service),
    use ``aprepare_checkpoint`` and ``arecord_checkpoint``.

    Raises:
        ValueError: As ``export_checkpoint``.
        SealRefusedError: As ``export_checkpoint``.
        ReplicationError: As ``export_checkpoint``.
    """
    return await connection.run_sync(
        lambda sync_conn: export_checkpoint(
            sync_conn,
            tables,
            signer=signer,
            require_replicated=require_replicated,
            replication_timeout=replication_timeout,
            extensions=extensions,
            journal=journal,
        )
    )


def head_at(connection: Connection, block: Table, seq: int) -> Checkpoint | None:
    """The unsigned statement of a checkpoint naming block ``seq``.

    Read from the chain in the caller's transaction: the block's hash and
    time, the sealed horizon of the newest genesis, seal or fork block at or
    before it, and the incarnation of the newest fork at or before it.
    ``None`` when there is no such block, or no genesis before it.
    """
    found = connection.execute(
        select(block.c.block_hash, block.c.sealed_at).where(block.c.seq == seq)
    ).one_or_none()
    horizon = sealed_horizon(connection, block, upto=seq)
    if found is None or horizon is None:
        return None
    fork = connection.execute(
        select(block.c.body)
        .where(block.c.kind == "fork", block.c.seq <= seq)
        .order_by(block.c.seq.desc())
        .limit(1)
    ).scalar_one_or_none()
    incarnation = 1 if fork is None else int(parse_body(bytes(fork))["incarnation"])
    chain, xid_to = horizon
    return Checkpoint(
        chain, seq, bytes(found.block_hash), xid_to, found.sealed_at, incarnation
    )


def fork_after(connection: Connection, block: Table, seq: int) -> int | None:
    """The first fork block after block ``seq``; ``None`` when there is none.

    A head before a fork belongs to an earlier incarnation: a checkpoint of
    it, recorded or prepared now, would name a chain the database has left.
    """
    return connection.execute(
        select(func.min(block.c.seq)).where(block.c.kind == "fork", block.c.seq > seq)
    ).scalar_one_or_none()


def _before_fork(seq: int, fork: int) -> str:
    return (
        f"the head, block {seq}, is from before the fork at block {fork}; "
        "prepare a checkpoint of a head after it"
    )


def _append_checkpoint(
    connection: Connection, block: Table, signer: Signer | None, note: str | None = None
) -> tuple[int, bytes]:
    """Append a ``checkpoint`` block after the last one; its ``seq`` and hash.

    Run under the sealer's lock (``_lock``), in the caller's transaction.
    """
    head = sealed_horizon(connection, block)
    last = last_block(connection, block)
    if head is None or last is None:
        raise _no_genesis(block)
    chain, xid_to = head
    seq = int(last.seq) + 1
    body = checkpoint_body(chain, seq, xid_to, note=note)
    digest = insert_block(
        connection, block, seq, "checkpoint", bytes(last.block_hash), body, signer
    )
    return seq, digest


class CheckpointRefusedError(ValueError):
    """``prepare_checkpoint`` would not prepare a statement.

    Attributes:
        report: The verification that has failures, or whose head is no
            longer in the chain.
    """

    def __init__(self, message: str, report: VerificationReport) -> None:
        super().__init__(message)
        self.report = report


def prepare_checkpoint(
    connection: Connection,
    tables: AuditTables,
    *,
    verify: Mapping[str, Any] | None = None,
    verified: VerificationReport | None = None,
    extensions: Iterable[str] = (),
    journal: ErasureJournal | None = None,
) -> Checkpoint:
    """The unsigned statement of a checkpoint of a head that verified.

    The first half of a checkpoint whose signer takes its time, such as a
    person typing a PIN: sign the result (``Checkpoint.signed``, or any C2SP
    note signer over ``Checkpoint.text``), then give the note to
    ``record_checkpoint``. Nothing is written and no lock is taken, and the
    connection is left with no transaction open, so nothing waits for the
    signer. Blocks written meanwhile are not covered: the checkpoint names
    the head as it was.

    Give exactly one of:

    - ``verify``: run ``verify`` now on this connection, in short ``READ
      ONLY`` transactions, with these keyword arguments of it (``{}`` for
      none), and prepare for the last block it checked;
    - ``verified``: the report of an earlier ``verify``, for example a long
      nightly run the host stored. It must have no failures, and its head
      must still be a block of this chain, with its hash, and no fork may
      have come after it; the statement is for that head, not a newer
      one. ``verify(since=report)`` brings a report up to the current
      head quickly.

    Args:
        connection: A connection that can read the audit tables and the
            block table, not in a transaction.
        tables: Audit tables built with integrity.
        verify: Keyword arguments for ``verify``: ``retention``,
            ``transaction_retention``,
            ``system_severity``, ``chunk_rows``, ``checkpoints``,
            ``verifier``, ``require_signatures``, ``key_history`` and
            ``since``.
        verified: The report of an earlier ``verify``.
        extensions: The application's lines, as ``export_checkpoint`` takes
            them, signed with the statement.
        journal: An erasure journal to commit to, as ``export_checkpoint``
            takes it; each block it states must be in the chain, with that
            hash, at or before the head.

    Returns:
        The checkpoint, unsigned, naming the verified head.

    Raises:
        CheckpointRefusedError: The verification, or the report, has
            failures (``report`` holds it), the report's head is not a
            block of this chain as it is now, or it is from before a fork
            (an earlier incarnation).
        ValueError: Both or neither of ``verify`` and ``verified``, an
            unknown ``verify`` argument, an invalid extension line, a
            journal that does not match the chain, a connection in a
            transaction, or as ``verify``.
    """
    lines = check_extensions(extensions)
    if (verify is None) == (verified is None):
        raise ValueError("give either verify or verified")
    check_idle(connection, "prepare_checkpoint")
    block = block_table(tables)
    if verify is not None:
        allowed = inspect.signature(verify_options).parameters
        unknown = sorted(set(verify) - set(allowed))
        if unknown:
            raise ValueError(f"verify takes no argument {', '.join(unknown)}")
        options = verify_options(**verify)
        report = run_verification(connection, tables, block, options)
        name = "verify"
    else:
        assert verified is not None
        report, name = verified, "verified"
    head = clean_head(report, name, CheckpointRefusedError)
    with _pg.read_only(connection):
        current = head_at(connection, block, head.seq)
        if current is None or current.text != head.text:
            raise CheckpointRefusedError(
                f"the report's head, block {head.seq}, is not a block of this "
                "chain as it is now",
                report,
            )
        if (fork := fork_after(connection, block, head.seq)) is not None:
            raise CheckpointRefusedError(_before_fork(head.seq, fork), report)
        if journal is not None:
            check_journal(connection, block, journal, current)
            current = replace(current, journal=journal.commitment)
    return replace(current, extensions=lines)


async def aprepare_checkpoint(
    connection: AsyncConnection,
    tables: AuditTables,
    *,
    verify: Mapping[str, Any] | None = None,
    verified: VerificationReport | None = None,
    extensions: Iterable[str] = (),
    journal: ErasureJournal | None = None,
) -> Checkpoint:
    """Async ``prepare_checkpoint``, on an ``AsyncConnection``; the same arguments.

    Raises:
        CheckpointRefusedError: As ``prepare_checkpoint``.
        ValueError: As ``prepare_checkpoint``.
    """
    return await connection.run_sync(
        lambda sync_conn: prepare_checkpoint(
            sync_conn,
            tables,
            verify=verify,
            verified=verified,
            extensions=extensions,
            journal=journal,
        )
    )


@dataclass(frozen=True)
class RecordedCheckpoint:
    """What ``record_checkpoint`` stored.

    Attributes:
        seq: The ``checkpoint`` block that holds the note.
        checkpoint: The checkpoint, with its signatures.
        created: ``False`` when the same note was recorded before, and this
            is the block that holds it.
    """

    seq: int
    checkpoint: Checkpoint
    created: bool


def record_checkpoint(
    connection: Connection,
    tables: AuditTables,
    note: Checkpoint | str,
    *,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None = None,
    signer: Signer | None = None,
) -> RecordedCheckpoint:
    """Store a signed checkpoint in the chain, once.

    The second half of ``prepare_checkpoint``. Before it writes, it checks
    the note: every signature of a key ``verifier`` knows verifies, at least
    one does, and with ``key_history`` each of those keys may sign at the
    ``seq`` the checkpoint names. Then, under the sealer's advisory lock in
    a ``READ COMMITTED`` transaction of its own, it checks that the
    statement is the head as the chain holds it (chain, ``seq``, hash,
    sealed horizon, time and incarnation) and that no fork came after it,
    appends a ``checkpoint`` block whose body holds the note, and commits.

    The same note, byte for byte, recorded again returns the block that
    holds it, and writes nothing: retry freely after a lost connection. The
    same head with other signatures (a cosignature added) is another note.

    Keep the note off the database as well: the copy in the chain lets
    ``declare_fork`` take its head as the last good checkpoint, but only a
    copy that the database cannot reach anchors ``verify``.

    Args:
        connection: A connection that may insert into the block table, not
            in a transaction and not in ``AUTOCOMMIT`` mode.
        tables: Audit tables built with integrity.
        note: The signed checkpoint, or its note text.
        verifier: Checks the note's signatures.
        key_history: When each key was valid, by block ``seq``.
        signer: Signs the ``checkpoint`` block (not the note), for a chain
            verified with ``require_signatures``. It runs inside the
            transaction, so give a key that does not wait, such as the
            sealer's.

    Returns:
        The block that holds the note, and whether this call wrote it.

    Raises:
        NoteError: The note is not a checkpoint (``MALFORMED``), a
            signature does not verify (``BAD_SIGNATURE``), or none is of a
            key the verifier knows (``UNKNOWN_KEY``).
        ValueError: The note is unsigned, a key is outside its window, the
            head is not a block of this chain as it is or is from before a
            fork (an earlier incarnation), the connection is in
            a transaction or in ``AUTOCOMMIT`` mode, the server is in
            recovery, or the tables were built without integrity.
        OperationalError: The connection was lost, also during the
            ``COMMIT``; whether the block was written, a retry with the
            same note tells, and writes it at most once.
    """
    checkpoint = Checkpoint.from_note(note) if isinstance(note, str) else note
    if not checkpoint.signatures:
        raise ValueError("the checkpoint is not signed; sign it first")
    for key_id in checkpoint.verify(verifier):
        if key_history is not None and (
            found := key_history.check(key_id, checkpoint.seq)
        ):
            raise ValueError(f"the checkpoint is signed outside a window: {found[1]}")
    stored = checkpoint.to_note()
    statement = replace(checkpoint, signatures=(), extensions=(), journal=None).text
    block = block_table(tables)
    _pg.check_transactional(connection, "record_checkpoint")
    check_idle(connection, "record_checkpoint")
    with connection.begin():
        _lock(connection, block)
        current = head_at(connection, block, checkpoint.seq)
        if current is None or current.text != statement:
            raise ValueError(
                f"the checkpoint does not name block {checkpoint.seq} of this "
                "chain as it is"
            )
        for seq, recorded in recorded_notes(connection, block, checkpoint.seq):
            if recorded == stored:
                return RecordedCheckpoint(seq, checkpoint, False)
        if (fork := fork_after(connection, block, checkpoint.seq)) is not None:
            raise ValueError(_before_fork(checkpoint.seq, fork))
        seq, _digest = _append_checkpoint(connection, block, signer, stored)
    return RecordedCheckpoint(seq, checkpoint, True)


async def arecord_checkpoint(
    connection: AsyncConnection,
    tables: AuditTables,
    note: Checkpoint | str,
    *,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None = None,
    signer: Signer | None = None,
) -> RecordedCheckpoint:
    """Async ``record_checkpoint``, on an ``AsyncConnection``; the same arguments.

    Raises:
        NoteError: As ``record_checkpoint``.
        ValueError: As ``record_checkpoint``.
        OperationalError: As ``record_checkpoint``.
    """
    return await connection.run_sync(
        lambda sync_conn: record_checkpoint(
            sync_conn,
            tables,
            note,
            verifier=verifier,
            key_history=key_history,
            signer=signer,
        )
    )


def recorded_notes(
    connection: Connection,
    block: Table,
    after: int,
    *,
    own_transactions: bool = False,
) -> Iterator[tuple[int, str]]:
    """``(seq, note)`` of each checkpoint block after ``after`` holding a note.

    In the caller's transaction, or in short ``READ ONLY`` ones of its own
    with ``own_transactions``. A body that does not parse holds no note:
    ``verify()`` reports it, and it records no checkpoint.
    """
    for stored in read_blocks(
        connection,
        block,
        after=after,
        kinds=("checkpoint",),
        own_transactions=own_transactions,
    ):
        try:
            note = parse_body(stored.body).get("note")
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(note, str):
            yield stored.seq, note


def _cut_commit(
    connection: Connection, block: Table, seq: int, digest: bytes
) -> ReplicationError | None:
    """What a ``COMMIT`` that lost its connection left: ``None`` if nothing.

    With ``synchronous_commit`` on, the ``COMMIT`` of the checkpoint block
    waits for the synchronous standbys; a backend terminated while it waits
    has written the block locally, and the client sees only a lost
    connection. The connection reconnects for the check.
    """
    try:
        connection.rollback()
        with connection.begin():
            lsn = str(connection.execute(_INSERT_LSN).scalar())
            written = connection.execute(
                select(block.c.block_hash).where(block.c.seq == seq)
            ).scalar()
    except Exception:
        return ReplicationError(
            "CHECK_FAILED",
            f"the connection was lost during the COMMIT of the checkpoint block "
            f"{seq}, and reading whether it was written failed: it may be "
            "written, and is not confirmed",
            seq=seq,
            lsn="",
        )
    if written is None or bytes(written) != digest:
        return None
    return ReplicationError(
        "NOT_REPLICATED",
        f"the COMMIT of the checkpoint block {seq} lost its connection, likely "
        "while it waited for the synchronous standbys (synchronous_commit); "
        f"the block is written, not confirmed at {lsn}",
        seq=seq,
        lsn=lsn,
    )


_SYNC_RULE = re.compile(
    r"(?:(FIRST|ANY)\s+)?(\d+)\s*\((.*)\)", re.IGNORECASE | re.DOTALL
)


def sync_rule(names: str | None) -> SyncRule | None:
    """How many synchronous standbys ``synchronous_standby_names`` asks for.

    ``FIRST n (...)`` and ``n (...)``: the first ``n`` connected standbys by
    priority; ``ANY n (...)``: any ``n`` of them (quorum); a plain list of
    names: ``FIRST 1``.

    Returns:
        ``(method, n)``, or ``None`` when the setting is empty (no standby
        is synchronous) or asks for fewer than one.
    """
    text = (names or "").strip()
    if not text:
        return None
    match = _SYNC_RULE.fullmatch(text)
    if match is None:
        return "FIRST", 1
    count = int(match.group(2))
    if count < 1:
        return None
    method: Literal["FIRST", "ANY"] = (
        "ANY" if (match.group(1) or "").upper() == "ANY" else "FIRST"
    )
    return method, count


def replication_state(
    standbys: Iterable[tuple[str | None, bool | None]],
    rule: SyncRule | None,
) -> Literal["none", "waiting", "confirmed"]:
    """Whether the synchronous standbys confirmed a WAL position.

    Args:
        standbys: ``(sync_state, flush_lsn >= position)`` of each row of
            ``pg_stat_replication``.
        rule: What ``synchronous_standby_names`` asks for (``sync_rule``).

    Returns:
        ``none`` without a rule, or with fewer standbys of its kind (``sync``
        for ``FIRST``, ``quorum`` for ``ANY``) than it asks for;
        ``confirmed`` when as many as it asks for flushed the position;
        else ``waiting``.
    """
    if rule is None:
        return "none"
    method, count = rule
    kind = "sync" if method == "FIRST" else "quorum"
    flushed = [bool(done) for state, done in standbys if state == kind]
    if len(flushed) < count:
        return "none"
    return "confirmed" if sum(flushed) >= count else "waiting"


_INSERT_LSN = text("SELECT pg_current_wal_insert_lsn()::text")

_SYNC_NAMES = text("SELECT current_setting('synchronous_standby_names')")

_STANDBYS = text(
    "SELECT sync_state, flush_lsn >= CAST(:lsn AS pg_lsn) AS flushed "
    "FROM pg_stat_replication"
)


def _poll(
    connection: Connection, lsn: str
) -> tuple[str | None, list[tuple[str | None, bool | None]]]:
    """``synchronous_standby_names`` and the standbys, in one transaction."""
    with connection.begin():
        names = connection.execute(_SYNC_NAMES).scalar()
        rows = connection.execute(_STANDBYS, {"lsn": lsn}).all()
    return names, [(row.sync_state, row.flushed) for row in rows]


def wait_replicated(connection: Connection, seq: int, timeout: timedelta) -> str:
    """Wait until the synchronous standbys flushed the WAL written so far.

    As many as ``synchronous_standby_names`` asks for (``sync_rule``). A
    configured standby that is not connected is waited for up to
    ``NO_STANDBY_GRACE`` (capped by ``timeout``), since one that reconnects
    is listed again within moments. Each poll runs in a transaction of its
    own, ended before the next: the statistics views keep their snapshot
    for the length of a transaction.

    Returns:
        The WAL position confirmed.

    Raises:
        ReplicationError: ``NO_SYNC_STANDBY``, ``NOT_REPLICATED``, or
            ``CHECK_FAILED`` for any error reading the position or the
            standbys; always with ``seq`` and, once read, ``lsn``.
    """
    lsn = ""
    try:
        with connection.begin():
            lsn = str(connection.execute(_INSERT_LSN).scalar())
        start = time.monotonic()
        deadline = start + timeout.total_seconds()
        grace = start + min(NO_STANDBY_GRACE, timeout).total_seconds()
        delay = 0.05
        while True:
            names, standbys = _poll(connection, lsn)
            rule = sync_rule(names)
            state = replication_state(standbys, rule)
            if state == "confirmed":
                return lsn
            now = time.monotonic()
            if state == "none" and (rule is None or now >= grace):
                raise ReplicationError(
                    "NO_SYNC_STANDBY",
                    _no_standby(rule, standbys)
                    + f"; the checkpoint block {seq} is written but not confirmed",
                    seq=seq,
                    lsn=lsn,
                )
            if now >= deadline:
                raise ReplicationError(
                    "NOT_REPLICATED",
                    f"the synchronous standbys did not flush {lsn} within {timeout}",
                    seq=seq,
                    lsn=lsn,
                )
            time.sleep(delay)
            delay = min(delay * 2, 1.0)
    except ReplicationError:
        raise
    except Exception as exc:
        raise ReplicationError(
            "CHECK_FAILED",
            f"checking the standbys failed ({exc.__class__.__name__}); the "
            f"checkpoint block {seq} is written but not confirmed",
            seq=seq,
            lsn=lsn,
        ) from exc


def _no_standby(
    rule: SyncRule | None, standbys: list[tuple[str | None, bool | None]]
) -> str:
    if rule is None:
        return "synchronous_standby_names is empty: no standby is synchronous"
    method, count = rule
    kind = "sync" if method == "FIRST" else "quorum"
    listed = sum(state == kind for state, _ in standbys)
    return (
        f"synchronous_standby_names asks for {method} {count}, "
        f"pg_stat_replication lists {listed} with sync_state {kind} "
        "(reading it needs pg_monitor)"
    )


@dataclass(frozen=True)
class Fork:
    """What ``declare_fork`` wrote.

    Attributes:
        seq: The fork block.
        incarnation: The incarnation it starts.
        closing_seq: The closing seal block of the old incarnation; ``None``
            when nothing was left to seal.
        xid_at_fork: Where the new incarnation's seal blocks start.
        id_floor: Highest ``id`` of each stream at the fork, ``None`` without
            an id window.
        id_count: Rows of each stream at or below it.
    """

    seq: int
    incarnation: int
    closing_seq: int | None
    xid_at_fork: int
    id_floor: dict[str, int] | None
    id_count: dict[str, int] | None


def declare_fork(
    connection: Connection,
    tables: AuditTables,
    last_good_checkpoint: Checkpoint | str,
    *,
    reason: str,
    signer: Signer | None = None,
    id_window: bool | None = None,
) -> Fork:
    """Start a new incarnation of the chain after a restore.

    Run it after the restore and before any writer starts.
    In one ``READ COMMITTED`` transaction, once it holds the sealer's
    advisory lock (so no seal, retire or ack block is written meanwhile),
    it:

    1. checks that ``last_good_checkpoint`` names a genesis, checkpoint or
       fork block of this chain, with its hash;
    2. with an id window, reads the highest ``id`` (``id_floor``) and the
       row count (``id_count``) of each stream, and refuses when a table's
       identity sequence is below the highest floor of its streams;
    3. writes the closing seal of the old incarnation: with an id window,
       over ``[sealed horizon, highest stored xid + 1)`` and the rows at or
       below the floor; without one, a normal seal up to the horizon. It is
       left out when there is nothing to seal;
    4. writes the fork block, whose ``xid_at_fork`` is the horizon now.

    From then on the sealer and ``verify`` apply the id window: the old
    incarnations' blocks hold the rows at or below the floor, the new one's
    the rows above it, and every seal refuses with ``ID_FLOOR_VIOLATION``
    when new rows got ids at or below the floor. The closing seal is one
    block, whatever its size.

    Args:
        connection: A connection that may insert into the block table, not
            in a transaction and not in ``AUTOCOMMIT`` mode.
        tables: Audit tables built with integrity.
        last_good_checkpoint: The newest checkpoint the restored chain still
            has, kept off the database; a ``Checkpoint`` or its note text.
            Signatures are not checked here.
        reason: Why, for whoever reads the chain; stored in clear.
        signer: Signs the closing seal and the fork block. ``verify`` takes
            a fork as the explanation of a diverging checkpoint only when it
            is signed by a key it knows.
        id_window: Record an id window. ``None`` decides by the horizon: an
            id window when transaction ids were rewound (``pg_restore`` into
            a new cluster), none otherwise (PITR, ``pg_resetwal``). The ids
            were rewound when the horizon is below the sealed horizon, or
            when a row of the current incarnation has an ``xid`` that no
            transaction has had yet (one restored unsealed, from above the
            new cluster's ids).

    Returns:
        What was written.

    Raises:
        ValueError: The checkpoint does not match the chain, the connection
            is in a transaction or in ``AUTOCOMMIT`` mode, the server is in
            recovery, or the tables were built without integrity.
        SealRefusedError: ``NO_GENESIS``; ``XID_REWIND`` when the ids were
            rewound and ``id_window`` is ``False``; ``ID_FLOOR_VIOLATION``
            when an identity sequence is behind the floor. Nothing was
            written.
    """
    block = block_table(tables)
    checkpoint = (
        Checkpoint.from_note(last_good_checkpoint)
        if isinstance(last_good_checkpoint, str)
        else last_good_checkpoint
    )
    _pg.check_transactional(connection, "declare_fork")
    check_idle(connection, "declare_fork")
    with connection.begin():
        horizon = _lock(connection, block)
        head = sealed_horizon(connection, block)
        last = last_block(connection, block)
        if head is None or last is None:
            raise _no_genesis(block)
        chain, sealed_to = head
        _check_checkpoint(connection, block, chain, checkpoint)
        window = current_window(connection, block)
        # Rewound when the horizon is below the sealed one, and also when it
        # is above it but below the xid of a row restored unsealed: a closing
        # seal up to the horizon would leave that row out, and new
        # transactions would reuse its id.
        ahead = future_xid(connection, tables, window_clauses(tables, window.id_floor))
        rewound = horizon < sealed_to or ahead is not None
        with_window = rewound if id_window is None else id_window
        if rewound and not with_window:
            if ahead is None:
                found = f"the horizon {horizon} is below the sealed horizon {sealed_to}"
            else:
                found = f"a row has the xid {ahead}, above the horizon {horizon}"
            raise SealRefusedError(
                "XID_REWIND",
                f"{found}: a fork without an id window needs transaction ids "
                "above every stored one (pg_resetwal --epoch)",
            )
        floors = counts = None
        if with_window:
            floors, counts = _floors(connection, tables)
            _check_sequences(connection, tables, floors)
            lower, upper = window.id_floor, floors
            closing_to = _highest_xid(connection, tables, lower, upper)
            closing_to = None if closing_to is None else closing_to + 1
        else:
            lower, upper = window.id_floor, None
            closing_to = horizon
        prev, seq = bytes(last.block_hash), int(last.seq) + 1
        closing_seq: int | None = None
        if closing_to is not None and closing_to > sealed_to:
            builder = SegmentBuilder()
            windows = window_clauses(tables, lower, upper)
            for stream, partition, row in leaf_rows(
                connection, tables, sealed_to, closing_to, windows
            ):
                builder.add(stream, partition, row)
            if builder.rows:
                body = seal_body(chain, seq, sealed_to, closing_to, builder.segments())
                prev = insert_block(connection, block, seq, "seal", prev, body, signer)
                closing_seq, seq = seq, seq + 1
        incarnation = window.incarnation + 1
        body = fork_body(
            chain,
            seq,
            incarnation=incarnation,
            reason=reason,
            prior_seq=checkpoint.seq,
            prior_hash=checkpoint.block_hash,
            xid_at_fork=horizon,
            id_floor=floors,
            id_count=counts,
        )
        insert_block(connection, block, seq, "fork", prev, body, signer)
    return Fork(seq, incarnation, closing_seq, horizon, floors, counts)


async def adeclare_fork(
    connection: AsyncConnection,
    tables: AuditTables,
    last_good_checkpoint: Checkpoint | str,
    *,
    reason: str,
    signer: Signer | None = None,
    id_window: bool | None = None,
) -> Fork:
    """Async ``declare_fork``, on an ``AsyncConnection``; the same arguments.

    Raises:
        ValueError: As ``declare_fork``.
        SealRefusedError: As ``declare_fork``.
    """
    return await connection.run_sync(
        lambda sync_conn: declare_fork(
            sync_conn,
            tables,
            last_good_checkpoint,
            reason=reason,
            signer=signer,
            id_window=id_window,
        )
    )


def _lock(connection: Connection, block: Table) -> int:
    """Wait for the sealer's lock, then read the horizon.

    The transaction is ``READ COMMITTED``, so every later statement sees the
    blocks committed before the lock was granted; a snapshot taken before
    the wait would miss them, and the next ``seq`` would collide.
    """
    connection.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
    start = connection.execute(
        text(
            "SELECT pg_is_in_recovery() AS standby, "
            "to_regclass(:block) IS NOT NULL AS created"
        ),
        {"block": _pg.regclass(connection, block)},
    ).one()
    if start.standby:
        raise ValueError("the server is in recovery; run this on the primary")
    if not start.created:
        raise ValueError(
            f"the block table {block.fullname} does not exist; run "
            "migrations.add_integrity() first"
        )
    _pg.xact_lock(connection, _pg.lock_key(block))
    return int(
        connection.execute(
            text("SELECT pg_snapshot_xmin(pg_current_snapshot())::text")
        ).scalar_one()
    )


def _no_genesis(block: Table) -> SealRefusedError:
    return SealRefusedError(
        "NO_GENESIS",
        f"{block.fullname} has no genesis block; run migrations.write_genesis()",
    )


def _check_checkpoint(
    connection: Connection, block: Table, chain: str, checkpoint: Checkpoint
) -> None:
    found = connection.execute(
        select(block.c.kind, block.c.block_hash).where(block.c.seq == checkpoint.seq)
    ).one_or_none()
    if (
        checkpoint.chain != chain
        or found is None
        or bytes(found.block_hash) != checkpoint.block_hash
    ):
        raise ValueError(
            f"the checkpoint at block {checkpoint.seq} does not match this chain; "
            "give the newest checkpoint the restored database still has"
        )
    if found.kind in ANCHOR_KINDS:
        return
    for _seq, note in recorded_notes(connection, block, checkpoint.seq):
        try:
            recorded = Checkpoint.from_note(note)
        except ValueError:
            continue
        if recorded.seq == checkpoint.seq and (
            recorded.block_hash == checkpoint.block_hash
        ):
            # The head of a recorded checkpoint.
            return
    raise ValueError(
        f"block {checkpoint.seq} is a {found.kind} block, not a checkpoint"
    )


def _floors(
    connection: Connection, tables: AuditTables
) -> tuple[dict[str, int], dict[str, int]]:
    """Highest ``id`` and row count of each stream that has rows."""
    transaction, activity = tables.transaction, tables.activity
    floors: dict[str, int] = {}
    counts: dict[str, int] = {}
    highest, count = connection.execute(
        select(func.max(transaction.c.id), func.count()).select_from(transaction)
    ).one()
    if count:
        floors[TRANSACTION_STREAM], counts[TRANSACTION_STREAM] = int(highest), count
    for severity, highest, count in connection.execute(
        select(activity.c.severity, func.max(activity.c.id), func.count()).group_by(
            activity.c.severity
        )
    ):
        stream = activity_stream(severity)
        floors[stream], counts[stream] = int(highest), int(count)
    return floors, counts


def _check_sequences(
    connection: Connection, tables: AuditTables, floors: Mapping[str, int]
) -> None:
    for table in (tables.transaction, tables.activity):
        limits = [
            limit
            for stream, limit in floors.items()
            if (stream == TRANSACTION_STREAM) == (table is tables.transaction)
        ]
        value = sequence_value(connection, table)
        if limits and value is not None and value < max(limits):
            raise SealRefusedError(
                "ID_FLOOR_VIOLATION",
                f"the id sequence of {table.fullname} is at {value}, below the "
                f"highest stored id {max(limits)}: restore the sequence values "
                "(a data-only restore without SEQUENCE SET leaves them behind) "
                "and declare the fork again",
            )


def _highest_xid(
    connection: Connection,
    tables: AuditTables,
    lower: Mapping[str, int] | None,
    upper: Mapping[str, int] | None,
) -> int | None:
    """The highest ``xid`` of a row in the window, over both tables."""
    windows = window_clauses(tables, lower, upper)
    found: list[int] = []
    for table in (tables.transaction, tables.activity):
        xid = table.c[_schema.XID]
        # Aliased: ORDER BY on the bare output name would sort the text.
        value: Any = connection.execute(
            select(xid.label("highest"))
            .where(xid.is_not(None), *windows[table.name])
            .order_by(desc(xid))
            .limit(1)
        ).scalar_one_or_none()
        if value is not None:
            found.append(int(value))
    return max(found, default=None)
