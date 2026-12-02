"""Ledger bundles: a range of a chain's entries in one file, checked offline.

``export_bundle`` writes a bundle of stream type ``"ledger"``: bundle
version 1, the zip layout, host files and manifest of an audit bundle, and
the ledger's own entries, specified in ``docs/spec/ledger-v1.md``:

``header.json``
    ``bundle_version`` 1, ``stream_type`` ``"ledger"``, the ``chain``, the
    ``scope`` (``first`` and ``last``, the ``seq`` of the first and last
    entry in scope) and ``created_at``.
``entries.jsonl``
    Every entry in scope, in ``seq`` order: ``seq``, ``incarnation``,
    ``appended_at``, ``body`` and ``leaf_hash`` as stored, and the
    ``payload`` rows still stored (``group``, ``salt``, ``value``).
``context.jsonl``
    Entries outside the scope, or read out of order, that the checks need,
    in ``seq`` order, as entry records: before the scope, the entry before
    it, the newest config, incarnation, ``ledger.restored`` and identity
    entries, every ``ledger.erased`` receipt, and the entries at the size of
    checkpoints below the scope; the entries the receipts and the
    ``ledger.upgrade_confirmed`` entries in scope name; the receipts after
    the scope that erase an entry in it, the re-applied receipts a
    ``ledger.restored`` entry in scope announced that follow the scope, and
    the ``ledger.upgrade_confirmed`` entries after the scope that confirm a
    cluster change in it.
``nodes.jsonl``
    Stored hashes of the tree before the scope: the frontier at its start,
    and the nodes the inclusion proofs of the context entries before it and
    the consistency proofs of the checkpoints and proven prefixes below it
    need.
``checkpoints.jsonl``
    The checkpoints given, and those recorded outside the scope that a
    verifier can use: the newest at or before the entry before the scope,
    the newest trusted one there when that one is not (``export_bundle``
    says which are trusted), and those after it of a size in scope. Each
    whose root is the chain's at its size carries the consistency proof,
    from the stored nodes, from the next smaller such size listed: the
    proofs a ``RestoreKit`` needs, which a verifier checks.
``keys.json``, ``host/<name>``, ``manifest.note``
    As in an audit bundle.

A bundle holds the payload still stored, personal data among it.
"""

from __future__ import annotations

import hashlib
import os
import zipfile
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from itertools import pairwise
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, BinaryIO

from sqlalchemy import Connection, Engine, text

from audit_trail import _pg
from audit_trail.integrity import _merkle
from audit_trail.integrity._bundle import _check_host_name, _copy, _manifest, _Zip
from audit_trail.integrity._bundle_format import BUNDLE_VERSION, HOST_PREFIX, MANIFEST
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import b64, is_int, rfc3339
from audit_trail.integrity._history import KeyHistory, history_to_mapping
from audit_trail.integrity._note import NoteError
from audit_trail.integrity._sign import SignatureVerifier, Signer
from audit_trail.ledger import _migrations, _schema
from audit_trail.ledger._append import _call, _head, _lock_timeout
from audit_trail.ledger._bundle_format import (
    CHECKPOINTS,
    CONTEXT,
    ENTRIES,
    HEADER,
    KEYS,
    NODES,
    STREAM_TYPE,
    entry_record,
    host_files_digest,
)
from audit_trail.ledger._checkpoint import LedgerCheckpoint
from audit_trail.ledger._display import readable_repr
from audit_trail.ledger._entry import (
    CHAIN_STARTED,
    CHECKPOINT,
    CLUSTER_CHANGED,
    CONFIG_CHANGED,
    ERASED,
    INCARNATION_STARTED,
    REAPPLIES,
    RESTORED,
    UPGRADE_CONFIRMED,
    Head,
)
from audit_trail.ledger._permissions import explains_permissions
from audit_trail.ledger._proof import needed
from audit_trail.ledger._read import (
    read_entries,
    read_entry,
    read_latest_of_types,
    read_of_type_after,
    read_of_type_before,
    read_positions,
    read_state,
    reading,
)
from audit_trail.ledger._schema import LedgerTables
from audit_trail.ledger._tree import Position, frontier_positions, span, tree_root
from audit_trail.ledger._verify import StoredEntry
from audit_trail.ledger._verify_db import DEFAULT_CHUNK_ROWS

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

HostFiles = Mapping[str, bytes | str | os.PathLike[str]]
"""Host files by name, as bytes or a path to read."""

_READ_BYTES = 1 << 20


@dataclass(frozen=True)
class EntryRange:
    """A scope of entries by ``seq``, both ends included.

    Raises:
        ValueError: An end is not an integer of at least 1, or ``last`` is
            below ``first``.
    """

    first: int
    last: int

    def __post_init__(self) -> None:
        for value in (self.first, self.last):
            if not is_int(value) or value < 1:
                raise ValueError("an entry range is of seqs of at least 1")
        if self.last < self.first:
            raise ValueError("the entry range ends before it starts")


@dataclass(frozen=True)
class LedgerBundleResult:
    """What ``export_bundle`` wrote.

    Attributes:
        chain: The chain.
        first: The first entry in scope.
        last: The last entry in scope.
        entries: Entries in ``entries.jsonl``.
        context: Entries in ``context.jsonl``.
        nodes: Hashes in ``nodes.jsonl``.
        checkpoints: Checkpoints in ``checkpoints.jsonl``.
        files: The SHA-256 of every entry the manifest lists, as hex, by
            name.
        manifest: The manifest note, signed when a signer was given.
        manifest_sha256: The SHA-256 of ``manifest.note``, as hex: keep it
            elsewhere and pass it to ``verify_bundle`` to anchor the
            manifest.
    """

    chain: str
    first: int
    last: int
    entries: int
    context: int
    nodes: int
    checkpoints: int
    files: dict[str, str]
    manifest: str
    manifest_sha256: str

    def __repr__(self) -> str:
        return readable_repr(self)


@dataclass(frozen=True)
class _Job:
    tables: LedgerTables
    chain: str
    scope: EntryRange | None
    checkpoints: tuple[LedgerCheckpoint, ...]
    key_history: KeyHistory | None
    verifier: SignatureVerifier | None
    host_files: tuple[tuple[str, bytes | str | os.PathLike[str]], ...]
    signer: Signer | None
    chunk_rows: int


@explains_permissions
def export_bundle(
    engine_or_conn: Engine | Connection,
    tables: LedgerTables,
    chain: str,
    destination: str | os.PathLike[str] | BinaryIO,
    scope: EntryRange | None = None,
    *,
    checkpoints: Iterable[LedgerCheckpoint | str] = (),
    key_history: KeyHistory | None = None,
    verifier: SignatureVerifier | None = None,
    host_files: HostFiles | None = None,
    signer: Signer | None = None,
    chunk_rows: int = DEFAULT_CHUNK_ROWS,
) -> LedgerBundleResult:
    """Write a range of a chain's entries to a bundle, to check offline.

    The bundle is bundle version 1 with ``stream_type`` ``"ledger"``;
    ``audit_trail.integrity.verify_bundle`` and ``python -m
    audit_trail.integrity verify-bundle`` check it without the database,
    with the checks and findings of ``verify``. The layout is in the
    ``audit_trail.ledger._bundle`` module documentation and in
    ``docs/spec/ledger-v1.md``.

    It reads as ``verify`` does: the state row first, which bounds the
    scope, then the entries ``chunk_rows`` at a time with their payload,
    each chunk in a short ``READ ONLY`` transaction of its own (or in the
    connection's transaction), writing them as it reads them. It takes no
    lock, and does not verify: run ``verify`` for that.

    Host files are covered by the manifest only as far as it is anchored:
    by ``signer``'s signature, by its hash kept elsewhere
    (``LedgerBundleResult.manifest_sha256``), or by a
    ``ledger.bundle_manifest`` entry in scope (``record_bundle_manifest``)
    that a trusted checkpoint covers.

    A bundle holds the payload still stored, personal data among it: keep
    it as you keep the ledger tables.

    Args:
        engine_or_conn: An engine, or a connection, whose role can read the
            ledger tables.
        tables: The ledger tables.
        chain: The chain.
        destination: A path, or a binary file object open for writing. A
            path is removed again when the export fails.
        scope: The entries to include; the whole chain, up to the size the
            state row names, by default.
        checkpoints: Checkpoints to include, as ``LedgerCheckpoint`` objects
            or note texts. Checkpoints recorded in the chain outside the
            scope that can anchor it are included as well: those after it
            of a size in scope, and before it the newest, and the newest
            trusted one when the newest is not, so that checkpoints the
            application role records cannot push the signed one out.
            Trusted means: its signatures verify under ``verifier``, each
            key in its window of ``key_history`` when given; without
            ``verifier``, a signature line names a key ``key_history``
            gives a window at the checkpoint's size; without either, it has
            a signature line. Only ``verifier`` checks the signatures.
        key_history: Included as it is; the bundle names keys only by id.
        verifier: Checks the signatures of the checkpoints recorded before
            the scope, to find the newest trusted one; not included.
        host_files: Files to add under ``host/``, by name, as bytes or a
            path to read. A name is one or more ``/``-separated parts of
            letters, digits, ``.``, ``_`` and ``-``, none of them ``.`` or
            ``..``.
        signer: Signs the manifest; ``None`` leaves it unsigned.
        chunk_rows: Entries read per transaction, at least 1.

    Returns:
        What was written.

    Raises:
        TypeError: ``engine_or_conn`` is async; use ``aexport_bundle``.
        ValueError: There is no such chain, the scope ends after the chain,
            a checkpoint text is not a ledger checkpoint (a ``NoteError``), a
            host file name is not valid, or ``chunk_rows`` is below 1.
    """
    if not isinstance(engine_or_conn, Engine | Connection):
        raise TypeError("the engine or connection is async; use aexport_bundle")
    job = _job(
        tables,
        chain,
        scope,
        checkpoints,
        key_history,
        verifier,
        host_files,
        signer,
        chunk_rows,
    )
    if isinstance(engine_or_conn, Connection):
        return _write(engine_or_conn, job, destination)
    with engine_or_conn.connect() as conn:
        return _write(conn, job, destination)


@explains_permissions
async def aexport_bundle(
    engine_or_conn: AsyncEngine | AsyncConnection,
    tables: LedgerTables,
    chain: str,
    destination: str | os.PathLike[str] | BinaryIO,
    scope: EntryRange | None = None,
    *,
    checkpoints: Iterable[LedgerCheckpoint | str] = (),
    key_history: KeyHistory | None = None,
    verifier: SignatureVerifier | None = None,
    host_files: HostFiles | None = None,
    signer: Signer | None = None,
    chunk_rows: int = DEFAULT_CHUNK_ROWS,
) -> LedgerBundleResult:
    """Async ``export_bundle``, for an ``AsyncEngine`` or ``AsyncConnection``;
    the same arguments.

    Runs ``export_bundle``'s reads and writes on one connection through
    ``run_sync``; the file writes block the event loop while they run.

    Raises:
        TypeError: ``engine_or_conn`` is sync; use ``export_bundle``.
        ValueError: As ``export_bundle``.
    """
    from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

    if not isinstance(engine_or_conn, AsyncEngine | AsyncConnection):
        raise TypeError("the engine or connection is sync; use export_bundle")
    job = _job(
        tables,
        chain,
        scope,
        checkpoints,
        key_history,
        verifier,
        host_files,
        signer,
        chunk_rows,
    )
    if isinstance(engine_or_conn, AsyncConnection):
        return await engine_or_conn.run_sync(
            lambda sync_conn: _write(sync_conn, job, destination)
        )
    async with engine_or_conn.connect() as conn:
        return await conn.run_sync(
            lambda sync_conn: _write(sync_conn, job, destination)
        )


def _job(
    tables: LedgerTables,
    chain: str,
    scope: EntryRange | None,
    checkpoints: Iterable[LedgerCheckpoint | str],
    key_history: KeyHistory | None,
    verifier: SignatureVerifier | None,
    host_files: HostFiles | None,
    signer: Signer | None,
    chunk_rows: int,
) -> _Job:
    """The arguments, checked."""
    _schema.check_chain(chain)
    if not is_int(chunk_rows):
        raise TypeError("chunk_rows must be an int")
    if chunk_rows < 1:
        raise ValueError("chunk_rows must be at least 1")
    if scope is not None and not isinstance(scope, EntryRange):
        raise ValueError("the scope is an EntryRange or None")
    if key_history is not None and not isinstance(key_history, KeyHistory):
        raise ValueError("key_history is a KeyHistory")
    read = tuple(
        LedgerCheckpoint.from_note(c) if isinstance(c, str) else c for c in checkpoints
    )
    if not all(isinstance(c, LedgerCheckpoint) for c in read):
        raise ValueError("a checkpoint is a LedgerCheckpoint or its note")
    files = _host_files(host_files)
    return _Job(
        tables, chain, scope, read, key_history, verifier, files, signer, chunk_rows
    )


def _host_files(
    host_files: HostFiles | None,
) -> tuple[tuple[str, bytes | str | os.PathLike[str]], ...]:
    files = tuple(sorted((host_files or {}).items()))
    for name, _source in files:
        _check_host_name(name)
    return files


def _write(
    conn: Connection, job: _Job, destination: str | os.PathLike[str] | BinaryIO
) -> LedgerBundleResult:
    if isinstance(destination, str | os.PathLike):
        path = Path(destination)
        try:
            with path.open("wb") as handle:
                return _export(conn, job, handle)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
    return _export(conn, job, destination)


@dataclass
class _Seen:
    """What the entries in scope need from outside it."""

    entries: int = 0
    targets: set[int] | None = None
    # (size, seq) of each ledger.checkpoint entry naming a size before the
    # scope, and of each ledger.restored entry whose proven prefix ends
    # before it: its consistency proof needs nodes the scope does not hold.
    below: list[tuple[int, int]] | None = None
    key_ids: set[str] | None = None


def _export(conn: Connection, job: _Job, handle: IO[bytes]) -> LedgerBundleResult:
    tables, chain = job.tables, job.chain
    own = not conn.in_transaction()
    with reading(conn, own):
        size = read_state(conn, tables, chain).size
    scope = job.scope or EntryRange(1, max(size, 1))
    if scope.last > size:
        raise ValueError(f"the chain ends at seq {size}, before {scope.last}")
    first, last = scope.first, scope.last
    start = first - 1
    seen = _Seen(targets=set(), below=[], key_ids=set())
    with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        bundle = _Zip(archive)
        with bundle.entry(HEADER) as out:
            out.write(canonical(_header(chain, first, last)))
        with bundle.entry(ENTRIES) as out:
            for entry in read_entries(
                conn,
                tables,
                chain,
                after=start,
                through=last,
                chunk_rows=job.chunk_rows,
                own=own,
            ):
                out.line(entry_record(entry))
                _see(entry, start, seen)
        listed = _listed_checkpoints(conn, job, start, last, own)
        below = {c.size for _source, _seq, c in listed if c.size < start}
        assert seen.key_ids is not None
        assert seen.below is not None
        for _source, _seq, checkpoint in listed:
            seen.key_ids.update(s.key_id for s in checkpoint.signatures)
        context = _context(conn, job, first, last, seen, below, own)
        with bundle.entry(CONTEXT) as out:
            for entry in context:
                out.line(entry_record(entry))
        proofs = _checkpoint_proofs(conn, job, listed, size, own)
        nodes = _nodes(conn, job, start, context, below, seen.below, own)
        with bundle.entry(NODES) as out:
            for (level, index), digest in nodes:
                out.line({"level": level, "index": index, "hash": b64(digest)})
        with bundle.entry(CHECKPOINTS) as out:
            for (kind, seq, checkpoint), proof in zip(listed, proofs, strict=True):
                out.line(
                    {
                        "source": kind,
                        "seq": seq,
                        "note": checkpoint.to_note(),
                        "proof": proof,
                    }
                )
        if job.signer is not None:
            seen.key_ids.add(job.signer.key_id)
        windows = None if job.key_history is None else job.key_history
        with bundle.entry(KEYS) as out:
            out.write(
                canonical(
                    {
                        "key_ids": sorted(seen.key_ids),
                        "history": None
                        if windows is None
                        else history_to_mapping(windows),
                    }
                )
            )
        for name, source in job.host_files:
            with bundle.entry(HOST_PREFIX + name) as out:
                _copy(source, out)
        manifest = _manifest(chain, bundle.listed, job.signer)
        bundle.raw(MANIFEST, manifest.encode())
    return LedgerBundleResult(
        chain=chain,
        first=first,
        last=last,
        entries=seen.entries,
        context=len(context),
        nodes=len(nodes),
        checkpoints=len(listed),
        files={name: digest.hex() for name, digest, _size in bundle.listed},
        manifest=manifest,
        manifest_sha256=hashlib.sha256(manifest.encode()).hexdigest(),
    )


def _header(chain: str, first: int, last: int) -> dict[str, object]:
    return {
        "bundle_version": BUNDLE_VERSION,
        "stream_type": STREAM_TYPE,
        "chain": chain,
        "scope": {"first": first, "last": last},
        "created_at": rfc3339(datetime.now(UTC)),
    }


def _see(entry: StoredEntry, start: int, seen: _Seen) -> None:
    assert seen.targets is not None
    assert seen.below is not None
    assert seen.key_ids is not None
    seen.entries += 1
    attributes = entry.attributes if isinstance(entry.attributes, dict) else {}
    if entry.type in (ERASED, UPGRADE_CONFIRMED):
        target = attributes.get("seq")
        if is_int(target) and 1 <= target < entry.seq:
            seen.targets.add(target)
    elif entry.type == CHECKPOINT:
        checkpoint = _checkpoint(attributes.get("note"))
        if checkpoint is not None:
            seen.key_ids.update(s.key_id for s in checkpoint.signatures)
            if checkpoint.size < start:
                seen.below.append((checkpoint.size, entry.seq))
    elif entry.type == RESTORED:
        checkpoint = _checkpoint(attributes.get("checkpoint"))
        if checkpoint is not None:
            seen.key_ids.update(s.key_id for s in checkpoint.signatures)
        proven = attributes.get("proven")
        size = proven.get("size") if isinstance(proven, dict) else None
        if is_int(size) and 1 <= size < start:
            seen.below.append((size, entry.seq))


def _checkpoint(note: object) -> LedgerCheckpoint | None:
    if not isinstance(note, str):
        return None
    try:
        return LedgerCheckpoint.from_note(note)
    except NoteError:
        return None


def _listed_checkpoints(
    conn: Connection, job: _Job, start: int, last: int, own: bool
) -> list[tuple[str, int | None, LedgerCheckpoint]]:
    """``(source, seq, checkpoint)`` of each line of ``checkpoints.jsonl``."""
    listed: list[tuple[str, int | None, LedgerCheckpoint]] = [
        ("given", None, checkpoint) for checkpoint in job.checkpoints
    ]
    recorded: list[StoredEntry] = []
    if start:
        recorded.extend(_before_scope(conn, job, start, own))
    recorded.extend(
        read_of_type_after(
            conn,
            job.tables,
            job.chain,
            CHECKPOINT,
            after=last,
            chunk_rows=job.chunk_rows,
            own=own,
        )
    )
    for entry in recorded:
        attributes = entry.attributes if isinstance(entry.attributes, dict) else {}
        checkpoint = _checkpoint(attributes.get("note"))
        if checkpoint is not None and (entry.seq <= start or checkpoint.size <= last):
            listed.append(("chain", entry.seq, checkpoint))
    return listed


def _before_scope(
    conn: Connection, job: _Job, start: int, own: bool
) -> list[StoredEntry]:
    """The ``ledger.checkpoint`` entries up to the start to list: the
    newest, and the newest trusted one when the newest is not; in ``seq``
    order."""
    found: list[StoredEntry] = []
    for entry in read_of_type_before(
        conn,
        job.tables,
        job.chain,
        CHECKPOINT,
        through=start,
        chunk_rows=job.chunk_rows,
        own=own,
    ):
        if not found:
            found.append(entry)
        attributes = entry.attributes if isinstance(entry.attributes, dict) else {}
        checkpoint = _checkpoint(attributes.get("note"))
        if checkpoint is not None and _trusted(checkpoint, job):
            if entry is not found[0]:
                found.insert(0, entry)
            break
    return found


def _trusted(checkpoint: LedgerCheckpoint, job: _Job) -> bool:
    """Whether a checkpoint is one a verifier with the job's keys can use."""
    history = job.key_history
    if job.verifier is not None:
        try:
            keys = checkpoint.verify(job.verifier)
        except NoteError:
            return False
        return history is None or all(
            history.check(key, checkpoint.size) is None for key in keys
        )
    if history is not None:
        return any(
            history.check(s.key_id, checkpoint.size) is None
            for s in checkpoint.signatures
        )
    return bool(checkpoint.signatures)


def _checkpoint_proofs(
    conn: Connection,
    job: _Job,
    listed: list[tuple[str, int | None, LedgerCheckpoint]],
    size: int,
    own: bool,
) -> list[dict[str, Any] | None]:
    """The ``proof`` of each line of ``checkpoints.jsonl``.

    Of the checkpoints whose root is the stored tree's at their size, each
    but those of the smallest size gets the consistency proof from the next
    smaller size, ``{"from": <the first line of that size>, "path": [...]}``;
    the others ``None``.
    """
    proofs: list[dict[str, Any] | None] = [None] * len(listed)
    sizes = {c.size for _s, _q, c in listed if 1 <= c.size <= size}
    if len(sizes) < 2:
        return proofs
    with reading(conn, own):
        wanted = {p for s in sizes for p in frontier_positions(s)}
        stored = read_positions(conn, job.tables, job.chain, wanted)
        roots = {
            s: tree_root(lambda level, index: stored[level, index], s)
            for s in sizes
            if all(p in stored for p in frontier_positions(s))
        }
        first: dict[int, int] = {}
        for number, (_s, _q, checkpoint) in enumerate(listed):
            root = roots.get(checkpoint.size)
            if root is not None and root == checkpoint.root:
                first.setdefault(checkpoint.size, number)
        steps = list(pairwise(sorted(first)))
        asked = {
            p
            for old, new in steps
            for p in needed(partial(_merkle.consistency_proof, old, new))
        }
        stored = read_positions(conn, job.tables, job.chain, asked)
    paths = {
        new: _merkle.consistency_proof(old, new, lambda lv, ix: stored[lv, ix])
        for old, new in steps
    }
    previous = {new: old for old, new in steps}
    for number, (_s, _q, checkpoint) in enumerate(listed):
        old = previous.get(checkpoint.size)
        if old is not None and roots[checkpoint.size] == checkpoint.root:
            proofs[number] = {
                "from": first[old],
                "path": [b64(h) for h in paths[checkpoint.size]],
            }
    return proofs


def _context(
    conn: Connection,
    job: _Job,
    first: int,
    last: int,
    seen: _Seen,
    below: set[int],
    own: bool,
) -> list[StoredEntry]:
    """The entries of ``context.jsonl``, in ``seq`` order."""
    tables, chain = job.tables, job.chain
    start = first - 1
    found: dict[int, StoredEntry] = {}

    def add(entry: StoredEntry | None) -> None:
        if entry is not None:
            found.setdefault(entry.seq, entry)

    assert seen.targets is not None
    singles = {*seen.targets, *below}
    if start:
        singles.add(start)
    for seq in sorted(singles):
        add(read_entry(conn, tables, chain, seq, own=own))
    if start:
        for types in (
            (CHAIN_STARTED, CONFIG_CHANGED),
            (INCARNATION_STARTED,),
            (RESTORED,),
            (INCARNATION_STARTED, CLUSTER_CHANGED),
        ):
            latest = read_latest_of_types(
                conn, tables, chain, types, through=start, own=own
            )
            add(latest)
        for receipt in read_of_type_after(
            conn,
            tables,
            chain,
            ERASED,
            after=0,
            through=start,
            chunk_rows=job.chunk_rows,
            own=own,
        ):
            add(receipt)
    # The re-applied receipts a ledger.restored entry announced, up to where
    # they end, when that is after the scope.
    announced = 0
    restored = read_latest_of_types(
        conn, tables, chain, (RESTORED,), through=last, own=own
    )
    if restored is not None and isinstance(restored.attributes, dict):
        count = restored.attributes.get("reapplied")
        announced = restored.seq + count if is_int(count) else 0
    for receipt in read_of_type_after(
        conn, tables, chain, ERASED, after=last, chunk_rows=job.chunk_rows, own=own
    ):
        attributes = receipt.attributes if isinstance(receipt.attributes, dict) else {}
        target = attributes.get("seq")
        if (is_int(target) and first <= target <= last) or (
            receipt.seq <= announced and REAPPLIES in attributes
        ):
            add(receipt)
    # The confirmations after the scope of a cluster change in it.
    for confirmation in read_of_type_after(
        conn,
        tables,
        chain,
        UPGRADE_CONFIRMED,
        after=last,
        chunk_rows=job.chunk_rows,
        own=own,
    ):
        attributes = (
            confirmation.attributes if isinstance(confirmation.attributes, dict) else {}
        )
        target = attributes.get("seq")
        if is_int(target) and first <= target <= last:
            add(confirmation)
    return [found[seq] for seq in sorted(found)]


def _nodes(
    conn: Connection,
    job: _Job,
    start: int,
    context: list[StoredEntry],
    below: set[int],
    in_scope: list[tuple[int, int]],
    own: bool,
) -> list[tuple[Position, bytes]]:
    """The stored hashes of ``nodes.jsonl``, in ``(level, index)`` order."""
    if not start:
        return []
    wanted: set[Position] = set(frontier_positions(start))
    for entry in context:
        if entry.seq <= start:
            wanted |= needed(partial(_merkle.inclusion_proof, entry.seq - 1, start))
    for size in below:
        wanted |= needed(partial(_merkle.consistency_proof, size, start))
    for size, seq in in_scope:
        wanted |= needed(partial(_merkle.consistency_proof, size, seq))
    before = {p for p in wanted if span(p)[1] <= start}
    with reading(conn, own):
        stored = read_positions(conn, job.tables, job.chain, before)
    return sorted(stored.items())


# -- anchoring host files in the log ---------------------------------------------


def _listing(
    files: tuple[tuple[str, bytes | str | os.PathLike[str]], ...],
) -> Iterator[tuple[str, bytes, int]]:
    for name, source in files:
        digest = hashlib.sha256()
        size = 0
        if isinstance(source, bytes | bytearray | memoryview):
            data = bytes(source)
            digest.update(data)
            size = len(data)
        else:
            with Path(source).open("rb") as handle:
                while chunk := handle.read(_READ_BYTES):
                    digest.update(chunk)
                    size += len(chunk)
        yield HOST_PREFIX + name, digest.digest(), size


@explains_permissions
def record_bundle_manifest(
    connection: Connection,
    tables: LedgerTables,
    chain: str,
    host_files: HostFiles,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Append ``ledger.bundle_manifest``, anchoring a bundle's host files.

    The entry's attributes are ``{"sha256": <base64>}``, the digest of the
    host files as a bundle lists them (name, SHA-256 and size of each, in
    the order of the zip, which ``export_bundle`` writes in name order; see
    ``docs/spec/ledger-v1.md``). A bundle that holds the
    entry, exported later with the same ``host_files``, has its host files
    anchored in the log: ``verify_bundle`` takes them as covered when the
    entry is in scope and a trusted checkpoint covers it. Record a
    checkpoint after this entry and before the export, so that one can.

    Runs in the connection's current transaction, under the chain's lock,
    as ``append_many`` does; the caller commits. It calls
    ``audit_ledger_record_bundle_manifest``, which
    ``ledger_grant_statements`` grants the application role.

    Args:
        connection: Connection to run on.
        tables: The ledger tables.
        chain: The chain's name.
        host_files: The host files, as ``export_bundle`` takes them.
        actor: The ``actor`` of the entry.
        lock_timeout: The ``lock_timeout`` for the call; ``None`` keeps the
            transaction's.

    Returns:
        The head after the entry.

    Raises:
        LedgerBusyError: The lock was not granted within ``lock_timeout``.
        ValueError: The chain name or a host file name is refused, there
            are no host files, the connection is in ``AUTOCOMMIT``, or there
            is no such chain (the transaction is then aborted).
        TypeError: ``actor`` is not a ``str`` or ``None``.
    """
    _schema.check_chain(chain)
    files = _host_files(host_files)
    if not files:
        raise ValueError("there are no host files to anchor")
    if actor is not None:
        if not isinstance(actor, str):
            raise TypeError("actor must be a str or None")
        canonical(actor)  # refuses what has no canonical encoding
    _pg.check_transactional(connection, "record_bundle_manifest")
    digest = host_files_digest(chain, _listing(files))
    function = _migrations.function_name(
        tables, _schema.RECORD_BUNDLE_MANIFEST_FUNCTION
    )
    statement = text(
        "SELECT incarnation, seq, leaf_hash, size, root FROM "
        f"{function}(CAST(:chain AS text), CAST(:digest AS bytea), "
        "CAST(:actor AS text))"
    )
    parameters: dict[str, Any] = {"chain": chain, "digest": digest, "actor": actor}
    with _lock_timeout(connection, lock_timeout):
        rows = _call(connection, chain, statement, parameters)
    return _head(rows[0])


@explains_permissions
async def arecord_bundle_manifest(
    connection: AsyncConnection,
    tables: LedgerTables,
    chain: str,
    host_files: HostFiles,
    *,
    actor: str | None = None,
    lock_timeout: str | None = None,
) -> Head:
    """Async ``record_bundle_manifest``, on an ``AsyncConnection``; the same
    arguments."""
    return await connection.run_sync(
        lambda sync_conn: record_bundle_manifest(
            sync_conn,
            tables,
            chain,
            host_files,
            actor=actor,
            lock_timeout=lock_timeout,
        )
    )
