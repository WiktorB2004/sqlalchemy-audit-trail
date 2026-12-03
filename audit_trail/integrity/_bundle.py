"""Bundles: a range of the chain and the rows it seals, in one file.

``export_bundle`` writes everything needed to check a range of blocks
without the database: the blocks, every row they seal, the scrub records
the erasures point to, and the checkpoints and keys that anchor them.

Layout (bundle versions 1 and 2)
--------------------------------

A bundle whose activity rows hold no ``data.state`` is version 1, byte for
byte what 0.7 wrote. One with at least one such row is version 2, with the
same layout and the ``state`` group and null key below; a reader that
knows only version 1 refuses it by its version. The export decides with a
pre-scan of the rows in scope before it writes ``header.json``.

A bundle is a zip file. Every entry below is always present, in this
order. ``rows.jsonl`` is ordered so that a reader holds one block's segment
trees at a time; a reader needs random access to the zip, as
``verify_bundle`` reads ``manifest.note``, ``header.json`` and
``checkpoints.jsonl`` before ``blocks.jsonl``. Each ``.jsonl`` entry holds
one JSON object per line, each line the ``canonical`` encoding of its object followed by
``\\n``; ``.json`` entries hold one canonical object. Hashes, signatures,
salts and block bodies are standard base64; timestamps are RFC 3339 UTC
text with six fraction digits and ``Z``.

``header.json``
    ``bundle_version``: ``1``, or ``2`` with ``state``. ``stream_type``: what
    the rows are; ``"audit"`` for the audit tables (a future stream type gets
    a new value, not a new bundle version). ``chain``: the chain id.
    ``scope``: ``first`` and ``last``, the ``seq`` of the first and last block
    in scope; ``previous``, the ``seq`` of the block before them (``null``
    when ``first`` is the genesis block); ``time``, ``{"start", "end"}`` when
    the caller gave a time range, else ``null``. ``tables``: the tables whose
    rows are included, sorted (``"activity"``, ``"transaction"``).
    ``created_at``: when the bundle was written. Nothing in the header is
    hashed into the chain: a time range picks blocks by ``sealed_at``, which
    no hash covers, so a reader can check that the blocks are one unbroken
    range of the chain, not that they are the blocks of that time.

``blocks.jsonl``
    Every block from ``previous`` (or ``first``) to ``last``, in ``seq``
    order, of every kind, as stored: ``seq``, ``kind``, ``body`` (the
    stored body bytes, base64), ``prev_hash``, ``block_hash``,
    ``sealed_at``, and ``signature``, ``key_id`` and ``alg`` (``null``
    when unsigned). The first line's ``block_hash`` is the link a reader
    checks the next ``prev_hash`` against. Its hash is checked against
    its body, and its body and signature are checked; only its own
    ``prev_hash``, a link to a block the bundle does not hold, is not.

``retired.jsonl``
    Retire blocks after ``last`` that retire a partition named by a
    segment in scope, in ``seq`` order, in the format of ``blocks.jsonl``.
    They explain the rows of a segment that are gone. Their chain link is
    outside the bundle; a checkpoint naming them anchors them.

``rows.jsonl``
    For each seal block in scope, in ``seq`` order, and each table
    included, the rows the block seals, in ``(xid, id)`` order: transaction
    rows first, then activity rows. Each line: ``seq`` (the seal block),
    ``table``, ``stream`` (``transaction`` or ``activity.<severity>``),
    ``partition``, ``id``, ``xid``, and

    - ``leaf``: the canonical text of the row's sealed fields, exactly the
      bytes its Merkle leaf hashes:
      ``SHA-256(0x00 || "sqlalchemy-audit-trail/leaf/v1" || leaf)``. A reader
      hashes the UTF-8 bytes of this string, never a re-encoding of it;
      ``null`` when the stored row has no canonical encoding (it then
      matches no sealed leaf).
    - ``groups``: each erasable group that holds a value (``label``,
      ``changes``, ``payload``, ``state``, ``actor``), as the canonical text its
      commitment hashes; an erased group holds what the scrub left.
      ``null`` when the values have no canonical encoding.
    - ``nulls``: the erasable keys of an activity row's ``data`` stored as
      JSON null, which no group holds: ``changes``, ``payload``, ``state``, and
      ``context.<field>`` for an ``actor`` field of ``data.context``; sorted
      in that order, ``[]`` for none and for every transaction row. With
      ``groups`` and the leaf they give the erasable parts exactly as
      stored, which the erased form of a scrubbed group is checked on: a key
      stored as null is not erased, an absent one is.
    - ``salts``: ``seal_salts`` as stored; a scrub deletes the salt of each
      group it erases.
    - ``erased``: ``seal_erased`` as stored: each erased group's stamp, the
      ``xid`` of the scrub that erased it.

    The leaf already holds ``seal_commitments``, so an erased group is
    covered by its commitment and its stamp. A segment's root is the RFC
    6962 tree hash of its rows' leaves, per ``(seq, stream, partition)``.
    A segment with fewer rows than its block names lost them, unless a
    retire block (in ``blocks.jsonl`` or ``retired.jsonl``) retired its
    partition.

``scrubs.jsonl``
    The ``audit.scrubbed`` records whose ``xid`` an erasure stamp of an
    exported row names, in ``(xid, id)`` order, in the format of
    ``rows.jsonl``; ``seq`` is the seal block that seals the record, or
    ``null`` when none does yet. A record sealed outside the scope is
    evidence of the scrub, not checked against a root.

``checkpoints.jsonl``
    Checkpoints as C2SP signed notes: ``source`` is ``"given"`` for those
    the caller passed, or ``"chain"`` for one recorded in a ``checkpoint``
    block (``record_checkpoint``) that names a block in ``blocks.jsonl``;
    ``block`` is that checkpoint block's ``seq`` (``null`` for a given
    one); ``note`` is the note.

``keys.json``
    ``key_ids``: every key id that signed a block or a checkpoint in the
    bundle, or the manifest, sorted. Key ids only: a reader trusts keys it
    has from elsewhere, never the bundle. ``history``: the key history the
    caller gave, ``{key_id: {"valid_from", "retired_at",
    "compromised_from"}}``, or ``null``.

``host/<name>``
    Files the caller added, byte for byte.

``manifest.note``
    A C2SP signed note whose text is the line
    ``sqlalchemy-audit-trail/bundle-manifest/v1`` and then one canonical
    line ``{"bundle_version": <the header's>, "chain": ..., "files": [{"name", "sha256",
    "size"}, ...]}``: every other entry, in zip order, with the base64
    SHA-256 of its bytes and its size. Signed by the caller's ``Signer``
    when one is given; the text alone otherwise. Host files are covered
    only when the manifest is anchored: by that signature, or by its hash
    kept or committed elsewhere.

A bundle holds the audit rows as stored, personal data among them.
"""

from __future__ import annotations

import hashlib
import os
import re
import zipfile
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, BinaryIO, Literal

from sqlalchemy import (
    BigInteger,
    Connection,
    Engine,
    Table,
    bindparam,
    exists,
    func,
    literal_column,
    select,
    text,
)

from audit_trail import _pg
from audit_trail.integrity import _schema
from audit_trail.integrity._anchor import recorded_notes
from audit_trail.integrity._block import (
    TRANSACTION_STREAM,
    activity_stream,
    parse_body,
    parse_segments,
)
from audit_trail.integrity._bundle_format import (
    BLOCKS,
    BUNDLE_VERSION,
    CHECKPOINTS,
    HEADER,
    HOST_PREFIX,
    KEYS,
    MANIFEST,
    MANIFEST_HEADER,
    NULL_KEYS,
    RETIRED,
    ROWS,
    SCRUBS,
    STATE_BUNDLE_VERSION,
    STATE_GROUP,
    STREAM_TYPE,
)
from audit_trail.integrity._canonical import CanonicalEncodingError, canonical
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._codec import b64, rfc3339
from audit_trail.integrity._commit import (
    activity_groups,
    transaction_groups,
)
from audit_trail.integrity._history import KeyHistory, history_to_mapping
from audit_trail.integrity._note import sign_note
from audit_trail.integrity._read import keyset_rows, read_blocks
from audit_trail.integrity._schema import DEFAULT_CHUNK_ROWS
from audit_trail.integrity._seal import block_table, leaf_partitions, window_clause
from audit_trail.integrity._sign import Signer
from audit_trail.integrity._types import Xid8
from audit_trail.integrity._verify import (
    ACTIVITY,
    SCRUBBED_VERB,
    TRANSACTION,
    Incarnation,
    Seal,
    StoredBlock,
    Verifier,
    leaf_text,
    stamp_xid,
)
from audit_trail.tables import AuditTables

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncEngine

Include = Literal["transaction", "activity", "both"]

_STAMP_BATCH = 1_000
_COPY_BYTES = 1 << 20
# Zip entries get a fixed time, so the same content gives the same bytes.
_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
_HOST_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")


@dataclass(frozen=True)
class BlockRange:
    """A scope of blocks by ``seq``, both ends included.

    Raises:
        ValueError: An end is not an integer of at least 1, or ``last`` is
            below ``first``.
    """

    first: int
    last: int

    def __post_init__(self) -> None:
        for value in (self.first, self.last):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("a block range is of block seqs of at least 1")
        if self.last < self.first:
            raise ValueError("the block range ends before it starts")


@dataclass(frozen=True)
class TimeRange:
    """A scope by time: the blocks written in ``[start, end)``.

    A block is in it when its ``sealed_at`` is. Rows are sealed after they
    are written, so the first block may hold a few rows written just before
    ``start``, and rows written just before ``end`` may be sealed by a block
    after it. ``sealed_at`` is not hashed: a reader of the bundle can check
    that its blocks are an unbroken range of the chain, not that they were
    written in the time range.

    Raises:
        ValueError: A timestamp is naive, or ``end`` is not after ``start``.
    """

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        for value in (self.start, self.end):
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError("a time range takes aware timestamps")
        if self.end <= self.start:
            raise ValueError("the time range ends before it starts")


@dataclass(frozen=True)
class BundleResult:
    """What ``export_bundle`` wrote.

    Attributes:
        first: The first block in scope.
        last: The last block in scope.
        previous: The block before ``first`` that the bundle also holds;
            ``None`` when ``first`` is the genesis block.
        rows: Rows in ``rows.jsonl``.
        scrub_records: Records in ``scrubs.jsonl``.
        checkpoints: Checkpoints in ``checkpoints.jsonl``.
        files: The SHA-256 of every entry the manifest lists, as hex, by
            name.
        manifest: The manifest note, signed when a signer was given.
    """

    first: int
    last: int
    previous: int | None
    rows: int
    scrub_records: int
    checkpoints: int
    files: dict[str, str]
    manifest: str


def export_bundle(
    engine: Engine,
    tables: AuditTables,
    destination: str | os.PathLike[str] | BinaryIO,
    scope: BlockRange | TimeRange,
    *,
    include: Include = "both",
    checkpoints: Iterable[Checkpoint | str] = (),
    key_history: KeyHistory | None = None,
    host_files: Mapping[str, bytes | str | os.PathLike[str]] | None = None,
    signer: Signer | None = None,
    chunk_rows: int = DEFAULT_CHUNK_ROWS,
) -> BundleResult:
    """Write a range of the chain and the rows it seals to a bundle.

    Runs on one connection of its own from ``engine``, in short ``READ
    ONLY`` transactions like ``verify``, and takes no lock. It reads the
    chain, then the rows of each seal block in scope ``chunk_rows`` at a
    time, keyset-paged by ``(xid, id)``, and writes them as it reads them,
    so memory does not grow with the rows. The layout is in the
    ``audit_trail.integrity._bundle`` module documentation. The export does
    not verify: run ``verify`` for that.

    A bundle holds the audit rows as stored, personal data among them:
    keep it as you keep the audit tables.

    Args:
        engine: An engine whose role can read the audit tables, the block
            table and the catalog.
        tables: Audit tables built with integrity.
        destination: A path, or a binary file object open for writing. A
            path is removed again when the export fails.
        scope: A ``BlockRange``, or a ``TimeRange`` mapped to whole blocks.
        include: The rows of ``"transaction"``, ``"activity"`` or
            ``"both"`` tables.
        checkpoints: Checkpoints to include, as ``Checkpoint`` objects or
            note texts. Checkpoints recorded in the chain that name a block
            of the bundle are included as well.
        key_history: Included as it is; the bundle names keys only by id.
        host_files: Files of the caller to add under ``host/``, by name, as
            bytes or as a path to read. A name is one or more ``/``-separated
            parts of letters, digits, ``.``, ``_`` and ``-``, none of them
            ``.`` or ``..``.
        signer: Signs the manifest; ``None`` leaves it unsigned.
        chunk_rows: Rows read per transaction, at least 1.

    Returns:
        What was written.

    Raises:
        TypeError: The engine is an ``AsyncEngine``; use
            ``aexport_bundle``.
        ValueError: The tables were built without integrity, the chain has
            no genesis block, the scope names no block of it, a checkpoint
            text is not a checkpoint (a ``NoteError``), a host file name is
            not valid, or ``chunk_rows`` is below 1.
    """
    if not isinstance(engine, Engine):
        raise TypeError("the engine is async; use aexport_bundle")
    job = _job(
        tables, scope, include, checkpoints, key_history, host_files, signer, chunk_rows
    )
    with engine.connect() as conn:
        return _write(conn, job, destination)


async def aexport_bundle(
    engine: AsyncEngine,
    tables: AuditTables,
    destination: str | os.PathLike[str] | BinaryIO,
    scope: BlockRange | TimeRange,
    *,
    include: Include = "both",
    checkpoints: Iterable[Checkpoint | str] = (),
    key_history: KeyHistory | None = None,
    host_files: Mapping[str, bytes | str | os.PathLike[str]] | None = None,
    signer: Signer | None = None,
    chunk_rows: int = DEFAULT_CHUNK_ROWS,
) -> BundleResult:
    """Async ``export_bundle``, for an ``AsyncEngine``; the same arguments.

    Runs ``export_bundle``'s reads and writes on one connection through
    ``run_sync``; the file writes block the event loop while they run.

    Raises:
        TypeError: The engine is a sync ``Engine``; use ``export_bundle``.
        ValueError: As ``export_bundle``.
    """
    from sqlalchemy.ext.asyncio import AsyncEngine

    if not isinstance(engine, AsyncEngine):
        raise TypeError("the engine is sync; use export_bundle")
    job = _job(
        tables, scope, include, checkpoints, key_history, host_files, signer, chunk_rows
    )
    async with engine.connect() as conn:
        return await conn.run_sync(
            lambda sync_conn: _write(sync_conn, job, destination)
        )


@dataclass(frozen=True)
class _Job:
    tables: AuditTables
    block: Table
    scope: BlockRange | TimeRange
    included: tuple[str, ...]
    checkpoints: tuple[Checkpoint, ...]
    key_history: KeyHistory | None
    host_files: tuple[tuple[str, bytes | str | os.PathLike[str]], ...]
    signer: Signer | None
    chunk_rows: int


def _job(
    tables: AuditTables,
    scope: BlockRange | TimeRange,
    include: Include,
    checkpoints: Iterable[Checkpoint | str],
    key_history: KeyHistory | None,
    host_files: Mapping[str, bytes | str | os.PathLike[str]] | None,
    signer: Signer | None,
    chunk_rows: int,
) -> _Job:
    """The arguments, checked."""
    if chunk_rows < 1:
        raise ValueError("chunk_rows must be at least 1")
    if not isinstance(scope, BlockRange | TimeRange):
        raise ValueError("the scope is a BlockRange or a TimeRange")
    included = {
        "transaction": (TRANSACTION,),
        "activity": (ACTIVITY,),
        "both": (TRANSACTION, ACTIVITY),
    }.get(include)
    if included is None:
        raise ValueError("include is 'transaction', 'activity' or 'both'")
    if key_history is not None and not isinstance(key_history, KeyHistory):
        raise ValueError("key_history is a KeyHistory")
    read = tuple(
        Checkpoint.from_note(c) if isinstance(c, str) else c for c in checkpoints
    )
    files = tuple(sorted((host_files or {}).items()))
    for name, _source in files:
        _check_host_name(name)
    return _Job(
        tables,
        block_table(tables),
        scope,
        included,
        read,
        key_history,
        files,
        signer,
        chunk_rows,
    )


def _check_host_name(name: object) -> None:
    if not isinstance(name, str) or not name or len(name.encode()) > 200:
        raise ValueError("a host file name is non-empty text of at most 200 bytes")
    for part in name.split("/"):
        if part in ("", ".", "..") or not _HOST_SEGMENT.fullmatch(part):
            raise ValueError(
                f"host file name {name!r} is not '/'-separated parts of letters, "
                "digits, '.', '_' and '-'"
            )


# -- writing -----------------------------------------------------------------


class _Entry:
    """One zip entry being written, with its SHA-256 and size."""

    def __init__(self, handle: IO[bytes]) -> None:
        self._handle = handle
        self._digest = hashlib.sha256()
        self.size = 0

    def write(self, data: bytes) -> None:
        self._handle.write(data)
        self._digest.update(data)
        self.size += len(data)

    def line(self, record: Mapping[str, object]) -> None:
        self.write(canonical(record) + b"\n")

    @property
    def digest(self) -> bytes:
        return self._digest.digest()


class _Zip:
    """The bundle's zip file, entry by entry, with what the manifest needs."""

    def __init__(self, archive: zipfile.ZipFile) -> None:
        self._archive = archive
        self.listed: list[tuple[str, bytes, int]] = []

    @contextmanager
    def entry(self, name: str) -> Iterator[_Entry]:
        """Write one entry and list it for the manifest."""
        # Sizes are not known up front: zip64 lets an entry pass 4 GiB.
        with self._archive.open(_info(name), "w", force_zip64=True) as handle:
            entry = _Entry(handle)
            yield entry
        self.listed.append((name, entry.digest, entry.size))

    def raw(self, name: str, data: bytes) -> None:
        """Write one entry the manifest does not list."""
        self._archive.writestr(_info(name), data)


def _info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def _write(
    conn: Connection, job: _Job, destination: str | os.PathLike[str] | BinaryIO
) -> BundleResult:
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
class _Counts:
    rows: int = 0
    scrub_records: int = 0
    checkpoints: int = 0


def _export(conn: Connection, job: _Job, handle: IO[bytes]) -> BundleResult:
    chain = _Chain.read(conn, job.block)
    first, last = chain.resolve(conn, job.block, job.scope)
    previous = first - 1 if first > 1 else None
    version = (
        STATE_BUNDLE_VERSION
        if _holds_state(conn, job, chain, first, last)
        else BUNDLE_VERSION
    )
    counts = _Counts()
    key_ids: set[str] = set()
    with zipfile.ZipFile(handle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        bundle = _Zip(archive)
        with bundle.entry(HEADER) as entry:
            header = _header(chain.chain_id, job, first, last, previous, version)
            entry.write(canonical(header))
        partitions: set[str] = set()
        with bundle.entry(BLOCKS) as entry:
            for stored in read_blocks(
                conn, job.block, after=(previous or first) - 1, through=last
            ):
                entry.line(_block_record(stored))
                if stored.key_id is not None:
                    key_ids.add(stored.key_id)
                if stored.seq >= first:
                    partitions.update(_segment_partitions(stored))
        with bundle.entry(RETIRED) as entry:
            for stored in read_blocks(conn, job.block, after=last, kinds=("retire",)):
                if stored.retired_partition in partitions:
                    entry.line(_block_record(stored))
                    if stored.key_id is not None:
                        key_ids.add(stored.key_id)
        stamps: set[int] = set()
        reader = _RowReader(conn, job, state=version == STATE_BUNDLE_VERSION)
        with bundle.entry(ROWS) as entry:
            for incarnation, seal in chain.seals(first, last):
                for table_name in job.included:
                    for record in reader.sealed(table_name, incarnation, seal):
                        entry.line(record)
                        counts.rows += 1
                        stamps.update(_stamps(record))
        with bundle.entry(SCRUBS) as entry:
            for record in reader.scrub_records(sorted(stamps), chain.verifier):
                entry.line(record)
                counts.scrub_records += 1
        with bundle.entry(CHECKPOINTS) as entry:
            for record, signers in _checkpoints(conn, job, previous or first, last):
                entry.line(record)
                key_ids.update(signers)
                counts.checkpoints += 1
        if job.signer is not None:
            key_ids.add(job.signer.key_id)
        with bundle.entry(KEYS) as entry:
            entry.write(canonical(_keys(key_ids, job.key_history)))
        for name, source in job.host_files:
            with bundle.entry(HOST_PREFIX + name) as entry:
                _copy(source, entry)
        manifest = _manifest(chain.chain_id, bundle.listed, job.signer, version)
        bundle.raw(MANIFEST, manifest.encode())
    return BundleResult(
        first,
        last,
        previous,
        counts.rows,
        counts.scrub_records,
        counts.checkpoints,
        {name: digest.hex() for name, digest, _size in bundle.listed},
        manifest,
    )


def _holds_state(
    conn: Connection, job: _Job, chain: _Chain, first: int, last: int
) -> bool:
    """Whether an activity row the seal blocks in scope seal has ``data.state``.

    One ``EXISTS`` per run of seal blocks whose ``xid`` ranges follow each
    other in one incarnation, with the conditions ``_RowReader.sealed``
    reads the rows with.
    """
    if ACTIVITY not in job.included:
        return False
    table = job.tables.activity
    xid = table.c[_schema.XID]
    runs: list[tuple[Incarnation, int, int]] = []
    for incarnation, seal in chain.seals(first, last):
        if runs and runs[-1][0] is incarnation and runs[-1][2] == seal.xid_from:
            runs[-1] = (incarnation, runs[-1][1], seal.xid_to)
        else:
            runs.append((incarnation, seal.xid_from, seal.xid_to))
    for incarnation, xid_from, xid_to in runs:
        conditions: list[Any] = [
            xid >= bindparam("xid_from", xid_from, type_=Xid8()),
            xid < bindparam("xid_to", xid_to, type_=Xid8()),
            table.c.data.has_key(STATE_GROUP),
        ]
        for clause in (
            window_clause(table, incarnation.id_floor, above=True),
            window_clause(table, incarnation.id_ceiling, above=False),
        ):
            if clause is not None:
                conditions.append(clause)
        with _pg.read_only(conn):
            if conn.execute(select(exists().where(*conditions))).scalar_one():
                return True
    return False


def _header(
    chain: str,
    job: _Job,
    first: int,
    last: int,
    previous: int | None,
    version: int = BUNDLE_VERSION,
) -> dict[str, object]:
    time = None
    if isinstance(job.scope, TimeRange):
        time = {"start": rfc3339(job.scope.start), "end": rfc3339(job.scope.end)}
    return {
        "bundle_version": version,
        "stream_type": STREAM_TYPE,
        "chain": chain,
        "scope": {"first": first, "last": last, "previous": previous, "time": time},
        "tables": sorted(job.included),
        "created_at": rfc3339(datetime.now(UTC)),
    }


def _block_record(stored: StoredBlock) -> dict[str, object]:
    return {
        "seq": stored.seq,
        "kind": stored.kind,
        "body": b64(stored.body),
        "prev_hash": b64(stored.prev_hash),
        "block_hash": b64(stored.block_hash),
        "sealed_at": rfc3339(stored.sealed_at),
        "signature": None if stored.signature is None else b64(stored.signature),
        "key_id": stored.key_id,
        "alg": stored.alg,
    }


def _segment_partitions(stored: StoredBlock) -> set[str]:
    if stored.kind != "seal":
        return set()
    try:
        body = parse_body(stored.body)
    except (UnicodeDecodeError, ValueError):
        return set()
    return {s.partition for s in parse_segments(stored.seq, body.get("segments")) or []}


def _stamps(record: Mapping[str, Any]) -> Iterator[int]:
    erased = record.get("erased")
    if isinstance(erased, Mapping):
        for value in erased.values():
            xid = stamp_xid(value)
            if xid is not None:
                yield xid


def _checkpoints(
    conn: Connection, job: _Job, low: int, last: int
) -> Iterator[tuple[dict[str, object], list[str]]]:
    """``(record, key ids)`` of each checkpoint to include."""
    for checkpoint in job.checkpoints:
        record: dict[str, object] = {
            "source": "given",
            "block": None,
            "note": checkpoint.to_note(),
        }
        yield record, [s.key_id for s in checkpoint.signatures]
    for seq, note in recorded_notes(conn, job.block, low, own_transactions=True):
        try:
            recorded = Checkpoint.from_note(note)
        except ValueError:
            continue
        if low <= recorded.seq <= last:
            chained: dict[str, object] = {
                "source": "chain",
                "block": seq,
                "note": note,
            }
            yield chained, [s.key_id for s in recorded.signatures]


def _keys(key_ids: set[str], history: KeyHistory | None) -> dict[str, object]:
    windows = None if history is None else history_to_mapping(history)
    return {"key_ids": sorted(key_ids), "history": windows}


def _copy(source: bytes | str | os.PathLike[str], entry: _Entry) -> None:
    if isinstance(source, bytes | bytearray | memoryview):
        entry.write(bytes(source))
        return
    with Path(source).open("rb") as handle:
        while chunk := handle.read(_COPY_BYTES):
            entry.write(chunk)


def _manifest(
    chain: str,
    listed: list[tuple[str, bytes, int]],
    signer: Signer | None,
    version: int = BUNDLE_VERSION,
) -> str:
    statement = canonical(
        {
            "bundle_version": version,
            "chain": chain,
            "files": [
                {"name": name, "sha256": b64(digest), "size": size}
                for name, digest, size in listed
            ],
        }
    )
    note_text = f"{MANIFEST_HEADER}\n{statement.decode()}\n"
    return str(sign_note(note_text, [] if signer is None else [signer]))


# -- reading -----------------------------------------------------------------


@dataclass(frozen=True)
class _Chain:
    """The chain as the verifier reads it: incarnations and their seals."""

    chain_id: str
    verifier: Verifier

    @classmethod
    def read(cls, conn: Connection, block: Table) -> _Chain:
        with _pg.read_only(conn):
            genesis = conn.execute(
                select(block.c.kind, block.c.body).where(block.c.seq == 1)
            ).one_or_none()
        if genesis is None or genesis.kind != "genesis":
            raise ValueError(
                f"{block.fullname} has no genesis block; run "
                "migrations.write_genesis() first"
            )
        try:
            chain_id = parse_body(bytes(genesis.body)).get("chain")
        except (UnicodeDecodeError, ValueError):
            chain_id = None
        if not isinstance(chain_id, str):
            raise ValueError("the genesis block names no chain")
        verifier = Verifier(read_blocks(conn, block))
        return cls(chain_id, verifier)

    def resolve(
        self, conn: Connection, block: Table, scope: BlockRange | TimeRange
    ) -> tuple[int, int]:
        """The first and last block of the scope."""
        with _pg.read_only(conn):
            head = conn.execute(select(func.max(block.c.seq))).scalar_one()
            if isinstance(scope, BlockRange):
                if scope.last > head:
                    raise ValueError(
                        f"the chain ends at block {head}, before {scope.last}"
                    )
                return scope.first, scope.last
            first = conn.execute(
                select(func.min(block.c.seq)).where(block.c.sealed_at >= scope.start)
            ).scalar_one()
            last = conn.execute(
                select(func.max(block.c.seq)).where(block.c.sealed_at < scope.end)
            ).scalar_one()
        if first is None or last is None or first > last:
            raise ValueError("no block was written in the time range")
        return int(first), int(last)

    def seals(self, first: int, last: int) -> Iterator[tuple[Incarnation, Seal]]:
        """The seal blocks in ``[first, last]`` and their incarnations."""
        found = [
            (seal.seq, incarnation, seal)
            for incarnation in self.verifier.incarnations
            for seal in incarnation.seals
            if first <= seal.seq <= last
        ]
        for _seq, incarnation, seal in sorted(found, key=lambda item: item[0]):
            yield incarnation, seal


class _RowReader:
    """Rows of the audit tables as bundle records."""

    def __init__(self, conn: Connection, job: _Job, *, state: bool = False) -> None:
        self._conn = conn
        self._job = job
        self._state = state
        self._partitions: dict[str, dict[int, str]] = {}

    def _table(self, table_name: str) -> Table:
        tables = self._job.tables
        return tables.transaction if table_name == TRANSACTION else tables.activity

    def _partition(self, table: Table, oid: int) -> str:
        names = self._partitions.get(table.name)
        if names is None or oid not in names:
            # Read again: a partition may have been created since.
            with _pg.read_only(self._conn):
                names = leaf_partitions(self._conn, table)
            self._partitions[table.name] = names
        return names.get(oid, "")

    def sealed(
        self, table_name: str, incarnation: Incarnation, seal: Seal
    ) -> Iterator[dict[str, object]]:
        """The rows of one table that one seal block seals."""
        table = self._table(table_name)
        xid = table.c[_schema.XID]
        conditions: list[Any] = [
            xid >= bindparam("xid_from", seal.xid_from, type_=Xid8()),
            xid < bindparam("xid_to", seal.xid_to, type_=Xid8()),
        ]
        for clause in (
            window_clause(table, incarnation.id_floor, above=True),
            window_clause(table, incarnation.id_ceiling, above=False),
        ):
            if clause is not None:
                conditions.append(clause)
        for row in self._rows(table, conditions):
            yield self._record(table_name, table, row, seal.seq)

    def scrub_records(
        self, stamps: list[int], verifier: Verifier
    ) -> Iterator[dict[str, object]]:
        """The ``audit.scrubbed`` records with one of these ``xid`` values."""
        table = self._job.tables.activity
        for start in range(0, len(stamps), _STAMP_BATCH):
            batch = stamps[start : start + _STAMP_BATCH]
            conditions: list[Any] = [
                table.c.verb == SCRUBBED_VERB,
                # xid8 has no cast from an integer array; text it is.
                text("xid = ANY(CAST(:stamps AS xid8[]))").bindparams(
                    stamps="{" + ",".join(str(x) for x in batch) + "}"
                ),
            ]
            for row in self._rows(table, conditions):
                stream = activity_stream(row["severity"])
                incarnation = verifier.incarnation_of(
                    stream, int(row["id"]), int(row["xid"])
                )
                seal = (
                    None
                    if incarnation is None
                    else incarnation.seal_of(int(row["xid"]))
                )
                yield self._record(
                    ACTIVITY,
                    table,
                    row,
                    None if seal is None else seal.seq,
                    scrub_record=True,
                )

    def _rows(self, table: Table, conditions: list[Any]) -> Iterator[dict[str, Any]]:
        tableoid = literal_column("tableoid", BigInteger).label("tableoid")
        return keyset_rows(
            self._conn, table, conditions, self._job.chunk_rows, extra=[tableoid]
        )

    def _record(
        self,
        table_name: str,
        table: Table,
        row: Mapping[str, Any],
        seq: int | None,
        *,
        scrub_record: bool = False,
    ) -> dict[str, object]:
        if table_name == TRANSACTION:
            stream = TRANSACTION_STREAM
        else:
            stream = activity_stream(row["severity"])
            data = row.get("data")
            if not self._state and isinstance(data, Mapping) and STATE_GROUP in data:
                # A version 1 bundle never holds it. The pre-scan reads the
                # rows in scope; a scrub record found by a stamp is not one
                # of them, and no scrub writes a state: that row was changed.
                if scrub_record:
                    raise RuntimeError(
                        f"the audit.scrubbed row {row['id']} holds data.state, "
                        "which no scrub writes: it was changed after it was "
                        "written, and a version 1 bundle cannot hold it"
                    )
                raise RuntimeError(
                    "a row with data.state appeared in scope during the export; "
                    "export again"
                )
        return {
            "seq": seq,
            "table": table_name,
            "stream": stream,
            "partition": self._partition(table, int(row["tableoid"])),
            "id": int(row["id"]),
            "xid": int(row["xid"]),
            "leaf": _leaf_text(table_name, row),
            "groups": _group_texts(table_name, row),
            "nulls": _nulls(table_name, row),
            "salts": row.get(_schema.SALTS),
            "erased": row.get(_schema.ERASED),
        }


def _leaf_text(table_name: str, row: Mapping[str, Any]) -> str | None:
    text = leaf_text(table_name, row)
    return None if text is None else text.decode()


def _nulls(table_name: str, row: Mapping[str, Any]) -> list[str]:
    """The erasable keys of an activity row's ``data`` stored as JSON null.

    A group holds only values, so these tell a key stored as null from an
    absent one, as the erased-form check of a scrubbed row needs.
    """
    data = row.get("data")
    if table_name == TRANSACTION or not isinstance(data, Mapping):
        return []
    context = data.get("context")
    found = []
    for key in NULL_KEYS:
        holder, _, name = key.rpartition(".")
        where = context if holder else data
        if isinstance(where, Mapping) and name in where and where[name] is None:
            found.append(key)
    return found


def _group_texts(table_name: str, row: Mapping[str, Any]) -> dict[str, str] | None:
    try:
        if table_name == TRANSACTION:
            groups = transaction_groups(row)
        else:
            data = row.get("data")
            if not isinstance(data, Mapping):
                return None
            groups = activity_groups(row.get("object_label"), data)
        return {
            name: canonical(value).decode()
            for name, value in groups.items()
            if value is not None
        }
    except CanonicalEncodingError:
        return None
