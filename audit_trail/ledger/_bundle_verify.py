"""Checking a ledger bundle without the database.

``verify_bundle`` (``audit_trail.integrity``) reads ``header.json`` and
hands a bundle of stream type ``"ledger"`` to ``run``, which feeds the
entries of ``entries.jsonl`` to the verifier core of ``verify``
(``_verify.ChainVerifier``) with a ``Source`` built from the bundle, so the
same checks give the same findings. Nothing here imports SQLAlchemy.

What the database run compares with stored rows the bundle does not carry
is not reported: ``COLUMN_MISMATCH`` (the columns are copies of the body,
which the bundle carries), ``NODE_MISMATCH``, ``ROOT_MISMATCH`` and
``STATE_MISMATCH`` (nodes and state are rebuilt from the leaves) and
``CONFIG_MISMATCH``. A bundle is tied to the real chain by trusted
checkpoints instead: a checkpoint names a size and a root, and matches when
the bundle's tree has that root at that size. The consistency proofs
between the checkpoints of ``checkpoints.jsonl`` are checked too, so that a
bundle can be kept as a record of them. Memory grows with the scope:
the run keeps every node the entries close, 64 bytes an entry, to serve the
proofs of checkpoints.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import os
import uuid
import zipfile
import zlib
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, BinaryIO

from audit_trail.integrity import _merkle
from audit_trail.integrity._bundle_format import MANIFEST
from audit_trail.integrity._bundle_verify import (
    BundleError,
    _archive,
    _b64,
    _int,
    _Line,
    _object,
    _opt,
    _read_manifest,
    _Reader,
    _text,
)
from audit_trail.integrity._codec import decode_canonical
from audit_trail.integrity._history import KeyHistory, KeyProblem, history_from_mapping
from audit_trail.integrity._note import NoteError, verify_note
from audit_trail.integrity._sign import SignatureVerifier
from audit_trail.integrity._verify import Anchor
from audit_trail.ledger import _names
from audit_trail.ledger._bundle_format import (
    CHECKPOINTS,
    CONTEXT,
    ENTRIES,
    HEADER,
    KEYS,
    LAYOUT,
    NODES,
    STREAM_TYPE,
    host_files_digest,
)
from audit_trail.ledger._checkpoint import LedgerCheckpoint, split_origin
from audit_trail.ledger._entry import (
    BUNDLE_MANIFEST,
    CHAIN_STARTED,
    CHECKPOINT,
    CLUSTER_CHANGED,
    CONFIG_CHANGED,
    ERASED,
    INCARNATION_STARTED,
    RESTORED,
    UPGRADE_CONFIRMED,
    entry_leaf_hash,
)
from audit_trail.ledger._tree import Position, frontier_positions, span, tree_root
from audit_trail.ledger._verify import (
    _HYPHENATED_UUID,
    ChainVerifier,
    LedgerFailure,
    LedgerHead,
    LedgerNote,
    LedgerReport,
    Start,
    StoredEntry,
    StoredPayload,
    StoredState,
    _identity,
    _proven_of,
    _restored_checkpoint,
    _uuid,
    body_entry_id,
    config_of,
    incarnation_open,
    incarnation_start,
    is_int64,
    make_report,
    read_body,
    read_timestamp,
    reapplies,
    trust_problem,
)

_MAX_LEVEL = 63


@dataclass(frozen=True)
class Options:
    """The inputs of a ledger bundle check."""

    verifier: SignatureVerifier
    key_history: KeyHistory | None
    checkpoints: list[LedgerCheckpoint]
    require_signatures: bool
    manifest_sha256: bytes | None


def verify_bundle(
    bundle: str | os.PathLike[str] | BinaryIO,
    *,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None = None,
    checkpoints: Iterable[LedgerCheckpoint | str] = (),
    require_signatures: bool = False,
    manifest_sha256: str | None = None,
) -> LedgerReport:
    """Check a ledger bundle written by ``export_bundle``, without the database.

    ``audit_trail.integrity.verify_bundle`` with the arguments that apply
    to a ledger bundle, typed for it: see there.

    Raises:
        BundleError: The bundle cannot be read as one, or is not a ledger
            bundle.
        ValueError: A checkpoint text is not a ledger checkpoint (a
            ``NoteError``), or ``manifest_sha256`` is not 64 hex digits.
    """
    options = options_of(
        verifier, key_history, checkpoints, require_signatures, manifest_sha256
    )
    with _archive(bundle) as archive:
        header = peek_header(archive)
        if header is not None and header.get("stream_type") != STREAM_TYPE:
            raise BundleError(f"{HEADER}: stream_type is not {STREAM_TYPE!r}")
        return run(archive, options)


def options_of(
    verifier: SignatureVerifier,
    key_history: KeyHistory | None,
    checkpoints: Iterable[object],
    require_signatures: bool,
    manifest_sha256: str | None,
) -> Options:
    """The inputs, checked: errors of the input come before the bundle's."""
    given: list[LedgerCheckpoint] = []
    for checkpoint in checkpoints:
        if isinstance(checkpoint, str):
            given.append(LedgerCheckpoint.from_note(checkpoint))
        elif isinstance(checkpoint, LedgerCheckpoint):
            given.append(checkpoint)
        else:
            raise ValueError("a ledger bundle takes ledger checkpoints")
    wanted = None
    if manifest_sha256 is not None:
        try:
            wanted = bytes.fromhex(manifest_sha256)
        except ValueError:
            wanted = None
        if wanted is None or len(wanted) != 32:
            raise ValueError("manifest_sha256 is a SHA-256 digest as 64 hex digits")
    return Options(verifier, key_history, given, require_signatures, wanted)


def peek_header(archive: zipfile.ZipFile) -> dict[str, Any] | None:
    """``header.json``, read ahead of the rest to learn the stream type;
    ``None`` when it cannot be read, which the reader then reports."""
    try:
        infos = archive.infolist()
        if (
            not infos
            or infos[0].filename != HEADER
            or infos[0].flag_bits & 0x1
            or infos[0].compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
        ):
            # The reader of the stream type refuses what it cannot read.
            return None
        with archive.open(infos[0]) as handle:
            data = handle.read(1 << 20)
        value = _object(data, HEADER)
    except (BundleError, zipfile.BadZipFile, zlib.error, EOFError, OSError):
        return None
    return value


def run(archive: zipfile.ZipFile, options: Options) -> LedgerReport:
    """Check an open ledger bundle."""
    try:
        return _Run(_Reader(archive, LAYOUT), options).run()
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError) as exc:
        raise BundleError(f"the bundle cannot be read: {exc}") from None


# -- records ---------------------------------------------------------------------


def _int64(record: Mapping[str, Any], key: str, where: object) -> int:
    """An integer of a record, which must fit a signed 64-bit integer."""
    value = _int(record, key, where)
    if not is_int64(value):
        raise BundleError(f"{where}: {key} does not fit a signed 64-bit integer")
    return value


def _entry(record: Mapping[str, Any], where: object) -> StoredEntry:
    """An entry record as the stored row it copies; the columns are read
    from the body, as the database copies them."""
    seq = _int64(record, "seq", where)
    incarnation = _int64(record, "incarnation", where)
    if seq < 1 or incarnation < 1:
        raise BundleError(f"{where}: seq or incarnation is below 1")
    # Only the exact form: the append time is in the leaf, so a reader that
    # took another form could rebuild another leaf than a stricter one.
    appended_at = read_timestamp(record.get("appended_at"))
    if appended_at is None:
        raise BundleError(f"{where}: appended_at is not a timestamp")
    body = _b64(record, "body", where)
    leaf_hash = _b64(record, "leaf_hash", where)
    rows = record.get("payload")
    if not isinstance(rows, list):
        raise BundleError(f"{where}: payload is not a list")
    payload: list[StoredPayload] = []
    for row in rows:
        if not isinstance(row, dict):
            raise BundleError(f"{where}: a payload row is not an object")
        payload.append(
            StoredPayload(
                _text(row, "group", where),
                _b64(row, "salt", where),
                _b64(row, "value", where),
            )
        )
    groups = [row.group for row in payload]
    if groups != sorted(set(groups)):
        raise BundleError(f"{where}: payload groups are not distinct and sorted")
    parsed, _problems = read_body(body)
    if parsed is None:
        # The run fails the body; its findings name the body's id when it
        # can be read, else the zero UUID.
        return StoredEntry(
            seq,
            incarnation,
            body_entry_id(body),
            "",
            0,
            appended_at,
            None,
            appended_at,
            None,
            body,
            leaf_hash,
            tuple(payload),
        )
    value = parsed.value
    return StoredEntry(
        seq,
        incarnation,
        parsed.entry_id,
        value["type"],
        value["type_version"],
        parsed.declared_at,
        value["actor"],
        appended_at,
        value["attributes"],
        body,
        leaf_hash,
        tuple(payload),
    )


def _checkpoint(note: object) -> LedgerCheckpoint | None:
    if not isinstance(note, str):
        return None
    try:
        return LedgerCheckpoint.from_note(note)
    except NoteError:
        return None


# -- the tree --------------------------------------------------------------------


class _Nodes:
    """The tree as far as the bundle shows it.

    The stored hashes before the scope from ``nodes.jsonl``, and every node
    the entries in scope close, by level. A node that spans the start of
    the scope is folded from its two halves.
    """

    def __init__(self, before: dict[Position, bytes], start: int) -> None:
        self.before = before
        self.start = start
        self.size = start
        # Per level: the index of the first node closed in scope, and the
        # hashes from it on, 32 bytes each.
        self.levels: list[tuple[int, bytearray]] = []

    def add(self, nodes: list[_merkle.Node]) -> None:
        for node in nodes:
            if node.level == len(self.levels):
                self.levels.append((node.index, bytearray()))
            first, hashes = self.levels[node.level]
            if node.index != first + len(hashes) // _merkle.HASH_SIZE:
                # Never: a level's nodes close in index order.
                raise ValueError("nodes closed out of order")  # pragma: no cover
            hashes += node.hash
            if node.level == 0:
                self.size = node.index + 1

    def get(self, level: int, index: int) -> bytes:
        """Node ``(level, index)``; ``KeyError`` when the bundle lacks it."""
        found = self.before.get((level, index))
        if found is not None:
            return found
        if level < len(self.levels):
            first, hashes = self.levels[level]
            offset = (index - first) * _merkle.HASH_SIZE
            if 0 <= offset < len(hashes):
                return bytes(hashes[offset : offset + _merkle.HASH_SIZE])
        low, high = span((level, index))
        if level > 0 and low < self.start < high <= self.size:
            return _merkle.node_hash(
                self.get(level - 1, 2 * index), self.get(level - 1, 2 * index + 1)
            )
        raise KeyError((level, index))

    def root(self, size: int) -> bytes | None:
        try:
            return tree_root(self.get, size)
        except (KeyError, ValueError):
            return None

    def consistency(self, old_size: int, new_size: int) -> list[bytes] | None:
        try:
            return _merkle.consistency_proof(old_size, new_size, self.get)
        except (KeyError, ValueError):
            return None

    def inclusion(self, index: int, size: int) -> list[bytes] | None:
        try:
            return _merkle.inclusion_proof(index, size, self.get)
        except (KeyError, ValueError):
            return None


class _Source:
    """The rows the verifier core reads out of ``seq`` order, from the
    bundle."""

    def __init__(self, nodes: _Nodes, context: dict[int, StoredEntry]) -> None:
        self.nodes = nodes
        self.context = context

    def node(self, level: int, index: int) -> bytes | None:
        try:
            return self.nodes.get(level, index)
        except KeyError:
            return None

    def entry(self, seq: int) -> StoredEntry | None:
        return self.context.get(seq)

    def receipts_after(self, size: int) -> Iterable[StoredEntry]:
        # The bundle's receipts after the scope are not in its tree: the
        # run notes what they explain itself.
        return ()

    def receipts_through(self, size: int) -> Iterator[StoredEntry]:
        for seq in sorted(self.context):
            entry = self.context[seq]
            if seq <= size and entry.type == ERASED:
                yield entry

    def consistency(self, old_size: int, new_size: int) -> list[bytes] | None:
        return self.nodes.consistency(old_size, new_size)


class _Checker(ChainVerifier):
    """The verifier core, keeping the nodes each leaf closes."""

    nodes: _Nodes
    check_columns = False

    def closed(self, nodes: list[_merkle.Node]) -> None:
        self.nodes.add(nodes)


# -- the run ---------------------------------------------------------------------


@dataclass(frozen=True)
class _Header:
    chain: str
    first: int
    last: int


@dataclass(frozen=True)
class _Listed:
    """A checkpoint the run may use, and whether its findings are reported
    here (an entry's are reported by the core)."""

    checkpoint: LedgerCheckpoint
    given: bool
    report: bool


@dataclass(frozen=True)
class _CheckpointLine:
    """A line of ``checkpoints.jsonl``: its checkpoint, and its proof as
    ``(the number of the line it starts from, path)``."""

    checkpoint: LedgerCheckpoint
    proof: tuple[int, tuple[bytes, ...]] | None


def _line_proof(
    record: Mapping[str, Any], where: object
) -> tuple[int, tuple[bytes, ...]] | None:
    if "proof" not in record:
        raise BundleError(f"{where}: no proof")
    value = record["proof"]
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"from", "path"}:
        raise BundleError(f"{where}: the proof is not null or a from and a path")
    origin = _int64(value, "from", where)
    path = value["path"]
    if not isinstance(path, list):
        raise BundleError(f"{where}: the proof's path is not a list")
    hashes = []
    for item in path:
        digest = decode_canonical(item) if isinstance(item, str) else None
        if digest is None or len(digest) != _merkle.HASH_SIZE:
            raise BundleError(f"{where}: the proof's path holds a non-hash")
        hashes.append(digest)
    return origin, tuple(hashes)


class _Run:
    """One check of one ledger bundle."""

    def __init__(self, reader: _Reader, options: Options) -> None:
        self.reader = reader
        self.options = options
        # (first seq, incarnation) of each run of one incarnation in scope.
        self.incarnations: list[tuple[int, int]] = []
        # host-files digest -> the seq of the first entry recording it.
        self.manifests: dict[bytes, int] = {}
        self.recorded: list[LedgerCheckpoint] = []

    def run(self) -> LedgerReport:
        reader = self.reader
        manifest_bytes = reader.data(MANIFEST)
        header = self._header(reader.json(HEADER))
        start = header.first - 1
        nodes = _Nodes(self._nodes(start), start)
        context, records = self._context()
        listed, lines = self._listed()
        frontier = self._frontier(nodes, start)
        checker = _Checker(
            header.chain,
            _state(header.last, frontier, None, None, None),
            _Source(nodes, context),
            self._start(frontier, context, start),
            since=start or None,
            verifier=self.options.verifier,
            key_history=self.options.key_history,
            require_signatures=self.options.require_signatures,
        )
        checker.nodes = nodes
        if start:
            self._prove_context(checker, nodes, context, frontier, header.chain)
            self._restore_before_scope(checker, context, start)
        self._entries(checker, header, records)
        self._after_scope(checker, context, header.last)
        self._reapplied_after_scope(checker, context, header.last)
        last = checker.previous
        checker.state = _state(
            header.last,
            checker.frontier,
            last,
            checker.config,
            checker.config_seq,
        )
        checker.finish()
        self._line_proofs(checker, lines)
        anchored = self._anchor(checker, nodes, context, listed, header, start)
        self._keys(reader.json(KEYS))
        for name in reader.hosts:
            reader.hash_only(name)
        self._manifest(checker, header, manifest_bytes, anchored)
        head = LedgerHead(
            header.chain,
            last.incarnation if last is not None else 1,
            checker.frontier.size,
            _merkle.root(checker.frontier),
        )
        report = make_report(
            header.chain,
            _state(head.size, checker.frontier, last, None, None),
            checker.failures,
            checker.notes,
            since=start or None,
            entries=checker.entries,
        )
        return LedgerReport(
            status=report.status,
            chain=report.chain,
            head=head,
            failures=report.failures,
            notes=report.notes,
            since=report.since,
            entries=report.entries,
            anchor=Anchor.ANCHORED if anchored is not None else Anchor.UNANCHORED,
        )

    # Reading.

    def _header(self, value: dict[str, Any]) -> _Header:
        if value.get("bundle_version") != 1:
            raise BundleError(
                f"bundle version {value.get('bundle_version')!r} is not supported"
            )
        if value.get("stream_type") != STREAM_TYPE:
            raise BundleError(f"{HEADER}: stream_type is not {STREAM_TYPE!r}")
        chain = _text(value, "chain", HEADER)
        try:
            _names.check_chain(chain)
        except ValueError:
            raise BundleError(f"{HEADER}: chain is not a chain name") from None
        scope = value.get("scope")
        if not isinstance(scope, dict):
            raise BundleError(f"{HEADER}: no scope")
        first = _int64(scope, "first", HEADER)
        last = _int64(scope, "last", HEADER)
        if first < 1 or last < first:
            raise BundleError(f"{HEADER}: the scope is not a range of entries")
        return _Header(chain, first, last)

    def _nodes(self, start: int) -> dict[Position, bytes]:
        found: dict[Position, bytes] = {}
        for number, record in self.reader.lines(NODES):
            where = _Line(NODES, number)
            level = _int64(record, "level", where)
            index = _int64(record, "index", where)
            digest = _b64(record, "hash", where)
            if not 0 <= level <= _MAX_LEVEL or index < 0:
                raise BundleError(f"{where}: not a node position")
            if span((level, index))[1] > start:
                raise BundleError(f"{where}: a node that is not before the scope")
            if len(digest) != _merkle.HASH_SIZE or (level, index) in found:
                raise BundleError(f"{where}: not a hash, or a node twice")
            found[level, index] = digest
        return found

    def _context(self) -> tuple[dict[int, StoredEntry], dict[int, bytes]]:
        """The context entries, and the bytes of each line, by ``seq``."""
        entries: dict[int, StoredEntry] = {}
        records: dict[int, bytes] = {}
        previous = 0
        for number, raw, record in self.reader.raw_lines(CONTEXT):
            where = _Line(CONTEXT, number)
            entry = _entry(record, where)
            if entry.seq <= previous:
                raise BundleError(f"{where}: not in seq order")
            previous = entry.seq
            entries[entry.seq] = entry
            records[entry.seq] = raw
        return entries, records

    def _listed(self) -> tuple[list[_Listed], list[_CheckpointLine]]:
        """The trusted checkpoints: those given, then each of the bundle's
        that a key the verifier knows signed; and every line of
        ``checkpoints.jsonl``."""
        verifier = self.options.verifier
        listed = [_Listed(c, True, True) for c in self.options.checkpoints]
        lines: list[_CheckpointLine] = []
        for number, record in self.reader.lines(CHECKPOINTS):
            where = _Line(CHECKPOINTS, number)
            if record.get("source") not in ("given", "chain"):
                raise BundleError(f"{where}: source is not given or chain")
            _opt(_int64, record, "seq", where)
            checkpoint = _checkpoint(_text(record, "note", where))
            if checkpoint is None:
                raise BundleError(f"{where}: not a ledger checkpoint")
            lines.append(_CheckpointLine(checkpoint, _line_proof(record, where)))
            if any(verifier.key_algorithm(s.key_id) for s in checkpoint.signatures):
                listed.append(_Listed(checkpoint, False, True))
        for number, line in enumerate(lines):
            if line.proof is None:
                continue
            origin = line.proof[0]
            if (
                not 0 <= origin < len(lines)
                or lines[origin].checkpoint.size >= line.checkpoint.size
            ):
                raise BundleError(
                    f"{_Line(CHECKPOINTS, number + 1)}: the proof is not from "
                    "another line of a smaller size"
                )
        return listed, lines

    def _line_proofs(self, checker: _Checker, lines: list[_CheckpointLine]) -> None:
        """Check the consistency proofs between the lines of
        ``checkpoints.jsonl``: a proof that does not lead from the root of
        the line it names to its own fails with ``CHAIN_MISMATCH``."""
        for line in lines:
            if line.proof is None:
                continue
            origin, path = line.proof
            old, new = lines[origin].checkpoint, line.checkpoint
            if not _merkle.verify_consistency(
                old.size, new.size, old.root, new.root, list(path)
            ):
                checker.fail(
                    LedgerFailure.CHAIN_MISMATCH,
                    f"the consistency proof of the checkpoint of size {new.size} "
                    f"from the one of size {old.size} in {CHECKPOINTS} does not hold",
                    seq=new.size,
                )

    def _frontier(self, nodes: _Nodes, start: int) -> _merkle.Frontier:
        try:
            hashes = tuple(nodes.before[p] for p in frontier_positions(start))
        except KeyError:
            raise BundleError(
                f"{NODES}: the frontier at the start of the scope is missing"
            ) from None
        return _merkle.Frontier(start, hashes)

    def _start(
        self, frontier: _merkle.Frontier, context: dict[int, StoredEntry], start: int
    ) -> Start:
        """Where the core starts: the empty chain, or the entry before the
        scope and what the context says of the chain before it."""
        if not start:
            return Start()
        previous = context.get(start)
        if previous is None:
            raise BundleError(f"{CONTEXT}: the entry before the scope is missing")

        def latest(*types: str) -> StoredEntry | None:
            found = [e for s, e in context.items() if s <= start and e.type in types]
            return max(found, key=lambda e: e.seq, default=None)

        recorded = latest(CHAIN_STARTED, CONFIG_CHANGED)
        identity_entry = latest(INCARNATION_STARTED, CLUSTER_CHANGED)
        identity = None
        if identity_entry is not None and isinstance(identity_entry.attributes, dict):
            to = _identity(identity_entry.attributes.get("to"))
            identity = None if to is None else (to, identity_entry.seq)
        return Start(
            frontier=frontier,
            previous=previous,
            config=None if recorded is None else config_of(recorded.attributes),
            config_seq=None if recorded is None else recorded.seq,
            incarnation_start=incarnation_start(
                previous, (latest(INCARNATION_STARTED), latest(RESTORED))
            ),
            identity=identity,
            incarnation_open=incarnation_open(
                previous, latest(INCARNATION_STARTED), latest(RESTORED)
            ),
        )

    def _prove_context(
        self,
        checker: _Checker,
        nodes: _Nodes,
        context: dict[int, StoredEntry],
        frontier: _merkle.Frontier,
        chain: str,
    ) -> None:
        """Each context entry before the scope must be in the tree the scope
        starts from: an inclusion proof from ``nodes.jsonl``."""
        root = _merkle.root(frontier)
        for seq, entry in context.items():
            if seq > frontier.size:
                continue
            leaf = entry_leaf_hash(
                chain, entry.incarnation, seq, entry.appended_at, entry.body
            )
            path = nodes.inclusion(seq - 1, frontier.size)
            if path is None or not _merkle.verify_inclusion(
                leaf, seq - 1, frontier.size, path, root
            ):
                checker.fail(
                    LedgerFailure.CHAIN_MISMATCH,
                    "an entry before the scope is not in the tree the scope "
                    f"starts from, of size {frontier.size}",
                    entry,
                )

    def _restore_before_scope(
        self, checker: _Checker, context: dict[int, StoredEntry], start: int
    ) -> None:
        """A ``ledger.restored`` entry before the scope whose re-applied
        receipts run into it: the core checks the rest as it would have,
        from the count it announced, less the receipts before the scope."""
        found = [e for s, e in context.items() if s <= start and e.type == RESTORED]
        if not found:
            return
        restored = max(found, key=lambda e: e.seq)
        attributes = restored.attributes
        if not isinstance(attributes, dict):
            return
        checkpoint = _restored_checkpoint(attributes)
        proven = _proven_of(attributes.get("proven"))
        if checkpoint is None or proven is None:
            # The entry is malformed; the run did not check it.
            return
        announced = attributes["reapplied"]
        seq = restored.seq
        while seq < start and reapplies(context.get(seq + 1)):
            seq += 1
        if seq == start and announced > seq - restored.seq:
            committed, _problems = checker.committed_journal(checkpoint, attributes)
            checker.reapply_left = announced - (seq - restored.seq)
            checker.reapply_proven = proven[0]
            checker.reapply_from = restored
            checker.reapply_items = (
                {}
                if committed is None
                else {e.receipt_id: e for e in committed.erasures}
            )

    def _entries(
        self,
        checker: _Checker,
        header: _Header,
        context: dict[int, bytes],
    ) -> None:
        """Feed the entries in scope to the core, up to the first gap: after
        one, positions in the tree are no longer ``seq``, so the run stops
        there and ``finish`` reports the gap. The lines after it are still
        read, for their form and the manifest."""
        previous = header.first - 1
        gap = False
        for number, raw, record in self.reader.raw_lines(ENTRIES):
            where = _Line(ENTRIES, number)
            entry = _entry(record, where)
            if entry.seq <= previous or entry.seq > header.last:
                raise BundleError(f"{where}: not in seq order, or outside the scope")
            gap = gap or entry.seq != previous + 1
            previous = entry.seq
            if entry.seq in context and context[entry.seq] != raw:
                raise BundleError(f"{where}: differs from its copy in {CONTEXT}")
            if gap:
                continue
            if not self.incarnations or self.incarnations[-1][1] != entry.incarnation:
                self.incarnations.append((entry.seq, entry.incarnation))
            self._watch(entry)
            checker.add(entry)

    def _watch(self, entry: StoredEntry) -> None:
        """Keep what the anchoring needs from an entry: a checkpoint, or a
        bundle manifest."""
        attributes = entry.attributes
        if not isinstance(attributes, dict):
            return
        if entry.type == CHECKPOINT:
            checkpoint = _checkpoint(attributes.get("note"))
            if checkpoint is not None:
                self.recorded.append(checkpoint)
        elif entry.type == BUNDLE_MANIFEST and set(attributes) == {"sha256"}:
            value = attributes["sha256"]
            digest = decode_canonical(value) if isinstance(value, str) else None
            if digest is not None and len(digest) == _merkle.HASH_SIZE:
                self.manifests.setdefault(digest, entry.seq)

    def _after_scope(
        self, checker: _Checker, context: dict[int, StoredEntry], last: int
    ) -> None:
        """Receipts after the scope explain a payload gone from an entry in
        it, as notes: they are outside the tree the bundle shows. So do
        confirmations after it of a cluster change in it."""
        for seq, receipt in sorted(context.items()):
            if seq > last and receipt.type == UPGRADE_CONFIRMED:
                self._confirmed_after_scope(checker, receipt)
            if seq <= last or receipt.type != ERASED:
                continue
            attributes = receipt.attributes
            if not isinstance(attributes, dict):
                continue
            # A UUID in either case, hyphenated, as the spec writes one.
            target = attributes.get("entry_id")
            target_id = (
                uuid.UUID(target)
                if isinstance(target, str) and _HYPHENATED_UUID.fullmatch(target)
                else None
            )
            if target_id is None or target_id not in checker.unerased:
                continue
            target_seq, groups = checker.unerased.pop(target_id)
            checker.note(
                LedgerNote.OUT_OF_SCOPE,
                f"no payload row for groups {', '.join(groups)}; the receipt at "
                f"seq {seq}, after the scope, says it was erased, which the "
                "bundle cannot check",
                seq=target_seq,
                entry_id=target_id,
            )

    def _confirmed_after_scope(
        self, checker: _Checker, confirmation: StoredEntry
    ) -> None:
        """A ``ledger.upgrade_confirmed`` after the scope that names a
        cluster change read and not yet confirmed confirms it as a note."""
        attributes = confirmation.attributes
        if not isinstance(attributes, dict):
            return
        target_id = _uuid(attributes.get("entry_id"))
        if target_id is None:
            return
        seq = checker.unconfirmed.get(target_id)
        if seq is None or attributes.get("seq") != seq:
            return
        del checker.unconfirmed[target_id]
        checker.note(
            LedgerNote.OUT_OF_SCOPE,
            f"the {UPGRADE_CONFIRMED} entry at seq {confirmation.seq}, after "
            "the scope, confirms this cluster change, which the bundle cannot "
            "check",
            seq=seq,
            entry_id=target_id,
        )

    def _reapplied_after_scope(
        self, checker: _Checker, context: dict[int, StoredEntry], last: int
    ) -> None:
        """Re-applied receipts a ``ledger.restored`` entry in scope announced
        and the scope ends before: the context carries them, outside the
        tree the bundle shows, so they are counted and noted, not checked;
        only when the run read every entry in scope."""
        if not checker.reapply_left or checker.next_seq != last + 1:
            return
        seq = last
        while checker.reapply_left and reapplies(context.get(seq + 1)):
            checker.reapply_left -= 1
            seq += 1
        if seq > last:
            checker.note(
                LedgerNote.OUT_OF_SCOPE,
                "re-applied receipts after the scope, which the restore "
                "announced and the bundle cannot check",
                seq=last + 1,
                count=seq - last,
            )

    def _incarnation(self, seq: int, context: dict[int, StoredEntry]) -> int | None:
        index = bisect.bisect_right(self.incarnations, (seq, 2**63)) - 1
        if index >= 0:
            return self.incarnations[index][1]
        entry = context.get(seq)
        return None if entry is None else entry.incarnation

    # Anchoring.

    def _anchor(
        self,
        checker: _Checker,
        nodes: _Nodes,
        context: dict[int, StoredEntry],
        listed: list[_Listed],
        header: _Header,
        start: int,
    ) -> int | None:
        """Check the trusted checkpoints; the largest size one matched."""
        options = self.options
        verifier = options.verifier
        candidates = [
            *listed,
            *(
                _Listed(c, False, False)
                for c in self.recorded
                if any(verifier.key_algorithm(s.key_id) for s in c.signatures)
            ),
        ]
        seen: set[str] = set()
        matched: int | None = None
        read = checker.frontier.size
        start_root = nodes.root(start) if start else None
        for item in candidates:
            checkpoint = item.checkpoint
            note = checkpoint.to_note()
            if note in seen:
                continue
            seen.add(note)
            size = checkpoint.size

            def fail(
                kind: LedgerFailure, detail: str, item: _Listed = item, size: int = size
            ) -> None:
                if item.report:
                    checker.fail(kind, detail, seq=size)

            if size > header.last:
                if item.report:
                    checker.note(
                        LedgerNote.OUT_OF_SCOPE,
                        f"a checkpoint of size {size}, after the bundle's last "
                        f"entry {header.last}",
                        seq=size,
                    )
                continue
            if not self._trusted(checker, item, fail):
                continue
            _host, chain, incarnation = split_origin(checkpoint.origin)
            if chain != header.chain:
                fail(LedgerFailure.CHAIN_MISMATCH, f"a checkpoint of chain {chain!r}")
                continue
            if size < start:
                path = nodes.consistency(size, start)
                if path is None or start_root is None:
                    if item.report:
                        checker.note(
                            LedgerNote.OUT_OF_SCOPE,
                            f"a checkpoint of size {size}, before the scope, "
                            "whose proof the bundle does not hold",
                            seq=size,
                        )
                    continue
                same = _merkle.verify_consistency(
                    size, start, checkpoint.root, start_root, path
                )
            elif size > read:
                fail(
                    LedgerFailure.TRUNCATED,
                    f"a checkpoint of size {size}; the bundle's entries end at {read}",
                )
                continue
            else:
                root = nodes.root(size)
                same = root is not None and hmac.compare_digest(root, checkpoint.root)
            held = self._incarnation(size, context)
            if not same or (held is not None and held != incarnation):
                fail(
                    LedgerFailure.CHAIN_MISMATCH,
                    f"a checkpoint of size {size} whose root or incarnation is "
                    "not the bundle's",
                )
                continue
            matched = size if matched is None else max(matched, size)
        if matched is not None and matched < read:
            checker.note(
                LedgerNote.UNANCHORED_TAIL,
                f"entries after the newest checkpoint that matched, of size {matched}",
                seq=matched + 1,
                count=read - matched,
            )
        return matched

    def _trusted(
        self,
        checker: _Checker,
        item: _Listed,
        fail: Any,
    ) -> bool:
        """Whether a checkpoint's signatures let it be used."""
        checkpoint = item.checkpoint
        options = self.options
        problem = trust_problem(
            checkpoint,
            options.verifier,
            options.key_history,
            require_signatures=options.require_signatures,
        )
        if problem is not None:
            fail(*problem)
            return False
        return item.given or bool(checkpoint.signatures)

    # The manifest.

    def _keys(self, value: dict[str, Any]) -> None:
        """Read keys.json for its form; its keys establish no trust."""
        key_ids, history = value.get("key_ids"), value.get("history")
        if not isinstance(key_ids, list) or not all(
            isinstance(k, str) for k in key_ids
        ):
            raise BundleError(f"{KEYS}: key_ids is not a list of key ids")
        if history is not None:
            try:
                history_from_mapping(history)
            except ValueError as exc:
                raise BundleError(f"{KEYS}: history: {exc}") from None

    def _manifest(
        self,
        checker: _Checker,
        header: _Header,
        data: bytes,
        anchored: int | None,
    ) -> None:
        reader = self.reader
        note, files = _read_manifest(data, header.chain)
        found = {name: reader.read[name] for name in reader.names}
        listed = [name for name, _digest, _size in files]

        def mismatch(detail: str) -> None:
            checker.fail(LedgerFailure.MANIFEST_MISMATCH, detail)

        for name, digest, size in files:
            if name not in found:
                mismatch(f"the manifest lists {name}, which the bundle lacks")
            elif not hmac.compare_digest(found[name][0], digest) or (
                found[name][1] != size
            ):
                mismatch(f"{name} is not the entry the manifest lists")
        for name in reader.names:
            if name not in listed:
                mismatch(f"{name} is not in the manifest")
        if listed != [n for n in reader.names if n in listed]:
            mismatch("the manifest lists the entries in another order")
        if not reader.hosts:
            self._signed(checker, note, header.last)
            self._hashed(checker, data)
            return
        signed = self._signed(checker, note, header.last)
        hashed = self._hashed(checker, data)
        digest = host_files_digest(
            header.chain, ((name, *found[name]) for name in reader.hosts)
        )
        at = self.manifests.get(digest)
        logged = at is not None and anchored is not None and at <= anchored
        if signed or hashed or logged:
            return
        if at is None:
            why = "no ledger.bundle_manifest entry in scope records the host files"
        else:
            why = (
                f"the {BUNDLE_MANIFEST} entry at seq {at} that records them is "
                "not covered by a trusted checkpoint"
            )
        for name in reader.hosts:
            checker.note(
                LedgerNote.UNANCHORED,
                f"{name}: the manifest is neither signed by a trusted key nor of "
                f"a hash given, and {why}",
            )

    def _hashed(self, checker: _Checker, data: bytes) -> bool:
        wanted = self.options.manifest_sha256
        if wanted is None:
            return False
        if hmac.compare_digest(hashlib.sha256(data).digest(), wanted):
            return True
        checker.fail(
            LedgerFailure.MANIFEST_MISMATCH, "the manifest's hash is not the one given"
        )
        return False

    def _signed(self, checker: _Checker, note: Any, last: int) -> bool:
        """Whether a key the verifier knows signed the manifest, in its window."""
        if not note.signatures:
            return False
        try:
            keys = verify_note(note, self.options.verifier)
        except NoteError as exc:
            if exc.reason == "UNKNOWN_KEY":
                return False
            checker.fail(LedgerFailure.BAD_SIGNATURE, f"the manifest: {exc}")
            return False
        history = self.options.key_history
        counted = False
        for key_id in keys:
            found = None if history is None else history.check(key_id, last)
            if found is None:
                counted = True
                continue
            problem, detail = found
            kind = (
                LedgerFailure.KEY_COMPROMISED
                if problem is KeyProblem.COMPROMISED
                else LedgerFailure.KEY_NOT_VALID
            )
            checker.fail(kind, f"the manifest: {detail}", seq=last)
        return counted


def _state(
    size: int,
    frontier: _merkle.Frontier,
    last: StoredEntry | None,
    config: Any,
    config_seq: int | None,
) -> StoredState:
    """A state row that agrees with the run: the bundle has none, so only
    the size it names is checked, as entries missing from the end."""
    last_appended_at: datetime | None = None if last is None else last.appended_at
    return StoredState(
        incarnation=1 if last is None else last.incarnation,
        size=size,
        root=_merkle.root(frontier),
        frontier=frontier.hashes,
        last_appended_at=last_appended_at,
        config=config,
        config_valid=True,
        recorded_seq=config_seq,
    )


def kinds_not_reported() -> frozenset[LedgerFailure | LedgerNote]:
    """The kinds a ledger bundle verifier does not report: they compare
    stored rows a bundle does not carry, or need a verifier it always has."""
    return frozenset(
        {
            LedgerFailure.COLUMN_MISMATCH,
            LedgerFailure.NODE_MISMATCH,
            LedgerFailure.ROOT_MISMATCH,
            LedgerFailure.STATE_MISMATCH,
            LedgerFailure.CONFIG_MISMATCH,
        }
    )
