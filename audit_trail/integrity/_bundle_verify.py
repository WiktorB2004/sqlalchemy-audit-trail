"""``verify_bundle``: check a bundle without the database.

The bundle is read entry by entry and its rows line by line, and fed to the
verifier core (``_verify``), so memory does not grow with the rows. Nothing
here imports SQLAlchemy: the command line verifier
(``python -m audit_trail.integrity verify-bundle``) runs where only the
standard library and ``cryptography`` are installed.

What the bundle cannot show is not reported: ``DETACHED_PARTITION`` (a
detached partition's rows are not in the bundle, so its segments are
``SEGMENT_MISSING``), the unsealed tail, and ``XID_REWIND`` against the
live horizon. The layout is in the ``_bundle`` module documentation.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import os
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING, Any, BinaryIO, TypeGuard, TypeVar, cast

from audit_trail.integrity._block import TRANSACTION_STREAM, activity_stream
from audit_trail.integrity._bundle_format import (
    BLOCKS,
    BUNDLE_VERSION,
    BUNDLE_VERSIONS,
    CHECKPOINTS,
    ENTRIES,
    HEADER,
    HOST_PREFIX,
    KEYS,
    MANIFEST,
    MANIFEST_HEADER,
    NULL_KEYS,
    RETIRED,
    ROWS,
    SCRUBS,
    STATE_GROUP,
    STREAM_TYPE,
)
from audit_trail.integrity._canonical import loads_exact
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._codec import decode_strict, is_int, parse_rfc3339
from audit_trail.integrity._commit import (
    ACTIVITY_GROUPS,
    ACTOR_FIELDS,
    LEAF_CONTEXT,
    TRANSACTION_GROUPS,
)
from audit_trail.integrity._history import KeyHistory, KeyProblem, history_from_mapping
from audit_trail.integrity._note import Note, NoteError, parse_note, verify_note
from audit_trail.integrity._sign import SignatureVerifier
from audit_trail.integrity._verify import (
    ACTIVITY,
    SCRUBBED_VERB,
    TRANSACTION,
    FailureKind,
    Finding,
    NoteKind,
    Partition,
    SealedRow,
    StoredBlock,
    VerificationReport,
    Verifier,
    stream_retention,
)

if TYPE_CHECKING:
    from audit_trail.ledger._checkpoint import LedgerCheckpoint
    from audit_trail.ledger._verify import LedgerReport

MAX_LINE = 64 << 20
"""Most bytes of one line of a ``.jsonl`` entry, or of a ``.json`` or note
entry; a longer one is refused as malformed."""

T = TypeVar("T")

_NULLS = frozenset(NULL_KEYS)
_LEAF_PREFIX = b"\x00" + LEAF_CONTEXT
_BUFFER = 1 << 20


class BundleError(ValueError):
    """A bundle that cannot be read as one.

    Not a zip file, an entry missing or out of order, a line that is not
    JSON of the format, or entries that contradict each other. The message
    names the entry and the line, never a stored value. A bundle that reads
    but does not match its chain is not an error: ``verify_bundle`` reports
    that as findings.
    """


def verify_bundle(
    bundle: str | os.PathLike[str] | BinaryIO,
    *,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None = None,
    checkpoints: Iterable[Checkpoint | LedgerCheckpoint | str] = (),
    retention: Mapping[int, timedelta | None] | None = None,
    transaction_retention: timedelta | None = None,
    system_severity: int | None = None,
    require_signatures: bool = False,
    manifest_sha256: str | None = None,
) -> VerificationReport | LedgerReport:
    """Check a bundle written by ``export_bundle``, without the database.

    It reads the bundle's ``stream_type`` first. A ledger bundle (``"ledger"``,
    written by ``audit_trail.ledger.export_bundle``) is checked as
    ``audit_trail.ledger.verify_bundle`` checks it, and gives a
    ``LedgerReport``: its ``checkpoints`` are ledger checkpoints, and
    ``retention``, ``transaction_retention`` and ``system_severity`` do not
    apply to it. The rest of this describes an audit bundle (``"audit"``),
    which gives a ``VerificationReport``.

    The blocks of the bundle are checked as ``verify`` checks the chain,
    from the block before the scope on, and its rows against the seal blocks
    in scope, with the same findings for everything inside the scope. Keys
    and key ids in the bundle never establish trust: only ``verifier``,
    ``key_history`` and ``checkpoints`` do, and a checkpoint in the bundle
    is used only when it carries a signature of a key ``verifier`` knows.

    Besides ``verify``'s findings:

    - a checkpoint naming a block the bundle does not hold is an
      ``OUT_OF_SCOPE`` note, not ``TRUNCATED``;
    - an ``audit.scrubbed`` record sealed outside the scope, or not sealed
      yet, is counted, with an ``OUT_OF_SCOPE`` note: it is not checked
      against a root. A scrub whose record counts more rows than carry its
      stamp in the bundle, more than retired partitions explain (a
      ``SCRUBBED_ROWS_RETIRED`` note, as in ``verify``), is an
      ``OUT_OF_SCOPE`` note, since the others may be outside the scope;
      more stamps than recorded fail as in ``verify``;
    - a retire block after the scope explains rows only when a trusted
      checkpoint names it or a known key signed it;
    - an entry that does not match the manifest is ``MANIFEST_MISMATCH``;
      each host file is an ``UNANCHORED`` note unless the manifest is
      anchored: signed by a key ``verifier`` knows (and inside its window
      at the scope's last block, given ``key_history``), or its hash given
      as ``manifest_sha256``;
    - blocks missing from the end of the scope are ``TRUNCATED``.

    It does not report ``DETACHED_PARTITION``, the unsealed tail, or
    ``XID_REWIND`` against the live horizon: they need the database.

    Args:
        bundle: A path, or a binary file object open for reading that can
            seek.
        verifier: The keys trusted to sign blocks, checkpoints and the
            manifest.
        key_history: When each key was valid, by block ``seq``, as for
            ``verify``.
        checkpoints: Trusted checkpoints, as ``Checkpoint`` objects or note
            texts. The report is ``ANCHORED`` when one names a block of the
            bundle, with its hash.
        retention: Retention by severity, as for ``verify`` (``None`` or
            ``maintenance.KEEP`` for forever): a retire block inside it is
            ``RETIRED_EARLY``. A severity it does not name is not checked.
        transaction_retention: Retention of the transaction table, as for
            ``verify``; used only with ``retention``.
        system_severity: Severity of the ``audit.scrubbed`` records, as for
            ``verify``.
        require_signatures: Every block and every checkpoint must be signed
            by a key ``verifier`` knows.
        manifest_sha256: The SHA-256 of ``manifest.note``, as hex, kept or
            committed elsewhere when the bundle was written; it anchors the
            manifest. A bundle whose manifest has another hash fails with
            ``MANIFEST_MISMATCH``.

    Returns:
        The report. Its ``verified_to`` is the last block of the scope that
        was checked; its ``head`` is ``None`` when the scope does not show
        which incarnation of the chain it is in.

    Raises:
        BundleError: The bundle cannot be read as one.
        ValueError: A checkpoint text is not a checkpoint (a ``NoteError``),
            ``manifest_sha256`` is not 64 hex digits,
            ``transaction_retention`` is ``KEEP``, or an option that does
            not apply to a ledger bundle is given for one.
    """
    # The ledger's verifier imports this module.
    from audit_trail.ledger import _bundle_verify as _ledger
    from audit_trail.ledger._bundle_format import STREAM_TYPE as LEDGER

    checkpoints = list(checkpoints)
    with _archive(bundle) as archive:
        header = _ledger.peek_header(archive)
        if header is not None:
            version = header.get("bundle_version")
            # Version 2 is an audit bundle with state; every other one is 1.
            if not _known_version(version) or (
                version != BUNDLE_VERSION and header.get("stream_type") != STREAM_TYPE
            ):
                raise BundleError(f"bundle version {version!r} is not supported")
            if header.get("stream_type") not in (STREAM_TYPE, LEDGER):
                raise BundleError(
                    f"{HEADER}: stream_type is not {STREAM_TYPE!r} or {LEDGER!r}"
                )
        if header is not None and header.get("stream_type") == LEDGER:
            if (
                retention is not None
                or transaction_retention is not None
                or system_severity is not None
            ):
                raise ValueError(
                    "retention, transaction_retention and system_severity "
                    "apply to audit bundles, not to a ledger bundle"
                )
            options = _ledger.options_of(
                verifier, key_history, checkpoints, require_signatures, manifest_sha256
            )
            return _ledger.run(archive, options)
        return _verify_audit(
            archive,
            verifier=verifier,
            key_history=key_history,
            checkpoints=checkpoints,
            retention=retention,
            transaction_retention=transaction_retention,
            system_severity=system_severity,
            require_signatures=require_signatures,
            manifest_sha256=manifest_sha256,
        )


def _verify_audit(
    archive: zipfile.ZipFile,
    *,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None,
    checkpoints: list[Checkpoint | LedgerCheckpoint | str],
    retention: Mapping[int, timedelta | None] | None,
    transaction_retention: timedelta | None,
    system_severity: int | None,
    require_signatures: bool,
    manifest_sha256: str | None,
) -> VerificationReport:
    given: list[Checkpoint] = []
    for checkpoint in checkpoints:
        if isinstance(checkpoint, str):
            given.append(Checkpoint.from_note(checkpoint))
        elif isinstance(checkpoint, Checkpoint):
            given.append(checkpoint)
        else:
            raise ValueError("an audit bundle takes integrity checkpoints")
    wanted_manifest = None
    if manifest_sha256 is not None:
        try:
            wanted_manifest = bytes.fromhex(manifest_sha256)
        except ValueError:
            wanted_manifest = None
        if wanted_manifest is None or len(wanted_manifest) != 32:
            raise ValueError("manifest_sha256 is a SHA-256 digest as 64 hex digits")
    streams = None
    if retention is not None:
        if transaction_retention == timedelta.max:
            raise ValueError(
                "transaction_retention cannot be KEEP; use None to keep the "
                "transaction table while no severity has a finite retention"
            )
        # ``maintenance.KEEP`` is the longest timedelta; it keeps a severity
        # forever, as ``None`` does, as ``verify`` reads it.
        limits = {
            severity: None if limit == timedelta.max else limit
            for severity, limit in retention.items()
        }
        streams = stream_retention(limits, transaction_retention)
    options = _Options(
        verifier,
        key_history,
        given,
        streams,
        system_severity,
        require_signatures,
        wanted_manifest,
    )
    try:
        return _Run(_Reader(archive), options).run()
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError) as exc:
        raise BundleError(f"the bundle cannot be read: {exc}") from None


@dataclass(frozen=True)
class _Options:
    verifier: SignatureVerifier
    key_history: KeyHistory | None
    checkpoints: list[Checkpoint]
    streams: dict[str, timedelta | None] | None
    system_severity: int | None
    require_signatures: bool
    manifest_sha256: bytes | None


@contextmanager
def _archive(bundle: str | os.PathLike[str] | BinaryIO) -> Iterator[zipfile.ZipFile]:
    try:
        archive = zipfile.ZipFile(bundle)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError) as exc:
        raise BundleError(f"the bundle is not a readable zip file: {exc}") from None
    with archive:
        yield archive


# -- reading entries -----------------------------------------------------------


class _Reader:
    """The entries of a bundle, each hashed as it is read."""

    def __init__(
        self, archive: zipfile.ZipFile, entries: tuple[str, ...] = ENTRIES
    ) -> None:
        self._archive = archive
        for info in archive.infolist():
            # zipfile raises other errors than BadZipFile for these.
            if info.flag_bits & 0x1:
                raise BundleError(f"the bundle's entry {info.filename!r} is encrypted")
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise BundleError(
                    f"the bundle's entry {info.filename!r} is compressed with "
                    "another method than stored or deflate"
                )
        names = [info.filename for info in archive.infolist()]
        if len(set(names)) != len(names):
            raise BundleError("the bundle holds an entry twice")
        if names[: len(entries)] != list(entries) or names[-1:] != [MANIFEST]:
            raise BundleError(
                "the bundle's entries are not "
                + ", ".join((*entries, "host/...", MANIFEST))
                + ", in that order"
            )
        self.hosts = names[len(entries) : -1]
        for name in self.hosts:
            if not name.startswith(HOST_PREFIX) or name.endswith("/"):
                raise BundleError(f"the bundle holds an unknown entry {name!r}")
        self.names = names[:-1]
        self.read: dict[str, tuple[bytes, int]] = {}

    def lines(self, name: str) -> Iterator[tuple[int, dict[str, Any]]]:
        """``(line number, object)`` of each line of a ``.jsonl`` entry."""
        for number, _raw, value in self.raw_lines(name):
            yield number, value

    def raw_lines(self, name: str) -> Iterator[tuple[int, bytes, dict[str, Any]]]:
        """``(line number, bytes, object)`` of each line of a ``.jsonl``
        entry, the bytes with their line feed."""
        # ZipExtFile.readline is Python code; a buffered reader's is not.
        with io.BufferedReader(cast(Any, self._archive.open(name)), _BUFFER) as handle:
            digest, size, number = hashlib.sha256(), 0, 0
            while line := handle.readline(MAX_LINE + 1):
                number += 1
                digest.update(line)
                size += len(line)
                if len(line) > MAX_LINE or not line.endswith(b"\n"):
                    raise BundleError(f"{name} line {number}: too long or not ended")
                yield number, line, _object(line, _Line(name, number))
            self.read[name] = (digest.digest(), size)

    def data(self, name: str) -> bytes:
        """The bytes of a whole entry, at most ``MAX_LINE``."""
        with self._archive.open(name) as handle:
            data = handle.read(MAX_LINE + 1)
        if len(data) > MAX_LINE:
            raise BundleError(f"{name} is too large")
        self.read[name] = (hashlib.sha256(data).digest(), len(data))
        return data

    def json(self, name: str) -> dict[str, Any]:
        return _object(self.data(name), name)

    def hash_only(self, name: str) -> None:
        with self._archive.open(name) as handle:
            digest, size = hashlib.sha256(), 0
            while chunk := handle.read(_BUFFER):
                digest.update(chunk)
                size += len(chunk)
        self.read[name] = (digest.digest(), size)


@dataclass(frozen=True)
class _Line:
    """Where something is, for an error message; formatted only then."""

    name: str
    number: int

    def __str__(self) -> str:
        return f"{self.name} line {self.number}"


def _object(data: bytes | str, where: object, part: str = "") -> dict[str, Any]:
    try:
        value = loads_exact(data)
    except ValueError:
        # Also UnicodeDecodeError, and CanonicalEncodingError: nested deeper
        # than the parser goes.
        raise BundleError(f"{where}{part}: not JSON") from None
    if not isinstance(value, dict):
        raise BundleError(f"{where}{part}: not a JSON object")
    return value


def _b64(record: Mapping[str, Any], key: str, where: object) -> bytes:
    value = decode_strict(record.get(key))
    if value is None:
        raise BundleError(f"{where}: {key} is not base64")
    return value


def _int(record: Mapping[str, Any], key: str, where: object) -> int:
    value = record.get(key)
    if not is_int(value):
        raise BundleError(f"{where}: {key} is not an integer")
    return value


def _text(record: Mapping[str, Any], key: str, where: object) -> str:
    value = record.get(key)
    if not isinstance(value, str):
        raise BundleError(f"{where}: {key} is not text")
    return value


def _opt(
    read: Callable[[Mapping[str, Any], str, object], T],
    record: Mapping[str, Any],
    key: str,
    where: object,
) -> T | None:
    return None if record.get(key) is None else read(record, key, where)


# -- the run -------------------------------------------------------------------


@dataclass(frozen=True)
class _Header:
    chain: str
    first: int
    last: int
    previous: int | None
    tables: frozenset[str]
    version: int = BUNDLE_VERSION

    @property
    def state(self) -> bool:
        """Whether rows may hold the ``state`` group: version 2 only."""
        return self.version != BUNDLE_VERSION


class _Run:
    """One verification of one bundle."""

    def __init__(self, reader: _Reader, options: _Options) -> None:
        self._reader = reader
        self._options = options
        # Ids of the audit.scrubbed rows in rows.jsonl, with their leaf text.
        self._records: dict[int, str] = {}

    def run(self) -> VerificationReport:
        reader, options = self._reader, self._options
        manifest_bytes = reader.data(MANIFEST)
        header = self._header(reader.json(HEADER))
        trusted = [*options.checkpoints, *self._checkpoints()]
        blocks = self._blocks(BLOCKS)
        after = next(blocks, None) if header.previous is not None else None
        if header.previous is not None and (
            after is None or after.seq != header.previous
        ):
            raise BundleError(f"{BLOCKS}: the first block is not the one before scope")
        try:
            core = Verifier(
                blocks,
                retention=options.streams,
                system_severity=options.system_severity,
                signatures=options.verifier,
                require_signatures=options.require_signatures,
                checkpoints=_unique(trusted),
                key_history=options.key_history,
                after=after,
                bundle=True,
            )
        except ValueError as exc:
            if isinstance(exc, BundleError):
                raise
            raise BundleError(f"{BLOCKS}: {exc}") from None
        if core.chain != header.chain:
            raise BundleError(f"{HEADER}: the header names another chain than {BLOCKS}")
        if core.last_seq is None or core.last_seq < header.last:
            core.add(
                Finding(
                    FailureKind.TRUNCATED,
                    f"the bundle's blocks end at {core.last_seq}, its scope at "
                    f"{header.last}",
                    seq=header.last,
                )
            )
        elif core.last_seq > header.last:
            raise BundleError(f"{BLOCKS}: blocks after the end of the scope")
        core.retired_after(self._blocks(RETIRED))
        try:
            core.check_sealed(self._rows(header))
        except ValueError as exc:
            if isinstance(exc, BundleError):
                raise
            raise BundleError(f"{ROWS}: {exc}") from None
        self._scrubs(core, header)
        for name, streams in core.sealed_partitions().items():
            tables = {
                TRANSACTION if s == TRANSACTION_STREAM else ACTIVITY for s in streams
            }
            if not tables & header.tables:
                # Rows of a table the bundle leaves out.
                core.skip_partition(Partition(tables.pop(), name))
        core.schema(())
        self._keys(reader.json(KEYS))
        for name in reader.hosts:
            reader.hash_only(name)
        self._manifest(core, header, manifest_bytes)
        return core.report()

    def _header(self, value: dict[str, Any]) -> _Header:
        version = value.get("bundle_version")
        if not _known_version(version):
            raise BundleError(f"bundle version {version!r} is not supported")
        if value.get("stream_type") != STREAM_TYPE:
            raise BundleError(f"{HEADER}: stream_type is not {STREAM_TYPE!r}")
        chain = _text(value, "chain", HEADER)
        scope = value.get("scope")
        if not isinstance(scope, dict):
            raise BundleError(f"{HEADER}: no scope")
        first = _int(scope, "first", HEADER)
        last = _int(scope, "last", HEADER)
        previous = _opt(_int, scope, "previous", HEADER)
        if first < 1 or last < first or previous != (first - 1 if first > 1 else None):
            raise BundleError(f"{HEADER}: the scope is not a range of blocks")
        time = scope.get("time")
        if time is not None and not (
            isinstance(time, dict)
            and parse_rfc3339(time.get("start")) is not None
            and parse_rfc3339(time.get("end")) is not None
        ):
            raise BundleError(f"{HEADER}: the time range is not two timestamps")
        tables = value.get("tables")
        if (
            not isinstance(tables, list)
            or not tables
            or len(set(tables)) != len(tables)
            or not set(tables) <= {TRANSACTION, ACTIVITY}
        ):
            raise BundleError(f"{HEADER}: tables are not transaction and activity")
        return _Header(chain, first, last, previous, frozenset(tables), version)

    def _checkpoints(self) -> Iterator[Checkpoint]:
        """The bundle's checkpoints that a key the verifier knows signed."""
        verifier = self._options.verifier
        for number, record in self._reader.lines(CHECKPOINTS):
            where = _Line(CHECKPOINTS, number)
            if record.get("source") not in ("given", "chain"):
                raise BundleError(f"{where}: source is not given or chain")
            _opt(_int, record, "block", where)
            note = _text(record, "note", where)
            try:
                checkpoint = Checkpoint.from_note(note)
            except NoteError:
                raise BundleError(f"{where}: not a checkpoint") from None
            if any(verifier.key_algorithm(s.key_id) for s in checkpoint.signatures):
                yield checkpoint

    def _blocks(self, name: str) -> Iterator[StoredBlock]:
        for number, record in self._reader.lines(name):
            where = _Line(name, number)
            sealed_at = parse_rfc3339(record.get("sealed_at"))
            if sealed_at is None:
                raise BundleError(f"{where}: sealed_at is not a timestamp")
            seq = _int(record, "seq", where)
            kind = _text(record, "kind", where)
            body = _b64(record, "body", where)
            prev_hash = _b64(record, "prev_hash", where)
            block_hash = _b64(record, "block_hash", where)
            yield StoredBlock(
                seq,
                kind,
                body,
                prev_hash,
                block_hash,
                sealed_at,
                _opt(_b64, record, "signature", where),
                _opt(_text, record, "key_id", where),
                _opt(_text, record, "alg", where),
            )

    def _rows(self, header: _Header) -> Iterator[SealedRow]:
        for number, record in self._reader.lines(ROWS):
            where = _Line(ROWS, number)
            item, leaf = _row(record, where, state=header.state)
            if item.table not in header.tables:
                raise BundleError(f"{where}: a row of a table the bundle leaves out")
            if item.seq is None:
                raise BundleError(f"{where}: no seal block")
            if item.table == ACTIVITY and item.row.get("verb") == SCRUBBED_VERB:
                self._records[int(item.row["id"])] = leaf
            yield SealedRow(
                item.seq,
                item.table,
                item.partition,
                item.stream,
                item.leaf,
                item.row,
                unreadable=item.unreadable,
            )

    def _scrubs(self, core: Verifier, header: _Header) -> None:
        """Count the scrub records no row in scope holds."""
        for number, record in self._reader.lines(SCRUBS):
            where = _Line(SCRUBS, number)
            item, leaf = _row(record, where, state=header.state)
            if item.table != ACTIVITY or item.row.get("verb") != SCRUBBED_VERB:
                raise BundleError(f"{where}: not an audit.scrubbed record")
            row_id = int(item.row["id"])
            if row_id in self._records:
                if self._records[row_id] != leaf:
                    raise BundleError(f"{where}: differs from its row in {ROWS}")
                continue
            core.scrub_record(item.partition, item.row)
            if item.seq is None:
                why = "not sealed yet"
            elif header.first <= item.seq <= header.last:
                why = f"sealed in block {item.seq}, its table not in the bundle"
            else:
                why = f"sealed in block {item.seq}, outside the scope"
            core.add(
                Finding(
                    NoteKind.OUT_OF_SCOPE,
                    f"an audit.scrubbed record {why}; counted, not checked "
                    "against a root",
                    seq=item.seq,
                    table=ACTIVITY,
                    partition=item.partition,
                    id=row_id,
                    xid=int(item.row["xid"]),
                )
            )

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

    def _manifest(self, core: Verifier, header: _Header, data: bytes) -> None:
        note, files = _read_manifest(data, header.chain, header.version)
        found = {name: self._reader.read[name] for name in self._reader.names}
        listed = [name for name, _digest, _size in files]
        for name, digest, size in files:
            if name not in found:
                _mismatch(core, f"the manifest lists {name}, which the bundle lacks")
            elif not hmac.compare_digest(found[name][0], digest) or (
                found[name][1] != size
            ):
                _mismatch(core, f"{name} is not the entry the manifest lists")
        for name in self._reader.names:
            if name not in listed:
                _mismatch(core, f"{name} is not in the manifest")
        if listed != [n for n in self._reader.names if n in listed]:
            _mismatch(core, "the manifest lists the entries in another order")
        anchored = self._signed(core, note, header.last)
        wanted = self._options.manifest_sha256
        if wanted is not None:
            if hmac.compare_digest(hashlib.sha256(data).digest(), wanted):
                anchored = True
            else:
                _mismatch(core, "the manifest's hash is not the one given")
        if not anchored:
            for name in self._reader.hosts:
                core.add(
                    Finding(
                        NoteKind.UNANCHORED,
                        f"{name}: the manifest that covers it is neither signed "
                        "by a trusted key nor of a hash given",
                    )
                )

    def _signed(self, core: Verifier, note: Note, last: int) -> bool:
        """Whether a key the verifier knows signed the manifest, in its window."""
        if not note.signatures:
            return False
        try:
            keys = verify_note(note, self._options.verifier)
        except NoteError as exc:
            if exc.reason == "UNKNOWN_KEY":
                return False
            core.add(Finding(FailureKind.BAD_SIGNATURE, f"the manifest: {exc}"))
            return False
        history = self._options.key_history
        counted = False
        for key_id in keys:
            found = None if history is None else history.check(key_id, last)
            if found is None:
                counted = True
                continue
            problem, detail = found
            kind = (
                FailureKind.KEY_COMPROMISED
                if problem is KeyProblem.COMPROMISED
                else FailureKind.KEY_NOT_VALID
            )
            core.add(Finding(kind, f"the manifest: {detail}", seq=last))
        return counted


def _mismatch(core: Verifier, detail: str) -> None:
    core.add(Finding(FailureKind.MANIFEST_MISMATCH, detail))


def _unique(checkpoints: Iterable[Checkpoint]) -> list[Checkpoint]:
    """Each checkpoint once, by its note."""
    seen: dict[str, Checkpoint] = {}
    for checkpoint in checkpoints:
        seen.setdefault(checkpoint.to_note(), checkpoint)
    return list(seen.values())


def _known_version(value: object) -> TypeGuard[int]:
    """Whether ``value`` is a ``bundle_version`` read here: an integer, not
    ``true`` or ``2.0``, that is one of ``BUNDLE_VERSIONS``."""
    return is_int(value) and value in BUNDLE_VERSIONS


def _read_manifest(
    data: bytes, chain: str, version: int = BUNDLE_VERSION
) -> tuple[Note, list[tuple[str, bytes, int]]]:
    try:
        note = parse_note(data.decode())
    except (UnicodeDecodeError, NoteError):
        raise BundleError(f"{MANIFEST}: not a signed note") from None
    lines = note.text[:-1].split("\n")
    if len(lines) != 2 or lines[0] != MANIFEST_HEADER:
        raise BundleError(f"{MANIFEST}: not a {MANIFEST_HEADER} note")
    statement = _object(lines[1].encode(), MANIFEST)
    found = statement.get("bundle_version")
    if not is_int(found) or found != version:
        raise BundleError(f"{MANIFEST}: another bundle version than the header")
    if statement.get("chain") != chain:
        raise BundleError(f"{MANIFEST}: another chain than the header")
    files = statement.get("files")
    if not isinstance(files, list):
        raise BundleError(f"{MANIFEST}: no list of files")
    listed: list[tuple[str, bytes, int]] = []
    for item in files:
        if not isinstance(item, dict):
            raise BundleError(f"{MANIFEST}: a file is not an object")
        name = _text(item, "name", MANIFEST)
        digest = _b64(item, "sha256", MANIFEST)
        size = _int(item, "size", MANIFEST)
        listed.append((name, digest, size))
    return note, listed


# -- rows ----------------------------------------------------------------------


@dataclass(frozen=True)
class _Item:
    seq: int | None
    table: str
    partition: str
    stream: str
    leaf: bytes
    row: dict[str, Any]
    unreadable: bool = False


def _row(
    record: Mapping[str, Any], where: object, *, state: bool = False
) -> tuple[_Item, str]:
    """A row of ``rows.jsonl`` or ``scrubs.jsonl``: the row as stored, again.

    From the leaf text, the group texts and the nulls, the columns
    ``check_groups`` reads, exactly as the database holds them; and the
    leaf hash, of the leaf text's bytes. Returns the leaf text too.
    Without ``state`` (a version 1 bundle), a ``state`` group or null key
    makes the bundle malformed.
    """
    seq = _opt(_int, record, "seq", where)
    table = record.get("table")
    if table not in (TRANSACTION, ACTIVITY):
        raise BundleError(f"{where}: table is not transaction or activity")
    stream = _text(record, "stream", where)
    partition = _text(record, "partition", where)
    row_id = _int(record, "id", where)
    xid = _int(record, "xid", where)
    leaf = _opt(_text, record, "leaf", where)
    groups = record.get("groups")
    nulls = record.get("nulls")
    salts, erased = record.get("salts"), record.get("erased")
    if groups is not None and not (
        isinstance(groups, dict) and all(isinstance(t, str) for t in groups.values())
    ):
        raise BundleError(f"{where}: groups is not an object of texts")
    if not isinstance(nulls, list) or not set(nulls) <= _NULLS:
        raise BundleError(f"{where}: nulls is not a list of erasable keys")
    if not state and (STATE_GROUP in nulls or STATE_GROUP in (groups or {})):
        raise BundleError(f"{where}: a state group in a version 1 bundle")
    if leaf is None:
        # The export could not encode the row: it matches no sealed leaf.
        row: dict[str, Any] = {"id": row_id, "xid": xid, "seal_commitments": {}}
        if table == ACTIVITY:
            row["data"] = {}
            row["severity"] = _severity(stream, where)
        return _Item(seq, str(table), partition, stream, bytes(32), row), ""
    row = _object(leaf, where, " leaf")
    if row.get("id") != row_id or row.get("xid") != xid:
        raise BundleError(f"{where}: the leaf has another id or xid")
    if table == TRANSACTION:
        expected = TRANSACTION_STREAM
    else:
        severity = row.get("severity")
        expected = activity_stream(severity) if is_int(severity) else ""
    if stream != expected:
        raise BundleError(f"{where}: the stream is not the leaf's")
    leaf_hash = hashlib.sha256(_LEAF_PREFIX + leaf.encode()).digest()
    if groups is None:
        unreadable = True
    else:
        unreadable = False
        names = TRANSACTION_GROUPS if table == TRANSACTION else ACTIVITY_GROUPS
        if not set(groups) <= set(names):
            raise BundleError(f"{where}: an unknown group")
        parsed = {name: _value(text, where, name) for name, text in groups.items()}
        _restore(str(table), row, parsed, nulls, where)
    row["seal_salts"] = salts
    row["seal_erased"] = erased
    item = _Item(seq, str(table), partition, stream, leaf_hash, row, unreadable)
    return item, leaf


def _severity(stream: str, where: object) -> int:
    severity = stream.removeprefix("activity.")
    if severity == stream or not severity.lstrip("-").isdigit():
        raise BundleError(f"{where}: not an activity stream")
    return int(severity)


def _value(text: str, where: object, group: str) -> object:
    try:
        return loads_exact(text)
    except ValueError:
        raise BundleError(f"{where}: group {group} is not JSON") from None


def _restore(
    table: str,
    row: dict[str, Any],
    groups: Mapping[str, object],
    nulls: list[str],
    where: object,
) -> None:
    """Put the erasable parts back into a leaf row, as stored."""
    actor = groups.get("actor")
    if actor is not None and not isinstance(actor, dict):
        raise BundleError(f"{where}: the actor group is not an object")
    if table == TRANSACTION:
        if nulls:
            raise BundleError(f"{where}: nulls of a transaction row")
        for name in ACTOR_FIELDS:
            row[name] = (actor or {}).get(name)
        return
    data = row.get("data")
    if not isinstance(data, dict):
        raise BundleError(f"{where}: the leaf has no data object")
    row["object_label"] = groups.get("label")
    for name in ("changes", "payload", STATE_GROUP):
        if name in groups:
            data[name] = groups[name]
        elif name in nulls:
            data[name] = None
    context_nulls = [
        n.removeprefix("context.") for n in nulls if n.startswith("context.")
    ]
    if actor or context_nulls:
        context = data.get("context")
        if not isinstance(context, dict):
            raise BundleError(f"{where}: actor fields without a context object")
        context.update(actor or {})
        for name in context_nulls:
            context[name] = None
