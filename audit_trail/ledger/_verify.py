"""The ledger verifier core: checks a chain's stored rows and reports.

Nothing here reads the database: ``ChainVerifier`` is fed the entries of a
chain in ``seq`` order, each with its payload rows, and asks a ``Source``
for the few rows it needs out of order (stored nodes, the target of an
erasure receipt). ``_verify_db`` feeds it from the tables.

What it checks, per entry:

- The body (``MALFORMED_ENTRY``, ``NON_CANONICAL``): it parses as an object
  with exactly the members ``encode_entry`` writes, each of its type, and
  re-encodes to the stored bytes; ``declared_at`` is in the exact
  ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` form, ``id`` a lowercase hyphenated UUID,
  each commitment canonical base64 of 32 bytes. The append function checks
  only the layout, so the application role can store a body that is not
  canonical inside ``attributes`` or ``actor``; that is a failure here.
- The queryable columns against the body (``COLUMN_MISMATCH``).
- The leaf, rebuilt from the header columns and the body bytes, against
  ``leaf_hash`` (``LEAF_MISMATCH``).
- ``seq`` gapless from 1 (``SEQ_GAP``), the first entry
  ``ledger.chain_started`` (``CHAIN_START_MISSING``), the incarnation
  starting at 1 and going up by one only at an entry that starts one
  (``INCARNATION_MISMATCH``), and an append time earlier than the previous
  entry's (a ``CLOCK_BACK`` note).
- Each payload row against its commitment (``COMMITMENT_MISMATCH``), its
  value canonical (``NON_CANONICAL``). A committed group without a row needs
  a ``ledger.erased`` receipt naming the entry (an ``ERASED`` note), or it
  is ``PAYLOAD_MISSING``.
- The package's own entries, by type (``ENTRY_CHECKS``): a receipt must
  name an earlier entry by id, incarnation and ``seq``, of a type the
  chain's config did not protect then, with a reason code it allowed then,
  and with no payload left (``RECEIPT_MISMATCH``); a config entry must hold
  a whole config (``MALFORMED_ENTRY``); an incarnation must be explained by
  ``ledger.maintenance`` or ``ledger.restored`` (else an
  ``UNEXPLAINED_INCARNATION`` note); ``ledger.cluster_changed`` is a
  ``CLUSTER_CHANGED`` note. A ``ledger.`` type this version does not know is
  an ``UNKNOWN_TYPE`` note.

And for the chain:

- The tree: every stored node of level 1 and up that the entries close,
  against the tree rebuilt from the leaves (``NODE_MISMATCH``), and the
  state row's root (``ROOT_MISMATCH``), frontier, incarnation and last
  append time (``STATE_MISMATCH``).
- The config table against the newest config entry (``CONFIG_MISMATCH``).
- Given an earlier report (``since``): its head must be a head of the
  stored tree (``TRUNCATED``, ``CHAIN_MISMATCH``), checked by the stored
  frontier of its size and a consistency proof from the stored nodes.

Every failure is collected, never only the first. Findings name entries by
``seq`` and ``entry_id`` and payload by group, never by a value or a salt.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any, Protocol

from audit_trail.integrity import _merkle
from audit_trail.integrity._canonical import (
    CanonicalEncodingError,
    canonical,
    loads_exact,
)
from audit_trail.integrity._codec import b64, is_int, parse_rfc3339, rfc3339
from audit_trail.integrity._commit import COMMIT_CONTEXT, SALT_LENGTH
from audit_trail.integrity._verify import Status
from audit_trail.ledger import _schema
from audit_trail.ledger._entry import (
    BODY_KEYS,
    CHAIN_STARTED,
    ChainConfig,
    entry_leaf_hash,
)

ERASED = "ledger.erased"
"""The receipt ``erase`` appends: ``attributes`` name the erased entry by
``entry_id``, ``incarnation`` and ``seq``, and give the ``reason`` code."""

CONFIG_CHANGED = "ledger.config_changed"
"""A new config of the chain: ``attributes`` hold all of it, as
``ledger.chain_started`` does."""

INCARNATION_STARTED = "ledger.incarnation_started"
"""The first entry of an incarnation an append started on detecting a
restore: ``attributes`` give its ``cause``."""

CLUSTER_CHANGED = "ledger.cluster_changed"
"""The cluster identity changed without a new incarnation (``pg_upgrade``)."""

MAINTENANCE = "ledger.maintenance"
"""A host's explanation of an incarnation: a ``reason`` code, and the
``incarnation`` it explains (the one it was appended in, by default)."""

RESTORED = "ledger.restored"
"""A restore recorded from the live application; it explains the
incarnation it names (the one it was appended in, by default)."""

CAUSES: frozenset[str] = frozenset({"new_cluster", "recreated", "new_timeline"})
"""The causes a ``ledger.incarnation_started`` may give."""

STARTS_INCARNATION: frozenset[str] = frozenset({INCARNATION_STARTED, RESTORED})
"""The types whose entry may be the first of a new incarnation."""

_GROUP = re.compile(_schema.GROUP_PATTERN)
_TYPE = re.compile(_schema.TYPE_PATTERN)


class LedgerFailure(StrEnum):
    """What makes a ledger verification fail; a closed set."""

    SEQ_GAP = "SEQ_GAP"
    LEAF_MISMATCH = "LEAF_MISMATCH"
    MALFORMED_ENTRY = "MALFORMED_ENTRY"
    NON_CANONICAL = "NON_CANONICAL"
    COLUMN_MISMATCH = "COLUMN_MISMATCH"
    COMMITMENT_MISMATCH = "COMMITMENT_MISMATCH"
    PAYLOAD_MISSING = "PAYLOAD_MISSING"
    RECEIPT_MISMATCH = "RECEIPT_MISMATCH"
    CHAIN_START_MISSING = "CHAIN_START_MISSING"
    INCARNATION_MISMATCH = "INCARNATION_MISMATCH"
    NODE_MISMATCH = "NODE_MISMATCH"
    ROOT_MISMATCH = "ROOT_MISMATCH"
    STATE_MISMATCH = "STATE_MISMATCH"
    CONFIG_MISMATCH = "CONFIG_MISMATCH"
    TRUNCATED = "TRUNCATED"
    CHAIN_MISMATCH = "CHAIN_MISMATCH"


class LedgerNote(StrEnum):
    """What a ledger verification notes without failing."""

    CLOCK_BACK = "CLOCK_BACK"
    ERASED = "ERASED"
    UNEXPLAINED_INCARNATION = "UNEXPLAINED_INCARNATION"
    CLUSTER_CHANGED = "CLUSTER_CHANGED"
    UNKNOWN_TYPE = "UNKNOWN_TYPE"


@dataclass(frozen=True)
class LedgerFinding:
    """One failure or note.

    Attributes:
        kind: What was found.
        detail: A sentence for people; never a stored value or a salt.
        seq: The entry it concerns.
        entry_id: That entry's id, when it could be read.
        group: The payload group.
        level: For a node, its level.
        index: For a node, its index.
    """

    kind: LedgerFailure | LedgerNote
    detail: str
    seq: int | None = None
    entry_id: uuid.UUID | None = None
    group: str | None = None
    level: int | None = None
    index: int | None = None


@dataclass(frozen=True)
class LedgerHead:
    """A head of a chain: the tree of its first ``size`` entries.

    Attributes:
        chain: The chain.
        incarnation: The chain's incarnation at that size.
        size: The number of entries.
        root: The RFC 6962 root of their tree, 32 bytes.
    """

    chain: str
    incarnation: int
    size: int
    root: bytes


@dataclass(frozen=True)
class LedgerReport:
    """What ``verify`` found.

    Attributes:
        status: ``FAILED`` with any failure, else ``VALID_WITH_NOTES`` with
            any note, else ``VALID``.
        chain: The chain.
        head: The head verified up to: the state row as read at the start of
            the run. Keep the report to pass it to ``verify(since=...)``.
        failures: Every failure, in the order found.
        notes: Every note.
        since: The size of the earlier report's head when this run checked
            only the entries after it (``verify(since=...)``); ``None`` for a
            full run.
        entries: How many entries this run read.
    """

    status: Status
    chain: str
    head: LedgerHead
    failures: list[LedgerFinding]
    notes: list[LedgerFinding]
    since: int | None = None
    entries: int = 0

    def kinds(self) -> set[LedgerFailure | LedgerNote]:
        """The kinds of every failure and note."""
        return {finding.kind for finding in (*self.failures, *self.notes)}


@dataclass(frozen=True)
class StoredPayload:
    """One payload row as stored."""

    group: str
    salt: bytes
    value: bytes


@dataclass(frozen=True)
class StoredEntry:
    """One entry row as stored, with its payload rows.

    ``attributes`` is the column as ``loads_exact`` read it.
    """

    seq: int
    incarnation: int
    entry_id: uuid.UUID
    type: str
    type_version: int
    declared_at: datetime
    actor: str | None
    appended_at: datetime
    attributes: Any
    body: bytes
    leaf_hash: bytes
    payload: tuple[StoredPayload, ...] = ()


@dataclass(frozen=True)
class StoredState:
    """The chain's state row, and its config row (``None`` when absent)."""

    incarnation: int
    size: int
    root: bytes
    frontier: tuple[bytes, ...]
    last_appended_at: datetime | None
    config: ChainConfig | None
    config_valid: bool
    recorded_seq: int | None


class Source(Protocol):
    """The rows a verifier reads out of ``seq`` order."""

    def node(self, level: int, index: int) -> bytes | None:
        """Stored node ``(level, index)``, level 1 or up, or ``None``.

        Asked in increasing ``index`` per level.
        """

    def entry(self, seq: int) -> StoredEntry | None:
        """The entry at ``seq`` with its payload rows as stored now."""

    def receipts_after(self, size: int) -> Iterable[StoredEntry]:
        """The ``ledger.erased`` entries with a ``seq`` above ``size``."""


@dataclass
class Start:
    """Where a run starts: the empty chain, or an earlier report's head.

    Attributes:
        frontier: The frontier of the tree before the first entry read.
        previous: The entry before the first one read.
        config: The chain's config before the first entry read.
        config_seq: The ``seq`` of the entry that recorded it.
    """

    frontier: _merkle.Frontier = field(default_factory=_merkle.Frontier)
    previous: StoredEntry | None = None
    config: ChainConfig | None = None
    config_seq: int | None = None


# --- the body ---------------------------------------------------------------


def commitment_of(group: str, salt: bytes, value: bytes) -> bytes:
    """The commitment to a group's stored value bytes, as the append function
    computes it: ``integrity._commit.commitment`` over the bytes as stored."""
    name = group.encode()
    return hashlib.sha256(
        COMMIT_CONTEXT + b"\x00" + bytes([len(name)]) + name + salt + value
    ).digest()


@dataclass(frozen=True)
class Body:
    """A body that has every member, each of its type."""

    value: dict[str, Any]
    commitments: dict[str, bytes]
    entry_id: uuid.UUID
    declared_at: datetime | None


Problem = tuple[LedgerFailure, str]


def read_body(raw: bytes) -> tuple[Body | None, list[Problem]]:
    """Parse and check an entry body.

    Returns:
        The body, or ``None`` when it lacks a member or one has the wrong
        type (``MALFORMED_ENTRY``); and every problem found.
    """
    try:
        value = loads_exact(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, [(LedgerFailure.MALFORMED_ENTRY, "the body is not JSON text")]
    if not isinstance(value, dict) or set(value) != set(BODY_KEYS):
        return None, [
            (
                LedgerFailure.MALFORMED_ENTRY,
                "the body is not an object with exactly the entry members",
            )
        ]
    problems: list[Problem] = []
    version = value["type_version"]
    if (
        isinstance(version, Decimal)
        and version.is_finite()
        and 1 <= version <= 999_999_999
        and version == version.to_integral_value()
    ):
        # 1e0 or 1.0: the right number, not written canonically, which the
        # re-encoding below reports.
        value["type_version"] = int(version)
    malformed = _malformed(value)
    if malformed is not None:
        return None, [(LedgerFailure.MALFORMED_ENTRY, malformed)]
    try:
        entry_id = uuid.UUID(value["id"])
    except ValueError:
        return None, [(LedgerFailure.MALFORMED_ENTRY, "the body's id is not a UUID")]
    commitments: dict[str, bytes] = {}
    for group, text in value["commitments"].items():
        digest = _lenient_b64(text)
        if digest is None or len(digest) != _merkle.HASH_SIZE:
            return None, [
                (
                    LedgerFailure.MALFORMED_ENTRY,
                    f"the commitment of group {group!r} is not 32 bytes of base64",
                )
            ]
        if b64(digest) != text:
            problems.append(
                (
                    LedgerFailure.NON_CANONICAL,
                    f"the commitment of group {group!r} is not canonical base64",
                )
            )
        commitments[group] = digest
    try:
        encoded: bytes | None = canonical(value)
    except CanonicalEncodingError:
        encoded = None
    if encoded != raw:
        problems.insert(
            0,
            (
                LedgerFailure.NON_CANONICAL,
                "the body is not in its canonical encoding",
            ),
        )
    if str(entry_id) != value["id"]:
        problems.append(
            (
                LedgerFailure.NON_CANONICAL,
                "the body's id is not a lowercase hyphenated UUID",
            )
        )
    declared_at = parse_rfc3339(value["declared_at"])
    if declared_at is None or rfc3339(declared_at) != value["declared_at"]:
        problems.append(
            (
                LedgerFailure.NON_CANONICAL,
                "the body's declared_at is not in the form YYYY-MM-DDTHH:MM:SS.ffffffZ",
            )
        )
    return Body(value, commitments, entry_id, declared_at), problems


def _malformed(value: Mapping[str, Any]) -> str | None:
    actor = value["actor"]
    if actor is not None and not isinstance(actor, str):
        return "the body's actor is not a string or null"
    if not isinstance(value["attributes"], dict):
        return "the body's attributes are not an object"
    commitments = value["commitments"]
    if not isinstance(commitments, dict) or not all(
        isinstance(group, str) and isinstance(text, str) and _GROUP.fullmatch(group)
        for group, text in commitments.items()
    ):
        return "the body's commitments are not an object of groups to base64 text"
    if not isinstance(value["declared_at"], str):
        return "the body's declared_at is not a string"
    if not isinstance(value["id"], str):
        return "the body's id is not a string"
    if not isinstance(value["type"], str) or not _TYPE.fullmatch(value["type"]):
        return "the body's type is not an entry type"
    version = value["type_version"]
    if not is_int(version) or not 1 <= version <= 999_999_999:
        return "the body's type_version is not an integer from 1 to 999999999"
    return None


def _lenient_b64(text: str) -> bytes | None:
    try:
        return base64.b64decode(text)
    except (binascii.Error, ValueError):
        return None


def config_of(attributes: object) -> ChainConfig | None:
    """The config a config entry's attributes hold, or ``None``.

    They must be exactly what ``ChainConfig.as_dict()`` gives for it.
    """
    if not isinstance(attributes, dict):
        return None
    codes = attributes.get("reason_codes")
    types = attributes.get("protected_types")
    if not (
        isinstance(codes, list)
        and isinstance(types, list)
        and all(isinstance(v, str) for v in (*codes, *types))
    ):
        return None
    try:
        config = ChainConfig(
            reason_codes=tuple(codes),
            protected_types=tuple(types),
            precondition=attributes.get("precondition"),
            detect_restores=attributes.get("detect_restores"),  # type: ignore[arg-type]
        )
    except (ValueError, TypeError):
        return None
    return config if config.as_dict() == attributes else None


# --- the run ----------------------------------------------------------------


EntryCheck = Callable[["ChainVerifier", StoredEntry, Body], None]


class ChainVerifier:
    """Checks one chain's entries, fed in ``seq`` order, then reports.

    Args:
        chain: The chain.
        state: The state row read at the start, which bounds the run.
        source: The rows read out of order.
        start: The tree, previous entry and config before the first entry;
            the empty chain for a full run.
        since: The size of the earlier report's head, for a run after one.
    """

    def __init__(
        self,
        chain: str,
        state: StoredState,
        source: Source,
        start: Start | None = None,
        since: int | None = None,
    ) -> None:
        start = start or Start()
        self.chain = chain
        self.state = state
        self.source = source
        self.since = since
        self.failures: list[LedgerFinding] = []
        self.notes: list[LedgerFinding] = []
        self.entries = 0
        self.frontier = start.frontier
        self.previous = start.previous
        self.config = start.config
        self.config_seq = start.config_seq
        self.next_seq = start.frontier.size + 1
        # After a gap, leaf positions no longer match seq, so the stored
        # nodes are not compared any more; the root still is.
        self.tree_broken = False
        # Entries with a committed group and no payload row, by entry id:
        # (seq, groups). A receipt later in the run takes them out.
        self.unerased: dict[uuid.UUID, tuple[int, tuple[str, ...]]] = {}
        # Incarnations a ledger.incarnation_started began, by number: its
        # seq; and the incarnations an explanation names.
        self.started: dict[int, int] = {}
        self.explained: set[int] = set()

    # Findings.

    def fail(
        self,
        kind: LedgerFailure,
        detail: str,
        entry: StoredEntry | None = None,
        **fields: Any,
    ) -> None:
        self.failures.append(_finding(kind, detail, entry, fields))

    def note(
        self,
        kind: LedgerNote,
        detail: str,
        entry: StoredEntry | None = None,
        **fields: Any,
    ) -> None:
        self.notes.append(_finding(kind, detail, entry, fields))

    # Entries.

    def add(self, entry: StoredEntry) -> None:
        """Check one entry, the next in ``seq`` order."""
        self.entries += 1
        if entry.seq != self.next_seq:
            self.fail(
                LedgerFailure.SEQ_GAP,
                f"no entries from seq {self.next_seq} to {entry.seq - 1}",
                seq=self.next_seq,
            )
            self.tree_broken = True
        self.next_seq = entry.seq + 1
        body, problems = read_body(entry.body)
        for kind, detail in problems:
            self.fail(kind, detail, entry)
        if entry.seq == 1 and entry.type != CHAIN_STARTED:
            self.fail(
                LedgerFailure.CHAIN_START_MISSING,
                f"the chain's first entry is not {CHAIN_STARTED}",
                entry,
            )
        self._sequence(entry)
        self._leaf(entry)
        if body is not None:
            self._columns(entry, body)
            self._payload(entry, body)
            check = ENTRY_CHECKS.get(entry.type)
            if check is not None:
                check(self, entry, body)
            elif _schema.is_reserved(entry.type):
                self.note(
                    LedgerNote.UNKNOWN_TYPE,
                    f"a package entry of type {entry.type!r} this version does "
                    "not check",
                    entry,
                )
        self.previous = entry

    def _sequence(self, entry: StoredEntry) -> None:
        previous = self.previous
        if previous is None:
            if entry.incarnation != _schema.FIRST_INCARNATION:
                self.fail(
                    LedgerFailure.INCARNATION_MISMATCH,
                    f"the chain starts in incarnation {entry.incarnation}, not "
                    f"{_schema.FIRST_INCARNATION}",
                    entry,
                )
            return
        if entry.appended_at < previous.appended_at:
            self.note(
                LedgerNote.CLOCK_BACK,
                f"appended earlier than the entry at seq {previous.seq}",
                entry,
            )
        if entry.incarnation == previous.incarnation:
            if entry.type == INCARNATION_STARTED:
                self.fail(
                    LedgerFailure.INCARNATION_MISMATCH,
                    f"a {INCARNATION_STARTED} entry that starts no incarnation",
                    entry,
                )
        elif not (
            entry.incarnation == previous.incarnation + 1
            and entry.type in STARTS_INCARNATION
        ):
            self.fail(
                LedgerFailure.INCARNATION_MISMATCH,
                f"incarnation {entry.incarnation} follows {previous.incarnation} "
                "without an entry that starts it",
                entry,
            )

    def _leaf(self, entry: StoredEntry) -> None:
        try:
            leaf = entry_leaf_hash(
                self.chain, entry.incarnation, entry.seq, entry.appended_at, entry.body
            )
        except ValueError:  # pragma: no cover - timestamptz is always aware
            leaf = b""
        if not hmac.compare_digest(leaf, entry.leaf_hash):
            self.fail(
                LedgerFailure.LEAF_MISMATCH,
                "the stored leaf hash is not the leaf of the header and body",
                entry,
            )
        if len(leaf) != _merkle.HASH_SIZE:  # pragma: no cover
            self.tree_broken = True
            return
        self.frontier, closed = _merkle.append(self.frontier, leaf)
        if self.tree_broken:
            return
        for node in closed[1:]:
            stored = self.source.node(node.level, node.index)
            if stored is None:
                detail = "is missing"
            elif not hmac.compare_digest(stored, node.hash):
                detail = "is not the hash of its leaves"
            else:
                continue
            self.fail(
                LedgerFailure.NODE_MISMATCH,
                f"stored node ({node.level}, {node.index}) {detail}",
                level=node.level,
                index=node.index,
            )

    def _columns(self, entry: StoredEntry, body: Body) -> None:
        value = body.value
        differ = [
            name
            for name, same in (
                ("entry_id", entry.entry_id == body.entry_id),
                ("type", entry.type == value["type"]),
                ("type_version", entry.type_version == value["type_version"]),
                ("actor", entry.actor == value["actor"]),
                (
                    "declared_at",
                    body.declared_at is not None
                    and entry.declared_at == body.declared_at,
                ),
                ("attributes", _same_json(entry.attributes, value["attributes"])),
            )
            if not same
        ]
        if differ:
            self.fail(
                LedgerFailure.COLUMN_MISMATCH,
                f"columns differ from the body: {', '.join(differ)}",
                entry,
            )

    def _payload(self, entry: StoredEntry, body: Body) -> None:
        stored = set()
        for row in entry.payload:
            stored.add(row.group)
            expected = body.commitments.get(row.group)
            if expected is None:
                self.fail(
                    LedgerFailure.COMMITMENT_MISMATCH,
                    "a payload row for a group the body does not commit to",
                    entry,
                    group=row.group,
                )
                continue
            if len(row.salt) != SALT_LENGTH or not hmac.compare_digest(
                commitment_of(row.group, row.salt, row.value), expected
            ):
                self.fail(
                    LedgerFailure.COMMITMENT_MISMATCH,
                    "the payload row does not match its commitment",
                    entry,
                    group=row.group,
                )
            if not _is_canonical(row.value):
                self.fail(
                    LedgerFailure.NON_CANONICAL,
                    "the payload value is not in its canonical encoding",
                    entry,
                    group=row.group,
                )
        missing = tuple(sorted(set(body.commitments) - stored))
        if missing:
            self.unerased[entry.entry_id] = (entry.seq, missing)

    # The package's own entries.

    def check_config(self, entry: StoredEntry, body: Body) -> None:
        config = config_of(body.value["attributes"])
        if config is None:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {entry.type} entry whose attributes are not a chain config",
                entry,
            )
            return
        if entry.type == CHAIN_STARTED and entry.seq != 1:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {CHAIN_STARTED} entry after the first",
                entry,
            )
        self.config = config
        self.config_seq = entry.seq

    def check_receipt(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        target_id = _uuid(attributes.get("entry_id"))
        target_seq = attributes.get("seq")
        target_incarnation = attributes.get("incarnation")
        reason = attributes.get("reason")
        if (
            target_id is None
            or not is_int(target_seq)
            or not is_int(target_incarnation)
            or not isinstance(reason, str)
        ):
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                "a receipt without the entry_id, incarnation, seq and reason "
                "of its target",
                entry,
            )
            return
        problems: list[str] = []
        target = self.source.entry(target_seq) if 1 <= target_seq < entry.seq else None
        if target is None:
            problems.append(f"names no earlier entry at seq {target_seq}")
        else:
            if target.entry_id != target_id:
                problems.append("names another entry id than the one at its seq")
            if target.incarnation != target_incarnation:
                problems.append("names another incarnation than its target's")
            if _schema.is_reserved(target.type):
                problems.append("erases an entry of the package's own")
            elif self.config is not None and target.type in (
                self.config.protected_types
            ):
                problems.append("erases an entry of a protected type")
            if target.payload:
                problems.append("its target still has payload rows")
        if self.config is None or reason not in self.config.reason_codes:
            problems.append("gives a reason code the chain's config does not allow")
        if problems:
            self.fail(
                LedgerFailure.RECEIPT_MISMATCH,
                "the receipt " + "; ".join(problems),
                entry,
            )
        if target is None or target.entry_id != target_id:
            return
        _seq, groups = self.unerased.pop(target_id, (target_seq, ()))
        self.note(
            LedgerNote.ERASED,
            f"erased by the receipt at seq {entry.seq}"
            + (f" (groups {', '.join(groups)})" if groups else ""),
            seq=target_seq,
            entry_id=target_id,
        )

    def check_incarnation_started(self, entry: StoredEntry, body: Body) -> None:
        cause = body.value["attributes"].get("cause")
        if cause not in CAUSES:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {INCARNATION_STARTED} entry without a known cause",
                entry,
            )
        if self.previous is not None and entry.incarnation != (
            self.previous.incarnation
        ):
            self.started[entry.incarnation] = entry.seq

    def check_explanation(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        named = attributes.get("incarnation", entry.incarnation)
        reason = attributes.get("reason")
        if not is_int(named) or (
            entry.type == MAINTENANCE and not isinstance(reason, str)
        ):
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {entry.type} entry without a reason code or with an "
                "incarnation that is not a number",
                entry,
            )
            return
        self.explained.add(named)

    def check_cluster_changed(self, entry: StoredEntry, body: Body) -> None:
        self.note(
            LedgerNote.CLUSTER_CHANGED,
            "the cluster identity changed (pg_upgrade); compare the chain "
            "against the newest external anchor",
            entry,
        )

    # The end.

    def finish(self) -> None:
        """Check what needs every entry: the end, the state, the receipts."""
        state = self.state
        if self.next_seq - 1 < state.size:
            self.fail(
                LedgerFailure.SEQ_GAP,
                f"no entries from seq {self.next_seq} to {state.size}",
                seq=self.next_seq,
            )
        if _merkle.root(self.frontier) != state.root:
            self.fail(
                LedgerFailure.ROOT_MISMATCH,
                "the state row's root is not the root of the entries",
            )
        if self.frontier.hashes != state.frontier:
            self.fail(
                LedgerFailure.STATE_MISMATCH,
                "the state row's frontier is not the frontier of the entries",
            )
        last = self.previous
        if last is not None:
            if last.incarnation != state.incarnation:
                self.fail(
                    LedgerFailure.INCARNATION_MISMATCH,
                    f"the state row is in incarnation {state.incarnation}, its "
                    f"last entry in {last.incarnation}",
                    last,
                )
            if last.seq == state.size and last.appended_at != state.last_appended_at:
                self.fail(
                    LedgerFailure.STATE_MISMATCH,
                    "the state row's last append time is not its last entry's",
                    last,
                )
        if not state.config_valid or (
            state.config != self.config or state.recorded_seq != self.config_seq
        ):
            self.fail(
                LedgerFailure.CONFIG_MISMATCH,
                "the config table is not the config of the newest config entry",
            )
        if self.unerased:
            # A receipt appended after the state row was read explains a
            # payload deleted before its entry was read.
            for receipt in self.source.receipts_after(state.size):
                attributes = receipt.attributes
                target_id = (
                    _uuid(attributes.get("entry_id"))
                    if isinstance(attributes, dict)
                    else None
                )
                if target_id is not None and target_id in self.unerased:
                    seq, groups = self.unerased.pop(target_id)
                    self.note(
                        LedgerNote.ERASED,
                        f"erased by the receipt at seq {receipt.seq}, after the "
                        f"verified head (groups {', '.join(groups)})",
                        seq=seq,
                        entry_id=target_id,
                    )
        for target_id, (seq, groups) in self.unerased.items():
            self.fail(
                LedgerFailure.PAYLOAD_MISSING,
                f"no payload row for groups {', '.join(groups)} and no receipt "
                "that erased it",
                seq=seq,
                entry_id=target_id,
            )
        for incarnation, seq in sorted(self.started.items()):
            if incarnation not in self.explained:
                self.note(
                    LedgerNote.UNEXPLAINED_INCARNATION,
                    f"incarnation {incarnation} is explained by neither "
                    f"{MAINTENANCE} nor {RESTORED}",
                    seq=seq,
                )

    def report(self) -> LedgerReport:
        """The report, after ``finish``."""
        return make_report(
            self.chain,
            self.state,
            self.failures,
            self.notes,
            since=self.since,
            entries=self.entries,
        )


ENTRY_CHECKS: dict[str, EntryCheck] = {
    CHAIN_STARTED: ChainVerifier.check_config,
    CONFIG_CHANGED: ChainVerifier.check_config,
    ERASED: ChainVerifier.check_receipt,
    INCARNATION_STARTED: ChainVerifier.check_incarnation_started,
    MAINTENANCE: ChainVerifier.check_explanation,
    RESTORED: ChainVerifier.check_explanation,
    CLUSTER_CHANGED: ChainVerifier.check_cluster_changed,
}
"""The checks of the package's own entry types, by type. A ``ledger.`` type
missing here is an ``UNKNOWN_TYPE`` note."""


def make_report(
    chain: str,
    state: StoredState,
    failures: Sequence[LedgerFinding],
    notes: Sequence[LedgerFinding],
    *,
    since: int | None,
    entries: int,
) -> LedgerReport:
    """A report on the head the state row names."""
    if failures:
        status = Status.FAILED
    elif notes:
        status = Status.VALID_WITH_NOTES
    else:
        status = Status.VALID
    return LedgerReport(
        status=status,
        chain=chain,
        head=LedgerHead(chain, state.incarnation, state.size, state.root),
        failures=list(failures),
        notes=list(notes),
        since=since,
        entries=entries,
    )


def _finding(
    kind: LedgerFailure | LedgerNote,
    detail: str,
    entry: StoredEntry | None,
    fields: Mapping[str, Any],
) -> LedgerFinding:
    if entry is not None:
        fields = {"seq": entry.seq, "entry_id": entry.entry_id, **fields}
    return LedgerFinding(kind, detail, **fields)


def _same_json(column: object, value: object) -> bool:
    try:
        return canonical(column) == canonical(value)
    except CanonicalEncodingError:
        return False


def _is_canonical(raw: bytes) -> bool:
    try:
        return canonical(loads_exact(raw.decode("utf-8"))) == raw
    except (UnicodeDecodeError, ValueError):
        return False


def _uuid(value: object) -> uuid.UUID | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return None
    return parsed if str(parsed) == value else None
