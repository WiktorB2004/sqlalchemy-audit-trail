"""The ledger verifier core: checks a chain's stored rows and reports.

Nothing here reads the database: ``ChainVerifier`` is fed the entries of a
chain in ``seq`` order, each with its payload rows, and asks a ``Source``
for the few rows it needs out of order (stored nodes, the target of an
erasure receipt). ``_verify_db`` feeds it from the tables.

What it checks, per entry:

- The body (``MALFORMED_ENTRY``, ``NON_CANONICAL``): it parses as an object
  with exactly the members ``encode_entry`` writes, each of its type
  (``declared_at`` a timestamp in the exact ``YYYY-MM-DDTHH:MM:SS.ffffffZ``
  form, ``id`` a hyphenated UUID, ``type_version`` an integer, each
  commitment base64 of 32 bytes), and re-encodes to the stored bytes, with
  ``id`` in lowercase and each commitment in canonical base64
  (``NON_CANONICAL``). The append function checks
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
- The package's own entries, by type (``ENTRY_CHECKS``), in the formats of
  ``_entry``. Each has no commitments and ``type_version`` 1; those the
  functions write (``ledger.incarnation_started``,
  ``ledger.cluster_changed``, ``ledger.maintenance``,
  ``ledger.upgrade_confirmed`` and the others) were declared in
  the call that appended them, so not after their append time, the first
  two with a null actor (``MALFORMED_ENTRY``).
  A receipt (``ledger.erased``) has exactly ``entry_id``, ``incarnation``,
  ``reason_code`` and ``seq`` (``MALFORMED_ENTRY``), and must name an
  earlier entry by id, incarnation and ``seq``, not of a package type nor
  of a type the chain's config protected then, that had payload and has
  none left, that no earlier receipt erased, with a reason code the config
  allowed then (``RECEIPT_MISMATCH``), as the erase function refuses
  otherwise. A config entry holds a whole config, and
  ``ledger.config_changed`` keeps ``detect_restores`` (``MALFORMED_ENTRY``).
  ``ledger.incarnation_started`` has exactly ``cause``, ``from`` and ``to``,
  two cluster identities whose difference gives that cause by the rules of
  restore detection; ``ledger.cluster_changed`` has ``from`` and ``to``
  that show a ``pg_upgrade``, and is a ``CLUSTER_CHANGED`` note; one that
  no ``ledger.upgrade_confirmed`` later in the run names is also an
  ``UNCONFIRMED_UPGRADE`` note at the end. ``ledger.upgrade_confirmed`` has
  exactly ``entry_id``, ``incarnation`` and ``seq``, of an earlier
  ``ledger.cluster_changed`` read from the source, as a receipt's target
  is, that no earlier confirmation in the run named (``MALFORMED_ENTRY``).
  ``ledger.maintenance`` has exactly ``incarnation``, the one it was
  appended in, and a ``reason`` code; it explains that incarnation, and an
  incarnation it does not explain is an ``UNEXPLAINED_INCARNATION`` note.
  The ``from`` identity of ``ledger.incarnation_started`` and
  ``ledger.cluster_changed`` must be the ``to`` of the identity entry
  before it, when there is one (``MALFORMED_ENTRY``).
  ``ledger.checkpoint`` has exactly a ``note`` that reads as a ledger
  checkpoint (``MALFORMED_ENTRY``). Its origin must name the chain and the
  incarnation the entry was appended in, its head must be in that
  incarnation and below the entry's own ``seq``, its root must be the
  root of the tree of its size, checked by a consistency proof from the
  stored nodes to the tree the run rebuilt, and a journal line must state
  the commitment of the journal of the receipts up to its size
  (``CHECKPOINT_MISMATCH``). Given a ``verifier``, every signature of a key
  it knows must verify (``BAD_SIGNATURE``), and given a ``key_history``,
  each such key must be valid at the checkpoint's size (``KEY_NOT_VALID``,
  ``KEY_COMPROMISED``). A checkpoint whose signatures were not checked,
  for want of a verifier or of a signature by a key it knows, is an
  ``UNCHECKED_SIGNATURES`` note.
  ``ledger.bundle_manifest`` has exactly a ``sha256``, canonical base64 of
  32 bytes (``MALFORMED_ENTRY``).
  ``ledger.restored`` has exactly the members ``_entry.RESTORED`` lists,
  and a ``checkpoint`` that reads as a ledger checkpoint
  (``MALFORMED_ENTRY``). It explains the incarnation it is in, which it
  starts, or which restore detection started and holds no other
  ``ledger.restored`` before it; its checkpoint names this chain and
  an earlier incarnation; its restored size is the ``seq`` before the
  incarnation started, or below the entry when the entry starts it; its
  lost range is the sizes above it up to the checkpoint's; its proven
  prefix is the checkpoint whole when the checkpoint is at or below the
  restored size, else at most the restored size, its root the tree's at
  that size (a consistency proof from the stored nodes) and its proof
  leading from there to the checkpoint's root; the journal its checkpoint
  commits to as far as the chain shows it (``committed_journal``): at or
  below the restored size, the journal line states the commitment of the
  chain's receipts up to the checkpoint's size and the entry carries no
  journal; above it, a journal the entry carries is the one the line
  commits to and lists the chain's receipts up to the proven size; and the
  re-applied receipts it counts follow it (``RESTORE_MISMATCH``). Its
  signatures are checked as a checkpoint's, but given both ``verifier``
  and ``key_history``, or ``require_signatures``, a checkpoint with no
  signature of a known key fails (``RESTORE_MISMATCH``): what it re-applies
  is trusted through it. Given a ``verifier`` alone, a checkpoint with no
  signature at all fails too: ``record_restore`` never records one. A
  re-applied receipt (one with ``reapplies``) is checked as a receipt,
  but under the config of the history it re-applies, not the current one,
  and must follow such an entry, stay in its proven prefix, and be an
  erasure of its committed journal: the one whose receipt id it names,
  with the same target and reason code (``RECEIPT_MISMATCH``).
  A ``ledger.`` type this version does not know is an ``UNKNOWN_TYPE``
  note.

And for the chain:

- The tree: every stored node of level 1 and up that the entries close,
  against the tree rebuilt from the leaves (``NODE_MISMATCH``), and the
  state row's root (``ROOT_MISMATCH``), frontier, incarnation and last
  append time (``STATE_MISMATCH``).
- The config table against the newest config entry (``CONFIG_MISMATCH``).
- Given an earlier report (``since``): its head must be a head of the
  stored tree (``TRUNCATED``, ``CHAIN_MISMATCH``), checked by the stored
  frontier of its size and a consistency proof from the stored nodes.
- Given trusted checkpoints (``checkpoints``): each is checked as an
  earlier head is, of its origin's chain and incarnation, after its
  signatures (``BAD_SIGNATURE``, ``UNKNOWN_KEY``, ``KEY_NOT_VALID``,
  ``KEY_COMPROMISED``). The report is ``ANCHORED`` when one matched, and
  the entries after the largest that matched are an ``UNANCHORED_TAIL``
  note.

Every failure is collected, never only the first. Findings name entries by
``seq`` and ``entry_id`` and payload by group, never by a value or a salt.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import hashlib
import hmac
import re
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol, TypeGuard

from audit_trail.integrity import _merkle
from audit_trail.integrity._canonical import (
    CanonicalEncodingError,
    canonical,
    loads_exact,
)
from audit_trail.integrity._codec import (
    b64,
    decode_canonical,
    is_int,
    parse_rfc3339,
    rfc3339,
)
from audit_trail.integrity._commit import COMMIT_CONTEXT, SALT_LENGTH
from audit_trail.integrity._history import KeyHistory, KeyProblem
from audit_trail.integrity._note import NoteError
from audit_trail.integrity._sign import SignatureVerifier
from audit_trail.integrity._verify import Anchor, Status
from audit_trail.ledger import _names as _schema
from audit_trail.ledger._checkpoint import LedgerCheckpoint, split_origin
from audit_trail.ledger._display import readable_repr
from audit_trail.ledger._entry import (
    BODY_KEYS,
    BUNDLE_MANIFEST,
    CHAIN_STARTED,
    CHECKPOINT,
    CLUSTER_CHANGED,
    CONFIG_CHANGED,
    ERASED,
    INCARNATION_STARTED,
    MAINTENANCE,
    NEW_CLUSTER,
    NEW_TIMELINE,
    REAPPLIES,
    RECREATED,
    RESTORED,
    UPGRADE_CONFIRMED,
    ChainConfig,
    entry_leaf_hash,
)
from audit_trail.ledger._journal import (
    RECEIPT_KEYS,
    JournalErasure,
    LedgerJournal,
    journal_erasure,
)

CAUSES: frozenset[str] = frozenset({NEW_CLUSTER, RECREATED, NEW_TIMELINE})
"""The causes a ``ledger.incarnation_started`` may give."""

WRITTEN_IN_SQL: frozenset[str] = frozenset(
    {
        INCARNATION_STARTED,
        CLUSTER_CHANGED,
        MAINTENANCE,
        BUNDLE_MANIFEST,
        RESTORED,
        UPGRADE_CONFIRMED,
    }
)
"""The package types the functions write themselves: their ``declared_at``
is the time the function read just before the append read its own, so
never after the append time."""

WITHOUT_ACTOR: frozenset[str] = frozenset({INCARNATION_STARTED, CLUSTER_CHANGED})
"""The package types written with a null ``actor``."""

IDENTITY_KEYS: frozenset[str] = frozenset(
    {"server_major", "system_identifier", "table_oid", "timeline"}
)
"""The members of a cluster identity in ``ledger.incarnation_started`` and
``ledger.cluster_changed``."""

UPGRADE_KEYS: frozenset[str] = frozenset({"entry_id", "incarnation", "seq"})
"""The attributes of a ``ledger.upgrade_confirmed`` entry."""

_GROUP = re.compile(_schema.GROUP_PATTERN)
_TYPE = re.compile(_schema.TYPE_PATTERN)
_REASON_CODE = re.compile(_schema.REASON_CODE_PATTERN)
_DECIMAL = re.compile(r"-?(?:0|[1-9][0-9]*)")


def is_int64(value: object) -> TypeGuard[int]:
    """Whether a parsed JSON value is an integer that fits a signed 64-bit
    integer: the integers the ledger reads from bodies and bundle records.
    A larger one is malformed, as other verifiers read them as 64 bits."""
    return is_int(value) and -(2**63) <= value < 2**63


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
    CHECKPOINT_MISMATCH = "CHECKPOINT_MISMATCH"
    BAD_SIGNATURE = "BAD_SIGNATURE"
    KEY_NOT_VALID = "KEY_NOT_VALID"
    KEY_COMPROMISED = "KEY_COMPROMISED"
    MANIFEST_MISMATCH = "MANIFEST_MISMATCH"
    UNKNOWN_KEY = "UNKNOWN_KEY"
    RESTORE_MISMATCH = "RESTORE_MISMATCH"


class LedgerNote(StrEnum):
    """What a ledger verification notes without failing."""

    CLOCK_BACK = "CLOCK_BACK"
    ERASED = "ERASED"
    UNEXPLAINED_INCARNATION = "UNEXPLAINED_INCARNATION"
    CLUSTER_CHANGED = "CLUSTER_CHANGED"
    UNCONFIRMED_UPGRADE = "UNCONFIRMED_UPGRADE"
    UNKNOWN_TYPE = "UNKNOWN_TYPE"
    UNCHECKED_SIGNATURES = "UNCHECKED_SIGNATURES"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    UNANCHORED = "UNANCHORED"
    UNANCHORED_TAIL = "UNANCHORED_TAIL"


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
        count: How many entries it concerns, where it says.
    """

    kind: LedgerFailure | LedgerNote
    detail: str
    seq: int | None = None
    entry_id: uuid.UUID | None = None
    group: str | None = None
    level: int | None = None
    index: int | None = None
    count: int | None = None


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

    def __repr__(self) -> str:
        return readable_repr(self)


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
        anchor: ``ANCHORED`` when a trusted checkpoint given (or, in a
            bundle, found) matched a head of the entries, else
            ``UNANCHORED``.
    """

    status: Status
    chain: str
    head: LedgerHead
    failures: list[LedgerFinding]
    notes: list[LedgerFinding]
    since: int | None = None
    entries: int = 0
    anchor: Anchor | None = None

    @property
    def verified_to(self) -> int:
        """The ``seq`` of the last entry verified: the head's size."""
        return self.head.size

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

    def receipts_through(self, size: int) -> Iterable[StoredEntry]:
        """The ``ledger.erased`` entries with a ``seq`` up to ``size``, in
        order."""

    def consistency(self, old_size: int, new_size: int) -> list[bytes] | None:
        """The consistency proof from ``old_size`` to ``new_size``, from the
        stored nodes; ``None`` when a node it needs is missing."""


@dataclass
class Start:
    """Where a run starts: the empty chain, or an earlier report's head.

    Attributes:
        frontier: The frontier of the tree before the first entry read.
        previous: The entry before the first one read.
        config: The chain's config before the first entry read.
        config_seq: The ``seq`` of the entry that recorded it.
        incarnation_start: The ``seq`` of the first entry of the
            incarnation of ``previous``.
        identity: The ``to`` identity of the last identity entry before
            the first entry read, and that entry's ``seq``.
        incarnation_open: Whether restore detection started the
            incarnation of ``previous`` and it holds no ``ledger.restored``
            yet, so that a ``ledger.restored`` may explain it.
    """

    frontier: _merkle.Frontier = field(default_factory=_merkle.Frontier)
    previous: StoredEntry | None = None
    config: ChainConfig | None = None
    config_seq: int | None = None
    incarnation_start: int = 1
    identity: tuple[Identity, int] | None = None
    incarnation_open: bool = False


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
    declared_at: datetime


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
    # A type_version of 1.0 or 1e0 is not an integer: malformed, as any
    # other member of the wrong type.
    malformed = _malformed(value)
    if malformed is not None:
        return None, [(LedgerFailure.MALFORMED_ENTRY, malformed)]
    entry_id = uuid.UUID(value["id"])
    declared_at = read_timestamp(value["declared_at"])
    if declared_at is None:
        return None, [
            (
                LedgerFailure.MALFORMED_ENTRY,
                "the body's declared_at is not a timestamp of the form "
                "YYYY-MM-DDTHH:MM:SS.ffffffZ",
            )
        ]
    commitments: dict[str, bytes] = {}
    for group, text in value["commitments"].items():
        digest = _strict_b64(text)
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
    return Body(value, commitments, entry_id, declared_at), problems


_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", re.ASCII)
_HYPHENATED_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
    re.ASCII,
)


def read_timestamp(value: object) -> datetime | None:
    """A timestamp in exactly the form ``YYYY-MM-DDTHH:MM:SS.ffffffZ``, of a
    real date and time, or ``None``: no other form is read."""
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        return None
    parsed = parse_rfc3339(value)
    if parsed is None or rfc3339(parsed) != value:
        return None
    return parsed


def body_entry_id(raw: bytes) -> uuid.UUID:
    """The entry id a finding names for a body: its ``id`` when the body is
    a JSON object whose ``id`` is a hyphenated UUID, in any case, else the
    zero UUID. Read so even when the body is otherwise malformed."""
    try:
        value = loads_exact(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ZERO_UUID
    found = value.get("id") if isinstance(value, dict) else None
    if isinstance(found, str) and _HYPHENATED_UUID.fullmatch(found):
        return uuid.UUID(found)
    return ZERO_UUID


ZERO_UUID = uuid.UUID(int=0)
"""The entry id of a finding about an entry whose body has no readable id."""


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
    if not isinstance(value["id"], str) or not _HYPHENATED_UUID.fullmatch(value["id"]):
        return "the body's id is not a hyphenated UUID"
    if not isinstance(value["type"], str) or not _TYPE.fullmatch(value["type"]):
        return "the body's type is not an entry type"
    version = value["type_version"]
    if not is_int(version) or not 1 <= version <= 999_999_999:
        return "the body's type_version is not an integer from 1 to 999999999"
    return None


def _strict_b64(text: str) -> bytes | None:
    """Base64 with ``=`` padding and no character outside the alphabet; the
    bits after the last full byte may be set (not canonical, but read)."""
    try:
        return base64.b64decode(text, validate=True)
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
        verifier: Checks the signatures of checkpoints; ``None`` leaves them
            unchecked, each an ``UNCHECKED_SIGNATURES`` note.
        key_history: The window of each key, by chain ``seq``; a checkpoint
            signature is judged at the checkpoint's size.
        require_signatures: A ``ledger.restored`` checkpoint without a
            signature of a key ``verifier`` knows fails, as it does when
            both ``verifier`` and ``key_history`` are given; one without any
            signature fails whenever ``verifier`` is given.
    """

    check_columns = True
    """Whether the queryable columns are compared with the body
    (``COLUMN_MISMATCH``); a bundle carries no columns."""

    def __init__(
        self,
        chain: str,
        state: StoredState,
        source: Source,
        start: Start | None = None,
        since: int | None = None,
        *,
        verifier: SignatureVerifier | None = None,
        key_history: KeyHistory | None = None,
        require_signatures: bool = False,
    ) -> None:
        start = start or Start()
        self.chain = chain
        self.state = state
        self.source = source
        self.since = since
        self.failures: list[LedgerFinding] = []
        self.notes: list[LedgerFinding] = []
        self._seen: set[LedgerFinding] = set()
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
        self.verifier = verifier
        self.key_history = key_history
        self.require_signatures = require_signatures
        self.incarnation_start = start.incarnation_start
        # Whether a ledger.restored may explain the current incarnation:
        # restore detection started it and it holds no ledger.restored yet.
        self.incarnation_open = start.incarnation_open
        self.identity = start.identity
        # The ledger.cluster_changed entries of the run no confirmation
        # named yet, by entry id: their seq. And the entries a confirmation
        # named, by entry id: the seq of that confirmation.
        self.unconfirmed: dict[uuid.UUID, int] = {}
        self.confirmed: dict[uuid.UUID, int] = {}
        # The receipts read so far, by the entry they erase (its first
        # receipt's seq), and as journal items. Memory grows with the
        # number of erasures only. A run after an earlier head reads the
        # receipts before it once, when it first needs them.
        self.erased_by: dict[uuid.UUID, int] = {}
        self.journal: list[JournalErasure] = []
        self.loaded = since is None
        # The re-applied receipts a ledger.restored entry announced and not
        # yet seen, the proven prefix they must stay in, that entry, and the
        # erasures of the journal its checkpoint commits to, by receipt id.
        self.reapply_left = 0
        self.reapply_proven = 0
        self.reapply_from: StoredEntry | None = None
        self.reapply_items: dict[uuid.UUID, JournalErasure] = {}

    # Findings. A report holds each finding about an entry once: two of the
    # same kind with the same fields are one, whatever their detail, so that
    # a verifier need not match how often another checks the same entry.
    # Findings without an entry id (a host file, a checkpoint given) are
    # each their own.

    def fail(
        self,
        kind: LedgerFailure,
        detail: str,
        entry: StoredEntry | None = None,
        **fields: Any,
    ) -> None:
        self._add(self.failures, _finding(kind, detail, entry, fields))

    def note(
        self,
        kind: LedgerNote,
        detail: str,
        entry: StoredEntry | None = None,
        **fields: Any,
    ) -> None:
        self._add(self.notes, _finding(kind, detail, entry, fields))

    def _add(self, found: list[LedgerFinding], finding: LedgerFinding) -> None:
        if finding.entry_id is None:
            found.append(finding)
            return
        key = dataclasses.replace(finding, detail="")
        if key not in self._seen:
            self._seen.add(key)
            found.append(finding)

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
        if self.reapply_left and not reapplies(entry):
            self._short_of_receipts()
        body, problems = read_body(entry.body)
        for kind, detail in problems:
            self.fail(kind, detail, entry)
        if body is None and entry.type == RESTORED:
            # Its incarnation holds a ledger.restored now, as a run from a
            # later head reads it, though the body cannot say what it explains.
            self.incarnation_open = False
        if entry.seq == 1 and entry.type != CHAIN_STARTED:
            self.fail(
                LedgerFailure.CHAIN_START_MISSING,
                f"the chain's first entry is not {CHAIN_STARTED}",
                entry,
            )
        self._sequence(entry)
        self._leaf(entry)
        if body is not None:
            if self.check_columns:
                self._columns(entry, body)
            self._payload(entry, body)
            check = ENTRY_CHECKS.get(entry.type)
            if check is not None:
                self._package_header(entry, body)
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
            and entry.type in (INCARNATION_STARTED, RESTORED)
        ):
            self.fail(
                LedgerFailure.INCARNATION_MISMATCH,
                f"incarnation {entry.incarnation} follows {previous.incarnation} "
                "without an entry that starts it",
                entry,
            )
        if entry.incarnation != previous.incarnation:
            self.incarnation_start = entry.seq
            self.incarnation_open = entry.type == INCARNATION_STARTED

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
        self.closed(closed)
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

    def closed(self, nodes: list[_merkle.Node]) -> None:
        """Called with the nodes each leaf closes, the leaf first, before
        they are compared with the stored ones; a bundle run keeps them."""

    def _columns(self, entry: StoredEntry, body: Body) -> None:
        value = body.value
        differ = [
            name
            for name, same in (
                ("entry_id", entry.entry_id == body.entry_id),
                ("type", entry.type == value["type"]),
                ("type_version", entry.type_version == value["type_version"]),
                ("actor", entry.actor == value["actor"]),
                ("declared_at", entry.declared_at == body.declared_at),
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

    def _package_header(self, entry: StoredEntry, body: Body) -> None:
        """What every package entry shares: no commitments, version 1, and
        for those the functions write, a null actor where the function sets
        none and a ``declared_at`` not after the append time."""
        problems = []
        if body.commitments:
            problems.append("commits to payload")
        if body.value["type_version"] != 1:
            problems.append("has a type_version other than 1")
        if entry.type in WITHOUT_ACTOR and body.value["actor"] is not None:
            problems.append("has an actor")
        if entry.type in WRITTEN_IN_SQL and body.declared_at > entry.appended_at:
            problems.append("was declared after its append time")
        if problems:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {entry.type} entry that " + " and ".join(problems),
                entry,
            )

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
        if (
            entry.type == CONFIG_CHANGED
            and self.config is not None
            and config.detect_restores != self.config.detect_restores
        ):
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {CONFIG_CHANGED} entry that changes detect_restores, which "
                "is set when a chain is created",
                entry,
            )
        self.config = config
        self.config_seq = entry.seq

    def check_receipt(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        target_id = _uuid(attributes.get("entry_id"))
        target_seq = attributes.get("seq")
        target_incarnation = attributes.get("incarnation")
        reason = attributes.get("reason_code")
        reapplied = REAPPLIES in attributes
        if (
            set(attributes) - {REAPPLIES} != RECEIPT_KEYS
            or (reapplied and _uuid(attributes[REAPPLIES]) is None)
            or target_id is None
            or not is_int64(target_seq)
            or not is_int64(target_incarnation)
            or not isinstance(reason, str)
        ):
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                "a receipt whose attributes are not the entry_id, incarnation "
                "and seq of its target and a reason_code",
                entry,
            )
            return
        if self.since is not None and target_seq <= self.since:
            # It may have been erased before the earlier head.
            self.load_before()
        first = self.erased_by.get(target_id)
        self.erased_by.setdefault(target_id, entry.seq)
        item = journal_erasure(entry)
        if item is not None:
            self.journal.append(item)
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
            elif (
                not reapplied
                and self.config is not None
                and target.type in self.config.protected_types
            ):
                problems.append("erases an entry of a protected type")
            target_body, _problems = read_body(target.body)
            if target_body is not None and not target_body.commitments:
                problems.append("erases an entry that had no payload")
            if target.payload:
                problems.append("its target still has payload rows")
            if first is not None:
                problems.append(
                    f"erases an entry the receipt at seq {first} erased already"
                )
        if reapplied:
            # An erasure of the history a restore lost, checked under the
            # config of then: only where the ledger.restored entry before it
            # proved the target is the journal's.
            if not self.reapply_left:
                problems.append(
                    f"re-applies an erasure without a {RESTORED} entry announcing it"
                )
            else:
                self.reapply_left -= 1
                if target_seq > self.reapply_proven:
                    problems.append(
                        "re-applies an erasure outside the proven prefix "
                        f"(size {self.reapply_proven})"
                    )
                original = _uuid(attributes[REAPPLIES])
                item = None if original is None else self.reapply_items.get(original)
                if item is None or (
                    item.entry_id,
                    item.incarnation,
                    item.seq,
                    item.reason_code,
                ) != (target_id, target_incarnation, target_seq, reason):
                    problems.append(
                        "re-applies an erasure that is not in the journal its "
                        f"{RESTORED} entry's checkpoint commits to"
                    )
        elif self.config is None or reason not in self.config.reason_codes:
            problems.append("gives a reason code the chain's config does not allow")
        if problems:
            self.fail(
                LedgerFailure.RECEIPT_MISMATCH,
                "the receipt " + "; ".join(problems),
                entry,
            )
        if target is None or target.entry_id != target_id or first is not None:
            return
        _seq, groups = self.unerased.pop(target_id, (target_seq, ()))
        self.note(
            LedgerNote.ERASED,
            f"erased by the receipt at seq {entry.seq}"
            + (f" (groups {', '.join(groups)})" if groups else ""),
            seq=target_seq,
            entry_id=target_id,
        )

    def load_before(self) -> None:
        """Read the receipts up to the earlier head, once."""
        if self.loaded:
            return
        self.loaded = True
        assert self.since is not None
        for receipt in self.source.receipts_through(self.since):
            attributes = receipt.attributes
            target_id = _uuid(
                attributes.get("entry_id") if isinstance(attributes, dict) else None
            )
            if target_id is not None:
                seq = self.erased_by.get(target_id, receipt.seq)
                self.erased_by[target_id] = min(seq, receipt.seq)
            item = journal_erasure(receipt)
            if item is not None:
                self.journal.append(item)

    def _rule_of(
        self, entry: StoredEntry, attributes: Mapping[str, Any], keys: set[str]
    ) -> str | None:
        """The rule restore detection applies from the attributes' ``from``
        identity to their ``to``; ``None``, after failing the entry, when
        the attributes are not ``keys`` with two identities.

        The ``from`` identity must be the ``to`` of the identity entry
        before, when the run knows one."""
        if set(attributes) == keys:
            old = _identity(attributes["from"])
            new = _identity(attributes["to"])
            if old is not None and new is not None:
                if self.identity is not None and old != self.identity[0]:
                    self.fail(
                        LedgerFailure.MALFORMED_ENTRY,
                        f"a {entry.type} entry whose from identity is not the to "
                        f"identity of the entry at seq {self.identity[1]}",
                        entry,
                    )
                self.identity = (new, entry.seq)
                return _rule(old, new) or "none"
        self.fail(
            LedgerFailure.MALFORMED_ENTRY,
            f"a {entry.type} entry whose attributes are not "
            + ", ".join(sorted(keys))
            + " with two cluster identities",
            entry,
        )
        return None

    def check_incarnation_started(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        rule = self._rule_of(entry, attributes, {"cause", "from", "to"})
        if rule is not None:
            cause = attributes["cause"]
            if cause not in CAUSES:
                self.fail(
                    LedgerFailure.MALFORMED_ENTRY,
                    f"a {INCARNATION_STARTED} entry without a known cause",
                    entry,
                )
            elif cause != rule:
                self.fail(
                    LedgerFailure.MALFORMED_ENTRY,
                    f"a {INCARNATION_STARTED} entry whose cause {cause} is not "
                    "what its identities show",
                    entry,
                )
        if self.previous is not None and entry.incarnation != (
            self.previous.incarnation
        ):
            self.started[entry.incarnation] = entry.seq

    def check_cluster_changed(self, entry: StoredEntry, body: Body) -> None:
        rule = self._rule_of(entry, body.value["attributes"], {"from", "to"})
        if rule is not None and rule != CLUSTER_CHANGED:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {CLUSTER_CHANGED} entry whose identities do not show a pg_upgrade",
                entry,
            )
        self.note(
            LedgerNote.CLUSTER_CHANGED,
            "the cluster identity changed (pg_upgrade); compare the chain "
            "against the newest external anchor",
            entry,
        )
        self.unconfirmed.setdefault(entry.entry_id, entry.seq)

    def check_upgrade_confirmed(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        target_id = _uuid(attributes.get("entry_id"))
        target_seq = attributes.get("seq")
        target_incarnation = attributes.get("incarnation")
        if (
            set(attributes) != UPGRADE_KEYS
            or target_id is None
            or not is_int64(target_seq)
            or not is_int64(target_incarnation)
        ):
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {UPGRADE_CONFIRMED} entry whose attributes are not the "
                f"entry_id, incarnation and seq of a {CLUSTER_CHANGED} entry",
                entry,
            )
            return
        # As a receipt's target: read from the source, also in the run.
        target = self.source.entry(target_seq) if 1 <= target_seq < entry.seq else None
        problem = None
        if target is None:
            problem = f"names no earlier entry at seq {target_seq}"
        elif target.type != CLUSTER_CHANGED:
            problem = f"names an entry that is not a {CLUSTER_CHANGED}"
        elif (target.entry_id, target.incarnation) != (target_id, target_incarnation):
            problem = "names another entry id or incarnation than the one at its seq"
        elif target_id in self.confirmed:
            problem = (
                "confirms a cluster change the entry at seq "
                f"{self.confirmed[target_id]} confirmed already"
            )
        if problem is not None:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {UPGRADE_CONFIRMED} entry that {problem}",
                entry,
            )
            return
        self.confirmed[target_id] = entry.seq
        self.unconfirmed.pop(target_id, None)

    def check_maintenance(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        named = attributes.get("incarnation")
        reason = attributes.get("reason")
        if (
            set(attributes) != {"incarnation", "reason"}
            or not is_int64(named)
            or not isinstance(reason, str)
            or not _REASON_CODE.fullmatch(reason)
            or _schema.is_reserved(reason)
        ):
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {MAINTENANCE} entry whose attributes are not an incarnation "
                "and a reason code",
                entry,
            )
            return
        if named != entry.incarnation:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {MAINTENANCE} entry naming incarnation {named}, not the one "
                f"it was appended in, {entry.incarnation}",
                entry,
            )
            return
        self.explained.add(named)

    def check_checkpoint(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        note = attributes.get("note")
        if set(attributes) != {"note"} or not isinstance(note, str):
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {CHECKPOINT} entry whose attributes are not a note",
                entry,
            )
            return
        try:
            checkpoint = LedgerCheckpoint.from_note(note)
        except NoteError as exc:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {CHECKPOINT} entry whose note is not a checkpoint: {exc}",
                entry,
            )
            return
        _host, chain, incarnation = split_origin(checkpoint.origin)
        size = checkpoint.size
        problems: list[str] = []
        if chain != self.chain:
            problems.append(f"names chain {chain!r}")
        if incarnation != entry.incarnation:
            problems.append(
                f"names incarnation {incarnation}, not the one it was appended "
                f"in, {entry.incarnation}"
            )
        elif size < self.incarnation_start:
            problems.append(
                "names a head from before its incarnation started at seq "
                f"{self.incarnation_start}"
            )
        if size >= entry.seq:
            problems.append(f"names size {size}, not below its own seq")
        else:
            if not self.tree_broken:
                new_size = self.frontier.size
                path = self.source.consistency(size, new_size)
                if path is None or not _merkle.verify_consistency(
                    size,
                    new_size,
                    checkpoint.root,
                    _merkle.root(self.frontier),
                    path,
                ):
                    problems.append(
                        f"states a root that is not the chain's at size {size}"
                    )
            if checkpoint.journal is not None:
                self.load_before()
                journal = LedgerJournal(
                    self.chain,
                    size,
                    tuple(i for i in self.journal if i.receipt <= size),
                )
                if journal.commitment != checkpoint.journal:
                    problems.append(
                        "commits to another journal than the receipts up to "
                        f"size {size}"
                    )
        if problems:
            self.fail(
                LedgerFailure.CHECKPOINT_MISMATCH,
                "the checkpoint " + "; ".join(problems),
                entry,
            )
        self._signatures(entry, checkpoint)

    def check_bundle_manifest(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        digest = attributes.get("sha256")
        if (
            set(attributes) != {"sha256"}
            or not isinstance(digest, str)
            or len(decode_canonical(digest) or b"") != _merkle.HASH_SIZE
        ):
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {BUNDLE_MANIFEST} entry whose attributes are not a SHA-256 "
                "digest in base64",
                entry,
            )

    def check_restored(self, entry: StoredEntry, body: Body) -> None:
        attributes = body.value["attributes"]
        explainable = self.incarnation_open
        self.incarnation_open = False
        checkpoint = _restored_checkpoint(attributes)
        proven = _proven_of(attributes.get("proven"))
        steps = _steps_of(attributes.get("proof"))
        lost = attributes.get("lost")
        if checkpoint is None or proven is None or steps is None:
            self.fail(
                LedgerFailure.MALFORMED_ENTRY,
                f"a {RESTORED} entry whose attributes are not a checkpoint, an "
                "incarnation, a journal, a lost range, a proven prefix and its "
                "proof, a count of re-applied receipts and a restored size",
                entry,
            )
            return
        restored = attributes["restored_size"]
        size = checkpoint.size
        proven_size, proven_root = proven
        committed, problems = self.committed_journal(checkpoint, attributes)
        self.reapply_left = attributes["reapplied"]
        self.reapply_proven = proven_size
        self.reapply_from = entry
        self.reapply_items = (
            {} if committed is None else {e.receipt_id: e for e in committed.erasures}
        )
        _host, chain, named = split_origin(checkpoint.origin)
        if chain != self.chain:
            problems.append(f"its checkpoint names chain {chain!r}")
        if attributes["incarnation"] != entry.incarnation:
            problems.append(
                f"explains incarnation {attributes['incarnation']}, not its own, "
                f"{entry.incarnation}"
            )
        if named >= entry.incarnation:
            problems.append(
                f"its checkpoint names incarnation {named}, not one from before "
                "the restore"
            )
        starts = self.previous is not None and (
            self.previous.incarnation != entry.incarnation
        )
        if starts:
            if not 1 <= restored < entry.seq:
                problems.append(f"names a restored size {restored} not below it")
        elif not explainable:
            problems.append(
                f"explains incarnation {entry.incarnation}, which restore "
                f"detection did not start or which holds a {RESTORED} entry "
                "already"
            )
        elif entry.incarnation == _schema.FIRST_INCARNATION or (
            restored != self.incarnation_start - 1
        ):
            problems.append(
                f"names a restored size {restored}, not the size before its "
                f"incarnation started at seq {self.incarnation_start}"
            )
        if lost != ([restored + 1, size] if size > restored else None):
            problems.append("names another lost range than its sizes give")
        if size <= restored:
            if proven != (size, checkpoint.root) or steps:
                problems.append(
                    "does not prove its checkpoint whole, at or below the restored size"
                )
        elif not proven_size:
            if steps:
                problems.append("has a proof but no proven prefix")
        elif proven_size > restored:
            problems.append(f"names a proven size {proven_size} above the restored")
        elif not _proof_leads(proven_size, proven_root, steps, size, checkpoint.root):
            problems.append(
                f"has a proof that does not lead from size {proven_size} to its "
                "checkpoint"
            )
        if proven_size and proven_size < entry.seq and not self.tree_broken:
            new_size = self.frontier.size
            path = self.source.consistency(proven_size, new_size)
            if path is None or not _merkle.verify_consistency(
                proven_size, new_size, proven_root, _merkle.root(self.frontier), path
            ):
                problems.append(
                    f"names a proven root that is not the chain's at size {proven_size}"
                )
        if problems:
            self.fail(
                LedgerFailure.RESTORE_MISMATCH,
                "the restore " + "; ".join(problems),
                entry,
            )
        self._signatures(entry, checkpoint, restore=True)
        self.explained.add(entry.incarnation)

    def committed_journal(
        self, checkpoint: LedgerCheckpoint, attributes: Mapping[str, Any]
    ) -> tuple[LedgerJournal | None, list[str]]:
        """The journal a ``ledger.restored`` entry's checkpoint commits to,
        as far as the chain shows it, and the problems found with it.

        At or below the restored size, the chain still holds every receipt
        up to the checkpoint's size: the journal is theirs, the journal line
        must state its commitment, and the entry carries none. Above it, the
        receipts of the lost range are gone: the entry carries the journal
        ``record_restore`` was given, which must have the commitment of the
        line and list the chain's receipts up to the proven size. ``None``
        when there is no such journal: then nothing may be re-applied.
        """
        size, restored = checkpoint.size, attributes["restored_size"]
        proven = _proven_of(attributes["proven"])
        proven_size = 0 if proven is None else proven[0]
        problems: list[str] = []
        if size <= restored:
            if attributes["journal"] is not None:
                problems.append(
                    "carries a journal, though its checkpoint is at or below the "
                    "restored size, where the chain's receipts are the journal"
                )
            if checkpoint.journal is None:
                return None, problems
            self.load_before()
            journal = LedgerJournal(
                self.chain, size, tuple(i for i in self.journal if i.receipt <= size)
            )
            if not hmac.compare_digest(journal.commitment, checkpoint.journal):
                problems.append(
                    "has a checkpoint that commits to another journal than the "
                    f"chain's receipts up to size {size}"
                )
                return None, problems
            return journal, problems
        carried = _carried_journal(attributes["journal"])
        if carried is None:
            return None, problems
        if (
            checkpoint.journal is None
            or carried.chain != self.chain
            or carried.size != size
            or not hmac.compare_digest(carried.commitment, checkpoint.journal)
        ):
            problems.append("carries a journal its checkpoint does not commit to")
            return None, problems
        if proven_size:
            self.load_before()
            held = sorted(i for i in self.journal if i.receipt <= proven_size)
            listed = [e for e in carried.erasures if e.receipt <= proven_size]
            if held != listed:
                problems.append(
                    "carries a journal whose erasures up to the proven size "
                    f"{proven_size} are not the chain's receipts"
                )
                return None, problems
        return carried, problems

    def _short_of_receipts(self) -> None:
        """The ``ledger.restored`` entry announced more re-applied receipts
        than follow it."""
        self.fail(
            LedgerFailure.RESTORE_MISMATCH,
            f"the restore announces {self.reapply_left} more re-applied receipts "
            "than follow it",
            self.reapply_from,
        )
        self.reapply_left = 0

    def _signatures(
        self, entry: StoredEntry, checkpoint: LedgerCheckpoint, *, restore: bool = False
    ) -> None:
        # A restore's erasures are trusted through its checkpoint: given the
        # keys to trust, a checkpoint none of them signed fails. One without
        # any signature fails as soon as there are keys to trust:
        # record_restore never records one.
        strict = restore and (
            self.require_signatures
            or (self.verifier is not None and self.key_history is not None)
        )
        if (
            restore
            and not checkpoint.signatures
            and (strict or self.verifier is not None)
        ):
            self.fail(
                LedgerFailure.RESTORE_MISMATCH,
                "the restore's checkpoint is not signed",
                entry,
            )
            return
        if strict and self.verifier is None:
            self.fail(
                LedgerFailure.RESTORE_MISMATCH,
                "the restore's checkpoint is not signed by a trusted key: "
                "signatures are required and no verifier was given",
                entry,
            )
            return
        if self.verifier is None:
            self.note(
                LedgerNote.UNCHECKED_SIGNATURES,
                "the checkpoint's signatures were not checked: verify was given "
                "no verifier",
                entry,
            )
            return
        try:
            key_ids = checkpoint.verify(self.verifier)
        except NoteError as exc:
            if exc.reason == "UNKNOWN_KEY" and strict:
                self.fail(
                    LedgerFailure.RESTORE_MISMATCH,
                    "the restore's checkpoint has no signature by a key the "
                    "verifier knows",
                    entry,
                )
            elif exc.reason == "UNKNOWN_KEY":
                self.note(
                    LedgerNote.UNCHECKED_SIGNATURES,
                    "the checkpoint has no signature by a key the verifier knows",
                    entry,
                )
            elif exc.reason == "BAD_SIGNATURE":
                self.fail(LedgerFailure.BAD_SIGNATURE, str(exc), entry)
            else:
                self.fail(LedgerFailure.MALFORMED_ENTRY, str(exc), entry)
            return
        if self.key_history is None:
            return
        for key_id in key_ids:
            found = self.key_history.check(key_id, checkpoint.size)
            if found is not None:
                problem, detail = found
                kind = (
                    LedgerFailure.KEY_COMPROMISED
                    if problem is KeyProblem.COMPROMISED
                    else LedgerFailure.KEY_NOT_VALID
                )
                self.fail(kind, f"the checkpoint's signature: {detail}", entry)

    # The end.

    def finish(self) -> None:
        """Check what needs every entry: the end, the state, the receipts."""
        state = self.state
        if self.reapply_left:
            self._short_of_receipts()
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
                    f"incarnation {incarnation} is not explained by a "
                    f"{MAINTENANCE} or {RESTORED} entry",
                    seq=seq,
                )
        for target_id, seq in self.unconfirmed.items():
            self.note(
                LedgerNote.UNCONFIRMED_UPGRADE,
                f"no {UPGRADE_CONFIRMED} entry confirms this cluster change: "
                "restore detection cannot tell a pg_upgrade from a data-only "
                "restore of an older dump into a newer cluster; check the chain "
                "against a checkpoint taken before the upgrade, then confirm it",
                seq=seq,
                entry_id=target_id,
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
    CLUSTER_CHANGED: ChainVerifier.check_cluster_changed,
    MAINTENANCE: ChainVerifier.check_maintenance,
    CHECKPOINT: ChainVerifier.check_checkpoint,
    BUNDLE_MANIFEST: ChainVerifier.check_bundle_manifest,
    RESTORED: ChainVerifier.check_restored,
    UPGRADE_CONFIRMED: ChainVerifier.check_upgrade_confirmed,
}
"""The checks of the package's own entry types, by type. A ``ledger.`` type
missing here is an ``UNKNOWN_TYPE`` note."""


def incarnation_start(
    previous: StoredEntry, starters: Iterable[StoredEntry | None]
) -> int:
    """The ``seq`` of the first entry of ``previous``'s incarnation, from the
    newest ``ledger.incarnation_started`` and ``ledger.restored`` entries at
    or before it: an incarnation starts with one of them, and holds at most
    one ``ledger.restored`` entry, which follows its start when it does not
    start it. 1 when neither is in that incarnation."""
    return min(
        (
            entry.seq
            for entry in starters
            if entry is not None and entry.incarnation == previous.incarnation
        ),
        default=1,
    )


def incarnation_open(
    previous: StoredEntry,
    started: StoredEntry | None,
    restored: StoredEntry | None,
) -> bool:
    """Whether a ``ledger.restored`` after ``previous`` may explain its
    incarnation, from the newest ``ledger.incarnation_started`` and
    ``ledger.restored`` entries at or before it: restore detection started
    that incarnation, and it holds no ``ledger.restored`` yet."""
    return (
        started is not None
        and started.incarnation == previous.incarnation
        and (restored is None or restored.incarnation != previous.incarnation)
    )


def reapplies(entry: StoredEntry | None) -> bool:
    """Whether an entry is a re-applied ``ledger.erased`` receipt."""
    return (
        entry is not None
        and entry.type == ERASED
        and isinstance(entry.attributes, dict)
        and REAPPLIES in entry.attributes
    )


def signature_problem(
    checkpoint: LedgerCheckpoint,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None,
) -> tuple[LedgerFailure, str] | None:
    """Why the signatures of a signed checkpoint do not let it be trusted:
    one does not verify (``BAD_SIGNATURE``), no key ``verifier`` knows
    signed it (``UNKNOWN_KEY``), or a key that did is outside its window
    (``KEY_NOT_VALID``, ``KEY_COMPROMISED``); ``None`` when they do."""
    try:
        keys = checkpoint.verify(verifier)
    except NoteError as exc:
        if exc.reason == "UNKNOWN_KEY":
            return LedgerFailure.UNKNOWN_KEY, f"the checkpoint: {exc}"
        return LedgerFailure.BAD_SIGNATURE, f"the checkpoint: {exc}"
    if key_history is None:
        return None
    for key_id in keys:
        found = key_history.check(key_id, checkpoint.size)
        if found is not None:
            problem, detail = found
            kind = (
                LedgerFailure.KEY_COMPROMISED
                if problem is KeyProblem.COMPROMISED
                else LedgerFailure.KEY_NOT_VALID
            )
            return kind, f"the checkpoint's signature: {detail}"
    return None


def trust_problem(
    checkpoint: LedgerCheckpoint,
    verifier: SignatureVerifier | None,
    key_history: KeyHistory | None,
    *,
    require_signatures: bool,
) -> tuple[LedgerFailure, str] | None:
    """Why a trusted checkpoint given to a verifier may not be used: it is
    unsigned and signatures are required (``BAD_SIGNATURE``), or its
    signatures do not verify under ``verifier`` (``signature_problem``).
    ``None`` when it may: an unsigned one is taken on the caller's word
    unless signatures are required, and a signed one is checked only given
    a ``verifier``."""
    if not checkpoint.signatures:
        if require_signatures:
            return LedgerFailure.BAD_SIGNATURE, "an unsigned checkpoint"
        return None
    if verifier is None:
        return None
    return signature_problem(checkpoint, verifier, key_history)


def read_checkpoints(checkpoints: Iterable[object]) -> list[LedgerCheckpoint]:
    """Trusted checkpoints given as ``LedgerCheckpoint`` objects or note
    texts.

    Raises:
        ValueError: One is neither, or a text is not a ledger checkpoint (a
            ``NoteError``).
    """
    if isinstance(checkpoints, str | LedgerCheckpoint):
        raise ValueError("checkpoints is a list of ledger checkpoints")
    given: list[LedgerCheckpoint] = []
    for checkpoint in checkpoints:
        if isinstance(checkpoint, str):
            given.append(LedgerCheckpoint.from_note(checkpoint))
        elif isinstance(checkpoint, LedgerCheckpoint):
            given.append(checkpoint)
        else:
            raise ValueError("checkpoints are ledger checkpoints")
    return given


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


Identity = tuple[int, int, int, int]
"""A cluster identity: system identifier, timeline, table OID, major version."""


def _identity(value: object) -> Identity | None:
    if not isinstance(value, dict) or set(value) != IDENTITY_KEYS:
        return None
    system = value["system_identifier"]
    numbers = (value["timeline"], value["table_oid"], value["server_major"])
    if not (
        isinstance(system, str)
        and _DECIMAL.fullmatch(system)
        and all(is_int64(n) for n in numbers)
    ):
        return None
    return (int(system), int(numbers[0]), int(numbers[1]), int(numbers[2]))


def _rule(old: Identity, new: Identity) -> str | None:
    """What restore detection writes for a change from ``old`` to ``new``,
    by the rules of ``_migrations``: a cause, ``ledger.cluster_changed``, or
    ``None`` when nothing it watches changed."""
    system, timeline, oid, major = old
    new_system, new_timeline, new_oid, new_major = new
    if new_oid != oid:
        return NEW_CLUSTER if new_system != system else RECREATED
    if new_system != system:
        return CLUSTER_CHANGED if new_major > major else NEW_CLUSTER
    if new_timeline != timeline:
        return NEW_TIMELINE
    return None


RESTORED_KEYS = frozenset(
    {
        "checkpoint",
        "incarnation",
        "journal",
        "lost",
        "proof",
        "proven",
        "reapplied",
        "restored_size",
    }
)
"""The attributes of a ``ledger.restored`` entry."""

ProofStep = tuple[int, bytes, tuple[bytes, ...]]
"""A consistency proof step of ``ledger.restored``: new size, root, path."""


def _restored_checkpoint(attributes: Mapping[str, Any]) -> LedgerCheckpoint | None:
    """The checkpoint of ``ledger.restored`` attributes with the right members
    and number types; ``None`` otherwise."""
    if set(attributes) != RESTORED_KEYS or not all(
        is_int64(attributes[k]) for k in ("incarnation", "reapplied", "restored_size")
    ):
        return None
    lost = attributes["lost"]
    if attributes["reapplied"] < 0 or not (
        lost is None
        or (isinstance(lost, list) and len(lost) == 2 and all(map(is_int64, lost)))
    ):
        return None
    journal = attributes["journal"]
    if journal is not None and _carried_journal(journal) is None:
        return None
    note = attributes["checkpoint"]
    try:
        return LedgerCheckpoint.from_note(note) if isinstance(note, str) else None
    except NoteError:
        return None


def _carried_journal(value: object) -> LedgerJournal | None:
    """The journal a ``ledger.restored`` entry carries; ``None`` for none,
    or for a value that is not the canonical text of a journal."""
    if not isinstance(value, str):
        return None
    try:
        return LedgerJournal.from_json(value)
    except ValueError:
        return None


def _digest(value: object) -> bytes | None:
    """32 bytes from canonical base64, or ``None``."""
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == _merkle.HASH_SIZE and b64(raw) == value else None


def _proven_of(value: object) -> tuple[int, bytes] | None:
    """``(size, root)`` of a proven prefix, ``(0, b"")`` for none (null),
    ``None`` when malformed."""
    if value is None:
        return 0, b""
    if not isinstance(value, dict) or set(value) != {"root", "size"}:
        return None
    root = _digest(value["root"])
    if root is None or not is_int64(value["size"]) or value["size"] < 1:
        return None
    return int(value["size"]), root


def _steps_of(value: object) -> list[ProofStep] | None:
    """The proof steps, or ``None`` when malformed."""
    if not isinstance(value, list):
        return None
    steps: list[ProofStep] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"path", "root", "size"}:
            return None
        root = _digest(item["root"])
        path = item["path"]
        if root is None or not is_int64(item["size"]) or not isinstance(path, list):
            return None
        hashes = [_digest(h) for h in path]
        if any(h is None for h in hashes):
            return None
        steps.append((int(item["size"]), root, tuple(h for h in hashes if h)))
    return steps


def _proof_leads(
    size: int, root: bytes, steps: Sequence[ProofStep], to_size: int, to_root: bytes
) -> bool:
    """Whether the steps lead from ``(size, root)`` to ``(to_size, to_root)``."""
    if not steps or steps[-1][:2] != (to_size, to_root):
        return False
    for new_size, new_root, path in steps:
        if new_size <= size or not _merkle.verify_consistency(
            size, new_size, root, new_root, list(path)
        ):
            return False
        size, root = new_size, new_root
    return True
