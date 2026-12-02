"""Ledger entries: the body bytes, the payload commitments and the leaf.

The body
--------

An entry's body is the canonical encoding (``integrity._canonical``) of a
JSON object with exactly these members::

    {"actor": <string or null>,
     "attributes": <object>,
     "commitments": {<group>: <base64 commitment>, ...},
     "declared_at": "YYYY-MM-DDTHH:MM:SS.ffffffZ",
     "id": "<lowercase hyphenated UUID>",
     "type": <string>,
     "type_version": <integer, 1 or more>}

``attributes`` are never erased. Each payload group is committed to as the
integrity commitments are (``integrity._commit.commitment``)::

    SHA-256("sqlalchemy-audit-trail/commit/v1" || 0x00 || u8(len(group))
            || group || salt || canonical(value))

with a fresh 16-byte salt per group; ``audit_ledger_payload`` keeps the salt
and ``canonical(value)``, and erasing an entry deletes them.

The leaf
--------

The append function assigns the sequence number and reads the append time
under the chain's lock, so it builds the leaf input itself::

    "sqlalchemy-audit-trail/ledger-entry/v1" LF
    <chain> LF
    <incarnation> LF
    <seq> LF
    <append time> LF
    <body>

LF is the byte 0x0A. ``<chain>`` is the chain name (ASCII, see
``CHAIN_PATTERN``); ``<incarnation>``, ``<seq>`` and ``<append time>`` are
decimal ASCII integers without leading zeros, the append time in
microseconds since 1970-01-01T00:00:00Z, with a ``-`` sign only when it is
negative. ``<body>`` is the body bytes as
stored. The leaf hash is the RFC 6962 leaf::

    leaf_hash = SHA-256(0x00 || leaf input)

and the chain's Merkle tree is the RFC 6962 tree of its leaf hashes in
``seq`` order, ``seq`` 1 being leaf 0.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import b64, context, rfc3339
from audit_trail.integrity._commit import commitment, new_salt
from audit_trail.ledger import _names as _schema
from audit_trail.ledger._display import readable_repr

LEAF_CONTEXT = context("ledger-entry")
"""The first line of a leaf input, ``sqlalchemy-audit-trail/ledger-entry/v1``."""

BODY_KEYS: tuple[str, ...] = (
    "actor",
    "attributes",
    "commitments",
    "declared_at",
    "id",
    "type",
    "type_version",
)
"""The members of an entry body."""

CHAIN_STARTED = "ledger.chain_started"
"""The type of a chain's first entry, which holds the chain's config."""

ERASED = "ledger.erased"
"""The type of an erasure's receipt.

Its attributes are ``entry_id``, ``incarnation`` and ``seq`` of the erased
entry, and the ``reason_code``."""

CONFIG_CHANGED = "ledger.config_changed"
"""The type of the entry that records a chain's new config, whole."""
INCARNATION_STARTED = "ledger.incarnation_started"
"""The type of the entry an append writes first when it detects a restore.

It is the first entry of the new incarnation. Its attributes::

    {"cause": "new_cluster" | "recreated" | "new_timeline",
     "from": <identity>, "to": <identity>}

where an identity is ``{"server_major": <int>, "system_identifier":
"<decimal>", "table_oid": <int>, "timeline": <int>}``: the identity stored
before and the one observed. The system identifier is a string, since it
does not fit a double."""

CLUSTER_CHANGED = "ledger.cluster_changed"
"""The type of the entry an append writes first after a ``pg_upgrade``.

A new system identifier with a higher major version and the same state-table
OID: no new incarnation. Its attributes are ``{"from": <identity>, "to":
<identity>}``, as in ``ledger.incarnation_started``. A verifier notes it
unconfirmed until a ``ledger.upgrade_confirmed`` entry names it."""

UPGRADE_CONFIRMED = "ledger.upgrade_confirmed"
"""The type of the entry ``confirm_upgrade`` appends.

The owner's statement that a ``ledger.cluster_changed`` entry was a real
``pg_upgrade`` of this database, checked against a checkpoint taken before
it, and not a data-only restore of an older dump into a fresh cluster of a
higher major version, which restore detection cannot tell from one. Its
attributes are ``{"entry_id": <uuid>, "incarnation": <int>, "seq": <int>}``:
those of the ``ledger.cluster_changed`` entry it confirms."""

MAINTENANCE = "ledger.maintenance"
"""The type of the entry ``record_maintenance`` appends.

Its attributes are ``{"incarnation": <int>, "reason": <reason code>}``: the
incarnation it explains, the chain's incarnation when it was appended (so
also the entry's own), and the host's reason code."""

CHECKPOINT = "ledger.checkpoint"
"""The type of the entry ``record_checkpoint`` appends.

Its attributes are ``{"note": <signed note>}``: a signed ledger checkpoint
(``_checkpoint``) of a head of the chain, in the incarnation the entry is
appended in."""

BUNDLE_MANIFEST = "ledger.bundle_manifest"
"""The type of the entry ``record_bundle_manifest`` appends.

Its attributes are ``{"sha256": <base64>}``: the digest of the host files
of a bundle (``host_files_digest``), so that a bundle holding the entry
anchors its host files in the log."""
RESTORED = "ledger.restored"
"""The type of the entry ``record_restore`` appends after a restore.

Its attributes::

    {"checkpoint": <signed note>, "incarnation": <int>,
     "journal": <journal text> | null,
     "lost": [<first>, <last>] | null,
     "proof": [{"path": [<b64>, ...], "root": <b64>, "size": <int>}, ...],
     "proven": {"root": <b64>, "size": <int>} | null,
     "reapplied": <int>, "restored_size": <int>}

``checkpoint`` is the signed ledger checkpoint of the history the restore
lost part of; ``incarnation`` the incarnation the entry explains, its own;
``journal`` the canonical text of the checkpoint's erasure journal when the
checkpoint is above the restored size and one was given, ``null``
otherwise (at or below it, the chain's receipts are the journal);
``restored_size`` the chain's size the restore brought it back to; ``lost``
the ``seq`` range above it that the checkpoint knew, ``null`` when the
checkpoint is not above it; ``proven`` the size and root of the
proven-shared prefix, ``null`` when nothing is proven; ``proof`` the
consistency proofs from it to the checkpoint; ``reapplied`` how many
re-applied receipts follow it. See ``audit_trail.ledger._restore``."""

REAPPLIES = "reapplies"
"""The attribute that marks a re-applied ``ledger.erased`` receipt: the
``entry_id`` of the receipt it applies again, from a checkpoint's journal."""

NEW_CLUSTER = "new_cluster"
"""The cause of an incarnation: the state table's OID and the system
identifier changed (a dump restored into a new cluster), or the system
identifier changed without a higher major version."""

RECREATED = "recreated"
"""The cause of an incarnation: the state table's OID changed in the same
cluster (a dump restored into it)."""

NEW_TIMELINE = "new_timeline"
"""The cause of an incarnation: the WAL timeline changed (point-in-time
recovery, a standby promoted)."""

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MICROSECOND = timedelta(microseconds=1)


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Entry:
    """One entry to append.

    Attributes:
        type: The entry type, matching ``TYPE_PATTERN``; types starting with
            ``ledger.`` (in any case) are the package's.
        attributes: The never-erased fields: a JSON object the host
            validates. It must encode canonically.
        payload: The erasable groups: group name (``GROUP_PATTERN``) to
            value. A group whose value is ``None`` is left out. Each value
            must encode canonically.
        actor: The submitting principal, or ``None``; at most
            ``MAX_ACTOR_LENGTH`` characters.
        declared_at: The time the host declares for the entry; an aware
            ``datetime``, stored to the microsecond. Now, by default.
        type_version: The version of the type's schema, 1 or more.
        entry_id: The stable id host tables can reference before the entry
            is appended; a random UUID by default.
    """

    type: str
    attributes: Mapping[str, Any] = field(default_factory=dict)
    payload: Mapping[str, Any] = field(default_factory=dict)
    actor: str | None = None
    declared_at: datetime = field(default_factory=_now)
    type_version: int = 1
    entry_id: uuid.UUID = field(default_factory=uuid.uuid4)


@dataclass(frozen=True)
class Head:
    """The tree head after one entry was appended.

    The head is provisional until the transaction that appended the entry
    commits: a rollback frees its ``seq`` for the next append.

    Attributes:
        incarnation: The chain's incarnation.
        seq: The entry's sequence number, from 1, gapless in a chain.
        leaf_hash: The entry's leaf hash, 32 bytes.
        size: The size of the tree with this entry, equal to ``seq``.
        root: The RFC 6962 root of that tree, 32 bytes.

    ``(seq, leaf_hash)`` is the writer's receipt for its own entry; what
    anchors the log is ``(size, root)``.
    """

    incarnation: int
    seq: int
    leaf_hash: bytes
    size: int
    root: bytes

    def __repr__(self) -> str:
        return readable_repr(self)


@dataclass(frozen=True)
class ChainConfig:
    """The config of a chain, recorded in its ``ledger.chain_started`` entry.

    Attributes:
        reason_codes: The reason codes an erasure of this chain may give
            (``REASON_CODE_PATTERN``, not starting with ``ledger.``).
        protected_types: The entry types that may not be erased.
        precondition: The name of a SQL function an erasure must pass,
            optionally schema-qualified (a bare name is in the ledger's
            schema), or ``None``. The function takes ``(chain text,
            entry_id uuid, reason_code text)`` and returns ``boolean``; see
            ``erase``.
        detect_restores: Store the cluster identity, so that appends can
            tell when the database was restored. Creating a chain with it on
            fails where the identity functions cannot be called.
    """

    reason_codes: tuple[str, ...] = ()
    protected_types: tuple[str, ...] = ()
    precondition: str | None = None
    detect_restores: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "protected_types", tuple(self.protected_types))
        for code in self.reason_codes:
            _schema.check_reason_code(code)
        for value in self.protected_types:
            _schema.check_type(value, package=_schema.is_reserved(value))
        for name, values in (
            ("reason_codes", self.reason_codes),
            ("protected_types", self.protected_types),
        ):
            if len(set(values)) != len(values):
                raise ValueError(f"{name} holds a value twice")
        if self.precondition is not None:
            _schema.check_precondition(self.precondition)
        if not isinstance(self.detect_restores, bool):
            raise TypeError("detect_restores must be a bool")

    def as_dict(self) -> dict[str, Any]:
        """The config as the ``attributes`` of ``ledger.chain_started``."""
        return {
            "detect_restores": self.detect_restores,
            "precondition": self.precondition,
            "protected_types": list(self.protected_types),
            "reason_codes": list(self.reason_codes),
        }


@dataclass(frozen=True)
class PayloadRow:
    """One erasable group of an encoded entry."""

    group: str
    salt: bytes
    value: bytes


@dataclass(frozen=True)
class EncodedEntry:
    """An entry as the append function takes it."""

    body: bytes
    payload: tuple[PayloadRow, ...]


def encode_entry(entry: Entry, *, package: bool = False) -> EncodedEntry:
    """Check an entry and encode its body, with fresh salts.

    Args:
        entry: The entry.
        package: The entry is one of the package's own (``ledger.`` types).

    Returns:
        The body bytes and the payload rows.

    Raises:
        ValueError: A field is refused; ``CanonicalEncodingError`` (a
            ``ValueError``) when a value has no canonical encoding.
        TypeError: A field has the wrong type.
    """
    _schema.check_type(entry.type, package=package)
    if not isinstance(entry.attributes, Mapping):
        raise TypeError("attributes must be a mapping")
    if not isinstance(entry.payload, Mapping):
        raise TypeError("payload must be a mapping")
    _schema.check_actor(entry.actor)
    if not isinstance(entry.declared_at, datetime):
        raise TypeError("declared_at must be a datetime")
    if (
        not isinstance(entry.type_version, int)
        or isinstance(entry.type_version, bool)
        or not 1 <= entry.type_version <= 999_999_999
    ):
        raise ValueError("type_version must be an int from 1 to 999999999")
    if not isinstance(entry.entry_id, uuid.UUID):
        raise TypeError("entry_id must be a uuid.UUID")
    rows: list[PayloadRow] = []
    commitments: dict[str, str] = {}
    for group, value in entry.payload.items():
        _schema.check_group(group)
        if value is None:
            continue
        salt = new_salt()
        rows.append(PayloadRow(group, salt, canonical(value)))
        commitments[group] = b64(commitment(group, salt, value))
    body = canonical(
        {
            "actor": entry.actor,
            "attributes": entry.attributes,
            "commitments": commitments,
            "declared_at": rfc3339(entry.declared_at),
            "id": str(entry.entry_id),
            "type": entry.type,
            "type_version": entry.type_version,
        }
    )
    return EncodedEntry(body=body, payload=tuple(rows))


def micros(value: datetime) -> int:
    """An aware timestamp as microseconds since 1970-01-01T00:00:00Z."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("cannot convert a naive timestamp")
    return (value - _EPOCH) // _MICROSECOND


def leaf_input(
    chain: str, incarnation: int, seq: int, appended_at: datetime, body: bytes
) -> bytes:
    """The input of an entry's leaf hash, as the append function builds it.

    Args:
        chain: The chain name.
        incarnation: The incarnation the entry was appended in.
        seq: The entry's sequence number.
        appended_at: The append time, as stored in ``appended_at``.
        body: The body bytes, as stored in ``body``.
    """
    header = "\n".join(
        [
            LEAF_CONTEXT.decode(),
            chain,
            str(incarnation),
            str(seq),
            str(micros(appended_at)),
            "",
        ]
    )
    return header.encode() + body


def entry_leaf_hash(
    chain: str, incarnation: int, seq: int, appended_at: datetime, body: bytes
) -> bytes:
    """The RFC 6962 leaf hash of an entry, ``SHA-256(0x00 || leaf_input)``."""
    return hashlib.sha256(
        b"\x00" + leaf_input(chain, incarnation, seq, appended_at, body)
    ).digest()


def config_json(config: ChainConfig) -> str:
    """The config as JSON text, for the create function."""
    return json.dumps(config.as_dict(), separators=(",", ":"))
