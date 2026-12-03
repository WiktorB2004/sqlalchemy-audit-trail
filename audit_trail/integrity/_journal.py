"""The erasure journal: the scrubs since a point, to re-apply after a restore.

A restore brings the database back as it was before a scrub: the erased
values and their salts are back, and the ``audit.scrubbed`` record and the
stamps went with them. ``erasure_journal`` lists the scrubs since a point,
built from their records and the rows they stamped; a checkpoint commits to
it (``Checkpoint.journal``, a version 2 statement), and after a restore
``reapply_erasures`` erases those rows again.

Each entry is one scrub, by its transaction id, and names every row it
erased: its table, ``id`` and ``xid``, the groups erased (``state`` too
for a row that had ``data.state``), the leaf hash of
its sealed fields (which a scrub never changes) and the seal block that
held it, if any. The rows it erased that carry no commitments (written
before integrity was added, or by a writer without it), which it could not
stamp, are listed apart, from its record: their table, ``id``, ``xid``
(``null`` before the column existed) and groups. The journal also states
the hash of each block it names, and of the genesis block, which every
restore of the chain shares. It holds no erased value and no salt.

Its canonical form, version 2, is the ``canonical`` JSON of::

    {"v": 2, "chain": "<uuid>", "since": "<RFC 3339>" | null,
     "blocks": [[seq, "<base64 block hash>"], ...],
     "erasures": [{"xid": 812, "erased_at": "<RFC 3339>", "severity": 40,
                   "reasons": ["legal_request"],
                   "rows": [{"table": "activity", "id": 17, "xid": 640,
                             "groups": ["changes", "label", "payload"],
                             "seq": 9, "leaf": "<base64>"}, ...],
                   "uncommitted": [{"table": "activity", "id": 3,
                                    "xid": null,
                                    "groups": ["changes", "label",
                                               "payload"]}, ...]},
                  ...]}

with ``blocks`` sorted by ``seq``, ``erasures`` by ``xid``, ``rows`` and
``uncommitted`` by table and ``id``, and the groups and reasons sorted.
Version 1, which 0.5.0 wrote and which is still read, has no
``uncommitted``. The commitment of a version ``n`` journal is
``SHA-256("sqlalchemy-audit-trail/erasure-journal/v<n>" || 0x00 || form)``,
so a version 1 journal keeps the commitment its checkpoint states.

``reapply_erasures`` trusts a journal only through a checkpoint: signed by a
key the verifier knows (and inside its window, given a key history), whose
journal commitment is this journal's. The blocks the checkpoint and the
journal state, by ``seq`` and hash, that the current chain still holds with
those hashes prove the chain shared up to the newest of them: a block's
hash covers every block before it. Only rows sealed in that shared prefix,
whose leaf hash still matches, are erased again; the rest are reported and
left alone. Nothing proves the rows without commitments, so they are
erased again only on request, when their ``id`` and ``xid`` still match.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import Connection, Select, Table, select, text

from audit_trail import _pg
from audit_trail.context import AuditContext
from audit_trail.integrity import _schema
from audit_trail.integrity._block import TRANSACTION_STREAM, activity_stream
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._codec import (
    NAMESPACE,
    b64,
    decode_strict,
    is_int,
    parse_rfc3339,
    rfc3339,
)
from audit_trail.integrity._commit import (
    ACTIVITY_GROUPS,
    OPTIONAL_SCRUB_GROUPS,
    SCRUB_GROUPS,
    TRANSACTION_GROUPS,
)
from audit_trail.integrity._history import KeyHistory
from audit_trail.integrity._note import NoteError
from audit_trail.integrity._seal import block_table, sealed_horizon
from audit_trail.integrity._sign import SignatureVerifier
from audit_trail.integrity._types import read_exactly
from audit_trail.integrity._verify import (
    ACTIVITY,
    SCRUBBED_VERB,
    TRANSACTION,
    StoredBlock,
    Verifier,
    check_groups,
    is_erased,
    row_leaf,
    stamp_xid,
)
from audit_trail.tables import AuditTables

if TYPE_CHECKING:
    # Sync-only hosts lack greenlet; only the async variants need asyncio.
    from sqlalchemy.ext.asyncio import AsyncConnection

    from audit_trail.serialization import JSONValue

JOURNAL_VERSION = 2
"""Value of ``v`` in the journals ``erasure_journal`` builds."""

JOURNAL_VERSIONS = (1, 2)
"""The versions read: 1, from 0.5.0, has no ``uncommitted`` rows."""


def journal_context(version: int) -> bytes:
    """Domain separation string of a version ``version`` journal commitment.

    ``sqlalchemy-audit-trail/erasure-journal/v<version>``: each version of
    the form gets its own tag, so version 1 keeps the bytes it had.
    """
    return f"{NAMESPACE}erasure-journal/v{version}".encode()


_OPERATION_GROUPS: dict[str, dict[str, tuple[str, ...]]] = {
    "scrub": {ACTIVITY: SCRUB_GROUPS},
    "scrub_actor": {ACTIVITY: ("actor",), TRANSACTION: TRANSACTION_GROUPS},
}
"""The groups each operation of an ``audit.scrubbed`` record erases."""


class JournalRefusedError(ValueError):
    """``reapply_erasures`` does not trust the journal; nothing was changed."""


@dataclass(frozen=True)
class ErasedRow:
    """One row a scrub erased.

    Attributes:
        table: ``activity`` or ``transaction``.
        id: The row's ``id``.
        xid: The row's ``xid``.
        groups: The groups the scrub erased, sorted.
        seq: The seal block that held the row when the journal was built;
            ``None`` when it was not sealed yet.
        leaf: The leaf hash of the row's sealed fields.
    """

    table: str
    id: int
    xid: int
    groups: tuple[str, ...]
    seq: int | None
    leaf: bytes

    def __post_init__(self) -> None:
        object.__setattr__(self, "groups", _check_groups(self.table, self))
        if not (is_int(self.id) and is_int(self.xid)) or self.id < 1 or self.xid < 0:
            raise ValueError("a row's id and xid are non-negative integers")
        if self.seq is not None and (not is_int(self.seq) or self.seq < 1):
            raise ValueError("a row's seq is a block number")
        if not isinstance(self.leaf, bytes) or len(self.leaf) != 32:
            raise ValueError("a row's leaf is a 32-byte hash")

    def _form(self) -> dict[str, object]:
        return {
            "table": self.table,
            "id": self.id,
            "xid": self.xid,
            "groups": list(self.groups),
            "seq": self.seq,
            "leaf": b64(self.leaf),
        }


@dataclass(frozen=True)
class UncommittedRow:
    """One row a scrub erased that carries no commitments.

    Written before integrity was added, or by a writer without it: the
    scrub could not stamp it, and its record lists it instead. Nothing in
    the chain attests it, so the journal names it by ``id`` and ``xid``
    only.

    Attributes:
        table: ``activity`` or ``transaction``.
        id: The row's ``id``.
        xid: The row's ``xid``; ``None`` for a row written before the
            column existed.
        groups: The groups the scrub erased, sorted.
    """

    table: str
    id: int
    xid: int | None
    groups: tuple[str, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "groups", _check_groups(self.table, self))
        if not is_int(self.id) or self.id < 1:
            raise ValueError("a row's id is a positive integer")
        if self.xid is not None and (not is_int(self.xid) or self.xid < 0):
            raise ValueError("a row's xid is a non-negative integer or None")

    def _form(self) -> dict[str, object]:
        return {
            "table": self.table,
            "id": self.id,
            "xid": self.xid,
            "groups": list(self.groups),
        }


def _check_groups(table: str, row: ErasedRow | UncommittedRow) -> tuple[str, ...]:
    """A row's groups, sorted, if they are ones a scrub erases in ``table``.

    An activity row's are ``actor``, the three ``SCRUB_GROUPS``, the three
    with ``state`` (a row that had ``data.state``), or ``actor`` with one of
    those.

    Raises:
        ValueError: They are not.
    """
    if not isinstance(row.groups, tuple | list) or not all(
        isinstance(g, str) for g in row.groups
    ):
        raise ValueError(f"row {row.id}: groups are names")
    groups = tuple(sorted(set(row.groups)))
    if table == TRANSACTION:
        valid = groups == TRANSACTION_GROUPS
    elif table == ACTIVITY:
        scrubbed = set(groups) & {*SCRUB_GROUPS, *OPTIONAL_SCRUB_GROUPS}
        valid = (
            bool(groups)
            and set(groups) <= set(ACTIVITY_GROUPS)
            and scrubbed
            in (set(), set(SCRUB_GROUPS), {*SCRUB_GROUPS, *OPTIONAL_SCRUB_GROUPS})
        )
    else:
        valid = False
    if not valid:
        raise ValueError(f"row {row.id}: not a table and groups a scrub erases")
    return groups


JournalRow = ErasedRow | UncommittedRow
"""A row a journal names, with commitments or without."""


@dataclass(frozen=True)
class Erasure:
    """One scrub: the rows its transaction erased.

    Attributes:
        xid: The scrub's transaction id, which its stamps carry.
        erased_at: ``created_at`` of its ``audit.scrubbed`` record.
        severity: The severity of that record.
        reasons: The reason codes its records give, sorted; for a scrub
            that re-applied another, the original one's (``reapplies``).
        rows: The rows it erased and stamped, by table and ``id``.
        uncommitted: The rows it erased that carry no commitments, as its
            records list them, by table and ``id``.
    """

    xid: int
    erased_at: datetime
    severity: int
    reasons: tuple[str, ...] = ()
    rows: tuple[ErasedRow, ...] = ()
    uncommitted: tuple[UncommittedRow, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "reasons", tuple(sorted(set(self.reasons))))
        if any(not isinstance(r, ErasedRow) for r in self.rows) or any(
            not isinstance(r, UncommittedRow) for r in self.uncommitted
        ):
            raise ValueError("rows are ErasedRow and uncommitted UncommittedRow")
        object.__setattr__(
            self, "rows", tuple(sorted(self.rows, key=lambda r: (r.table, r.id)))
        )
        object.__setattr__(
            self,
            "uncommitted",
            tuple(sorted(self.uncommitted, key=lambda r: (r.table, r.id))),
        )
        if not is_int(self.xid) or not is_int(self.severity):
            raise ValueError("an erasure's xid and severity are integers")
        if any(not isinstance(reason, str) for reason in self.reasons):
            raise ValueError("an erasure's reasons are codes")
        keys = [(r.table, r.id) for r in self.rows]
        keys += [(r.table, r.id) for r in self.uncommitted]
        if len(set(keys)) != len(keys):
            raise ValueError(f"erasure {self.xid} names a row twice")

    def _form(self, version: int) -> dict[str, object]:
        form: dict[str, object] = {
            "xid": self.xid,
            "erased_at": rfc3339(self.erased_at),
            "severity": self.severity,
            "reasons": list(self.reasons),
            "rows": [row._form() for row in self.rows],
        }
        if version >= 2:
            form["uncommitted"] = [row._form() for row in self.uncommitted]
        return form


@dataclass(frozen=True)
class ErasureJournal:
    """The scrubs since a point, as ``erasure_journal`` builds them.

    Attributes:
        chain: The chain id.
        since: Only scrubs recorded at or after this; ``None`` for all.
        blocks: ``(seq, block_hash)`` of the genesis block and of every
            block a row names, sorted:
            what the chain held when the journal was built.
        erasures: The scrubs, by ``xid``.
        version: The canonical form: 2, or 1 for a journal 0.5.0 wrote,
            which lists no ``uncommitted`` rows.

    Raises:
        ValueError: A row names a block ``blocks`` does not state, a
            version 1 journal lists ``uncommitted`` rows, or a field is
            invalid.
    """

    chain: str
    since: datetime | None
    blocks: tuple[tuple[int, bytes], ...]
    erasures: tuple[Erasure, ...]
    version: int = JOURNAL_VERSION

    def __post_init__(self) -> None:
        if not is_int(self.version) or self.version not in JOURNAL_VERSIONS:
            raise ValueError("unknown journal version")
        if self.version < 2 and any(e.uncommitted for e in self.erasures):
            raise ValueError("a version 1 journal has no uncommitted rows")
        blocks = tuple(self.blocks)
        if any(
            not isinstance(item, tuple)
            or len(item) != 2
            or not is_int(item[0])
            or not isinstance(item[1], bytes)
            or len(item[1]) != 32
            for item in blocks
        ):
            raise ValueError("blocks are distinct (seq, 32-byte hash) pairs")
        if any(not isinstance(e, Erasure) for e in self.erasures):
            raise ValueError("erasures are Erasure values")
        blocks = tuple(sorted(blocks))
        object.__setattr__(self, "blocks", blocks)
        object.__setattr__(
            self, "erasures", tuple(sorted(self.erasures, key=lambda e: e.xid))
        )
        if not isinstance(self.chain, str):
            raise ValueError("chain is the chain id")
        if self.since is not None and self.since.utcoffset() is None:
            raise ValueError("since must be timezone-aware")
        stated = {seq for seq, _ in blocks}
        if len(stated) != len(blocks):
            raise ValueError("blocks are distinct (seq, 32-byte hash) pairs")
        xids = [e.xid for e in self.erasures]
        if len(set(xids)) != len(xids):
            raise ValueError("an xid has one erasure")
        named = {1} | {
            r.seq for e in self.erasures for r in e.rows if r.seq is not None
        }
        if named != stated:
            raise ValueError(
                "blocks are the genesis block and the blocks the rows name"
            )

    @property
    def rows(self) -> int:
        """The number of rows the journal names, with commitments or without."""
        return sum(len(e.rows) + len(e.uncommitted) for e in self.erasures)

    def to_json(self) -> str:
        """The canonical form, the text to keep with the checkpoint."""
        return self._canonical().decode()

    @property
    def commitment(self) -> bytes:
        """The SHA-256 commitment a version 2 checkpoint statement states."""
        return hashlib.sha256(
            journal_context(self.version) + b"\x00" + self._canonical()
        ).digest()

    def _canonical(self) -> bytes:
        return canonical(
            {
                "v": self.version,
                "chain": self.chain,
                "since": None if self.since is None else rfc3339(self.since),
                "blocks": [[seq, b64(digest)] for seq, digest in self.blocks],
                "erasures": [e._form(self.version) for e in self.erasures],
            }
        )

    @classmethod
    def from_json(cls, text: str) -> ErasureJournal:
        """Read a journal back from ``to_json``, of either version.

        Raises:
            ValueError: The text is not a journal in its canonical form.
        """
        try:
            value: Any = json.loads(text)
            journal = _journal(value)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise ValueError(f"not an erasure journal: {exc}") from None
        if journal.to_json() != text:
            raise ValueError("not an erasure journal: the text is not canonical")
        return journal


def _fields(value: object, names: Iterable[str]) -> Mapping[str, Any]:
    if not isinstance(value, dict) or sorted(value) != sorted(names):
        raise ValueError("unexpected fields")
    return value


def _time(value: object) -> datetime:
    parsed = parse_rfc3339(value)
    if parsed is None:
        raise ValueError("a time is RFC 3339 UTC text")
    return parsed


def _hash(value: object) -> bytes:
    digest = decode_strict(value, 32)
    if digest is None:
        raise ValueError("a hash is base64 of 32 bytes")
    return digest


def _journal(value: object) -> ErasureJournal:
    fields = _fields(value, ("v", "chain", "since", "blocks", "erasures"))
    version = fields["v"]
    if not is_int(version) or version not in JOURNAL_VERSIONS:
        raise ValueError("unknown journal version")
    names = ["xid", "erased_at", "severity", "reasons", "rows"]
    if version >= 2:
        names.append("uncommitted")
    since = None if fields["since"] is None else _time(fields["since"])
    blocks = []
    for item in fields["blocks"]:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError("a block is [seq, hash]")
        blocks.append((item[0], _hash(item[1])))
    erasures = []
    for item in fields["erasures"]:
        entry = _fields(item, names)
        rows = []
        for row in entry["rows"]:
            r = _fields(row, ("table", "id", "xid", "groups", "seq", "leaf"))
            rows.append(
                ErasedRow(
                    r["table"],
                    r["id"],
                    r["xid"],
                    tuple(r["groups"]),
                    r["seq"],
                    _hash(r["leaf"]),
                )
            )
        uncommitted = []
        for row in entry.get("uncommitted", ()):
            r = _fields(row, ("table", "id", "xid", "groups"))
            uncommitted.append(
                UncommittedRow(r["table"], r["id"], r["xid"], tuple(r["groups"]))
            )
        erasures.append(
            Erasure(
                entry["xid"],
                _time(entry["erased_at"]),
                entry["severity"],
                tuple(entry["reasons"]),
                tuple(rows),
                tuple(uncommitted),
            )
        )
    return ErasureJournal(
        fields["chain"], since, tuple(blocks), tuple(erasures), version
    )


# -- building --------------------------------------------------------------


def erasure_journal(
    connection: Connection,
    tables: AuditTables,
    *,
    since: datetime | None = None,
) -> ErasureJournal:
    """The journal of the scrubs recorded since a point.

    Reads, in one ``REPEATABLE READ``, ``READ ONLY`` transaction, the
    ``audit.scrubbed`` records created at or after ``since``, every row
    stamped by one of their transactions, and the chain, to name the seal
    block of each row and that block's hash. The rows a scrub erased
    without commitments, which it could not stamp, come from the
    ``uncommitted`` list of its records (written since 0.6.0). A scrub
    that erased nothing, or ran before ``write_genesis``, is left out. It
    reads every row a scrub ever stamped, so on a large log run it next to
    the checkpoints, not on every request.

    Keep the journal (``to_json``) with the checkpoint that commits to it:
    ``export_checkpoint(journal=...)`` or ``prepare_checkpoint(journal=...)``.
    Choose ``since`` before the oldest backup that may be restored, such as
    the ``sealed_at`` of the checkpoint taken with that backup.

    Args:
        connection: A connection that can read the audit tables and the
            block table, not in a transaction.
        tables: Audit tables built with integrity.
        since: An aware datetime; ``None`` for every scrub.

    Returns:
        The journal.

    Raises:
        ValueError: ``since`` is naive, the connection is in a transaction,
            the tables were built without integrity, or the chain has no
            genesis block.
    """
    if since is not None and since.utcoffset() is None:
        raise ValueError("since must be timezone-aware")
    block = block_table(tables)
    check_idle(connection, "erasure_journal")
    transaction = connection.begin()
    try:
        connection.execute(
            text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        )
        return _build(connection, tables, block, since)
    finally:
        # Nothing was written; ending it either way releases the snapshot.
        transaction.rollback()


async def aerasure_journal(
    connection: AsyncConnection,
    tables: AuditTables,
    *,
    since: datetime | None = None,
) -> ErasureJournal:
    """Async ``erasure_journal``, on an ``AsyncConnection``; the same arguments.

    Raises:
        ValueError: As ``erasure_journal``.
    """
    return await connection.run_sync(
        lambda sync_conn: erasure_journal(sync_conn, tables, since=since)
    )


def _reasons(data: object) -> list[str]:
    """The reason codes of an ``audit.scrubbed`` record's data.

    A re-applied scrub's record gives the original scrub's reasons, from
    ``reapplies``, so that a journal taken after a reapply keeps them.
    """
    payload = data.get("payload") if isinstance(data, Mapping) else None
    if not isinstance(payload, Mapping):
        return []
    reapplies = payload.get("reapplies")
    if isinstance(reapplies, Mapping) and isinstance(reapplies.get("reasons"), list):
        return [r for r in reapplies["reasons"] if isinstance(r, str)]
    reason = payload.get("reason")
    return [reason] if isinstance(reason, str) else []


_Listed = tuple[str, int, int | None, tuple[str, ...]]


def _uncommitted(data: object) -> Iterator[_Listed]:
    """The rows without commitments an ``audit.scrubbed`` record lists.

    ``(table, id, xid, groups)`` from its ``uncommitted`` list, with the
    groups its operation erases. A record written before 0.6.0 has none; an
    entry that is not ``[id, xid]`` is skipped.
    """
    payload = data.get("payload") if isinstance(data, Mapping) else None
    if not isinstance(payload, Mapping):
        return
    listed = payload.get("uncommitted")
    operation = payload.get("operation")
    if not isinstance(listed, Mapping) or not isinstance(operation, str):
        return
    erases = _OPERATION_GROUPS.get(operation, {})
    for table, pairs in listed.items():
        groups = erases.get(table)
        if groups is None or not isinstance(pairs, list):
            continue
        for pair in pairs:
            if not isinstance(pair, list) or len(pair) != 2:
                continue
            row_id, row_xid = pair
            if not is_int(row_id) or row_id < 1:
                continue
            if row_xid is not None and (not is_int(row_xid) or row_xid < 0):
                continue
            yield table, row_id, row_xid, groups


def _build(
    connection: Connection, tables: AuditTables, block: Table, since: datetime | None
) -> ErasureJournal:
    head = sealed_horizon(connection, block)
    if head is None:
        raise ValueError(
            f"{block.fullname} has no genesis block; run "
            "migrations.write_genesis() first"
        )
    chain = head[0]
    stored = _read_blocks(connection, block)
    verifier = Verifier(stored)
    hashes = {b.seq: b.block_hash for b in stored}

    activity = tables.activity
    xid = activity.c[_schema.XID]
    records = select(activity.c.created_at, activity.c.severity, activity.c.data, xid)
    records = records.where(activity.c.verb == SCRUBBED_VERB, xid.is_not(None))
    if since is not None:
        records = records.where(activity.c.created_at >= since)
    scrubs: dict[int, dict[str, Any]] = {}
    for record in connection.execute(records.order_by(xid, activity.c.id)):
        entry = scrubs.setdefault(
            int(record.xid),
            {
                "erased_at": record.created_at,
                "severity": int(record.severity),
                "reasons": set(),
                "rows": [],
                "uncommitted": {},
            },
        )
        entry["reasons"].update(_reasons(record.data))
        for listed in _uncommitted(record.data):
            _, named = entry["uncommitted"].setdefault(listed[:2], (listed[2], set()))
            named.update(listed[3])

    used: set[int] = {1}
    for name, table in ((ACTIVITY, tables.activity), (TRANSACTION, tables.transaction)):
        result = connection.execute(
            stamped_rows(table),
            execution_options={"yield_per": _schema.DEFAULT_CHUNK_ROWS},
        )
        for row in result.mappings():
            stamps = row[_schema.ERASED]
            if not isinstance(stamps, Mapping):
                continue
            by_scrub: dict[int, list[str]] = {}
            for group, value in stamps.items():
                stamp = stamp_xid(value)
                if stamp is not None and stamp in scrubs:
                    by_scrub.setdefault(stamp, []).append(str(group))
            if not by_scrub:
                continue
            row_xid, row_id = int(row[_schema.XID]), int(row["id"])
            stream = (
                TRANSACTION_STREAM
                if name == TRANSACTION
                else activity_stream(row["severity"])
            )
            incarnation = verifier.incarnation_of(stream, row_id, row_xid)
            sealed = None if incarnation is None else incarnation.seal_of(row_xid)
            seq = None if sealed is None else sealed.seq
            if seq is not None:
                used.add(seq)
            leaf = row_leaf(name, dict(row))
            for stamp, groups in by_scrub.items():
                scrubs[stamp]["rows"].append(
                    ErasedRow(name, row_id, row_xid, tuple(groups), seq, leaf)
                )
    erasures = tuple(
        Erasure(
            scrub_xid,
            entry["erased_at"],
            entry["severity"],
            tuple(entry["reasons"]),
            tuple(entry["rows"]),
            tuple(
                UncommittedRow(table, row_id, row_xid, tuple(groups))
                for (table, row_id), (row_xid, groups) in entry["uncommitted"].items()
            ),
        )
        for scrub_xid, entry in scrubs.items()
        if entry["rows"] or entry["uncommitted"]
    )
    return ErasureJournal(
        chain, since, tuple((seq, hashes[seq]) for seq in sorted(used)), erasures
    )


def stamped_rows(table: Table) -> Select[Any]:
    """The rows of a table a scrub stamped, as the journal reads them.

    The predicate is the one of the partial index ``add_integrity_indexes``
    builds (``seal_erased IS NOT NULL``), so the scan reads only those rows.
    JSON columns are read exactly, as the sealer reads them.
    """
    return select(*map(read_exactly, table.c)).where(
        table.c[_schema.ERASED].is_not(None), table.c[_schema.XID].is_not(None)
    )


def _read_blocks(connection: Connection, block: Table) -> list[StoredBlock]:
    return [
        StoredBlock(
            int(row.seq),
            str(row.kind),
            bytes(row.body),
            bytes(row.prev_hash),
            bytes(row.block_hash),
            row.sealed_at,
        )
        for row in connection.execute(
            select(
                block.c.seq,
                block.c.kind,
                block.c.body,
                block.c.prev_hash,
                block.c.block_hash,
                block.c.sealed_at,
            ).order_by(block.c.seq)
        )
    ]


def check_journal(
    connection: Connection, block: Table, journal: ErasureJournal, head: Checkpoint
) -> None:
    """Refuse to commit a checkpoint naming ``head`` to a journal that the
    chain does not bear out: of another chain, or stating a block after the
    head or with a hash the chain does not hold there.

    Raises:
        ValueError: The journal does not match the chain.
    """
    if not isinstance(journal, ErasureJournal):
        raise ValueError("journal is an ErasureJournal")
    if journal.chain != head.chain:
        raise ValueError("the journal is of another chain")
    if not journal.blocks:
        return
    if journal.blocks[-1][0] > head.seq:
        raise ValueError(
            f"the journal names block {journal.blocks[-1][0]}, after the "
            f"checkpoint's head {head.seq}"
        )
    stored = _stored_hashes(connection, block, [seq for seq, _ in journal.blocks])
    for seq, digest in journal.blocks:
        held = stored.get(seq)
        if held is None or not hmac.compare_digest(held, digest):
            raise ValueError(f"the journal states block {seq} as the chain does not")


def _stored_hashes(
    connection: Connection, block: Table, seqs: list[int]
) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    for chunk in _chunks(seqs):
        for row in connection.execute(
            select(block.c.seq, block.c.block_hash).where(block.c.seq.in_(chunk))
        ):
            found[int(row.seq)] = bytes(row.block_hash)
    return found


# -- re-applying -----------------------------------------------------------


@dataclass(frozen=True)
class ReappliedErasures:
    """What ``reapply_erasures`` did.

    Attributes:
        shared_to: The newest block the checkpoint proves this chain shares
            with the one it was taken of.
        activity_rows: ``audit_activity`` rows changed; a row erased by both
            a scrub and a ``scrub_actor`` counts once for each.
        transaction_rows: ``audit_transaction`` rows changed.
        already_erased: Rows whose groups were stamped already (or, for a
            row without commitments, are in erased form already), left
            alone.
        outside: Rows nothing in the chain proves are the ones the scrub
            erased, left alone: rows not sealed within the shared prefix,
            without ``include_unproven``, and rows without commitments
            (``UncommittedRow``), without ``include_uncommitted``.
        missing: Rows the database no longer has, such as rows of a dropped
            partition.
        mismatched: Rows that are no longer the row the journal names, left
            alone: another ``xid`` or leaf hash, for an unproven row a
            value that no longer matches its commitment, and for a row
            without commitments another ``xid``, or commitments now. Within
            the shared prefix ``verify`` reports them too.
        unproven: Rows outside the shared prefix that ``include_unproven``
            selected for re-erasure after the checks. The counts are what
            the updates changed; the two agree when one run goes at a time,
            as the restore procedure has it, but a run that overlaps another
            can list a row here that the other one erased first.
        uncommitted: Rows without commitments that ``include_uncommitted``
            selected for re-erasure after the checks, as for ``unproven``.
    """

    shared_to: int
    activity_rows: int = 0
    transaction_rows: int = 0
    already_erased: int = 0
    outside: tuple[JournalRow, ...] = ()
    missing: tuple[JournalRow, ...] = ()
    mismatched: tuple[JournalRow, ...] = ()
    unproven: tuple[ErasedRow, ...] = ()
    uncommitted: tuple[UncommittedRow, ...] = ()


def reapply_erasures(
    connection: Connection,
    tables: AuditTables,
    journal: ErasureJournal | str,
    *,
    checkpoint: Checkpoint | str,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None = None,
    context: AuditContext | None = None,
    include_unproven: bool = False,
    include_uncommitted: bool = False,
) -> ReappliedErasures:
    """Erase again, after a restore, the rows a trusted journal names.

    Run it after the restore (and after ``declare_fork``, when the restore
    calls for one), before the database is used again: until then the
    restored rows hold the erased values and their salts.

    The journal is trusted only through ``checkpoint``: it must be signed,
    every signature of a key ``verifier`` knows must verify and at least one
    must (with ``key_history``, each such key inside its window at the
    checkpoint's ``seq``), and its journal commitment must be this
    journal's. Otherwise ``JournalRefusedError``, and nothing changes.

    The blocks the checkpoint and the journal state that this chain still
    holds, with the same hash, prove it shared up to the newest of them
    (``shared_to``); a stated block at or below that with another hash is
    refused. A row is erased again only when the journal names a seal block
    for it within that prefix and its sealed fields still give the leaf
    hash the journal holds; with ``include_unproven``, also the rows
    outside it that pass the checks described there, and with
    ``include_uncommitted``, the rows without commitments that do. Groups
    already stamped (or, without commitments, in erased form) are left
    alone, so a second run changes nothing.

    In one ``READ COMMITTED`` transaction of its own, each scrub's rows are
    erased as ``scrub`` and ``scrub_actor`` erase them (salts deleted,
    stamped with this transaction's id), and recorded by ``audit.scrubbed``
    entries with the reason ``audit.restore_reapply``, the severity of the
    original record, and ``reapplies``: its ``xid`` and reasons.

    Args:
        connection: A connection whose role may update the audit tables
            (as for ``scrub``), not in a transaction and not in
            ``AUTOCOMMIT`` mode.
        tables: Audit tables built with integrity.
        journal: The journal, or its ``to_json`` text.
        checkpoint: The checkpoint that commits to it, or its note text,
            kept off the database.
        verifier: Checks the checkpoint's signatures.
        key_history: When each key was valid, by block ``seq``.
        context: Who re-applies, for the entries; else the active
            ``context()``, else anonymous.
        include_unproven: Also erase again the rows outside the shared
            prefix (``outside``): not sealed when the journal was built, or
            sealed after ``shared_to``. Only a row that is still there with
            the journal's table, ``id`` and ``xid``, whose leaf hash (which
            covers its ``seal_commitments``) still matches, and whose every
            part the journal names still holds the value its commitment was
            made to, with its salt (or is erased and stamped already). The
            journal holds no value, so this is the most it can check: such
            a row matches what the scrub erased, but no seal block attests
            it was in the chain the checkpoint was taken of. Their entries
            carry ``"unproven": true`` in ``reapplies``, and the result
            lists them in ``unproven``.
        include_uncommitted: Also erase again the rows the scrubs erased
            that carry no commitments (``UncommittedRow``, from a version 2
            journal): written before integrity was added, or by a writer
            without it. Only a row that is still there with the journal's
            table and ``id``, the same ``xid`` (both ``None`` for a row
            older than the column) and still no commitments. Nothing else
            can be checked: no seal block or commitment attests the row.
            Their entries carry ``"uncommitted": true`` in ``reapplies``,
            and the result lists them in ``uncommitted``.

    Returns:
        What was erased, and the rows left alone.

    Raises:
        JournalRefusedError: The checkpoint is unsigned, its signatures do
            not verify or are outside their windows, it commits to no
            journal or another one, it is of another chain, or the chain
            does not hold the blocks it and the journal state.
        ValueError: The journal or the checkpoint is malformed, the
            connection is in a transaction or in ``AUTOCOMMIT`` mode, or
            the tables were built without integrity.
    """
    from audit_trail import privacy

    if isinstance(journal, str):
        journal = ErasureJournal.from_json(journal)
    if isinstance(checkpoint, str):
        checkpoint = Checkpoint.from_note(checkpoint)
    _trust(journal, checkpoint, verifier, key_history)
    block = block_table(tables)
    _pg.check_transactional(connection, "reapply_erasures")
    check_idle(connection, "reapply_erasures")
    record_context = privacy.scrub_context(None) if context is None else context
    with connection.begin():
        connection.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
        head = sealed_horizon(connection, block)
        if head is None or head[0] != checkpoint.chain:
            raise JournalRefusedError("the checkpoint is of another chain")
        shared_to = _shared_prefix(connection, block, journal, checkpoint)
        outside: list[JournalRow] = []
        unproven: list[ErasedRow] = []
        uncommitted: list[UncommittedRow] = []
        missing: list[JournalRow] = []
        mismatched: list[JournalRow] = []
        already = activity_rows = transaction_rows = 0
        for erasure in journal.erasures:
            inside = [r for r in erasure.rows if _proven(r, shared_to)]
            beyond = [r for r in erasure.rows if not _proven(r, shared_to)]
            if not include_unproven:
                outside.extend(beyond)
                beyond = []
            current = _current_rows(connection, tables, [*inside, *beyond])
            for rows, unproven_rows in ((inside, False), (beyond, True)):
                targets = _Targets()
                for row in rows:
                    found = current.get((row.table, row.id))
                    if found is None:
                        missing.append(row)
                    elif not _same_row(row, found, check_values=unproven_rows):
                        mismatched.append(row)
                    elif all(g in (found[_schema.ERASED] or {}) for g in row.groups):
                        already += 1
                    else:
                        targets.add(row)
                        if unproven_rows:
                            unproven.append(row)
                if not targets:
                    continue
                reapplies: dict[str, JSONValue] = {
                    "xid": erasure.xid,
                    "reasons": list(erasure.reasons),
                }
                if unproven_rows:
                    reapplies["unproven"] = True
                result = privacy.reapply(
                    connection,
                    tables,
                    scrub_ids=targets.scrub,
                    actor_ids=targets.actor,
                    transaction_ids=targets.transaction,
                    reapplies=reapplies,
                    record=privacy.ScrubbedRecord(
                        erasure.severity, record_context, None
                    ),
                )
                activity_rows += result.activity_rows
                transaction_rows += result.transaction_rows
            if not include_uncommitted:
                outside.extend(erasure.uncommitted)
                continue
            targets = _Targets()
            current = _current_rows(connection, tables, erasure.uncommitted)
            for plain in erasure.uncommitted:
                found = current.get((plain.table, plain.id))
                if found is None:
                    missing.append(plain)
                elif not _same_uncommitted(plain, found):
                    mismatched.append(plain)
                elif all(is_erased(plain.table, g, found) for g in plain.groups):
                    already += 1
                else:
                    targets.add(plain)
                    uncommitted.append(plain)
            if not targets:
                continue
            result = privacy.reapply(
                connection,
                tables,
                scrub_ids=targets.scrub,
                actor_ids=targets.actor,
                transaction_ids=targets.transaction,
                reapplies={
                    "xid": erasure.xid,
                    "reasons": list(erasure.reasons),
                    "uncommitted": True,
                },
                record=privacy.ScrubbedRecord(erasure.severity, record_context, None),
                uncommitted=True,
            )
            activity_rows += result.activity_rows
            transaction_rows += result.transaction_rows
    return ReappliedErasures(
        shared_to,
        activity_rows,
        transaction_rows,
        already,
        tuple(outside),
        tuple(missing),
        tuple(mismatched),
        tuple(unproven),
        tuple(uncommitted),
    )


def _proven(row: ErasedRow, shared_to: int) -> bool:
    """Whether a row was sealed within the proven-shared prefix."""
    return row.seq is not None and row.seq <= shared_to


def _same_row(row: ErasedRow, found: Mapping[str, Any], *, check_values: bool) -> bool:
    """Whether the stored row is the one the journal names.

    Its ``xid`` and leaf hash match the journal's; the leaf covers its
    sealed fields, ``seal_commitments`` among them. With ``check_values``,
    each group the journal names must also still hold the value that
    commitment was made to (with its salt), or be in erased form with a
    stamp: what ``verify`` checks for a sealed row.
    """
    if int(found[_schema.XID]) != row.xid or not hmac.compare_digest(
        row_leaf(row.table, found), row.leaf
    ):
        return False
    if not check_values:
        return True
    if found.get(_schema.COMMITMENTS) is None:
        return False
    return not any(
        check.failure is not None
        for check in check_groups(row.table, found)
        if check.group in row.groups or not check.group
    )


def _same_uncommitted(row: UncommittedRow, found: Mapping[str, Any]) -> bool:
    """Whether the stored row is the one without commitments the journal names.

    The same ``xid`` (``None`` for both when the row is older than the
    column), and still no commitments: a row with them is another one.
    """
    stored = found[_schema.XID]
    same_xid = row.xid is None if stored is None else int(stored) == row.xid
    return same_xid and found.get(_schema.COMMITMENTS) is None


@dataclass
class _Targets:
    """The rows of one scrub to erase again, by the part erased."""

    scrub: set[int] = field(default_factory=set)
    actor: set[int] = field(default_factory=set)
    transaction: set[int] = field(default_factory=set)

    def add(self, row: JournalRow) -> None:
        if row.table == TRANSACTION:
            self.transaction.add(row.id)
            return
        if set(SCRUB_GROUPS) <= set(row.groups):
            self.scrub.add(row.id)
        if "actor" in row.groups:
            self.actor.add(row.id)

    def __bool__(self) -> bool:
        return bool(self.scrub or self.actor or self.transaction)


async def areapply_erasures(
    connection: AsyncConnection,
    tables: AuditTables,
    journal: ErasureJournal | str,
    *,
    checkpoint: Checkpoint | str,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None = None,
    context: AuditContext | None = None,
    include_unproven: bool = False,
    include_uncommitted: bool = False,
) -> ReappliedErasures:
    """Async ``reapply_erasures``, on an ``AsyncConnection``; the same arguments.

    Raises:
        JournalRefusedError: As ``reapply_erasures``.
        ValueError: As ``reapply_erasures``.
    """
    return await connection.run_sync(
        lambda sync_conn: reapply_erasures(
            sync_conn,
            tables,
            journal,
            checkpoint=checkpoint,
            verifier=verifier,
            key_history=key_history,
            context=context,
            include_unproven=include_unproven,
            include_uncommitted=include_uncommitted,
        )
    )


def _trust(
    journal: ErasureJournal,
    checkpoint: Checkpoint,
    verifier: SignatureVerifier,
    key_history: KeyHistory | None,
) -> None:
    """Refuse a journal that no trusted checkpoint commits to."""
    if not checkpoint.signatures:
        raise JournalRefusedError("the checkpoint is not signed")
    try:
        keys = checkpoint.verify(verifier)
    except NoteError as exc:
        raise JournalRefusedError(f"the checkpoint's signatures: {exc}") from None
    if key_history is not None:
        for key_id in keys:
            found = key_history.check(key_id, checkpoint.seq)
            if found is not None:
                raise JournalRefusedError(
                    f"the checkpoint is signed outside a window: {found[1]}"
                )
    if checkpoint.journal is None:
        raise JournalRefusedError("the checkpoint commits to no erasure journal")
    if not hmac.compare_digest(checkpoint.journal, journal.commitment):
        raise JournalRefusedError(
            "the checkpoint commits to another erasure journal than this one"
        )
    if journal.chain != checkpoint.chain:
        raise JournalRefusedError("the journal is of another chain")


def _shared_prefix(
    connection: Connection,
    block: Table,
    journal: ErasureJournal,
    checkpoint: Checkpoint,
) -> int:
    """The newest stated block this chain holds with the stated hash."""
    stated = dict(journal.blocks)
    known = stated.get(checkpoint.seq)
    if known is not None and not hmac.compare_digest(known, checkpoint.block_hash):
        raise JournalRefusedError(
            f"the journal and the checkpoint state block {checkpoint.seq} differently"
        )
    stated[checkpoint.seq] = checkpoint.block_hash
    stored = _stored_hashes(connection, block, sorted(stated))
    held = [
        seq
        for seq, digest in stated.items()
        if seq in stored and hmac.compare_digest(stored[seq], digest)
    ]
    if not held:
        raise JournalRefusedError(
            "the chain holds none of the blocks the checkpoint and the journal "
            "state: nothing is proven shared"
        )
    shared_to = max(held)
    for seq in sorted(stated):
        if seq < shared_to and seq not in held:
            raise JournalRefusedError(
                f"block {seq} has another hash than the journal states, below "
                f"block {shared_to}, which matches: the chain is not consistent"
            )
    return shared_to


def _current_rows(
    connection: Connection, tables: AuditTables, rows: Iterable[JournalRow]
) -> dict[tuple[str, int], dict[str, Any]]:
    """The rows as stored now, by ``(table, id)``."""
    found: dict[tuple[str, int], dict[str, Any]] = {}
    rows = list(rows)
    for name, table in ((ACTIVITY, tables.activity), (TRANSACTION, tables.transaction)):
        ids = sorted({row.id for row in rows if row.table == name})
        for chunk in _chunks(ids):
            for stored in connection.execute(
                select(*map(read_exactly, table.c)).where(table.c.id.in_(chunk))
            ).mappings():
                found[(name, int(stored["id"]))] = dict(stored)
    return found


_IN_CHUNK = 1000
"""Most values in one ``IN`` list of the journal's queries."""


def _chunks(values: list[int]) -> Iterator[list[int]]:
    """``values`` in slices of at most ``_IN_CHUNK``."""
    for start in range(0, len(values), _IN_CHUNK):
        yield values[start : start + _IN_CHUNK]


def check_idle(connection: Connection, name: str) -> None:
    """Refuse a connection in a transaction for a call that runs its own.

    Raises:
        ValueError: It is in one; the message names the caller, ``name``.
    """
    if connection.in_transaction():
        raise ValueError(
            f"{name} runs its own transaction; pass a connection that is not "
            "in a transaction"
        )
