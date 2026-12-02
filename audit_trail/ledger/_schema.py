"""The ledger tables and the names the ledger accepts."""

from __future__ import annotations

import re
from dataclasses import dataclass

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    MetaData,
    PrimaryKeyConstraint,
    SmallInteger,
    Table,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, BYTEA, JSONB, UUID

ENTRY_TABLE = "audit_ledger_entry"
STATE_TABLE = "audit_ledger_state"
PAYLOAD_TABLE = "audit_ledger_payload"
NODE_TABLE = "audit_ledger_node"
CONFIG_TABLE = "audit_ledger_config"

APPEND_FUNCTION = "audit_ledger_append"
"""The definer function the application calls to append entries."""

APPEND_ENTRIES_FUNCTION = "audit_ledger_append_entries"
"""The definer function every append goes through, package entries too.

Only its owner and the other ledger functions call it: it accepts the
reserved ``ledger.`` types."""

CREATE_CHAIN_FUNCTION = "audit_ledger_create_chain"
"""The definer function that creates a chain and appends its first entry."""

CLUSTER_IDENTITY_FUNCTION = "audit_ledger_cluster_identity"
"""The definer function that reads the cluster identity the state row keeps."""

DETECT_RESTORE_FUNCTION = "audit_ledger_detect_restore"
"""The definer function that compares the stored identity with the observed
one, under the chain's lock, before every append."""

RECORD_MAINTENANCE_FUNCTION = "audit_ledger_record_maintenance"
"""The definer function that appends ``ledger.maintenance``."""

APPEND_ARGUMENTS = "text, bytea[], integer[], text[], bytea[], bytea[]"
"""The argument types of both append functions, as ``GRANT`` names them."""

CREATE_CHAIN_ARGUMENTS = "text, jsonb, bytea"
"""The argument types of the create function."""

ERASE_FUNCTION = "audit_ledger_erase"
"""The definer function that erases an entry's payload and appends the receipt."""

ERASE_ARGUMENTS = "text, uuid, text, bytea"
"""The argument types of the erase function."""

CHANGE_CONFIG_FUNCTION = "audit_ledger_change_config"
"""The definer function that changes a chain's config."""

CHANGE_CONFIG_ARGUMENTS = "text, jsonb, bytea"
"""The argument types of the change-config function."""
RECORD_CHECKPOINT_FUNCTION = "audit_ledger_record_checkpoint"
"""The definer function that appends ``ledger.checkpoint``."""

RECORD_CHECKPOINT_ARGUMENTS = "text, bytea"
"""The argument types of the record-checkpoint function."""

RECORD_RESTORE_FUNCTION = "audit_ledger_record_restore"
"""The definer function that appends ``ledger.restored`` and re-applies the
erasures of a journal."""

RECORD_RESTORE_ARGUMENTS = "text, text, text, bigint, bigint, bytea, text, text"
"""The argument types of the record-restore function."""

CLUSTER_IDENTITY_ARGUMENTS = ""
"""The argument types of the identity function: none."""

DETECT_RESTORE_ARGUMENTS = "text"
"""The argument types of the detect function."""

RECORD_MAINTENANCE_ARGUMENTS = "text, text, text"
"""The argument types of the maintenance function."""

FIRST_INCARNATION = 1
"""The incarnation a new chain starts in."""

CHAIN_PATTERN = "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
"""A chain name: 1 to 64 ASCII letters, digits, ``.``, ``_`` and ``-``,
starting with a letter or digit. It is a line of the leaf input and part of
a checkpoint origin, so it holds no space, line break or ``/``."""

TYPE_PATTERN = "^[A-Za-z][A-Za-z0-9_.-]{0,127}$"
"""An entry type: 1 to 128 ASCII letters, digits, ``_``, ``.`` and ``-``,
starting with a letter."""

REASON_CODE_PATTERN = "^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
"""A reason code of a chain's config: as a type, at most 64 characters."""

GROUP_PATTERN = "^[a-z][a-z0-9_]{0,63}$"
"""A payload group name: lowercase ASCII letters, digits and ``_``."""

PRECONDITION_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$"
"""The name of a precondition function, optionally schema-qualified."""

RESERVED_PREFIX = "ledger."
"""The prefix of the package's own entry types and reason codes, in any case."""

_CHAIN = re.compile(CHAIN_PATTERN)
_TYPE = re.compile(TYPE_PATTERN)
_REASON_CODE = re.compile(REASON_CODE_PATTERN)
_GROUP = re.compile(GROUP_PATTERN)
_PRECONDITION = re.compile(PRECONDITION_PATTERN)


def check_chain(chain: str) -> None:
    """Refuse a chain name that does not match ``CHAIN_PATTERN``.

    Raises:
        ValueError: It does not.
    """
    if not isinstance(chain, str) or not _CHAIN.fullmatch(chain):
        raise ValueError(f"a chain name must match {CHAIN_PATTERN}")


def check_type(value: str, *, package: bool = False) -> None:
    """Refuse an entry type that does not match ``TYPE_PATTERN``.

    Args:
        value: The type.
        package: The package's own type, which must have the reserved
            prefix; otherwise it must not.

    Raises:
        ValueError: It does not match, or has the wrong prefix.
    """
    if not isinstance(value, str) or not _TYPE.fullmatch(value):
        raise ValueError(f"an entry type must match {TYPE_PATTERN}")
    if is_reserved(value) != package:
        raise ValueError(
            f"entry types starting with {RESERVED_PREFIX!r} (in any case) are the "
            "package's own"
        )


def check_reason_code(value: str) -> None:
    """Refuse a host reason code: a bad pattern or the reserved prefix.

    Raises:
        ValueError: It is refused.
    """
    if not isinstance(value, str) or not _REASON_CODE.fullmatch(value):
        raise ValueError(f"a reason code must match {REASON_CODE_PATTERN}")
    if is_reserved(value):
        raise ValueError(
            f"reason codes starting with {RESERVED_PREFIX!r} (in any case) are the "
            "package's own"
        )


def check_group(value: str) -> None:
    """Refuse a payload group name that does not match ``GROUP_PATTERN``.

    Raises:
        ValueError: It does not.
    """
    if not isinstance(value, str) or not _GROUP.fullmatch(value):
        raise ValueError(f"a payload group name must match {GROUP_PATTERN}")


def check_precondition(value: str) -> None:
    """Refuse a precondition function name not matching ``PRECONDITION_PATTERN``.

    Raises:
        ValueError: It does not.
    """
    if not isinstance(value, str) or not _PRECONDITION.fullmatch(value):
        raise ValueError(
            f"a precondition function name must match {PRECONDITION_PATTERN}"
        )


def is_reserved(value: str) -> bool:
    """Tell whether a type or code has the package's reserved prefix."""
    return value[: len(RESERVED_PREFIX)].lower() == RESERVED_PREFIX


@dataclass(frozen=True)
class LedgerTables:
    """The ledger tables and the metadata they are bound to.

    Attributes:
        metadata: Metadata holding the tables.
        schema: Schema of the tables and of the ledger functions.
        entry: ``audit_ledger_entry``, one row per entry.
        state: ``audit_ledger_state``, one row per chain.
        payload: ``audit_ledger_payload``, one row per entry and payload group.
        node: ``audit_ledger_node``, the closed subtrees of level 1 and up.
        config: ``audit_ledger_config``, one row per chain.
    """

    metadata: MetaData
    schema: str
    entry: Table
    state: Table
    payload: Table
    node: Table
    config: Table


def build_ledger_tables(
    metadata: MetaData | None = None, *, schema: str = "audit"
) -> LedgerTables:
    """Declare the ledger tables in ``metadata``.

    The tables are independent of the audit tables: a ledger needs no
    ``AuditTrail``, and the two can share a schema and a transaction. Create
    them with ``create_ledger_tables``, which also installs the functions
    that write them.

    - ``audit_ledger_state``, one row per chain: its incarnation, the tree
      ``size``, ``root`` and ``frontier`` (the roots of the perfect subtrees
      of the tree, largest first, one per set bit of ``size``), the
      ``last_appended_at`` time, and the cluster identity read when the
      chain was created: ``system_identifier`` (``pg_control_system()``),
      ``timeline`` (from ``pg_walfile_name(pg_current_wal_lsn())``),
      ``table_oid`` (of this table) and ``server_major``. They are null
      when the chain's config turns restore detection off, and are all
      null or all set.
    - ``audit_ledger_entry``, one row per entry: ``(chain, seq)`` is the
      key, ``body`` the canonical bytes as written, ``leaf_hash`` the
      Merkle leaf, and ``entry_id``, ``type``, ``type_version``,
      ``declared_at``, ``actor`` and ``attributes`` copies of the body's
      fields for queries. A partial index lists the ``ledger.erased``
      receipts of a chain by the ``entry_id`` they erase;
      ``create_ledger_tables`` adds it to an install made before it.
    - ``audit_ledger_payload``, the erasable part: per entry and group, the
      salt and the canonical bytes of the value the body commits to.
    - ``audit_ledger_node``: per chain, the hash of every closed subtree of
      level 1 and up. Node ``(level, index)`` is the Merkle tree hash of the
      leaves ``[index * 2**level, (index + 1) * 2**level)``, by 0-based leaf
      index (``seq - 1``); level 0 is the entry's ``leaf_hash``.
    - ``audit_ledger_config``, one row per chain: the reason codes,
      protected types, precondition function and restore-detection setting
      recorded in the chain's ``ledger.chain_started`` entry, and the
      ``recorded_seq`` of the entry that set them.

    Args:
        metadata: Metadata to declare them in; a new one by default.
        schema: Schema of the tables and of the ledger functions.

    Returns:
        The tables.

    Raises:
        ValueError: ``schema`` is empty, longer than 63 bytes, or holds a
            ``$``, which would end the dollar-quoted function bodies.
    """
    if not schema or len(schema.encode()) > 63:
        raise ValueError("schema must be 1 to 63 bytes")
    if "$" in schema:
        raise ValueError("schema may not hold a '$'")
    if metadata is None:
        metadata = MetaData()
    state = Table(
        STATE_TABLE,
        metadata,
        Column("chain", Text, nullable=False),
        Column("incarnation", Integer, nullable=False),
        Column("size", BigInteger, nullable=False),
        Column("root", BYTEA, nullable=False),
        Column("frontier", ARRAY(BYTEA), nullable=False),
        Column("last_appended_at", DateTime(timezone=True)),
        Column("system_identifier", BigInteger),
        Column("timeline", BigInteger),
        Column("table_oid", BigInteger),
        Column("server_major", Integer),
        Column(
            "created_at",
            DateTime(timezone=True),
            nullable=False,
            server_default=text("now()"),
        ),
        PrimaryKeyConstraint("chain", name=f"{STATE_TABLE}_pkey"),
        CheckConstraint(
            f"chain ~ '{CHAIN_PATTERN}'", name=f"{STATE_TABLE}_chain_check"
        ),
        CheckConstraint("size >= 0", name=f"{STATE_TABLE}_size_check"),
        # The cluster identity is stored whole or not at all.
        CheckConstraint(
            "num_nulls(system_identifier, timeline, table_oid, server_major) IN (0, 4)",
            name=f"{STATE_TABLE}_identity_check",
        ),
        schema=schema,
    )
    entry = Table(
        ENTRY_TABLE,
        metadata,
        Column("chain", Text, nullable=False),
        Column("seq", BigInteger, nullable=False),
        Column("incarnation", Integer, nullable=False),
        Column("entry_id", UUID(as_uuid=True), nullable=False),
        Column("type", Text, nullable=False),
        Column("type_version", Integer, nullable=False),
        Column("declared_at", DateTime(timezone=True), nullable=False),
        Column("actor", Text),
        Column("appended_at", DateTime(timezone=True), nullable=False),
        Column("attributes", JSONB, nullable=False),
        Column("body", BYTEA, nullable=False),
        Column("leaf_hash", BYTEA, nullable=False),
        PrimaryKeyConstraint("chain", "seq", name=f"{ENTRY_TABLE}_pkey"),
        UniqueConstraint("entry_id", name=f"{ENTRY_TABLE}_entry_id_key"),
        ForeignKeyConstraint(
            ["chain"], [state.c.chain], name=f"{ENTRY_TABLE}_chain_fkey"
        ),
        CheckConstraint("seq >= 1", name=f"{ENTRY_TABLE}_seq_check"),
        schema=schema,
    )
    # The receipts of a chain, by the entry they erase: verify lists them,
    # and the journal of a checkpoint is built from them.
    Index(
        f"{ENTRY_TABLE}_erased_idx",
        entry.c.chain,
        entry.c.attributes["entry_id"].astext,
        postgresql_where=text("type = 'ledger.erased'"),
    )
    payload = Table(
        PAYLOAD_TABLE,
        metadata,
        Column("chain", Text, nullable=False),
        Column("seq", BigInteger, nullable=False),
        Column("group_name", Text, nullable=False),
        Column("salt", BYTEA, nullable=False),
        Column("value", BYTEA, nullable=False),
        PrimaryKeyConstraint(
            "chain", "seq", "group_name", name=f"{PAYLOAD_TABLE}_pkey"
        ),
        ForeignKeyConstraint(
            ["chain", "seq"],
            [entry.c.chain, entry.c.seq],
            name=f"{PAYLOAD_TABLE}_entry_fkey",
        ),
        schema=schema,
    )
    node = Table(
        NODE_TABLE,
        metadata,
        Column("chain", Text, nullable=False),
        Column("level", SmallInteger, nullable=False),
        Column("index", BigInteger, nullable=False),
        Column("hash", BYTEA, nullable=False),
        PrimaryKeyConstraint("chain", "level", "index", name=f"{NODE_TABLE}_pkey"),
        ForeignKeyConstraint(
            ["chain"], [state.c.chain], name=f"{NODE_TABLE}_chain_fkey"
        ),
        CheckConstraint("level >= 1 AND index >= 0", name=f"{NODE_TABLE}_check"),
        schema=schema,
    )
    config = Table(
        CONFIG_TABLE,
        metadata,
        Column("chain", Text, nullable=False),
        Column("reason_codes", ARRAY(Text), nullable=False),
        Column("protected_types", ARRAY(Text), nullable=False),
        Column("precondition", Text),
        Column("detect_restores", Boolean, nullable=False),
        Column("recorded_seq", BigInteger, nullable=False),
        PrimaryKeyConstraint("chain", name=f"{CONFIG_TABLE}_pkey"),
        ForeignKeyConstraint(
            ["chain"], [state.c.chain], name=f"{CONFIG_TABLE}_chain_fkey"
        ),
        schema=schema,
    )
    return LedgerTables(
        metadata=metadata,
        schema=schema,
        entry=entry,
        state=state,
        payload=payload,
        node=node,
        config=config,
    )
