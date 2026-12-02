"""The ledger tables and the names the ledger accepts."""

from __future__ import annotations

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

from audit_trail.ledger import _names

# The names live in _names, which the offline verifier imports without
# SQLAlchemy; here for the modules that read them as _schema.<name>.
CHAIN_PATTERN = _names.CHAIN_PATTERN
FIRST_INCARNATION = _names.FIRST_INCARNATION
GROUP_PATTERN = _names.GROUP_PATTERN
MAX_ACTOR_LENGTH = _names.MAX_ACTOR_LENGTH
MAX_BATCH = _names.MAX_BATCH
PRECONDITION_PATTERN = _names.PRECONDITION_PATTERN
REASON_CODE_PATTERN = _names.REASON_CODE_PATTERN
RESERVED_PREFIX = _names.RESERVED_PREFIX
TYPE_PATTERN = _names.TYPE_PATTERN
check_actor = _names.check_actor
check_chain = _names.check_chain
check_group = _names.check_group
check_precondition = _names.check_precondition
check_reason_code = _names.check_reason_code
check_type = _names.check_type
is_reserved = _names.is_reserved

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

CONFIRM_UPGRADE_FUNCTION = "audit_ledger_confirm_upgrade"
"""The definer function that appends ``ledger.upgrade_confirmed``."""

CONFIRM_UPGRADE_ARGUMENTS = "text, bigint, text"
"""The argument types of the confirm-upgrade function."""

RECORD_BUNDLE_MANIFEST_FUNCTION = "audit_ledger_record_bundle_manifest"
"""The definer function that appends ``ledger.bundle_manifest``."""

RECORD_BUNDLE_MANIFEST_ARGUMENTS = "text, bytea, text"
"""The argument types of the bundle-manifest function."""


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
