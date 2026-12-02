"""An append-only evidence ledger in its own tables.

A ledger holds named chains. Each chain is a log of entries the
application writes explicitly, sealed in the writer's own transaction: a
``SECURITY DEFINER`` function takes the chain's lock, gives each entry the
next gapless ``seq``, reads the append time, computes the entry's RFC 6962
leaf hash and the new tree root, and returns a ``Head`` per entry. The
application role may call that function and read the tables, but not write
them, so it can add entries but not change, reorder or delete existing ones.

The ledger needs no ``AuditTrail`` and no extra: it can sit next to the
row audit and write in the same transaction.

- ``build_ledger_tables`` declares the tables, ``create_ledger_tables``
  creates them with the functions, and ``ledger_grant_statements`` lists
  the grants of the application role.
- ``create_chain`` starts a chain with its ``ledger.chain_started`` entry,
  which records its config.
- ``add`` buffers an entry in a session, sync or async, to be appended
  at its commit; the returned ``PendingHead`` gets the head once the
  transaction has committed. It is the recommended way to write from a
  session.
- ``append`` and ``append_many`` append entries on a connection,
  ``acreate_chain``, ``aappend`` and ``aappend_many`` on an
  ``AsyncConnection``.
- ``verify`` checks a chain from its stored rows and returns a
  ``LedgerReport``; ``inclusion_proof`` and ``consistency_proof`` serve
  proofs from the stored nodes, which a client checks against roots it
  trusts with ``InclusionProof.verify`` and ``ConsistencyProof.verify``.
  Async forms ``averify``,
  ``ainclusion_proof`` and ``aconsistency_proof``.
- ``erase`` deletes an entry's payload through a second definer function
  and appends its receipt, ``ledger.erased``; ``change_config`` replaces a
  chain's config, recorded in ``ledger.config_changed``; ``aerase`` and
  ``achange_config`` are their async forms. ``ledger_eraser_grant_statements``
  lists the grants of an optional eraser role.
- Every append first checks whether the database was restored, and starts
  a new incarnation with a ``ledger.incarnation_started`` entry when it
  was (see "Restore detection" in ``audit_trail.ledger._migrations``).
  ``record_maintenance`` and ``arecord_maintenance`` append
  ``ledger.maintenance`` with a reason code, to explain an incarnation
  that planned work started.
- ``prepare_checkpoint`` returns the unsigned checkpoint of a verified
  head, a C2SP tlog-checkpoint whose origin names the chain and its
  incarnation, holding no lock while the host signs it;
  ``record_checkpoint`` checks the signed note against the key history and
  the tree and appends it as ``ledger.checkpoint``, once per note. A
  checkpoint may commit to the erasure journal of its size
  (``LedgerJournal``, ``erasure_journal``). Async forms
  ``aprepare_checkpoint``, ``arecord_checkpoint`` and ``aerasure_journal``.
- ``record_restore`` records a database restore from the live app: it
  appends ``ledger.restored`` with a trusted signed checkpoint, the lost
  range and the incarnation it explains, and erases again what the
  checkpoint's journal erased, within the prefix proven shared with it
  (see ``audit_trail.ledger._restore``). Async form ``arecord_restore``.

The entry body, the leaf input and the tree are described in
``audit_trail.ledger._entry``. Types and reason codes starting with
``ledger.`` are the package's.
"""

from __future__ import annotations

from audit_trail.ledger._anchor import (
    CheckpointRefusedError,
    PreparedCheckpoint,
    RecordedCheckpoint,
    aerasure_journal,
    aprepare_checkpoint,
    arecord_checkpoint,
    erasure_journal,
    prepare_checkpoint,
    record_checkpoint,
)
from audit_trail.ledger._append import (
    LedgerBusyError,
    aappend,
    aappend_many,
    acreate_chain,
    append,
    append_many,
    arecord_maintenance,
    create_chain,
    record_maintenance,
)
from audit_trail.ledger._buffer import PendingHead, add
from audit_trail.ledger._checkpoint import LedgerCheckpoint, checkpoint_origin
from audit_trail.ledger._entry import (
    CHAIN_STARTED,
    CHECKPOINT,
    CLUSTER_CHANGED,
    CONFIG_CHANGED,
    ERASED,
    INCARNATION_STARTED,
    MAINTENANCE,
    NEW_CLUSTER,
    NEW_TIMELINE,
    RECREATED,
    RESTORED,
    ChainConfig,
    Entry,
    Head,
    entry_leaf_hash,
    leaf_input,
)
from audit_trail.ledger._erase import (
    ErasureRefusedError,
    achange_config,
    aerase,
    change_config,
    erase,
)
from audit_trail.ledger._journal import JournalErasure, LedgerJournal
from audit_trail.ledger._migrations import (
    create_ledger_sql,
    create_ledger_statements,
    create_ledger_tables,
    drop_ledger_statements,
    drop_ledger_tables,
    ledger_eraser_grant_statements,
    ledger_grant_statements,
)
from audit_trail.ledger._proof import (
    ConsistencyProof,
    InclusionProof,
    aconsistency_proof,
    ainclusion_proof,
    consistency_proof,
    inclusion_proof,
)
from audit_trail.ledger._restore import (
    RecordedRestore,
    RestoreRefusedError,
    arecord_restore,
    record_restore,
)
from audit_trail.ledger._schema import (
    CHAIN_PATTERN,
    GROUP_PATTERN,
    REASON_CODE_PATTERN,
    TYPE_PATTERN,
    LedgerTables,
    build_ledger_tables,
)
from audit_trail.ledger._verify import (
    LedgerFailure,
    LedgerFinding,
    LedgerHead,
    LedgerNote,
    LedgerReport,
)
from audit_trail.ledger._verify_db import averify, verify

__all__ = [
    "CHAIN_PATTERN",
    "CHAIN_STARTED",
    "CHECKPOINT",
    "CLUSTER_CHANGED",
    "CONFIG_CHANGED",
    "ERASED",
    "GROUP_PATTERN",
    "INCARNATION_STARTED",
    "MAINTENANCE",
    "NEW_CLUSTER",
    "NEW_TIMELINE",
    "REASON_CODE_PATTERN",
    "RECREATED",
    "RESTORED",
    "TYPE_PATTERN",
    "ChainConfig",
    "CheckpointRefusedError",
    "ConsistencyProof",
    "Entry",
    "ErasureRefusedError",
    "Head",
    "InclusionProof",
    "JournalErasure",
    "LedgerBusyError",
    "LedgerCheckpoint",
    "LedgerFailure",
    "LedgerFinding",
    "LedgerHead",
    "LedgerJournal",
    "LedgerNote",
    "LedgerReport",
    "LedgerTables",
    "PendingHead",
    "PreparedCheckpoint",
    "RecordedCheckpoint",
    "RecordedRestore",
    "RestoreRefusedError",
    "aappend",
    "aappend_many",
    "achange_config",
    "aconsistency_proof",
    "acreate_chain",
    "add",
    "aerase",
    "aerasure_journal",
    "ainclusion_proof",
    "append",
    "append_many",
    "aprepare_checkpoint",
    "arecord_checkpoint",
    "arecord_maintenance",
    "arecord_restore",
    "averify",
    "build_ledger_tables",
    "change_config",
    "checkpoint_origin",
    "consistency_proof",
    "create_chain",
    "create_ledger_sql",
    "create_ledger_statements",
    "create_ledger_tables",
    "drop_ledger_statements",
    "drop_ledger_tables",
    "entry_leaf_hash",
    "erase",
    "erasure_journal",
    "inclusion_proof",
    "leaf_input",
    "ledger_eraser_grant_statements",
    "ledger_grant_statements",
    "prepare_checkpoint",
    "record_checkpoint",
    "record_maintenance",
    "record_restore",
    "verify",
]
