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
- ``verify`` checks a chain from its stored rows, and against the trusted
  checkpoints given as ``checkpoints=``, and returns a ``LedgerReport``;
  ``inclusion_proof`` and ``consistency_proof`` serve
  proofs from the stored nodes, which a client checks against roots it
  trusts with ``InclusionProof.verify`` and ``ConsistencyProof.verify``.
  Async forms ``averify``,
  ``ainclusion_proof`` and ``aconsistency_proof``.
- ``erase`` deletes an entry's payload through a second definer function
  and appends its receipt, ``ledger.erased``; ``change_config`` replaces a
  chain's config, recorded in ``ledger.config_changed``; ``aerase`` and
  ``achange_config`` are their async forms. ``ledger_eraser_grant_statements``
  lists the grants of an optional eraser role, and
  ``ledger_reader_grant_statements`` those of a read-only verifier role.
- Every append first checks whether the database was restored, and starts
  a new incarnation with a ``ledger.incarnation_started`` entry when it
  was (see "Restore detection" in ``audit_trail.ledger._migrations``).
  ``record_maintenance`` and ``arecord_maintenance`` append
  ``ledger.maintenance`` with a reason code, to explain an incarnation
  that planned work started. A ``pg_upgrade`` gives
  ``ledger.cluster_changed`` and no new incarnation; ``confirm_upgrade``
  and ``aconfirm_upgrade`` append ``ledger.upgrade_confirmed`` once the
  owner has checked the chain against a checkpoint taken before it, and
  until then a verifier notes it ``UNCONFIRMED_UPGRADE``.
- ``prepare_checkpoint`` returns the unsigned checkpoint of a verified
  head, a C2SP tlog-checkpoint whose origin names the chain and its
  incarnation, holding no lock while the host signs it;
  ``record_checkpoint`` checks the signed note against the key history and
  the tree and appends it as ``ledger.checkpoint``, once per note. A
  checkpoint may commit to the erasure journal of its size
  (``LedgerJournal``, ``erasure_journal``), and both return the
  consistency proof from the newest checkpoint before it. Async forms
  ``aprepare_checkpoint``, ``arecord_checkpoint`` and ``aerasure_journal``.
- ``export_bundle`` writes a range of a chain to a bundle of stream type
  ``"ledger"``, which ``audit_trail.integrity.verify_bundle`` and the
  command line check without the database, with ``verify``'s findings;
  ``verify_bundle`` here is the same check, typed for a ledger bundle.
  ``record_bundle_manifest`` appends ``ledger.bundle_manifest``, the digest
  of a bundle's host files, so that the log anchors them. Async forms
  ``aexport_bundle`` and ``arecord_bundle_manifest``. The format is in
  ``docs/spec/ledger-v1.md``.
- ``record_restore`` records a database restore, run by the owner: it
  appends ``ledger.restored`` with a trusted signed checkpoint, the lost
  range and the incarnation it explains, and erases again what the
  checkpoint's journal erased, within the prefix proven shared with it
  (see ``audit_trail.ledger._restore``). Async form ``arecord_restore``.
  Each checkpoint comes with a consistency proof from the checkpoint
  before it; ``RestoreKit`` keeps the signed note, the journal and that
  proof together as JSON, off the database, and ``record_restore`` takes
  it as ``kit=``.

A call denied a privilege (SQLSTATE 42501) raises
``LedgerPermissionError``, both a ``PermissionError`` and a SQLAlchemy
``ProgrammingError``, whose message says who may do it and the grant to
run; the driver's error is its ``__cause__``.

The integrity names a ledger caller needs are re-exported here, so that
``audit_trail.ledger`` alone is enough: ``Status``, ``Anchor``,
``KeyHistory`` and ``KeyWindow``, ``Signer`` and ``SignatureVerifier``,
and the errors ``NoteError``, ``BundleError`` and
``CanonicalEncodingError``. The reference signers stay in
``audit_trail.integrity.ed25519`` and ``audit_trail.integrity.ecdsa``.

The entry body, the leaf input and the tree are described in
``audit_trail.ledger._entry``. Types and reason codes starting with
``ledger.`` are the package's.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from audit_trail.integrity._bundle_verify import BundleError
    from audit_trail.integrity._canonical import CanonicalEncodingError
    from audit_trail.integrity._history import KeyHistory, KeyWindow
    from audit_trail.integrity._note import NoteError
    from audit_trail.integrity._sign import SignatureVerifier, Signer
    from audit_trail.integrity._verify import Anchor, Status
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
    from audit_trail.ledger._buffer import (
        PendingHead,
        add,
    )
    from audit_trail.ledger._bundle import (
        EntryRange,
        LedgerBundleResult,
        aexport_bundle,
        arecord_bundle_manifest,
        export_bundle,
        record_bundle_manifest,
    )
    from audit_trail.ledger._bundle_verify import (
        verify_bundle,
    )
    from audit_trail.ledger._checkpoint import (
        LedgerCheckpoint,
        checkpoint_origin,
    )
    from audit_trail.ledger._entry import (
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
        RECREATED,
        RESTORED,
        UPGRADE_CONFIRMED,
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
    from audit_trail.ledger._journal import (
        JournalErasure,
        LedgerJournal,
    )
    from audit_trail.ledger._kit import (
        RestoreKit,
    )
    from audit_trail.ledger._migrations import (
        create_ledger_sql,
        create_ledger_statements,
        create_ledger_tables,
        drop_ledger_statements,
        drop_ledger_tables,
        ledger_eraser_grant_statements,
        ledger_grant_statements,
        ledger_reader_grant_statements,
    )
    from audit_trail.ledger._permissions import (
        LedgerPermissionError,
    )
    from audit_trail.ledger._proof import (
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
        MAX_ACTOR_LENGTH,
        MAX_BATCH,
        REASON_CODE_PATTERN,
        TYPE_PATTERN,
        LedgerTables,
        build_ledger_tables,
    )
    from audit_trail.ledger._tree import (
        ConsistencyProof,
        InclusionProof,
    )
    from audit_trail.ledger._upgrade import (
        aconfirm_upgrade,
        confirm_upgrade,
    )
    from audit_trail.ledger._verify import (
        LedgerFailure,
        LedgerFinding,
        LedgerHead,
        LedgerNote,
        LedgerReport,
    )
    from audit_trail.ledger._verify_db import (
        averify,
        verify,
    )

# The names load on first use, so that the offline bundle verifier reads a
# ledger bundle without SQLAlchemy installed. A module starting with
# "audit_trail." is absolute: integrity's names re-exported.
_LAZY = {
    "Anchor": "audit_trail.integrity._verify",
    "BundleError": "audit_trail.integrity._bundle_verify",
    "CanonicalEncodingError": "audit_trail.integrity._canonical",
    "KeyHistory": "audit_trail.integrity._history",
    "KeyWindow": "audit_trail.integrity._history",
    "NoteError": "audit_trail.integrity._note",
    "SignatureVerifier": "audit_trail.integrity._sign",
    "Signer": "audit_trail.integrity._sign",
    "Status": "audit_trail.integrity._verify",
    "BUNDLE_MANIFEST": "_entry",
    "CHAIN_PATTERN": "_schema",
    "CHAIN_STARTED": "_entry",
    "CHECKPOINT": "_entry",
    "CLUSTER_CHANGED": "_entry",
    "CONFIG_CHANGED": "_entry",
    "ChainConfig": "_entry",
    "CheckpointRefusedError": "_anchor",
    "ConsistencyProof": "_tree",
    "ERASED": "_entry",
    "Entry": "_entry",
    "EntryRange": "_bundle",
    "ErasureRefusedError": "_erase",
    "GROUP_PATTERN": "_schema",
    "Head": "_entry",
    "INCARNATION_STARTED": "_entry",
    "InclusionProof": "_tree",
    "JournalErasure": "_journal",
    "LedgerBundleResult": "_bundle",
    "LedgerBusyError": "_append",
    "LedgerCheckpoint": "_checkpoint",
    "LedgerFailure": "_verify",
    "LedgerFinding": "_verify",
    "LedgerHead": "_verify",
    "LedgerJournal": "_journal",
    "LedgerNote": "_verify",
    "LedgerPermissionError": "_permissions",
    "LedgerReport": "_verify",
    "LedgerTables": "_schema",
    "MAINTENANCE": "_entry",
    "MAX_ACTOR_LENGTH": "_schema",
    "MAX_BATCH": "_schema",
    "NEW_CLUSTER": "_entry",
    "NEW_TIMELINE": "_entry",
    "PendingHead": "_buffer",
    "PreparedCheckpoint": "_anchor",
    "REASON_CODE_PATTERN": "_schema",
    "RECREATED": "_entry",
    "RESTORED": "_entry",
    "RecordedCheckpoint": "_anchor",
    "RecordedRestore": "_restore",
    "RestoreKit": "_kit",
    "RestoreRefusedError": "_restore",
    "TYPE_PATTERN": "_schema",
    "UPGRADE_CONFIRMED": "_entry",
    "aappend": "_append",
    "aappend_many": "_append",
    "achange_config": "_erase",
    "aconfirm_upgrade": "_upgrade",
    "aconsistency_proof": "_proof",
    "acreate_chain": "_append",
    "add": "_buffer",
    "aerase": "_erase",
    "aerasure_journal": "_anchor",
    "aexport_bundle": "_bundle",
    "ainclusion_proof": "_proof",
    "append": "_append",
    "append_many": "_append",
    "aprepare_checkpoint": "_anchor",
    "arecord_bundle_manifest": "_bundle",
    "arecord_checkpoint": "_anchor",
    "arecord_maintenance": "_append",
    "arecord_restore": "_restore",
    "averify": "_verify_db",
    "build_ledger_tables": "_schema",
    "change_config": "_erase",
    "checkpoint_origin": "_checkpoint",
    "confirm_upgrade": "_upgrade",
    "consistency_proof": "_proof",
    "create_chain": "_append",
    "create_ledger_sql": "_migrations",
    "create_ledger_statements": "_migrations",
    "create_ledger_tables": "_migrations",
    "drop_ledger_statements": "_migrations",
    "drop_ledger_tables": "_migrations",
    "entry_leaf_hash": "_entry",
    "erase": "_erase",
    "erasure_journal": "_anchor",
    "export_bundle": "_bundle",
    "inclusion_proof": "_proof",
    "leaf_input": "_entry",
    "ledger_eraser_grant_statements": "_migrations",
    "ledger_grant_statements": "_migrations",
    "ledger_reader_grant_statements": "_migrations",
    "prepare_checkpoint": "_anchor",
    "record_bundle_manifest": "_bundle",
    "record_checkpoint": "_anchor",
    "record_maintenance": "_append",
    "record_restore": "_restore",
    "verify": "_verify_db",
    "verify_bundle": "_bundle_verify",
}


def __getattr__(name: str) -> Any:
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    path = module if module.startswith("audit_trail.") else f"{__name__}.{module}"
    value = getattr(importlib.import_module(path), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *_LAZY})


__all__ = [
    "BUNDLE_MANIFEST",
    "CHAIN_PATTERN",
    "CHAIN_STARTED",
    "CHECKPOINT",
    "CLUSTER_CHANGED",
    "CONFIG_CHANGED",
    "ERASED",
    "GROUP_PATTERN",
    "INCARNATION_STARTED",
    "MAINTENANCE",
    "MAX_ACTOR_LENGTH",
    "MAX_BATCH",
    "NEW_CLUSTER",
    "NEW_TIMELINE",
    "REASON_CODE_PATTERN",
    "RECREATED",
    "RESTORED",
    "TYPE_PATTERN",
    "UPGRADE_CONFIRMED",
    "Anchor",
    "BundleError",
    "CanonicalEncodingError",
    "ChainConfig",
    "CheckpointRefusedError",
    "ConsistencyProof",
    "Entry",
    "EntryRange",
    "ErasureRefusedError",
    "Head",
    "InclusionProof",
    "JournalErasure",
    "KeyHistory",
    "KeyWindow",
    "LedgerBundleResult",
    "LedgerBusyError",
    "LedgerCheckpoint",
    "LedgerFailure",
    "LedgerFinding",
    "LedgerHead",
    "LedgerJournal",
    "LedgerNote",
    "LedgerPermissionError",
    "LedgerReport",
    "LedgerTables",
    "NoteError",
    "PendingHead",
    "PreparedCheckpoint",
    "RecordedCheckpoint",
    "RecordedRestore",
    "RestoreKit",
    "RestoreRefusedError",
    "SignatureVerifier",
    "Signer",
    "Status",
    "aappend",
    "aappend_many",
    "achange_config",
    "aconfirm_upgrade",
    "aconsistency_proof",
    "acreate_chain",
    "add",
    "aerase",
    "aerasure_journal",
    "aexport_bundle",
    "ainclusion_proof",
    "append",
    "append_many",
    "aprepare_checkpoint",
    "arecord_bundle_manifest",
    "arecord_checkpoint",
    "arecord_maintenance",
    "arecord_restore",
    "averify",
    "build_ledger_tables",
    "change_config",
    "checkpoint_origin",
    "confirm_upgrade",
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
    "export_bundle",
    "inclusion_proof",
    "leaf_input",
    "ledger_eraser_grant_statements",
    "ledger_grant_statements",
    "ledger_reader_grant_statements",
    "prepare_checkpoint",
    "record_bundle_manifest",
    "record_checkpoint",
    "record_maintenance",
    "record_restore",
    "verify",
    "verify_bundle",
]
