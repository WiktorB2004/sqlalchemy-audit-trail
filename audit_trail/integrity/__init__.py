"""Tamper evidence for the audit log.

With ``AuditTrail(integrity=Integrity())`` every audit row carries its
PostgreSQL transaction id (``xid``) and salted commitments to the parts of
the entry that scrubbing may erase. A sealer job (``maintenance.seal()``)
hashes the rows of finished transactions into blocks chained by hash, in the
block table; ``drop_expired`` appends a ``retire`` block before it drops a
partition, and ``scrub``/``scrub_actor`` delete the salt of each erased part
and stamp it with the scrub's own ``xid``. ``verify`` walks the chain,
rebuilds every block from the rows it can still read and reports every
break. ``export_checkpoint`` gives a signed statement of the head of the
chain to keep where the database cannot reach it; ``prepare_checkpoint``
and ``record_checkpoint`` do the same in two steps, so that signing holds
no lock or transaction. A ``KeyHistory`` says from which block on each key
may no longer sign. ``erasure_journal`` lists the scrubs since a point, for
a checkpoint to commit to, and ``reapply_erasures`` erases those rows again
after a restore brought them back. ``export_bundle`` writes a range of the
chain and the rows it seals to one file, and ``verify_bundle`` checks it
without the database, also from the command line: ``python -m
audit_trail.integrity verify-bundle``.

This makes the log tamper-evident, not tamper-proof: a change is detected,
not prevented, and what verification can detect depends on where the
checkpoints and signing keys are kept. See the integrity guide.

The reference signers are in ``audit_trail.integrity.ed25519`` (Ed25519)
and ``audit_trail.integrity.ecdsa`` (ECDSA P-256), and
``audit_trail.integrity.keys`` checks keys of both; they need the
``sqlalchemy-audit-trail[integrity]`` extra, and nothing else here does.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

from audit_trail.integrity._options import Integrity

if TYPE_CHECKING:
    from audit_trail.integrity._anchor import (
        CheckpointRefusedError,
        Fork,
        RecordedCheckpoint,
        ReplicationError,
        adeclare_fork,
        aexport_checkpoint,
        aprepare_checkpoint,
        arecord_checkpoint,
        declare_fork,
        export_checkpoint,
        prepare_checkpoint,
        record_checkpoint,
    )
    from audit_trail.integrity._bundle import (
        BlockRange,
        BundleResult,
        TimeRange,
        aexport_bundle,
        export_bundle,
    )
    from audit_trail.integrity._bundle_verify import BundleError, verify_bundle
    from audit_trail.integrity._canonical import CanonicalEncodingError
    from audit_trail.integrity._checkpoint import Checkpoint
    from audit_trail.integrity._history import KeyHistory, KeyWindow
    from audit_trail.integrity._journal import (
        ErasedRow,
        Erasure,
        ErasureJournal,
        JournalRefusedError,
        ReappliedErasures,
        UncommittedRow,
        aerasure_journal,
        areapply_erasures,
        erasure_journal,
        reapply_erasures,
    )
    from audit_trail.integrity._note import NoteError
    from audit_trail.integrity._seal import (
        Genesis,
        SealHealth,
        SealRefusedError,
        SealResult,
    )
    from audit_trail.integrity._sign import SignatureVerifier, Signer
    from audit_trail.integrity._verify import (
        ACKNOWLEDGEABLE,
        SCOPE_KEYS,
        Anchor,
        FailureKind,
        Finding,
        NoteKind,
        Status,
        VerificationReport,
    )
    from audit_trail.integrity._verify_db import (
        aacknowledge,
        acknowledge,
        averify,
        verify,
    )

# The rest loads on first use: ``verify`` and the checkpoint functions import
# ``audit_trail.maintenance``, which imports this package, and a writer needs
# none of them.
_LAZY = {
    "ACKNOWLEDGEABLE": "_verify",
    "SCOPE_KEYS": "_verify",
    "Anchor": "_verify",
    "BlockRange": "_bundle",
    "BundleError": "_bundle_verify",
    "BundleResult": "_bundle",
    "CanonicalEncodingError": "_canonical",
    "Checkpoint": "_checkpoint",
    "CheckpointRefusedError": "_anchor",
    "ErasedRow": "_journal",
    "Erasure": "_journal",
    "ErasureJournal": "_journal",
    "FailureKind": "_verify",
    "Finding": "_verify",
    "Fork": "_anchor",
    "Genesis": "_seal",
    "KeyHistory": "_history",
    "JournalRefusedError": "_journal",
    "KeyWindow": "_history",
    "NoteError": "_note",
    "NoteKind": "_verify",
    "ReappliedErasures": "_journal",
    "RecordedCheckpoint": "_anchor",
    "ReplicationError": "_anchor",
    "SealHealth": "_seal",
    "SealRefusedError": "_seal",
    "SealResult": "_seal",
    "SignatureVerifier": "_sign",
    "Signer": "_sign",
    "Status": "_verify",
    "TimeRange": "_bundle",
    "UncommittedRow": "_journal",
    "VerificationReport": "_verify",
    "aacknowledge": "_verify_db",
    "acknowledge": "_verify_db",
    "adeclare_fork": "_anchor",
    "aerasure_journal": "_journal",
    "aexport_bundle": "_bundle",
    "aexport_checkpoint": "_anchor",
    "aprepare_checkpoint": "_anchor",
    "areapply_erasures": "_journal",
    "arecord_checkpoint": "_anchor",
    "averify": "_verify_db",
    "declare_fork": "_anchor",
    "erasure_journal": "_journal",
    "export_bundle": "_bundle",
    "export_checkpoint": "_anchor",
    "prepare_checkpoint": "_anchor",
    "reapply_erasures": "_journal",
    "record_checkpoint": "_anchor",
    "verify": "_verify_db",
    "verify_bundle": "_bundle_verify",
}


def __getattr__(name: str) -> Any:
    module = _LAZY.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(f"{__name__}.{module}"), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted({*globals(), *_LAZY})


__all__ = [
    "ACKNOWLEDGEABLE",
    "SCOPE_KEYS",
    "Anchor",
    "BlockRange",
    "BundleError",
    "BundleResult",
    "CanonicalEncodingError",
    "Checkpoint",
    "CheckpointRefusedError",
    "ErasedRow",
    "Erasure",
    "ErasureJournal",
    "FailureKind",
    "Finding",
    "Fork",
    "Genesis",
    "Integrity",
    "JournalRefusedError",
    "KeyHistory",
    "KeyWindow",
    "NoteError",
    "NoteKind",
    "ReappliedErasures",
    "RecordedCheckpoint",
    "ReplicationError",
    "SealHealth",
    "SealRefusedError",
    "SealResult",
    "SignatureVerifier",
    "Signer",
    "Status",
    "TimeRange",
    "UncommittedRow",
    "VerificationReport",
    "aacknowledge",
    "acknowledge",
    "adeclare_fork",
    "aerasure_journal",
    "aexport_bundle",
    "aexport_checkpoint",
    "aprepare_checkpoint",
    "areapply_erasures",
    "arecord_checkpoint",
    "averify",
    "declare_fork",
    "erasure_journal",
    "export_bundle",
    "export_checkpoint",
    "prepare_checkpoint",
    "reapply_erasures",
    "record_checkpoint",
    "verify",
    "verify_bundle",
]
