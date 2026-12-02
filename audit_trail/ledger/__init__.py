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
  proofs from the stored nodes. Async forms ``averify``,
  ``ainclusion_proof`` and ``aconsistency_proof``.

The entry body, the leaf input and the tree are described in
``audit_trail.ledger._entry``. Types and reason codes starting with
``ledger.`` are the package's.
"""

from __future__ import annotations

from audit_trail.ledger._append import (
    LedgerBusyError,
    aappend,
    aappend_many,
    acreate_chain,
    append,
    append_many,
    create_chain,
)
from audit_trail.ledger._buffer import PendingHead, add
from audit_trail.ledger._entry import (
    CHAIN_STARTED,
    ChainConfig,
    Entry,
    Head,
    entry_leaf_hash,
    leaf_input,
)
from audit_trail.ledger._migrations import (
    create_ledger_sql,
    create_ledger_statements,
    create_ledger_tables,
    drop_ledger_statements,
    drop_ledger_tables,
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
    "GROUP_PATTERN",
    "REASON_CODE_PATTERN",
    "TYPE_PATTERN",
    "ChainConfig",
    "ConsistencyProof",
    "Entry",
    "Head",
    "InclusionProof",
    "LedgerBusyError",
    "LedgerFailure",
    "LedgerFinding",
    "LedgerHead",
    "LedgerNote",
    "LedgerReport",
    "LedgerTables",
    "PendingHead",
    "aappend",
    "aappend_many",
    "aconsistency_proof",
    "acreate_chain",
    "add",
    "ainclusion_proof",
    "append",
    "append_many",
    "averify",
    "build_ledger_tables",
    "consistency_proof",
    "create_chain",
    "create_ledger_sql",
    "create_ledger_statements",
    "create_ledger_tables",
    "drop_ledger_statements",
    "drop_ledger_tables",
    "entry_leaf_hash",
    "inclusion_proof",
    "leaf_input",
    "ledger_grant_statements",
    "verify",
]
