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
- Every append first checks whether the database was restored, and starts
  a new incarnation with a ``ledger.incarnation_started`` entry when it
  was (see "Restore detection" in ``audit_trail.ledger._migrations``).
  ``record_maintenance`` and ``arecord_maintenance`` append
  ``ledger.maintenance`` with a reason code, to explain an incarnation
  that planned work started.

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
    arecord_maintenance,
    create_chain,
    record_maintenance,
)
from audit_trail.ledger._buffer import PendingHead, add
from audit_trail.ledger._entry import (
    CHAIN_STARTED,
    CLUSTER_CHANGED,
    INCARNATION_STARTED,
    MAINTENANCE,
    NEW_CLUSTER,
    NEW_TIMELINE,
    RECREATED,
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
from audit_trail.ledger._schema import (
    CHAIN_PATTERN,
    GROUP_PATTERN,
    REASON_CODE_PATTERN,
    TYPE_PATTERN,
    LedgerTables,
    build_ledger_tables,
)

__all__ = [
    "CHAIN_PATTERN",
    "CHAIN_STARTED",
    "CLUSTER_CHANGED",
    "GROUP_PATTERN",
    "INCARNATION_STARTED",
    "MAINTENANCE",
    "NEW_CLUSTER",
    "NEW_TIMELINE",
    "REASON_CODE_PATTERN",
    "RECREATED",
    "TYPE_PATTERN",
    "ChainConfig",
    "Entry",
    "Head",
    "LedgerBusyError",
    "LedgerTables",
    "PendingHead",
    "aappend",
    "aappend_many",
    "acreate_chain",
    "add",
    "append",
    "append_many",
    "arecord_maintenance",
    "build_ledger_tables",
    "create_chain",
    "create_ledger_sql",
    "create_ledger_statements",
    "create_ledger_tables",
    "drop_ledger_statements",
    "drop_ledger_tables",
    "entry_leaf_hash",
    "leaf_input",
    "ledger_grant_statements",
    "record_maintenance",
]
