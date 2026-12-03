"""Names and versions of the bundle format, shared by the writer and reader.

The layout is in the ``audit_trail.integrity._bundle`` module documentation.
Nothing here imports SQLAlchemy, so the offline verifier can use it.
"""

from __future__ import annotations

from audit_trail.integrity._commit import ACTOR_FIELDS

BUNDLE_VERSION = 1
"""``bundle_version`` of a bundle without ``state``: every ledger bundle,
and every audit bundle whose rows hold no ``data.state``."""

STATE_BUNDLE_VERSION = 2
"""``bundle_version`` of an audit bundle with at least one activity row
that has ``data.state``. The layout is version 1's; version 2 adds the
``state`` group and null key, so that a reader without them refuses the
bundle by its version instead of by its rows."""

BUNDLE_VERSIONS: tuple[int, ...] = (BUNDLE_VERSION, STATE_BUNDLE_VERSION)
"""The versions of an audit bundle read."""

STREAM_TYPE = "audit"
"""``stream_type`` of a bundle of the audit tables."""

MANIFEST_HEADER = "sqlalchemy-audit-trail/bundle-manifest/v1"
"""First line of the manifest note."""

HEADER = "header.json"
BLOCKS = "blocks.jsonl"
RETIRED = "retired.jsonl"
ROWS = "rows.jsonl"
SCRUBS = "scrubs.jsonl"
CHECKPOINTS = "checkpoints.jsonl"
KEYS = "keys.json"
HOST_PREFIX = "host/"
MANIFEST = "manifest.note"

NULL_KEYS: tuple[str, ...] = (
    "changes",
    "payload",
    "state",
    *(f"context.{name}" for name in ACTOR_FIELDS),
)
"""The erasable keys a row record's ``nulls`` may name, in its order:
those of an activity row's ``data``, and ``context.<field>`` for an
``actor`` field of ``data.context``. ``state`` only in a version 2
bundle."""

STATE_GROUP = "state"
"""The group, and the key of ``nulls``, a version 1 bundle never holds."""

ENTRIES: tuple[str, ...] = (HEADER, BLOCKS, RETIRED, ROWS, SCRUBS, CHECKPOINTS, KEYS)
"""The entries every bundle holds, in order; host files and the manifest
follow."""
