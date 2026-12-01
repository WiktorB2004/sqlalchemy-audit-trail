"""Names and versions of the bundle format, shared by the writer and reader.

The layout is in the ``audit_trail.integrity._bundle`` module documentation.
Nothing here imports SQLAlchemy, so the offline verifier can use it.
"""

from __future__ import annotations

from audit_trail.integrity._commit import ACTOR_FIELDS

BUNDLE_VERSION = 1
"""``bundle_version`` of the bundles written here."""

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
    *(f"context.{name}" for name in ACTOR_FIELDS),
)
"""The erasable keys a row record's ``nulls`` may name, in its order:
those of an activity row's ``data``, and ``context.<field>`` for an
``actor`` field of ``data.context``."""

ENTRIES: tuple[str, ...] = (HEADER, BLOCKS, RETIRED, ROWS, SCRUBS, CHECKPOINTS, KEYS)
"""The entries every bundle holds, in order; host files and the manifest
follow."""
