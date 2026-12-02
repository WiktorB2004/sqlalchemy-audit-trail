"""Names and records of a ledger bundle, shared by the writer and reader.

A ledger bundle is bundle version 1 with ``stream_type`` ``"ledger"``: the
zip layout, the line rules, the host files and the manifest note are those
of an audit bundle (``audit_trail.integrity._bundle``); the entries between
``header.json`` and the host files are the ledger's own. The format is
specified in ``docs/spec/ledger-v1.md``. Nothing here imports SQLAlchemy.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any

from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import b64, context, rfc3339
from audit_trail.ledger._verify import StoredEntry

STREAM_TYPE = "ledger"
"""``stream_type`` of a ledger bundle."""

HEADER = "header.json"
ENTRIES = "entries.jsonl"
CONTEXT = "context.jsonl"
NODES = "nodes.jsonl"
CHECKPOINTS = "checkpoints.jsonl"
KEYS = "keys.json"

LAYOUT: tuple[str, ...] = (HEADER, ENTRIES, CONTEXT, NODES, CHECKPOINTS, KEYS)
"""The entries every ledger bundle holds, in order; host files and the
manifest follow."""

HOST_FILES_CONTEXT = context("ledger-host-files")
"""The domain tag of the host-files digest a ``ledger.bundle_manifest``
entry holds: ``sqlalchemy-audit-trail/ledger-host-files/v1``."""


def entry_record(entry: StoredEntry) -> dict[str, Any]:
    """An entry as a line of ``entries.jsonl`` or ``context.jsonl``."""
    return {
        "seq": entry.seq,
        "incarnation": entry.incarnation,
        "appended_at": rfc3339(entry.appended_at),
        "body": b64(entry.body),
        "leaf_hash": b64(entry.leaf_hash),
        "payload": [
            {"group": row.group, "salt": b64(row.salt), "value": b64(row.value)}
            for row in sorted(entry.payload, key=lambda row: row.group)
        ],
    }


def host_files_digest(chain: str, files: Iterable[tuple[str, bytes, int]]) -> bytes:
    """The digest of a bundle's host files, in the order of the zip.

    ``SHA-256(HOST_FILES_CONTEXT || 0x00 || canonical({"chain": chain,
    "files": [{"name", "sha256", "size"}, ...]}))``, each name the zip
    entry's (``host/...``), its SHA-256 in base64 and its size: what the
    manifest lists for the host files.
    """
    form = canonical(
        {
            "chain": chain,
            "files": [
                {"name": name, "sha256": b64(digest), "size": size}
                for name, digest, size in files
            ],
        }
    )
    return hashlib.sha256(HOST_FILES_CONTEXT + b"\x00" + form).digest()
