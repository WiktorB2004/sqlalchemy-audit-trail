"""Export ledger bundles with the Python package, for the Go verifier to check.

Usage: python verifiers/go/export_bundle.py OUT_DIR, with AUDIT_TEST_DATABASE_URL
naming a PostgreSQL database the script may create the ``audit`` schema in.

It creates a chain, appends entries with payload, erases one, records a
``ledger.bundle_manifest`` of a host file and a signed checkpoint with a
journal line, appends one more entry, and writes to OUT_DIR the whole chain
(``chain.zip``), a range of it (``range.zip``), the trusted key
(``trusted.keys``), the checkpoint (``checkpoint.note``) and the key history
(``key-history.json``). Only public APIs are used.
"""

import os
import sys
import uuid
from pathlib import Path

import sqlalchemy as sa

from audit_trail import ledger
from audit_trail.integrity.ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.ledger import ChainConfig, Entry, EntryRange, KeyHistory


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    engine = sa.create_engine(os.environ["AUDIT_TEST_DATABASE_URL"])
    tables = ledger.build_ledger_tables(schema="audit")
    chain = f"go-{uuid.uuid4().hex[:8]}"
    signer = Ed25519Signer.generate("ci.example/ledger")
    keys = Ed25519Verifier([signer.vkey])
    history = KeyHistory.from_vkeys([signer.vkey])
    report = out / "report.txt"
    report.write_text("exported for the Go verifier\n")
    host_files = {"report.txt": report}

    with engine.begin() as conn:
        conn.execute(sa.text("CREATE SCHEMA IF NOT EXISTS audit"))
        ledger.create_ledger_tables(conn, tables)
        ledger.create_chain(
            conn, tables, chain, ChainConfig(reason_codes=("RETENTION",))
        )
    entries = [
        Entry(
            "note.added",
            attributes={"n": n},
            payload={"name": f"person {n}", "note": [n, n / 4]},
        )
        for n in range(4)
    ]
    with engine.begin() as conn:
        ledger.append_many(conn, tables, chain, entries)
    with engine.begin() as conn:
        ledger.erase(conn, tables, chain, entries[1].entry_id, "RETENTION")
    with engine.begin() as conn:
        ledger.record_bundle_manifest(conn, tables, chain, host_files)
    with engine.connect() as conn:
        prepared = ledger.prepare_checkpoint(
            conn,
            tables,
            chain,
            origin="ci.example/ledger",
            verify={"verifier": keys, "key_history": history},
            journal=True,
        )
    signed = prepared.checkpoint.signed([signer])
    with engine.begin() as conn:
        ledger.record_checkpoint(
            conn, tables, chain, signed, verifier=keys, key_history=history
        )
        ledger.append_many(
            conn, tables, chain, [Entry("note.added", attributes={"n": 4})]
        )

    note = signed.to_note()
    (out / "trusted.keys").write_text(signer.vkey + "\n")
    (out / "checkpoint.note").write_text(note)
    (out / "key-history.json").write_text(history.to_json())
    # The whole chain, and a range that starts after the erased entry and
    # ends at the checkpoint entry.
    for name, scope in (
        ("chain.zip", None),
        ("range.zip", EntryRange(first=4, last=signed.size + 1)),
    ):
        ledger.export_bundle(
            engine,
            tables,
            chain,
            out / name,
            scope,
            checkpoints=[note],
            key_history=history,
            host_files=host_files,
            signer=signer,
        )
        python_report = ledger.verify_bundle(
            out / name,
            verifier=keys,
            checkpoints=[note],
            key_history=history,
            require_signatures=True,
        )
        print(f"{name}: the Python verifier gives {python_report.status.value}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
