# Go ledger bundle verifier

A second implementation of the [ledger format](../../docs/spec/ledger-v1.md), written from the specs alone ([ledger](../../docs/spec/ledger-v1.md), [canonical encoding](../../docs/spec/canonical.md), [bundle format](../../docs/spec/bundle-v1.md)) and the [test vectors](../../docs/spec/vectors/), without reading the Python package. It shows that the spec is enough to verify a ledger bundle: CI runs it on every vector and on bundles the Python package exports, and compares its reports with the Python verifier's.

It is not published, not part of the Python package (neither the sdist nor the wheel holds it) and not supported for use elsewhere. Use `python -m audit_trail.integrity verify-bundle` or `ledger.verify_bundle()` to verify bundles.

## What it checks

A bundle of stream type `"ledger"`, as `docs/spec/ledger-v1.md` says a bundle verifier does:

- the zip layout, the lines and every rule of a malformed bundle, which it refuses with no report;
- each entry in scope: sequence, body form and canonical encoding, leaf, payload commitments, the chain start, incarnations and append times, and every package entry type, `ledger.erased` receipts, `ledger.checkpoint` and `ledger.restored` with their re-applied receipts among them;
- the tree from the start's frontier, context entries by inclusion proofs, checkpoint roots by consistency proofs (RFC 9162), and the proofs between the lines of `checkpoints.jsonl`;
- checkpoint and manifest signatures, Ed25519 and ECDSA P-256 (C2SP signed notes), with key history windows;
- the manifest, and the anchoring of host files by a trusted signature, a manifest hash or a `ledger.bundle_manifest` entry.

It uses only the Go standard library, and Go 1.18 or later (`go.mod`).

## Running it

```sh
cd verifiers/go
go test ./...
go run ./cmd/ledger-verify -keys trusted.keys -checkpoint head.note BUNDLE.zip
```

Flags, before or after the bundle:

| Flag | Meaning |
|---|---|
| `-key KEY` | A trusted verifier key, `<name>+<hash>+<base64>`; repeatable |
| `-keys FILE` | A file of verifier keys, one per line; repeatable. At least one key, by `-key` or `-keys`, is required |
| `-checkpoint FILE` | A file holding a trusted ledger checkpoint note; repeatable |
| `-key-history FILE` | The key history, as JSON (`{key_id: {"valid_from", "retired_at", "compromised_from"}}`) |
| `-manifest-sha256 HEX` | The SHA-256 of `manifest.note` |
| `-require-signatures` | Every checkpoint used must be signed |
| `-require-anchor` | Exit with 1 when no trusted checkpoint matched |
| `-json` | Print the report as JSON |

It prints the report (status, anchor, `verified_to`, then each failure and note) and exits with 0 for `VALID` and `VALID_WITH_NOTES`, 1 for `FAILED`, and 2 for a malformed bundle or input.

`export_bundle.py` is the script CI runs to export bundles with the Python package against PostgreSQL for this verifier to check.
