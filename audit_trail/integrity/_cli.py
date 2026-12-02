"""The command line: ``python -m audit_trail.integrity verify-bundle``.

It imports no SQLAlchemy, so a bundle can be checked on a machine with only
this package and ``cryptography`` (the ``[integrity]`` extra) installed.
It checks audit bundles (``export_bundle``) and ledger bundles
(``audit_trail.ledger.export_bundle``) alike, by the bundle's stream type.

Exit codes:

- 0: the bundle verified (``VALID`` or ``VALID_WITH_NOTES``);
- 1: it did not (``FAILED``), or it is not anchored and
  ``--require-anchor`` was given;
- 2: it could not be checked: the bundle, a key file or a checkpoint file
  is malformed or unreadable, or the arguments are wrong.

Without ``--require-anchor``, 0 means only that the bundle is internally
consistent: anyone can build such a bundle from scratch, with their own
chain and unsigned blocks. An auditor should pass ``--require-anchor`` and
``--require-signatures``, so that 0 also means a trusted checkpoint names a
block of the bundle and a trusted key signed every block. Without
``--require-anchor``, an unanchored report prints a warning on stderr.

The key file holds one verifier key per line, as ``Ed25519Signer.vkey`` or
``EcdsaP256Signer.vkey`` gives it (``<name>+<key hash>+<base64>``); blank
lines and lines starting with ``#`` are skipped. The key history file is a
JSON object ``{key_id: {"valid_from": n, "retired_at": n | null,
"compromised_from": n | null}}``, the form of ``history`` in a bundle's
``keys.json``. A checkpoint file holds one checkpoint note, as
``Checkpoint.to_note()`` gives it, or ``LedgerCheckpoint.to_note()`` for a
ledger bundle.

``--retention SEV=DAYS`` (repeatable) and ``--transaction-retention DAYS``
give the retention ``drop_expired`` runs with, so that a partition retired
inside it is ``RETIRED_EARLY``. ``SEV`` is the integer severity, ``DAYS`` a
number of days or ``KEEP`` (never dropped, as ``maintenance.KEEP``). A
severity not given is not checked; ``--transaction-retention`` alone checks
only the transaction table.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import sys
import uuid
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, TextIO

from audit_trail.integrity._bundle_verify import BundleError, verify_bundle
from audit_trail.integrity._checkpoint import Checkpoint
from audit_trail.integrity._history import KeyHistory, history_from_mapping
from audit_trail.integrity._note import NoteError
from audit_trail.integrity._sign import SignatureVerifier
from audit_trail.integrity._verify import Anchor, Finding, Status, VerificationReport

if TYPE_CHECKING:
    from audit_trail.ledger._verify import LedgerFinding, LedgerReport

VALID = 0
"""Exit code of a bundle that verified."""

INVALID = 1
"""Exit code of a bundle that did not verify."""

MALFORMED = 2
"""Exit code when the bundle or an input could not be read."""


class _InputError(Exception):
    """An input file that cannot be used; the message says which."""


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line; returns the exit code."""
    parser = _parser()
    args = parser.parse_args(argv)
    retention: dict[int, timedelta | None] | None = None
    if args.retention or args.transaction_retention is not None:
        retention = {}
        for severity, limit in args.retention:
            if severity in retention:
                parser.error(f"--retention gives severity {severity} twice")
            retention[severity] = limit
    try:
        verifier = _keys(Path(args.keys))
        history = None if args.key_history is None else _history(args.key_history)
        checkpoints = [_checkpoint(Path(path)) for path in args.checkpoint]
    except _InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return MALFORMED
    try:
        report = verify_bundle(
            args.bundle,
            verifier=verifier,
            key_history=history,
            checkpoints=checkpoints,
            retention=retention,
            transaction_retention=args.transaction_retention,
            system_severity=args.system_severity,
            require_signatures=args.require_signatures,
            manifest_sha256=args.manifest_sha256,
        )
    except BundleError as exc:
        print(f"error: {args.bundle} is not a readable bundle: {exc}", file=sys.stderr)
        return MALFORMED
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return MALFORMED
    if args.json:
        _print_json(report, sys.stdout)
    else:
        _print_text(args.bundle, report, sys.stdout)
    if report.status is Status.FAILED:
        return INVALID
    if report.anchor is not Anchor.ANCHORED:
        if args.require_anchor:
            print("error: the bundle is not anchored by a checkpoint", file=sys.stderr)
            return INVALID
        print(
            "warning: no trusted checkpoint anchors the bundle; it is only "
            "internally consistent (pass --require-anchor to fail on this)",
            file=sys.stderr,
        )
    return VALID


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m audit_trail.integrity",
        description="Tamper evidence tools of sqlalchemy-audit-trail.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser(
        "verify-bundle",
        help="check a bundle written by export_bundle, without the database",
        description=(
            "Check a bundle written by export_bundle, without the database. "
            "Exit codes: 0 verified, 1 failed, 2 malformed or unreadable. "
            "Without --require-anchor, 0 means only that the bundle is "
            "internally consistent: an auditor should pass --require-anchor "
            "and --require-signatures."
        ),
    )
    verify.add_argument("bundle", metavar="FILE", help="the bundle (.zip)")
    verify.add_argument(
        "--keys",
        metavar="KEYFILE",
        required=True,
        help="trusted verifier keys, one per line; # starts a comment",
    )
    verify.add_argument(
        "--checkpoint",
        metavar="FILE",
        action="append",
        default=[],
        help="a trusted checkpoint note; may be given more than once",
    )
    verify.add_argument(
        "--key-history",
        metavar="FILE",
        help='JSON: {key_id: {"valid_from", "retired_at", "compromised_from"}}',
    )
    verify.add_argument(
        "--manifest-sha256",
        metavar="HEX",
        help="the SHA-256 of manifest.note kept when the bundle was written",
    )
    verify.add_argument(
        "--retention",
        metavar="SEV=DAYS",
        type=_retention,
        action="append",
        default=[],
        help=(
            "retention of a severity, in days or KEEP; a partition retired "
            "inside it fails as RETIRED_EARLY; may be given more than once"
        ),
    )
    verify.add_argument(
        "--transaction-retention",
        metavar="DAYS",
        type=_days,
        help="retention of the transaction table, in days",
    )
    verify.add_argument(
        "--system-severity",
        metavar="N",
        type=int,
        help="severity of the audit.scrubbed records",
    )
    verify.add_argument(
        "--require-signatures",
        action="store_true",
        help="every block and checkpoint must be signed by a trusted key",
    )
    verify.add_argument(
        "--require-anchor",
        action="store_true",
        help="fail unless a trusted checkpoint names a block of the bundle",
    )
    verify.add_argument("--json", action="store_true", help="print the report as JSON")
    return parser


def _days(value: str) -> timedelta:
    try:
        days = float(value)
    except ValueError:
        days = math.nan
    if not math.isfinite(days) or days < 0:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not a number of days at or above 0"
        )
    try:
        return timedelta(days=days)
    except OverflowError:
        raise argparse.ArgumentTypeError(f"{value!r} days is too long") from None


def _retention(value: str) -> tuple[int, timedelta | None]:
    severity, sep, limit = value.partition("=")
    try:
        level = int(severity)
    except ValueError:
        sep = ""
    if not sep:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not SEV=DAYS, with an integer severity"
        )
    # KEEP never drops the severity; to a verifier it is forever, as None.
    return level, None if limit.strip().upper() == "KEEP" else _days(limit)


def _keys(path: Path) -> SignatureVerifier:
    try:
        from audit_trail.integrity._keys import KeyVerifier
    except ImportError:
        raise _InputError(
            "checking signatures needs the cryptography package; install "
            "sqlalchemy-audit-trail[integrity]"
        ) from None
    vkeys = [
        line.strip()
        for line in _read(path).splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not vkeys:
        raise _InputError(f"{path} holds no key")
    try:
        return KeyVerifier(vkeys)
    except ValueError as exc:
        raise _InputError(f"{path}: {exc}") from None


def _history(name: str) -> KeyHistory:
    path = Path(name)
    try:
        value = json.loads(_read(path))
    except (ValueError, RecursionError):
        raise _InputError(f"{path} is not JSON") from None
    try:
        return history_from_mapping(value)
    except ValueError as exc:
        raise _InputError(f"{path}: {exc}") from None


def _checkpoint(path: Path) -> str:
    """The note of a checkpoint file: of an audit chain, or of a ledger chain."""
    from audit_trail.ledger._checkpoint import LedgerCheckpoint

    note = _read(path)
    try:
        Checkpoint.from_note(note)
    except NoteError as exc:
        try:
            LedgerCheckpoint.from_note(note)
        except NoteError:
            raise _InputError(f"{path} is not a checkpoint: {exc}") from None
    return note


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _InputError(f"cannot read {path}: {exc}") from None


def _print_text(
    name: str, report: VerificationReport | LedgerReport, out: TextIO
) -> None:
    unit = "block" if isinstance(report, VerificationReport) else "entry"
    print(
        f"{name}: {report.status} ({report.anchor}), verified to {unit} "
        f"{report.verified_to}",
        file=out,
    )
    for label, findings in (("FAIL", report.failures), ("NOTE", report.notes)):
        for finding in findings:
            print(f"{label} {_line(finding)}", file=out)


def _line(finding: Finding | LedgerFinding) -> str:
    where = " ".join(
        f"{name}={value}"
        for name, value in dataclasses.asdict(finding).items()
        if name not in ("kind", "detail", "root") and value is not None
    )
    return f"{finding.kind}{' ' + where if where else ''}: {finding.detail}"


def _print_json(report: VerificationReport | LedgerReport, out: TextIO) -> None:
    def findings(items: Sequence[Finding | LedgerFinding]) -> list[dict[str, Any]]:
        return [
            {
                k: str(v) if isinstance(v, uuid.UUID) else v
                for k, v in dataclasses.asdict(f).items()
                if v is not None
            }
            for f in items
        ]

    anchor = report.anchor or Anchor.UNANCHORED
    json.dump(
        {
            "status": report.status.value,
            "anchor": anchor.value,
            "verified_to": report.verified_to,
            "failures": findings(report.failures),
            "notes": findings(report.notes),
        },
        out,
        indent=2,
    )
    out.write("\n")
