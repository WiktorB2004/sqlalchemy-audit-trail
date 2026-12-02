"""Ledger checkpoints: a head of a chain incarnation, as a C2SP tlog-checkpoint.

The note text is a C2SP tlog-checkpoint body (https://c2sp.org/tlog-checkpoint)::

    audit.example.org/ledger/box-1/i1
    42
    3q2+7w...base64 of the 32-byte root...=
    sqlalchemy-audit-trail/ledger-journal/v1 Xk1...base64 commitment...=
    example/assurance: high

- **Origin**, the first line: ``<host origin>/<chain>/i<incarnation>``. The
  host origin is the host's, a schema-less URL such as
  ``audit.example.org/ledger``: 1 to ``MAX_ORIGIN_LENGTH`` printable ASCII
  characters with no space and no ``+``, not ending in ``/``. The chain
  name holds no ``/``, so the last two ``/`` split the origin. Naming the
  incarnation, two incarnations never sign the same origin with different
  trees.
- **Size**, the second line: the tree size, in decimal without leading
  zeros, at least 1.
- **Root**, the third line: the RFC 6962 root of the chain's first ``size``
  entries, in standard base64 with padding, canonical.
- **The journal line**, optional, the fourth: ``JOURNAL_CONTEXT``, a space,
  and the base64 of the erasure journal's commitment (``_journal``).
- **Extension lines**, the host's, after it: each is checked as integrity's
  checkpoint extension lines are (``check_extension``), and none may start
  with ``sqlalchemy-audit-trail/``, in any case.

The journal line is a field of the package, not an extension line: the
package writes it, reads it, and checks it against the chain's receipts
(``record_checkpoint``, ``verify``), and ``record_restore`` erases again
only what it commits to. It starts with the package's reserved prefix,
which no extension line can, so a host line can neither be taken for it
nor pass for a journal the package did not check. A checkpoint without a
journal has no such line.

The checkpoint travels as a C2SP signed note (``integrity._note``), signed
by the host's ``Signer`` over the text.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace

from audit_trail.integrity._checkpoint import check_extension, check_extensions
from audit_trail.integrity._codec import NAMESPACE, b64, decode_canonical, is_int
from audit_trail.integrity._note import (
    Note,
    NoteError,
    NoteSignature,
    add_signatures,
    parse_note,
    verify_note,
)
from audit_trail.integrity._sign import SignatureVerifier, Signer
from audit_trail.ledger import _names as _schema
from audit_trail.ledger._display import readable_repr
from audit_trail.ledger._journal import JOURNAL_CONTEXT

MAX_ORIGIN_LENGTH = 200
"""Most characters in a host origin."""

MAX_INCARNATION = 2**31 - 1
"""The largest incarnation, the ``integer`` the state row stores."""

_HOST_ORIGIN = re.compile(r"[\x21-\x2a\x2c-\x7e]+")
_ORIGIN = re.compile(
    r"(?P<host>[\x21-\x2a\x2c-\x7e]+)/(?P<chain>"
    + _schema.CHAIN_PATTERN[1:-1]
    + r")/i(?P<incarnation>[1-9][0-9]{0,9})"
)
_SIZE = re.compile(r"[1-9][0-9]{0,17}")


def check_host_origin(origin: str) -> None:
    """Refuse a host origin that cannot start a checkpoint origin.

    Raises:
        ValueError: It is not 1 to ``MAX_ORIGIN_LENGTH`` printable ASCII
            characters without space or ``+``, or it ends in ``/``.
    """
    if (
        not isinstance(origin, str)
        or len(origin) > MAX_ORIGIN_LENGTH
        or not _HOST_ORIGIN.fullmatch(origin)
        or origin.endswith("/")
    ):
        raise ValueError(
            f"a host origin is 1 to {MAX_ORIGIN_LENGTH} printable ASCII "
            "characters without space or '+', not ending in '/', such as "
            "'audit.example.org/ledger'"
        )


def checkpoint_origin(host_origin: str, chain: str, incarnation: int) -> str:
    """``<host origin>/<chain>/i<incarnation>``, each part checked.

    Raises:
        ValueError: A part is invalid.
    """
    check_host_origin(host_origin)
    _schema.check_chain(chain)
    if not is_int(incarnation) or not 1 <= incarnation <= MAX_INCARNATION:
        raise ValueError(f"an incarnation is an integer in [1, {MAX_INCARNATION}]")
    return f"{host_origin}/{chain}/i{incarnation}"


def split_origin(origin: str) -> tuple[str, str, int]:
    """``(host origin, chain, incarnation)`` of a checkpoint origin.

    Raises:
        ValueError: It is not ``<host origin>/<chain>/i<incarnation>``.
    """
    match = _ORIGIN.fullmatch(origin) if isinstance(origin, str) else None
    if match is None or int(match["incarnation"]) > MAX_INCARNATION:
        raise ValueError("the origin is not <host origin>/<chain>/i<incarnation>")
    host = match["host"]
    check_host_origin(host)
    return host, match["chain"], int(match["incarnation"])


@dataclass(frozen=True)
class LedgerCheckpoint:
    """A checkpoint of a ledger chain: origin, size and root, maybe signed.

    Attributes:
        origin: ``<host origin>/<chain>/i<incarnation>``.
        size: The tree size, at least 1.
        root: The RFC 6962 root of the first ``size`` entries, 32 bytes.
        journal: The commitment of the erasure journal at ``size``
            (``LedgerJournal.commitment``), 32 bytes, or ``None``.
        extensions: The host's lines after the statement, signed with it.
        signatures: The note's signature lines; empty when unsigned.

    Raises:
        ValueError: A field is invalid.
    """

    origin: str
    size: int
    root: bytes
    journal: bytes | None = None
    extensions: tuple[str, ...] = ()
    signatures: tuple[NoteSignature, ...] = ()

    def __repr__(self) -> str:
        return readable_repr(self)

    def __post_init__(self) -> None:
        split_origin(self.origin)
        if not is_int(self.size) or not 1 <= self.size < 10**18:
            raise ValueError("size is an integer of at least 1")
        if not isinstance(self.root, bytes) or len(self.root) != 32:
            raise ValueError("root is 32 bytes")
        if self.journal is not None and (
            not isinstance(self.journal, bytes) or len(self.journal) != 32
        ):
            raise ValueError("journal is the 32-byte commitment of a ledger journal")
        object.__setattr__(self, "extensions", check_extensions(self.extensions))
        object.__setattr__(self, "signatures", tuple(self.signatures))

    @property
    def host_origin(self) -> str:
        """The host's part of the origin."""
        return split_origin(self.origin)[0]

    @property
    def chain(self) -> str:
        """The chain the origin names."""
        return split_origin(self.origin)[1]

    @property
    def incarnation(self) -> int:
        """The incarnation the origin names."""
        return split_origin(self.origin)[2]

    @property
    def text(self) -> str:
        """The note text: origin, size, root, journal line, extension lines."""
        lines = [self.origin, str(self.size), b64(self.root)]
        if self.journal is not None:
            lines.append(journal_line(self.journal))
        lines.extend(self.extensions)
        return "".join(line + "\n" for line in lines)

    @property
    def note(self) -> Note:
        """The checkpoint as a note."""
        return Note(self.text, self.signatures)

    def to_note(self) -> str:
        """The signed note to keep and record; the text alone when unsigned."""
        return str(self.note)

    def signed(self, signers: Iterable[Signer]) -> LedgerCheckpoint:
        """The checkpoint with a signature by each of ``signers`` added.

        Raises:
            NoteError: ``MALFORMED``: a signer's key signed it already.
        """
        return replace(self, signatures=add_signatures(self.note, signers).signatures)

    def verify(self, verifier: SignatureVerifier) -> list[str]:
        """Check the signatures; the ``key_id`` of each that verified.

        Raises:
            NoteError: ``BAD_SIGNATURE``, ``UNKNOWN_KEY``, or ``MALFORMED``
                for two signatures of one known key.
        """
        return verify_note(self.note, verifier)

    @classmethod
    def from_note(cls, note: str) -> LedgerCheckpoint:
        """Read a checkpoint from its note, signed or not.

        Signatures are read, not checked; ``verify`` checks them.

        Raises:
            NoteError: ``MALFORMED``: not a note, or not a ledger checkpoint
                in the form ``text`` writes.
        """
        parsed = parse_note(note)
        lines = parsed.text[:-1].split("\n")
        if len(lines) < 3:
            raise _malformed("it has no origin, size and root lines")
        origin, size, root = lines[:3]
        rest = lines[3:]
        journal = None
        if rest and rest[0].casefold().startswith(NAMESPACE):
            journal = read_journal_line(rest[0])
            rest = rest[1:]
        try:
            split_origin(origin)
            for line in rest:
                check_extension(line)
        except ValueError as exc:
            raise _malformed(str(exc)) from None
        digest = decode_canonical(root)
        if not _SIZE.fullmatch(size) or digest is None or len(digest) != 32:
            raise _malformed("the size or the root line is invalid")
        checkpoint = cls(origin, int(size), digest, journal, tuple(rest))
        if checkpoint.text != parsed.text:  # pragma: no cover - by construction
            raise _malformed("the text is not in its canonical form")
        return replace(checkpoint, signatures=parsed.signatures)


def journal_line(commitment: bytes) -> str:
    """The journal line of a commitment."""
    return f"{JOURNAL_CONTEXT} {b64(commitment)}"


def read_journal_line(line: str) -> bytes:
    """The commitment a journal line states.

    Raises:
        NoteError: ``MALFORMED``: the line is not a journal line.
    """
    key, space, encoded = line.partition(" ")
    digest = decode_canonical(encoded) if space else None
    if key != JOURNAL_CONTEXT or digest is None or len(digest) != 32:
        raise _malformed(
            "a line starting with the package's prefix is not its journal line"
        )
    return digest


def _malformed(why: str) -> NoteError:
    return NoteError("MALFORMED", f"not a ledger checkpoint: {why}")
