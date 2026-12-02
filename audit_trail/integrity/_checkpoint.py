"""Checkpoints: the head of the chain, signed, for keeping off the database.

A checkpoint states which block was the head of the chain
at a moment. Kept where whoever can rewrite the database cannot reach it, it
lets ``verify`` catch a chain rewritten or cut short since (``CHAIN_MISMATCH``
and ``TRUNCATED``).

Its text is the library's own statement, then the application's extension
lines, if any:

    sqlalchemy-audit-trail/checkpoint/v1
    {"block_hash":"<base64>","chain":"<uuid>","incarnation":1,...}
    example/assurance: high

The statement is a fixed block of lines, versioned by its first line. In
version 1 it is two lines, the second being the ``canonical`` JSON of ``{v,
chain, seq, block_hash, xid_to, sealed_at, incarnation}``. ``incarnation``
is the one the chain was in when the checkpoint was taken: a fork explains a
checkpoint only from an incarnation before its own, never one taken after
it. A new field of the package means a new statement version, with its own
first line and its own number of lines; readers accept every version up to
theirs, so a checkpoint keeps reading after an upgrade. Version 2 adds a
third line, the commitment of an erasure journal (``_journal``)::

    sqlalchemy-audit-trail/checkpoint/v2
    {"block_hash":"<base64>","chain":"<uuid>","incarnation":1,...}
    {"erasure_journal":"<base64>"}

A checkpoint without a journal is still written as version 1, byte for
byte as before. The lines after the statement belong to the application
(``export_checkpoint``'s ``extensions``): signed with the rest of the text,
never read by ``verify``. Each is at most 1024 bytes of UTF-8 and reads as
what it says: not empty or whitespace only, without control, format,
private-use or unassigned characters, invisible letters or line breaks, and
not starting with ``sqlalchemy-audit-trail/`` in any case, which is reserved
for the package. A reader keeps accepting the other lines 0.5.0 wrote
(``check_extension(..., reading=True)``), so its signed notes still
read and verify; it refuses the reserved prefix in any case, as a writer
does.

It travels as a C2SP signed note (``_note``), so existing note tooling can
check the signatures. It is not a C2SP tlog-checkpoint: the head is a hash
chain, not a Merkle tree over the blocks, so there is no tree size and no
consistency proof; tlog-checkpoint calls extension lines NOT RECOMMENDED
because log monitors cannot audit them, a concern of that format, not of
this one. A checkpoint exported without a key is the text alone.
"""

from __future__ import annotations

import copy
import json
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass, fields, replace
from datetime import datetime
from typing import Any

from audit_trail.integrity._block import FORMAT_VERSION
from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import (
    NAMESPACE,
    b64,
    context,
    decode_strict,
    is_int,
    parse_rfc3339,
    rfc3339,
)
from audit_trail.integrity._note import (
    Note,
    NoteError,
    NoteSignature,
    add_signatures,
    parse_note,
    verify_note,
)
from audit_trail.integrity._sign import SignatureVerifier, Signer

HEADER = context("checkpoint").decode()
"""First line of a version 1 statement: a checkpoint without a journal."""

HEADER_V2 = "sqlalchemy-audit-trail/checkpoint/v2"
"""First line of a version 2 statement: one that commits to an erasure journal."""

RESERVED_PREFIX = NAMESPACE
"""Extension lines may not start with this: such lines are the package's."""

MAX_EXTENSION_LENGTH = 1024
"""Most UTF-8 bytes in one extension line."""

_FIELDS = ("block_hash", "chain", "incarnation", "sealed_at", "seq", "v", "xid_to")


@dataclass(frozen=True)
class Checkpoint:
    """A checkpoint of the chain.

    Attributes:
        chain: The chain id.
        seq: The block it names, a ``checkpoint`` block when exported.
        block_hash: That block's hash.
        xid_to: The ``xid`` the chain was sealed up to (exclusive) then.
        sealed_at: When the block was written, as the database had it.
        incarnation: The incarnation of the chain then: 1 before any fork,
            then the number of the newest fork block's.
        signatures: The note's signature lines; empty when unsigned.
        extensions: The application's lines after the statement, signed
            with it, in order; see ``export_checkpoint``'s ``extensions``
            for what a line may hold.
        journal: The commitment of an erasure journal
            (``ErasureJournal.commitment``), 32 bytes; ``None`` for a
            checkpoint without one, written as a version 1 statement.

    Raises:
        ValueError: An extension line is not valid, or ``journal`` is not
            32 bytes.
    """

    chain: str
    seq: int
    block_hash: bytes
    xid_to: int
    sealed_at: datetime
    incarnation: int = 1
    signatures: tuple[NoteSignature, ...] = ()
    extensions: tuple[str, ...] = ()
    journal: bytes | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "extensions", check_extensions(self.extensions))
        if self.journal is not None and (
            not isinstance(self.journal, bytes) or len(self.journal) != 32
        ):
            raise ValueError("journal is the 32-byte commitment of an erasure journal")

    @property
    def text(self) -> str:
        """The note text: the statement, then the extension lines."""
        statement = canonical(
            {
                "v": FORMAT_VERSION,
                "chain": self.chain,
                "seq": self.seq,
                "block_hash": b64(self.block_hash),
                "xid_to": self.xid_to,
                "sealed_at": rfc3339(self.sealed_at),
                "incarnation": self.incarnation,
            }
        )
        if self.journal is None:
            lines = [HEADER, statement.decode(), *self.extensions]
        else:
            journal = canonical({"erasure_journal": b64(self.journal)}).decode()
            lines = [HEADER_V2, statement.decode(), journal, *self.extensions]
        return "".join(line + "\n" for line in lines)

    @property
    def note(self) -> Note:
        """The checkpoint as a note."""
        return Note(self.text, self.signatures)

    def to_note(self) -> str:
        """The signed note to store; the text alone when unsigned."""
        return str(self.note)

    def signed(self, signers: Iterable[Signer]) -> Checkpoint:
        """The checkpoint with a signature by each of ``signers`` added."""
        note = add_signatures(self.note, signers)
        return _replace_signatures(self, note.signatures)

    def verify(self, verifier: SignatureVerifier) -> list[str]:
        """Check the signatures; the ``key_id`` of each that verified.

        Raises:
            NoteError: ``BAD_SIGNATURE`` or ``UNKNOWN_KEY``.
        """
        return verify_note(self.note, verifier)

    @classmethod
    def from_note(cls, note: str) -> Checkpoint:
        """Read a checkpoint back from ``to_note``.

        Signatures are read, not checked; ``verify`` checks them, with the
        keys trusted for it.

        Raises:
            NoteError: ``MALFORMED``: not a note, its statement is not one of
                a known version, or an extension line is one no version
                could write (``check_extension(..., reading=True)``).
        """
        parsed = parse_note(note)
        lines = parsed.text[:-1].split("\n")
        reader = _VERSIONS.get(lines[0])
        if reader is None:
            raise _malformed("the first line is not a known statement version")
        size, read = reader
        if len(lines) < size:
            raise _malformed("the statement is cut short")
        extensions = tuple(lines[size:])
        try:
            statement = read(lines[:size])
            for line in extensions:
                check_extension(line, reading=True)
        except ValueError as exc:
            if isinstance(exc, NoteError):
                raise
            raise _malformed(str(exc)) from None
        checkpoint = _unchecked(statement, extensions=extensions)
        if checkpoint.text != parsed.text:
            raise NoteError("MALFORMED", "the checkpoint statement is not canonical")
        return _replace_signatures(checkpoint, parsed.signatures)


def check_extension(line: str, *, reading: bool = False) -> None:
    """Refuse a line an application may not add to a checkpoint.

    An extension line is text of at most ``MAX_EXTENSION_LENGTH`` UTF-8
    bytes that reads as what it says. It is refused when it:

    - is empty, or only whitespace (a lone space, for example);
    - has a control character (C0, DEL or C1), a line or paragraph
      separator, a surrogate or a format character (Unicode ``Cf``: bidi
      overrides such as U+202E, zero-width characters, the soft hyphen),
      which hide or reorder text in a log or a terminal;
    - has a private-use (``Co``) or unassigned (``Cn``, in the Unicode
      version of the running Python) code point, which shows as nothing
      or as whatever a font makes of it;
    - has an invisible letter: U+115F, U+1160, U+3164 and U+FFA0 (the
      Hangul fillers) or U+2800 (the braille blank);
    - starts with ``RESERVED_PREFIX`` in any case
      (``SQLAlchemy-Audit-Trail/``, for example).

    ``reading`` checks a line read back from a note instead, by the
    rules 0.5.0 wrote under: non-empty, no ``Cc``, ``Cf``, ``Cs``, ``Zl`` or
    ``Zp`` character, and not starting with ``RESERVED_PREFIX``, in any
    case, as above. A line 0.5.0 could sign still reads, so its notes keep
    verifying, unless it starts with the reserved prefix in another case.

    Raises:
        ValueError: The line is not one.
    """
    if not isinstance(line, str) or not line:
        raise ValueError("an extension line is non-empty text")
    refused = _REFUSED_0_5 if reading else _REFUSED
    if any(unicodedata.category(c) in refused for c in line):
        raise ValueError(
            f"extension line {line!r} has a control, format, private-use or "
            "unassigned character or a line break"
        )
    if len(line.encode()) > MAX_EXTENSION_LENGTH:
        raise ValueError(
            f"an extension line is at most {MAX_EXTENSION_LENGTH} bytes of UTF-8"
        )
    if line.casefold().startswith(RESERVED_PREFIX):
        raise ValueError(
            f"extension line {line!r} starts with {RESERVED_PREFIX}, which is "
            "reserved for the package"
        )
    if reading:
        return
    if line.isspace():
        raise ValueError(f"extension line {line!r} is only whitespace")
    if any(c in INVISIBLE_LETTERS for c in line):
        raise ValueError(f"extension line {line!r} has an invisible letter")


INVISIBLE_LETTERS = frozenset("\u115f\u1160\u3164\uffa0\u2800")
"""Letters and symbols that render as blank space, refused in extension lines."""

_REFUSED_0_5 = frozenset(("Cc", "Cf", "Cs", "Zl", "Zp"))
"""Unicode categories an extension line could not hold in 0.5.0."""

_REFUSED = _REFUSED_0_5 | {"Co", "Cn"}
"""Unicode categories an extension line may not hold."""


def check_extensions(lines: Iterable[str]) -> tuple[str, ...]:
    """The extension lines as a tuple, each checked (``check_extension``).

    Raises:
        ValueError: A line is not valid, or ``lines`` is a single string.
    """
    if isinstance(lines, str):
        raise ValueError("extensions is a list of lines, not one string")
    checked = tuple(lines)
    for line in checked:
        check_extension(line)
    return checked


def _replace_signatures(
    checkpoint: Checkpoint, signatures: tuple[NoteSignature, ...]
) -> Checkpoint:
    return _unchecked(checkpoint, signatures=signatures)


def _unchecked(checkpoint: Checkpoint, **changes: Any) -> Checkpoint:
    """``checkpoint`` with ``changes``, without checking the extension lines again.

    A checkpoint read from a note may hold lines only 0.5.0 could write;
    adding a signature to it must not refuse them.
    """
    names = {field.name for field in fields(Checkpoint)}
    if not names.issuperset(changes):
        raise TypeError(f"not Checkpoint fields: {sorted(set(changes) - names)}")
    changed = copy.copy(checkpoint)
    for name, value in changes.items():
        object.__setattr__(changed, name, value)
    return changed


def _malformed(why: str) -> NoteError:
    return NoteError("MALFORMED", f"not a checkpoint: {why}")


def _statement_v1(lines: list[str]) -> Checkpoint:
    """The checkpoint of a version 1 statement: the header and one JSON line."""
    try:
        fields: Any = json.loads(lines[1])
    except ValueError:
        raise _malformed("the statement is not JSON") from None
    if not isinstance(fields, dict) or sorted(fields) != list(_FIELDS):
        raise _malformed("the statement has other fields")
    if fields["v"] != FORMAT_VERSION:
        raise _malformed("unknown format version")
    chain, seq, xid_to = fields["chain"], fields["seq"], fields["xid_to"]
    incarnation = fields["incarnation"]
    if not isinstance(chain, str) or not all(
        is_int(value) for value in (seq, xid_to, incarnation)
    ):
        raise _malformed("chain, seq, xid_to or incarnation has the wrong type")
    block_hash = decode_strict(fields["block_hash"], 32)
    sealed_at = parse_rfc3339(fields["sealed_at"])
    if block_hash is None or sealed_at is None or seq < 1 or incarnation < 1:
        raise _malformed("block_hash, sealed_at, seq or incarnation is invalid")
    return Checkpoint(chain, seq, block_hash, xid_to, sealed_at, incarnation)


def _statement_v2(lines: list[str]) -> Checkpoint:
    """The checkpoint of a version 2 statement: version 1's, then the journal."""
    checkpoint = _statement_v1(lines[:2])
    try:
        fields: Any = json.loads(lines[2])
    except ValueError:
        raise _malformed("the journal line is not JSON") from None
    if not isinstance(fields, dict) or sorted(fields) != ["erasure_journal"]:
        raise _malformed("the journal line has other fields")
    journal = decode_strict(fields["erasure_journal"], 32)
    if journal is None:
        raise _malformed("the journal commitment is invalid")
    return replace(checkpoint, journal=journal)


_VERSIONS: dict[str, tuple[int, Callable[[list[str]], Checkpoint]]] = {
    HEADER: (2, _statement_v1),
    HEADER_V2: (3, _statement_v2),
}
"""Statement readers by first line: the number of lines, and the reader.

Every version ever written stays here; a new one is added, never edited.
"""
