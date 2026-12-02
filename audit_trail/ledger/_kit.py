"""The restore kit of a ledger checkpoint: what a host keeps off the database.

After a restore to a size below a checkpoint's, ``record_restore`` needs
three things the restored database no longer holds: the signed note, the
erasure journal it commits to, and consistency proofs taken before the
restore (``_restore``: the proven-shared prefix). A restore kit keeps the
three of one checkpoint together, as one JSON document::

    {"checkpoint": "<the signed note>",
     "journal": {"chain": ..., "erasures": [...], "size": 42, "v": 1},
     "proof": [{"new_root": "<base64>", "new_size": 42,
                "old_root": "<base64>", "old_size": 30,
                "path": ["<base64>", ...]}],
     "v": 1}

- ``checkpoint``: the signed checkpoint note (``LedgerCheckpoint.to_note``).
- ``journal``: the journal the note's journal line commits to, in the
  members of its canonical form (``LedgerJournal``), or ``null`` when the
  note has no journal line.
- ``proof``: the consistency proof steps, in order, each from ``old_size``
  to ``new_size`` of the chain's tree, the last ending at the note's size
  and root, or ``[]``. ``prepare_checkpoint`` and ``record_checkpoint``
  return one step, from the newest checkpoint recorded before.
- ``v``: 1.

``to_json`` writes the ``canonical`` JSON of it; ``from_json`` reads any
JSON text of that shape. Base64 is standard, with padding.

Nothing in a kit is trusted for being in it: ``record_restore`` checks the
note's signatures, the journal against the note's commitment, and the proof
from the restored tree's root to the note's root. The kit only checks that
its parts belong together. It holds no payload, no salt and no key. Nothing
here imports SQLAlchemy.
"""

from __future__ import annotations

import hmac
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import b64, decode_canonical, is_int
from audit_trail.integrity._note import NoteError
from audit_trail.ledger._checkpoint import LedgerCheckpoint
from audit_trail.ledger._display import readable_repr
from audit_trail.ledger._journal import LedgerJournal, journal_from_value
from audit_trail.ledger._tree import ConsistencyProof

KIT_VERSION = 1
"""Value of ``v`` in a restore kit."""

_KEYS = frozenset({"checkpoint", "journal", "proof", "v"})
_STEP_KEYS = frozenset({"new_root", "new_size", "old_root", "old_size", "path"})


@dataclass(frozen=True)
class RestoreKit:
    """A checkpoint's signed note, journal and consistency proof, together.

    Keep ``to_json()`` off the database, next to the backups, after each
    checkpoint is signed (``PreparedCheckpoint.kit``,
    ``RecordedCheckpoint.kit``). After a restore, give the newest kit to
    ``record_restore(kit=...)``.

    A kit's journal covers the erasures up to its checkpoint's size only:
    an erasure made after the newest kit comes back on a restore, and
    ``record_restore`` does not report it. After erasures, take a
    checkpoint with a journal and keep its new kit, and keep a log of
    erasures off the database, to erase again after a restore.

    Attributes:
        checkpoint: The signed checkpoint.
        journal: The journal its journal line commits to, or ``None`` when
            it has none.
        proof: Consistency proof steps of the checkpoint's chain, each
            starting where the one before ends, the last at the
            checkpoint's size and root; empty when there is none.

    Raises:
        ValueError: The parts do not belong together: the journal is
            missing, extra, or not the one the note commits to; a step is
            of another chain, does not hold between the roots it carries,
            does not start where the one before ends, or the last does not
            end at the checkpoint.
    """

    checkpoint: LedgerCheckpoint
    journal: LedgerJournal | None = None
    proof: tuple[ConsistencyProof, ...] = ()

    def __repr__(self) -> str:
        return readable_repr(self)

    def __post_init__(self) -> None:
        checkpoint = self.checkpoint
        if not isinstance(checkpoint, LedgerCheckpoint):
            raise ValueError("checkpoint is a LedgerCheckpoint")
        _check_journal(checkpoint, self.journal)
        steps = tuple(self.proof)
        object.__setattr__(self, "proof", steps)
        _check_steps(checkpoint, steps)

    def to_json(self) -> str:
        """The kit as canonical JSON text."""
        journal = None if self.journal is None else json.loads(self.journal.to_json())
        return canonical(
            {
                "checkpoint": self.checkpoint.to_note(),
                "journal": journal,
                "proof": [_step_form(step) for step in self.proof],
                "v": KIT_VERSION,
            }
        ).decode()

    @classmethod
    def from_json(cls, text: str) -> RestoreKit:
        """Read a kit back from its JSON text.

        Signatures, the journal's commitment and the proof are checked as
        the constructor checks them, not trusted: ``record_restore`` checks
        them against the keys and the chain.

        Raises:
            ValueError: The text is not a restore kit, or its parts do not
                belong together.
        """
        if not isinstance(text, str):
            raise TypeError("a restore kit is read from its JSON text")
        try:
            value: Any = json.loads(text)
            if not isinstance(value, dict) or set(value) != _KEYS:
                raise ValueError("unexpected fields")
            if not is_int(value["v"]) or value["v"] != KIT_VERSION:
                raise ValueError("unknown kit version")
            note = value["checkpoint"]
            if not isinstance(note, str):
                raise ValueError("checkpoint is not a note")
            checkpoint = LedgerCheckpoint.from_note(note)
            journal = (
                None
                if value["journal"] is None
                else journal_from_value(value["journal"])
            )
            if not isinstance(value["proof"], list):
                raise ValueError("proof is not a list")
            steps = tuple(_step(checkpoint.chain, item) for item in value["proof"])
            return cls(checkpoint, journal, steps)
        except (ValueError, TypeError, KeyError, AttributeError, NoteError) as exc:
            raise ValueError(f"not a restore kit: {exc}") from None


def kit_of(
    checkpoint: LedgerCheckpoint,
    journal: LedgerJournal | None,
    proof: ConsistencyProof | Iterable[ConsistencyProof] | None,
) -> RestoreKit:
    """A kit of one checkpoint, from what ``prepare_checkpoint`` returned."""
    if proof is None:
        steps: tuple[ConsistencyProof, ...] = ()
    elif isinstance(proof, ConsistencyProof):
        steps = (proof,)
    else:
        steps = tuple(proof)
    return RestoreKit(checkpoint, journal, steps)


def _check_journal(checkpoint: LedgerCheckpoint, journal: object) -> None:
    if journal is None:
        if checkpoint.journal is not None:
            raise ValueError(
                "the checkpoint commits to a journal; the kit must carry it"
            )
        return
    if not isinstance(journal, LedgerJournal):
        raise ValueError("journal is a LedgerJournal or None")
    if checkpoint.journal is None:
        raise ValueError("the checkpoint commits to no journal")
    if journal.chain != checkpoint.chain or journal.size != checkpoint.size:
        raise ValueError(
            f"the journal is of chain {journal.chain!r} at size {journal.size}, not "
            f"of the checkpoint's {checkpoint.chain!r} at {checkpoint.size}"
        )
    if not hmac.compare_digest(journal.commitment, checkpoint.journal):
        raise ValueError(
            "the journal is not the one the checkpoint's journal line commits to"
        )


def _check_steps(
    checkpoint: LedgerCheckpoint, steps: tuple[ConsistencyProof, ...]
) -> None:
    previous: ConsistencyProof | None = None
    for step in steps:
        if not isinstance(step, ConsistencyProof):
            raise ValueError("proof steps are ConsistencyProof values")
        if step.chain != checkpoint.chain:
            raise ValueError(f"a proof step is of chain {step.chain!r}")
        if not is_int(step.old_size) or not 1 <= step.old_size < step.new_size:
            raise ValueError("a proof step does not go up from a size of at least 1")
        if previous is not None and (
            step.old_size != previous.new_size
            or not hmac.compare_digest(step.old_root, previous.new_root)
        ):
            raise ValueError("a proof step does not start where the one before ends")
        if not step.verify(step.old_root, step.new_root):
            raise ValueError(
                f"the proof step from size {step.old_size} to {step.new_size} "
                "does not hold between its roots"
            )
        previous = step
    if previous is not None and (
        previous.new_size != checkpoint.size
        or not hmac.compare_digest(previous.new_root, checkpoint.root)
    ):
        raise ValueError(
            f"the proof ends at size {previous.new_size}, not at the checkpoint's "
            f"size {checkpoint.size} and root"
        )


def _step_form(step: ConsistencyProof) -> dict[str, Any]:
    return {
        "new_root": b64(step.new_root),
        "new_size": step.new_size,
        "old_root": b64(step.old_root),
        "old_size": step.old_size,
        "path": [b64(h) for h in step.path],
    }


def _step(chain: str, item: object) -> ConsistencyProof:
    if not isinstance(item, dict) or set(item) != _STEP_KEYS:
        raise ValueError("a proof step has unexpected fields")
    old_size, new_size = item["old_size"], item["new_size"]
    if not is_int(old_size) or not is_int(new_size):
        raise ValueError("a proof step's sizes are integers")
    path = item["path"]
    if not isinstance(path, list):
        raise ValueError("a proof step's path is a list")
    return ConsistencyProof(
        chain,
        old_size,
        new_size,
        _hash(item["old_root"]),
        _hash(item["new_root"]),
        tuple(_hash(h) for h in path),
    )


def _hash(value: object) -> bytes:
    digest = decode_canonical(value) if isinstance(value, str) else None
    if digest is None or len(digest) != 32:
        raise ValueError("a hash is the canonical base64 of 32 bytes")
    return digest
