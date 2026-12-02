"""The erasure journal of a ledger checkpoint.

A restore brings back the payload an erasure deleted, and loses the
``ledger.erased`` receipts written after the backup. A checkpoint can
commit to the receipts of its chain up to its size, so that after a restore
the erasures can be applied again from a journal the host kept, trusted
through the signed checkpoint (``record_restore``).

The journal lists every ``ledger.erased`` receipt with a ``seq`` at most the
checkpoint's ``size``, all incarnations together. Each names the erased
entry and the receipt, nothing else: no payload value and no salt. Its
canonical form is the ``canonical`` JSON of::

    {"chain": "<chain>",
     "erasures": [{"entry_id": "<uuid>", "incarnation": 1,
                   "reason_code": "RETENTION", "receipt": 17,
                   "receipt_id": "<uuid>", "seq": 5}, ...],
     "size": 42,
     "v": 1}

``erasures`` is sorted by ``receipt``, the receipt's ``seq``. ``entry_id``,
``incarnation``, ``seq`` and ``reason_code`` are the receipt's attributes
(the erased entry and the reason), ``receipt_id`` its own ``entry_id``. A
receipt ``record_restore`` re-applied has a fifth attribute, ``reapplies``,
which the journal does not carry: it lists that receipt as any other. A
receipt whose attributes are not those four, and maybe ``reapplies``
(which ``verify`` fails as ``MALFORMED_ENTRY``), is left out, the same way
wherever a journal is built.

Its commitment is::

    SHA-256("sqlalchemy-audit-trail/ledger-journal/v1" || 0x00 || form)

and a checkpoint states it in its journal line (``_checkpoint``). The receipts
up to a size never change once appended, so the journal of a size is fixed:
``erasure_journal`` (``_anchor``) builds the same one at any later time,
until a restore.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import NAMESPACE, is_int
from audit_trail.ledger import _names as _schema
from audit_trail.ledger._entry import REAPPLIES

if TYPE_CHECKING:
    from audit_trail.ledger._verify import StoredEntry

JOURNAL_VERSION = 1
"""Value of ``v`` in a ledger journal."""

JOURNAL_CONTEXT = f"{NAMESPACE}ledger-journal/v{JOURNAL_VERSION}"
"""The domain tag of the journal commitment, and the key of the journal line."""

RECEIPT_KEYS = frozenset({"entry_id", "incarnation", "reason_code", "seq"})
"""The attributes of a ``ledger.erased`` receipt, besides ``reapplies``."""


@dataclass(frozen=True, order=True)
class JournalErasure:
    """One receipt of a journal, ordered by its ``seq``.

    Attributes:
        receipt: The receipt's ``seq``.
        receipt_id: The receipt's ``entry_id``.
        entry_id: The erased entry's ``entry_id``.
        incarnation: The erased entry's incarnation.
        seq: The erased entry's ``seq``.
        reason_code: The reason code of the erasure.
    """

    receipt: int
    receipt_id: uuid.UUID
    entry_id: uuid.UUID
    incarnation: int
    seq: int
    reason_code: str

    def __post_init__(self) -> None:
        if not all(is_int(v) for v in (self.receipt, self.incarnation, self.seq)):
            raise ValueError("receipt, incarnation and seq are integers")
        if not all(isinstance(v, uuid.UUID) for v in (self.receipt_id, self.entry_id)):
            raise ValueError("receipt_id and entry_id are UUIDs")
        if not isinstance(self.reason_code, str):
            raise ValueError("reason_code is text")

    def _form(self) -> dict[str, object]:
        return {
            "entry_id": str(self.entry_id),
            "incarnation": self.incarnation,
            "reason_code": self.reason_code,
            "receipt": self.receipt,
            "receipt_id": str(self.receipt_id),
            "seq": self.seq,
        }


def journal_erasure(receipt: StoredEntry) -> JournalErasure | None:
    """The journal item of a stored ``ledger.erased`` entry; ``None`` when its
    attributes are not exactly a receipt's."""
    attributes = receipt.attributes
    if not isinstance(attributes, dict) or set(attributes) - {REAPPLIES} != (
        RECEIPT_KEYS
    ):
        return None
    target = attributes["entry_id"]
    try:
        entry_id = uuid.UUID(target) if isinstance(target, str) else None
    except ValueError:
        entry_id = None
    if entry_id is None or str(entry_id) != target:
        return None
    incarnation, seq = attributes["incarnation"], attributes["seq"]
    reason = attributes["reason_code"]
    if not (is_int(incarnation) and is_int(seq) and isinstance(reason, str)):
        return None
    return JournalErasure(
        receipt.seq, receipt.entry_id, entry_id, incarnation, seq, reason
    )


@dataclass(frozen=True)
class LedgerJournal:
    """The receipts of a chain up to a size: what a checkpoint commits to.

    Keep its text (``to_json``) with the signed checkpoint, off the
    database: after a restore, it is what ``record_restore`` erases again.

    Attributes:
        chain: The chain.
        size: The checkpoint's size: every receipt with a ``seq`` up to it.
        erasures: The receipts, by ``receipt``.

    Raises:
        ValueError: A field is invalid, a receipt is above ``size``, or two
            have the same ``seq``.
    """

    chain: str
    size: int
    erasures: tuple[JournalErasure, ...] = ()

    def __post_init__(self) -> None:
        _schema.check_chain(self.chain)
        if not is_int(self.size) or self.size < 0:
            raise ValueError("size is an integer of at least 0")
        erasures = tuple(sorted(self.erasures))
        if any(not isinstance(e, JournalErasure) for e in erasures):
            raise ValueError("erasures are JournalErasure values")
        receipts = [e.receipt for e in erasures]
        if len(set(receipts)) != len(receipts):
            raise ValueError("two erasures have the same receipt seq")
        if receipts and not 1 <= receipts[0] <= receipts[-1] <= self.size:
            raise ValueError(f"a receipt is not in [1, {self.size}]")
        object.__setattr__(self, "erasures", erasures)

    def to_json(self) -> str:
        """The canonical form."""
        return self._canonical().decode()

    @property
    def commitment(self) -> bytes:
        """The SHA-256 commitment a checkpoint's journal line states."""
        return journal_commitment(self._canonical())

    def _canonical(self) -> bytes:
        return canonical(
            {
                "chain": self.chain,
                "erasures": [e._form() for e in self.erasures],
                "size": self.size,
                "v": JOURNAL_VERSION,
            }
        )

    @classmethod
    def from_json(cls, text: str) -> LedgerJournal:
        """Read a journal back from ``to_json``.

        Raises:
            ValueError: The text is not a journal in its canonical form.
        """
        try:
            value: Any = json.loads(text)
            journal = _journal(value)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise ValueError(f"not a ledger journal: {exc}") from None
        if journal.to_json() != text:
            raise ValueError("not a ledger journal: the text is not canonical")
        return journal


def journal_commitment(form: bytes) -> bytes:
    """``SHA-256(JOURNAL_CONTEXT || 0x00 || form)``."""
    return hashlib.sha256(JOURNAL_CONTEXT.encode() + b"\x00" + form).digest()


def journal_from_value(value: object) -> LedgerJournal:
    """A journal from the parsed JSON of its canonical form.

    Raises:
        ValueError: The value is not a journal.
    """
    try:
        return _journal(value)
    except (TypeError, KeyError, AttributeError) as exc:
        raise ValueError(f"not a ledger journal: {exc}") from None


def _journal(value: object) -> LedgerJournal:
    if not isinstance(value, dict) or set(value) != {"chain", "erasures", "size", "v"}:
        raise ValueError("unexpected fields")
    if value["v"] != JOURNAL_VERSION or not is_int(value["v"]):
        raise ValueError("unknown journal version")
    erasures = []
    for item in value["erasures"]:
        if not isinstance(item, dict) or set(item) != {
            "entry_id",
            "incarnation",
            "reason_code",
            "receipt",
            "receipt_id",
            "seq",
        }:
            raise ValueError("an erasure has unexpected fields")
        erasures.append(
            JournalErasure(
                item["receipt"],
                uuid.UUID(item["receipt_id"]),
                uuid.UUID(item["entry_id"]),
                item["incarnation"],
                item["seq"],
                item["reason_code"],
            )
        )
    return LedgerJournal(value["chain"], value["size"], tuple(erasures))


def journal_of(chain: str, size: int, receipts: Iterable[StoredEntry]) -> LedgerJournal:
    """The journal of ``receipts`` with a ``seq`` up to ``size``."""
    items = (journal_erasure(r) for r in receipts if r.seq <= size)
    return LedgerJournal(chain, size, tuple(i for i in items if i is not None))
