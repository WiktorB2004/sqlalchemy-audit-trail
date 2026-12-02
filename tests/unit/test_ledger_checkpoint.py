"""Ledger checkpoint statements and erasure journals, without a database."""

from __future__ import annotations

import base64
import hashlib
import uuid
from dataclasses import replace

import pytest

from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._note import NoteError
from audit_trail.ledger import (
    JournalErasure,
    LedgerCheckpoint,
    LedgerJournal,
    checkpoint_origin,
)
from audit_trail.ledger._checkpoint import journal_line, split_origin

ROOT = bytes(range(32))
SIGNER = Ed25519Signer.from_seed("audit.example.org/officer", bytes(32))
ORIGIN = "audit.example.org/ledger/box-1/i3"


def erasure(receipt: int, seq: int) -> JournalErasure:
    return JournalErasure(
        receipt,
        uuid.UUID(int=receipt),
        uuid.UUID(int=1000 + seq),
        1,
        seq,
        "RETENTION",
    )


JOURNAL = LedgerJournal("box-1", 20, (erasure(17, 5), erasure(9, 2)))


def test_the_statement_is_a_tlog_checkpoint() -> None:
    checkpoint = LedgerCheckpoint(ORIGIN, 42, ROOT)
    assert checkpoint.text == (f"{ORIGIN}\n42\n{base64.b64encode(ROOT).decode()}\n")
    assert (checkpoint.host_origin, checkpoint.chain, checkpoint.incarnation) == (
        "audit.example.org/ledger",
        "box-1",
        3,
    )
    assert checkpoint.to_note() == checkpoint.text
    assert LedgerCheckpoint.from_note(checkpoint.text) == checkpoint


def test_the_journal_line_comes_before_the_extension_lines() -> None:
    checkpoint = LedgerCheckpoint(
        ORIGIN, 42, ROOT, journal=JOURNAL.commitment, extensions=("example/a: b",)
    )
    lines = checkpoint.text.split("\n")
    assert lines[3] == (
        "sqlalchemy-audit-trail/ledger-journal/v1 "
        + base64.b64encode(JOURNAL.commitment).decode()
    )
    assert lines[4:] == ["example/a: b", ""]
    signed = checkpoint.signed([SIGNER])
    note = signed.to_note()
    read = LedgerCheckpoint.from_note(note)
    assert read == signed
    assert read.verify(Ed25519Verifier([SIGNER.vkey])) == [SIGNER.key_id]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("box-1/i1\n1\n", id="short"),
        pytest.param(f"box-1/i1\n1\n{base64.b64encode(ROOT).decode()}\n", id="origin"),
        pytest.param(f"{ORIGIN}\n01\n{base64.b64encode(ROOT).decode()}\n", id="zero"),
        pytest.param(f"{ORIGIN}\n0\n{base64.b64encode(ROOT).decode()}\n", id="empty"),
        pytest.param(f"{ORIGIN}\n1\n{base64.b64encode(ROOT[:31]).decode()}\n", id="31"),
        pytest.param(
            f"{ORIGIN}\n1\n{base64.b64encode(ROOT).decode()}\n"
            "sqlalchemy-audit-trail/other/v1 x\n",
            id="reserved",
        ),
        pytest.param(
            f"{ORIGIN}\n1\n{base64.b64encode(ROOT).decode()}\n"
            "SQLAlchemy-Audit-Trail/ledger-journal/v1 "
            f"{base64.b64encode(ROOT).decode()}\n",
            id="journal-case",
        ),
        pytest.param(
            f"{ORIGIN}\n1\n{base64.b64encode(ROOT).decode()}\nexample/a\n"
            f"{journal_line(ROOT)}\n",
            id="journal-late",
        ),
        pytest.param(
            f"{ORIGIN}\n1\n{base64.b64encode(ROOT).decode()}\n"
            f"{journal_line(ROOT)}\n{journal_line(ROOT)}\n",
            id="journal-twice",
        ),
        pytest.param(
            f"{ORIGIN}\n1\n{base64.b64encode(ROOT).decode()}\n \n",
            id="blank-extension",
        ),
    ],
)
def test_a_note_that_is_not_a_ledger_checkpoint(text: str) -> None:
    with pytest.raises(NoteError, match="MALFORMED"):
        LedgerCheckpoint.from_note(text)


@pytest.mark.parametrize(
    ("host", "chain", "incarnation"),
    [
        ("", "box-1", 1),
        ("a b", "box-1", 1),
        ("a+b", "box-1", 1),
        ("a/", "box-1", 1),
        ("ż", "box-1", 1),
        ("a", "a/b", 1),
        ("a", "box-1", 0),
        ("a", "box-1", 2**31),
    ],
)
def test_origins_are_checked(host: str, chain: str, incarnation: int) -> None:
    with pytest.raises(ValueError, match=r"origin|chain|incarnation"):
        checkpoint_origin(host, chain, incarnation)


def test_an_origin_splits_at_its_last_two_slashes() -> None:
    origin = checkpoint_origin("example.org/a/i9", "i7", 12)
    assert origin == "example.org/a/i9/i7/i12"
    assert split_origin(origin) == ("example.org/a/i9", "i7", 12)
    for bad in ("box-1/i1", "a/box-1/i01", "a/box-1/1", "a//i1"):
        with pytest.raises(ValueError, match="origin"):
            split_origin(bad)


def test_a_checkpoint_checks_its_fields() -> None:
    with pytest.raises(ValueError, match="origin"):
        LedgerCheckpoint("box-1", 1, ROOT)
    with pytest.raises(ValueError, match="size"):
        LedgerCheckpoint(ORIGIN, 0, ROOT)
    with pytest.raises(ValueError, match="root"):
        LedgerCheckpoint(ORIGIN, 1, ROOT[:31])
    with pytest.raises(ValueError, match="journal"):
        LedgerCheckpoint(ORIGIN, 1, ROOT, journal=b"x")
    with pytest.raises(ValueError, match="reserved"):
        LedgerCheckpoint(ORIGIN, 1, ROOT, extensions=(journal_line(ROOT),))


def test_the_journal_form_and_commitment() -> None:
    form = (
        '{"chain":"box-1","erasures":['
        '{"entry_id":"00000000-0000-0000-0000-0000000003ea","incarnation":1,'
        '"reason_code":"RETENTION","receipt":9,'
        '"receipt_id":"00000000-0000-0000-0000-000000000009","seq":2},'
        '{"entry_id":"00000000-0000-0000-0000-0000000003ed","incarnation":1,'
        '"reason_code":"RETENTION","receipt":17,'
        '"receipt_id":"00000000-0000-0000-0000-000000000011","seq":5}'
        '],"size":20,"v":1}'
    )
    assert JOURNAL.to_json() == form
    assert (
        JOURNAL.commitment
        == hashlib.sha256(
            b"sqlalchemy-audit-trail/ledger-journal/v1\x00" + form.encode()
        ).digest()
    )
    assert LedgerJournal.from_json(form) == JOURNAL
    assert LedgerJournal("box-1", 0).to_json() == (
        '{"chain":"box-1","erasures":[],"size":0,"v":1}'
    )


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        '{"chain":"box-1","erasures":[],"size":0,"v":2}',
        '{"chain":"box-1","erasures":[],"size":0}',
        '{"v":1,"chain":"box-1","erasures":[],"size":0}',
        '{"chain":"box-1","erasures":[{}],"size":0,"v":1}',
        JOURNAL.to_json().replace('"size":20', '"size":16'),
    ],
)
def test_a_journal_text_that_is_not_one(text: str) -> None:
    with pytest.raises(ValueError, match="not a ledger journal"):
        LedgerJournal.from_json(text)


def test_a_journal_checks_its_fields() -> None:
    with pytest.raises(ValueError, match="same receipt"):
        LedgerJournal("box-1", 20, (erasure(9, 2), erasure(9, 3)))
    with pytest.raises(ValueError, match="not in"):
        LedgerJournal("box-1", 8, (erasure(9, 2),))
    with pytest.raises(ValueError, match="chain"):
        LedgerJournal("a b", 8)
    with pytest.raises(ValueError, match="UUID"):
        replace(erasure(9, 2), entry_id="x")  # type: ignore[arg-type]
