"""The erasure journal's canonical form, the version 2 checkpoint statement
that commits to it, and scrub reason codes."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from audit_trail import privacy
from audit_trail.integrity._checkpoint import HEADER, HEADER_V2, Checkpoint
from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._journal import ErasedRow, Erasure, ErasureJournal
from audit_trail.integrity._note import NoteError

VECTOR_DIR = Path(__file__).parent.parent / "fixtures" / "integrity" / "vectors"
NOTES: dict[str, Any] = json.loads((VECTOR_DIR / "notes.json").read_text())
KEY = NOTES["keys"][0]
GOLDEN = NOTES["checkpoint"]

CHAIN = "6f1c2a4e-5b3d-4c7e-9a8b-0d1e2f3a4b5c"
LEAF = bytes(range(32))
BLOCK = bytes(range(32, 64))
GENESIS = bytes(range(64, 96))


def journal() -> ErasureJournal:
    return ErasureJournal(
        CHAIN,
        datetime(2026, 11, 1, tzinfo=UTC),
        ((1, GENESIS), (4, BLOCK)),
        (
            Erasure(
                812,
                datetime(2026, 11, 30, 12, 0, tzinfo=UTC),
                40,
                ("legal_request",),
                (
                    ErasedRow("transaction", 3, 640, ("actor",), 4, LEAF),
                    ErasedRow(
                        "activity",
                        17,
                        640,
                        ("payload", "label", "changes", "actor"),
                        4,
                        LEAF,
                    ),
                ),
            ),
        ),
    )


def base() -> Checkpoint:
    return Checkpoint.from_note(GOLDEN["unsigned_note"])


def test_the_canonical_form() -> None:
    text = journal().to_json()
    assert text == (
        '{"blocks":[[1,"QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8="],'
        '[4,"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="]],'
        '"chain":"6f1c2a4e-5b3d-4c7e-9a8b-0d1e2f3a4b5c",'
        '"erasures":[{"erased_at":"2026-11-30T12:00:00.000000Z",'
        '"reasons":["legal_request"],"rows":['
        '{"groups":["actor","changes","label","payload"],"id":17,'
        '"leaf":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","seq":4,'
        '"table":"activity","xid":640},'
        '{"groups":["actor"],"id":3,'
        '"leaf":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","seq":4,'
        '"table":"transaction","xid":640}],"severity":40,"xid":812}],'
        '"since":"2026-11-01T00:00:00.000000Z","v":1}'
    )
    expected = hashlib.sha256(
        b"sqlalchemy-audit-trail/erasure-journal/v1\x00" + text.encode()
    ).digest()
    assert journal().commitment == expected


def test_the_journal_round_trips() -> None:
    text = journal().to_json()
    assert ErasureJournal.from_json(text) == journal()
    assert ErasureJournal.from_json(text).to_json() == text


@pytest.mark.parametrize(
    "text",
    [
        "{}",
        "[]",
        "not json",
        '{"v":2,"chain":"x","since":null,"blocks":[],"erasures":[]}',
    ],
)
def test_a_text_that_is_no_journal_is_refused(text: str) -> None:
    with pytest.raises(ValueError, match="not an erasure journal"):
        ErasureJournal.from_json(text)


def test_a_journal_that_is_not_canonical_is_refused() -> None:
    text = journal().to_json().replace('"v":1', '"v": 1')
    with pytest.raises(ValueError, match="canonical"):
        ErasureJournal.from_json(text)


def test_rows_must_name_the_stated_blocks() -> None:
    with pytest.raises(ValueError, match="blocks are the genesis block"):
        replace(journal(), blocks=((4, BLOCK),))
    with pytest.raises(ValueError, match="blocks are the genesis block"):
        replace(journal(), blocks=((1, GENESIS), (4, BLOCK), (5, BLOCK)))


@pytest.mark.parametrize(
    ("table", "groups"),
    [
        ("activity", ("label",)),
        ("activity", ("changes", "label")),
        ("activity", ()),
        ("activity", ("salt",)),
        ("transaction", ("label",)),
        ("other", ("actor",)),
    ],
)
def test_a_row_must_be_one_a_scrub_erases(table: str, groups: tuple[str, ...]) -> None:
    with pytest.raises(ValueError, match="groups a scrub erases"):
        ErasedRow(table, 1, 1, groups, None, LEAF)


# -- the version 2 statement -------------------------------------------------------


def test_without_a_journal_the_statement_stays_version_1() -> None:
    assert base().journal is None
    assert base().text == GOLDEN["text"]
    assert base().text.startswith(HEADER + "\n")
    key = Ed25519Signer.from_seed(KEY["name"], bytes.fromhex(KEY["seed"]))
    assert base().signed([key]).to_note() == GOLDEN["signed_note"]


def test_a_journal_makes_a_version_2_statement() -> None:
    commitment = journal().commitment
    checkpoint = replace(base(), journal=commitment, extensions=("example/a: b",))
    lines = checkpoint.text.splitlines()
    assert lines[0] == HEADER_V2
    assert lines[1] == GOLDEN["text"].splitlines()[1]
    assert json.loads(lines[2]) == {
        "erasure_journal": base64.b64encode(commitment).decode()
    }
    assert lines[3:] == ["example/a: b"]
    assert len(lines) == 4


def test_a_version_2_note_round_trips_and_verifies() -> None:
    key = Ed25519Signer.from_seed(KEY["name"], bytes.fromhex(KEY["seed"]))
    checkpoint = replace(base(), journal=journal().commitment).signed([key])
    read = Checkpoint.from_note(checkpoint.to_note())
    assert read == checkpoint
    assert read.journal == journal().commitment
    assert read.extensions == ()
    assert read.verify(Ed25519Verifier([KEY["vkey"]])) == [KEY["key_id"]]
    tampered = checkpoint.to_note().replace(
        read.text.splitlines()[2],
        replace(base(), journal=bytes(32)).text.splitlines()[2],
    )
    with pytest.raises(NoteError) as info:
        Checkpoint.from_note(tampered).verify(Ed25519Verifier([KEY["vkey"]]))
    assert info.value.reason == "BAD_SIGNATURE"


@pytest.mark.parametrize(
    "third",
    [
        '{"erasure_journal":"AAAA"}',
        '{"erasure_journal":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","x":1}',
        "not json",
    ],
)
def test_a_malformed_journal_line_is_refused(third: str) -> None:
    statement = GOLDEN["text"].splitlines()[1]
    text = f"{HEADER_V2}\n{statement}\n{third}\n"
    with pytest.raises(NoteError) as info:
        Checkpoint.from_note(text)
    assert info.value.reason == "MALFORMED"


def test_a_version_2_statement_cut_short_is_refused() -> None:
    statement = GOLDEN["text"].splitlines()[1]
    with pytest.raises(NoteError, match="cut short"):
        Checkpoint.from_note(f"{HEADER_V2}\n{statement}\n")


def test_a_journal_commitment_is_32_bytes() -> None:
    with pytest.raises(ValueError, match="32-byte"):
        replace(base(), journal=b"short")


# -- reasons -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reason", ["retention", "legal_request", "entered-in-error", "a", "x.y_2"]
)
def test_a_reason_code_is_accepted(reason: str) -> None:
    privacy.check_reason(reason)


@pytest.mark.parametrize(
    "reason",
    [
        "",
        "Retention",
        "1st",
        "asked by phone",
        "x" * 65,
        "retention\n",
        "audit.restore_reapply",
        "zażółć",
    ],
)
def test_a_reason_that_is_not_a_code_is_refused(reason: str) -> None:
    with pytest.raises(ValueError, match="reason"):
        privacy.check_reason(reason)


@pytest.mark.parametrize(
    "blocks",
    [
        (("2", BLOCK), (1, GENESIS)),
        ((1, GENESIS), (4, "not bytes")),
        ((1, GENESIS, 0),),
        ((1, GENESIS), (1, GENESIS)),
    ],
)
def test_invalid_blocks_are_a_value_error(blocks: Any) -> None:
    with pytest.raises(ValueError, match="distinct"):
        replace(journal(), blocks=blocks)
