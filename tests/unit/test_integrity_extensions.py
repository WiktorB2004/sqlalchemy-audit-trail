"""Checkpoint extension lines: the application's lines after the statement.

The statement is a fixed block of lines, versioned by its first line; the
lines after it are the application's, signed with it. 0.4.0 checkpoints,
the golden ``notes.json`` ones, still read and verify.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from audit_trail.integrity._checkpoint import (
    HEADER,
    MAX_EXTENSION_LENGTH,
    RESERVED_PREFIX,
    Checkpoint,
    check_extension,
)
from audit_trail.integrity._codec import context
from audit_trail.integrity._ecdsa import EcdsaP256Signer
from audit_trail.integrity._ed25519 import Ed25519Signer, Ed25519Verifier
from audit_trail.integrity._keys import KeyVerifier
from audit_trail.integrity._note import NoteError
from audit_trail.integrity._sign import BLOCK_SIGNATURE_CONTEXT

VECTOR_DIR = Path(__file__).parent.parent / "fixtures" / "integrity" / "vectors"
NOTES: dict[str, Any] = json.loads((VECTOR_DIR / "notes.json").read_text())
VECTOR: dict[str, Any] = json.loads((VECTOR_DIR / "extensions.json").read_text())
KEY = NOTES["keys"][0]
GOLDEN = NOTES["checkpoint"]


def signer() -> Ed25519Signer:
    return Ed25519Signer.from_seed(KEY["name"], bytes.fromhex(KEY["seed"]))


def verifier() -> Ed25519Verifier:
    return Ed25519Verifier([KEY["vkey"]])


def base() -> Checkpoint:
    return Checkpoint.from_note(GOLDEN["unsigned_note"])


@pytest.mark.parametrize("name", ["unsigned_note", "signed_note", "cosigned_note"])
def test_a_0_4_0_checkpoint_still_reads_and_verifies(name: str) -> None:
    checkpoint = Checkpoint.from_note(GOLDEN[name])
    assert checkpoint.extensions == ()
    assert checkpoint.text == GOLDEN["text"]
    assert checkpoint.to_note() == GOLDEN[name]
    if name != "unsigned_note":
        assert checkpoint.verify(verifier()) == [KEY["key_id"]]


def test_without_extensions_the_text_is_unchanged() -> None:
    assert replace(base(), extensions=()).text == GOLDEN["text"]
    assert base().signed([signer()]).to_note() == GOLDEN["signed_note"]


def test_the_extension_vector() -> None:
    checkpoint = replace(base(), extensions=tuple(VECTOR["extensions"]))
    assert checkpoint.text == VECTOR["text"]
    assert checkpoint.text.startswith(GOLDEN["text"])
    assert (
        checkpoint.text.removeprefix(GOLDEN["text"]).splitlines()
        == (VECTOR["extensions"])
    )
    assert checkpoint.signed([signer()]).to_note() == VECTOR["signed_note"]


def test_extensions_round_trip_through_the_note() -> None:
    checkpoint = Checkpoint.from_note(VECTOR["signed_note"])
    assert checkpoint.extensions == tuple(VECTOR["extensions"])
    assert checkpoint.seq == 3
    assert checkpoint.to_note() == VECTOR["signed_note"]
    assert checkpoint.verify(verifier()) == [KEY["key_id"]]


def test_a_list_of_extensions_is_kept_as_a_tuple() -> None:
    lines = ["example/assurance: high"]
    checkpoint = replace(base(), extensions=lines)  # type: ignore[arg-type]
    assert checkpoint.extensions == ("example/assurance: high",)


@pytest.mark.parametrize(
    "change",
    [
        ("example/assurance: high", "example/assurance: low"),
        ("example/assurance: high\n", ""),
        ("example/assurance: high\n", "example/assurance: high\nexample/x: y\n"),
    ],
    ids=["changed", "removed", "added"],
)
def test_a_changed_extension_line_breaks_the_signature(
    change: tuple[str, str],
) -> None:
    tampered = VECTOR["signed_note"].replace(*change, 1)
    checkpoint = Checkpoint.from_note(tampered)
    with pytest.raises(NoteError) as info:
        checkpoint.verify(verifier())
    assert info.value.reason == "BAD_SIGNATURE"


def test_extensions_are_signed_by_p256_and_mixed_keys() -> None:
    p256 = EcdsaP256Signer.generate("audit.example/p256")
    checkpoint = replace(base(), extensions=("example/assurance: high",))
    note = checkpoint.signed([signer(), p256]).to_note()
    parsed = Checkpoint.from_note(note)
    assert parsed.extensions == ("example/assurance: high",)
    both = KeyVerifier([KEY["vkey"], p256.vkey])
    assert parsed.verify(both) == [KEY["key_id"], p256.key_id]


BAD_LINES = [
    "",
    "a\tb",
    "a\x7fb",
    "a\x85b",
    "a\u2028b",
    "a\u2029b",
    "example/ok: \u202egnp.exe",
    "example/ok: a\u200bb",
    "\ufeffexample/bom: x",
    "x" * (MAX_EXTENSION_LENGTH + 1),
    "\u00e9" * (MAX_EXTENSION_LENGTH // 2 + 1),
    "sqlalchemy-audit-trail/journal: x",
    "sqlalchemy-audit-trail/checkpoint/v1",
]
BAD_IDS = [
    "empty",
    "tab",
    "DEL",
    "C1",
    "line separator",
    "paragraph separator",
    "bidi override",
    "zero-width space",
    "byte order mark",
    "too long",
    "too many bytes",
    "reserved",
    "reserved header",
]


@pytest.mark.parametrize("line", BAD_LINES, ids=BAD_IDS)
def test_an_invalid_extension_line_is_refused(line: str) -> None:
    with pytest.raises(ValueError, match=r"extension line"):
        check_extension(line)
    with pytest.raises(ValueError, match=r"extension line"):
        replace(base(), extensions=(line,))


@pytest.mark.parametrize(
    "line",
    [
        "x" * MAX_EXTENSION_LENGTH,
        "example/note: caf\u00e9 \u2014 ok",
        " padded ",
        "audit-trail/note: an app may use this prefix",
    ],
    ids=["longest", "unicode", "spaces", "audit-trail prefix"],
)
def test_a_valid_extension_line_is_kept(line: str) -> None:
    check_extension(line)
    note = replace(base(), extensions=(line,)).signed([signer()]).to_note()
    assert Checkpoint.from_note(note).extensions == (line,)


def test_extensions_must_be_lines_not_one_string() -> None:
    with pytest.raises(ValueError, match="not one string"):
        replace(base(), extensions="example/a: b")  # type: ignore[arg-type]


WRITTEN_BY_0_5 = [
    "\u3164",
    "example/blank: \u3164",
    "example/blank: \u115f",
    "example/blank: \u1160",
    "example/blank: \uffa0",
    "example/blank: \u2800",
    " ",
    "   ",
    "\u3000",
    "example/private: \ue000",
    "example/private: \U000f0000",
    "example/unassigned: \u0378",
    "example/unassigned: \U0010fffe",
    "SQLAlchemy-Audit-Trail/journal: x",
    "SQLALCHEMY-AUDIT-TRAIL/checkpoint/v1",
    "\u017fqlalchemy-audit-trail/x",
]
"""Lines 0.5.0 signed that are refused now when a checkpoint is built."""
WRITTEN_BY_0_5_IDS = [
    "Hangul filler alone",
    "Hangul filler",
    "Hangul choseong filler",
    "Hangul jungseong filler",
    "halfwidth Hangul filler",
    "braille blank",
    "lone space",
    "spaces",
    "ideographic space",
    "private use",
    "supplementary private use",
    "unassigned",
    "noncharacter",
    "reserved, mixed case",
    "reserved header, upper case",
    "reserved, long s",
]


@pytest.mark.parametrize("line", WRITTEN_BY_0_5, ids=WRITTEN_BY_0_5_IDS)
def test_a_line_that_does_not_read_as_what_it_says_is_refused(line: str) -> None:
    with pytest.raises(ValueError, match=r"extension line"):
        check_extension(line)
    with pytest.raises(ValueError, match=r"extension line"):
        replace(base(), extensions=(line,))


@pytest.mark.parametrize("line", WRITTEN_BY_0_5, ids=WRITTEN_BY_0_5_IDS)
def test_a_line_0_5_0_could_sign_still_reads(line: str) -> None:
    check_extension(line, reading=True)
    checkpoint = Checkpoint.from_note(GOLDEN["text"] + line + "\n")
    assert checkpoint.extensions == (line,)
    assert checkpoint.text == GOLDEN["text"] + line + "\n"


def test_a_0_5_0_note_with_such_lines_still_verifies() -> None:
    vector = VECTOR["read_only"]
    checkpoint = Checkpoint.from_note(vector["signed_note"])
    assert checkpoint.extensions == tuple(vector["extensions"])
    assert checkpoint.to_note() == vector["signed_note"]
    assert checkpoint.verify(verifier()) == [KEY["key_id"]]
    for line in vector["extensions"]:
        with pytest.raises(ValueError, match=r"extension line"):
            check_extension(line)


def test_a_0_5_0_note_with_such_lines_can_be_cosigned() -> None:
    p256 = EcdsaP256Signer.generate("audit.example/p256")
    note = Checkpoint.from_note(VECTOR["read_only"]["signed_note"]).signed([p256])
    parsed = Checkpoint.from_note(note.to_note())
    both = KeyVerifier([KEY["vkey"], p256.vkey])
    assert parsed.verify(both) == [KEY["key_id"], p256.key_id]
    assert parsed.extensions == tuple(VECTOR["read_only"]["extensions"])


def test_a_read_checkpoint_rebuilt_with_such_lines_is_refused() -> None:
    checkpoint = Checkpoint.from_note(VECTOR["read_only"]["signed_note"])
    with pytest.raises(ValueError, match=r"extension line"):
        replace(checkpoint, signatures=())


@pytest.mark.parametrize("line", [line for line in BAD_LINES if line])
def test_a_note_with_an_invalid_extension_line_is_malformed(line: str) -> None:
    text = GOLDEN["text"] + line + "\n"
    with pytest.raises(NoteError) as info:
        Checkpoint.from_note(text)
    assert info.value.reason == "MALFORMED"


@pytest.mark.parametrize(
    "text",
    [
        "sqlalchemy-audit-trail/checkpoint/v1\n",
        "sqlalchemy-audit-trail/checkpoint/v9\n" + GOLDEN["text"].split("\n")[1] + "\n",
        "example/assurance: high\n" + GOLDEN["text"],
    ],
    ids=["cut short", "unknown version", "line before the statement"],
)
def test_a_statement_of_no_known_version_is_malformed(text: str) -> None:
    with pytest.raises(NoteError) as info:
        Checkpoint.from_note(text)
    assert info.value.reason == "MALFORMED"


def test_the_reserved_prefix_covers_every_package_line() -> None:
    assert HEADER.startswith(RESERVED_PREFIX)
    assert context("anything").decode().startswith(RESERVED_PREFIX)
    assert BLOCK_SIGNATURE_CONTEXT.decode().startswith(RESERVED_PREFIX)
