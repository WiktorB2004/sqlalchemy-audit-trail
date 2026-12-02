"""The ledger verifier's body and config checks, without a database."""

from __future__ import annotations

import base64
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest

from audit_trail.integrity._canonical import canonical
from audit_trail.ledger import ChainConfig, Entry, LedgerFailure
from audit_trail.ledger._entry import INCARNATION_STARTED, RESTORED, encode_entry
from audit_trail.ledger._verify import (
    ENTRY_CHECKS,
    StoredEntry,
    config_of,
    incarnation_open,
    is_int64,
    read_body,
)

DIGEST = base64.b64encode(bytes(range(32))).decode()


def body(**changes: Any) -> dict[str, Any]:
    return {
        "actor": None,
        "attributes": {},
        "commitments": {},
        "declared_at": "2026-12-02T10:00:00.000000Z",
        "id": str(uuid.UUID(int=1)),
        "type": "note.added",
        "type_version": 1,
        **changes,
    }


def edited(old: str, new: str, **changes: Any) -> bytes:
    encoded = canonical(body(**changes)).decode()
    assert encoded.count(old) == 1
    return encoded.replace(old, new).encode()


def kinds(raw: bytes) -> list[LedgerFailure]:
    return [kind for kind, _detail in read_body(raw)[1]]


def test_an_encoded_entry_reads_back_without_problems() -> None:
    encoded = encode_entry(
        Entry(
            "note.added",
            attributes={"a": [1, 2.5, "ż"], "b": None},
            payload={"name": "Ada"},
            actor="u1",
            declared_at=datetime(2026, 12, 2, tzinfo=UTC),
        )
    )
    parsed, problems = read_body(encoded.body)
    assert problems == []
    assert parsed is not None
    assert set(parsed.commitments) == {"name"}
    assert parsed.declared_at == datetime(2026, 12, 2, tzinfo=UTC)


@pytest.mark.parametrize(
    "raw",
    [
        b"\xff",
        b"[]",
        b"{}",
        canonical({**body(), "extra": 1}),
        canonical(body(actor=1)),
        canonical(body(attributes=[])),
        canonical(body(commitments={"Name": DIGEST})),
        canonical(body(commitments={"name": 1})),
        canonical(body(commitments={"name": "AAAA"})),
        canonical(body(commitments={"name": DIGEST[:-1]})),
        canonical(body(declared_at=1)),
        canonical(body(id="nope")),
        canonical(body(type="1abc")),
        canonical(body(type_version=0)),
        canonical(body(type_version=True)),
        edited('"type_version":1', '"type_version":1e999999999'),
        edited('"type_version":1', '"type_version":1.5'),
        # Integers have no fraction or exponent; timestamps one form.
        edited('"type_version":1', '"type_version":1e0'),
        edited('"type_version":1', '"type_version":1.0'),
        edited("10:00:00.000000Z", "10:00:00Z"),
        edited("10:00:00.000000Z", "10:00:00.000000+00:00"),
        edited("10:00:00.000000Z", "23:59:60.000000Z"),
        edited('"declared_at":"', '"declared_at":" '),
        # A UUID is hyphenated, without braces or a prefix.
        edited('"id":"00000000', '"id":"{00000000'),
        canonical(body(id=uuid.UUID(int=0xABC).hex)),
        # Base64 is read strictly.
        canonical(body(commitments={"name": DIGEST[:10] + " " + DIGEST[10:]})),
    ],
)
def test_a_malformed_body(raw: bytes) -> None:
    parsed, problems = read_body(raw)
    assert parsed is None
    assert [kind for kind, _ in problems] == [LedgerFailure.MALFORMED_ENTRY]


@pytest.mark.parametrize(
    "raw",
    [
        edited('"attributes":{}', '"attributes":{"a": 1}'),
        edited('"attributes":{}', '"attributes":{"b":1,"a":2}'),
        edited('"attributes":{}', '"attributes":{"a":1e0}'),
        edited('"attributes":{}', '"attributes":{"a":-0}'),
        edited('"attributes":{}', '"attributes":{"a":"\\u00e9"}'),
        canonical(body(id=str(uuid.UUID(int=0xABC)).upper())),
        canonical(body(commitments={"name": DIGEST[:-2] + "B="})),
        b" " + canonical(body()),
    ],
)
def test_a_non_canonical_body(raw: bytes) -> None:
    parsed, problems = read_body(raw)
    assert parsed is not None
    assert problems
    assert {kind for kind, _ in problems} == {LedgerFailure.NON_CANONICAL}


def test_config_of_takes_exactly_a_config() -> None:
    config = ChainConfig(("A", "B"), ("t.x",), "app.ok", False)
    assert config_of(config.as_dict()) == config
    refused: list[object] = [
        None,
        [],
        {**config.as_dict(), "extra": 1},
        {**config.as_dict(), "reason_codes": ["ledger.x"]},
        {**config.as_dict(), "reason_codes": "A"},
        {**config.as_dict(), "reason_codes": ["A", "A"]},
        {**config.as_dict(), "detect_restores": 1},
        {**config.as_dict(), "precondition": 5},
    ]
    for attributes in refused:
        assert config_of(attributes) is None


def test_every_package_type_has_the_reserved_prefix() -> None:
    assert all(name.startswith("ledger.") for name in ENTRY_CHECKS)


@pytest.mark.parametrize(
    ("value", "fits"),
    [
        (0, True),
        (2**63 - 1, True),
        (-(2**63), True),
        (2**63, False),
        (-(2**63) - 1, False),
        (2**64, False),
        (True, False),
        (1.0, False),
    ],
)
def test_integers_read_fit_64_bits(value: object, fits: bool) -> None:
    assert is_int64(value) is fits


def stored(seq: int, incarnation: int, type_: str = "note.added") -> StoredEntry:
    when = datetime(2026, 12, 2, tzinfo=UTC)
    return StoredEntry(
        seq,
        incarnation,
        uuid.UUID(int=seq),
        type_,
        1,
        when,
        None,
        when,
        {},
        b"",
        b"",
        (),
    )


@pytest.mark.parametrize(
    ("started", "restored", "open_"),
    [
        pytest.param(None, None, False, id="never-started"),
        pytest.param(None, (4, 2), False, id="started-by-restored"),
        pytest.param((4, 2), None, True, id="detected"),
        pytest.param((4, 2), (5, 2), False, id="detected-and-restored"),
        pytest.param((4, 2), (3, 1), True, id="restored-before"),
        pytest.param((2, 1), None, False, id="detected-before"),
        pytest.param((2, 1), (5, 2), False, id="restored-after-detected-before"),
    ],
)
def test_incarnation_open(
    started: tuple[int, int] | None, restored: tuple[int, int] | None, open_: bool
) -> None:
    """Whether a ledger.restored after entry 6, in incarnation 2, may explain
    its incarnation, from the newest incarnation_started and restored."""
    assert (
        incarnation_open(
            stored(6, 2),
            None if started is None else stored(*started, INCARNATION_STARTED),
            None if restored is None else stored(*restored, RESTORED),
        )
        is open_
    )
