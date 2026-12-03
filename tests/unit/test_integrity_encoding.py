"""The canonical encoder and commitments of the integrity feature."""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Iterator
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from audit_trail.integrity._block import (
    activity_leaf_row,
    clear_data,
    transaction_leaf_row,
)
from audit_trail.integrity._canonical import (
    MAX_DEPTH,
    MAX_INT_DIGITS,
    CanonicalEncodingError,
    canonical,
    loads_exact,
)
from audit_trail.integrity._commit import (
    SALT_LENGTH,
    activity_groups,
    commitment,
    inet_text,
    leaf_hash,
    seal_columns,
    transaction_groups,
)

VECTORS = Path(__file__).parent.parent / "fixtures" / "integrity" / "vectors"


def load(name: str) -> Any:
    return json.loads((VECTORS / name).read_text())


CANONICAL = load("canonical.json")


@pytest.mark.parametrize(
    "case", CANONICAL["encode"], ids=[c["name"] for c in CANONICAL["encode"]]
)
def test_canonical_vectors(case: dict[str, str]) -> None:
    assert canonical(json.loads(case["input"])) == case["canonical"].encode()


@pytest.mark.parametrize(
    "case", CANONICAL["refuse"], ids=[c["name"] for c in CANONICAL["refuse"]]
)
def test_canonical_refusals(case: dict[str, str]) -> None:
    with pytest.raises(CanonicalEncodingError):
        canonical(json.loads(case["input"]))


def test_vectors_cover_the_edge_cases() -> None:
    # The plan's required cases are present, so the vectors stay meaningful.
    names = " ".join(c["name"] for c in CANONICAL["encode"])
    for needed in ("negative zero", "1e16", "supplementary plane", "U+E000"):
        assert needed in names


@pytest.fixture
def no_int_limit() -> Iterator[None]:
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)
    yield
    sys.set_int_max_str_digits(previous)


def test_int_digit_limit_is_pinned() -> None:
    # A fixed limit of the format: a change to it changes which values encode.
    assert MAX_INT_DIGITS == 4300


def test_int_digit_limit() -> None:
    assert canonical(10 ** (MAX_INT_DIGITS - 1)) == b"1" + b"0" * (MAX_INT_DIGITS - 1)
    with pytest.raises(CanonicalEncodingError, match="4300 digits"):
        canonical(10**MAX_INT_DIGITS)
    with pytest.raises(CanonicalEncodingError, match="4300 digits"):
        canonical(-(10**MAX_INT_DIGITS))


@pytest.mark.usefixtures("no_int_limit")
def test_int_digit_limit_holds_without_pythons_limit() -> None:
    with pytest.raises(CanonicalEncodingError, match="4300 digits"):
        canonical(10**MAX_INT_DIGITS)


def test_numbers_are_never_rounded() -> None:
    # Decimal.normalize() would round this to 28 digits.
    long = "1.2345678901234567890123456789012345678901"
    assert canonical(Decimal(long + "000")) == long.encode()
    assert canonical(Decimal("-0.000")) == b"0"
    assert canonical(Decimal("1E+3")) == b"1000"
    assert len(canonical(1e300)) == 301
    assert len(canonical(5e-324)) == 326


def test_decimal_digit_limit() -> None:
    assert canonical(Decimal(f"1E+{MAX_INT_DIGITS - 1}")) == canonical(
        10 ** (MAX_INT_DIGITS - 1)
    )
    # "0." and the fraction: 1 + (MAX_INT_DIGITS - 1) digits.
    assert len(canonical(Decimal(f"1E-{MAX_INT_DIGITS - 1}"))) == MAX_INT_DIGITS + 1
    # Trailing fraction zeros are not written, so they do not count.
    assert canonical(Decimal("1." + "0" * MAX_INT_DIGITS)) == b"1"
    for text in (f"1E+{MAX_INT_DIGITS}", f"-1E-{MAX_INT_DIGITS}", "1E+999999999"):
        with pytest.raises(CanonicalEncodingError, match="4300 digits"):
            canonical(Decimal(text))
    assert canonical(Decimal("0E+999999999")) == canonical(Decimal("-0E-9")) == b"0"


@pytest.fixture
def low_int_limit() -> Iterator[None]:
    # The lowest limit Python allows, as a host may set it.
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    yield
    sys.set_int_max_str_digits(previous)


@pytest.mark.usefixtures("low_int_limit")
def test_numbers_ignore_a_lowered_int_limit() -> None:
    with pytest.raises(ValueError, match="640"):
        str(10**MAX_INT_DIGITS // 10)  # the setting is in effect
    largest = 10**MAX_INT_DIGITS - 1
    assert canonical(largest) == b"9" * MAX_INT_DIGITS
    assert canonical(-largest) == b"-" + b"9" * MAX_INT_DIGITS
    assert canonical(10**640) == b"1" + b"0" * 640
    assert canonical([10 ** (MAX_INT_DIGITS - 1)]) == (
        b"[1" + b"0" * (MAX_INT_DIGITS - 1) + b"]"
    )
    decimal = "1." + "1" * (MAX_INT_DIGITS - 1)
    assert canonical(Decimal(decimal)) == decimal.encode()
    assert canonical(Decimal(f"1E+{MAX_INT_DIGITS - 1}")) == canonical(
        10 ** (MAX_INT_DIGITS - 1)
    )
    assert canonical(1e308) == canonical(Decimal("1E+308"))
    for refused in (10**MAX_INT_DIGITS, -(10**MAX_INT_DIGITS)):
        with pytest.raises(CanonicalEncodingError, match="4300 digits"):
            canonical(refused)
    with pytest.raises(CanonicalEncodingError, match="4300 digits"):
        canonical(Decimal(f"1E+{MAX_INT_DIGITS}"))
    assert sys.get_int_max_str_digits() == 640  # left as the host set it


@pytest.mark.usefixtures("low_int_limit")
def test_loads_exact_reads_every_digit() -> None:
    # Beyond a double: 40 significant digits, and an int past 2**53.
    text = '{"d": 0.1234567890123456789012345678901234567890, "i": 9007199254740993}'
    value = loads_exact(text)
    assert value == {
        "d": Decimal("0.1234567890123456789012345678901234567890"),
        "i": 9007199254740993,
    }
    assert canonical(value) == (
        b'{"d":0.123456789012345678901234567890123456789,"i":9007199254740993}'
    )
    assert canonical(json.loads(text)) != canonical(value)  # a double rounds
    # An int longer than the host's limit, read as an int all the same.
    long = "-" + "7" * MAX_INT_DIGITS
    (read,) = loads_exact(f"[{long}]")
    assert type(read) is int
    assert read == -(10**MAX_INT_DIGITS - 1) // 9 * 7
    assert canonical(read) == long.encode()
    assert type(loads_exact("1e2")) is Decimal
    assert canonical(loads_exact("-0.0")) == b"0"


def test_loads_exact_limits() -> None:
    # Past the digit limit: a Decimal, which the encoder refuses, not an int.
    too_long = loads_exact("1" + "0" * MAX_INT_DIGITS)
    assert type(too_long) is Decimal
    with pytest.raises(CanonicalEncodingError, match="4300 digits"):
        canonical(too_long)
    with pytest.raises(CanonicalEncodingError, match="nested"):
        loads_exact("[" * 100_000 + "]" * 100_000)
    with pytest.raises(ValueError, match="Expecting"):
        loads_exact("{")


def test_int_boundary_digits() -> None:
    for digits in (639, 640, 641, 642, MAX_INT_DIGITS):
        assert canonical(10**digits - 1) == b"9" * digits
        assert canonical(10 ** (digits - 1)) == b"1" + b"0" * (digits - 1)
    with pytest.raises(CanonicalEncodingError, match="4300 digits"):
        canonical(10**MAX_INT_DIGITS)


def _arrays(depth: int) -> list[object]:
    value: list[object] = []
    for _ in range(depth - 1):
        value = [value]
    return value


def _objects(depth: int) -> dict[str, object]:
    value: dict[str, object] = {}
    for _ in range(depth - 1):
        value = {"a": value}
    return value


def test_depth_limit_is_pinned() -> None:
    assert MAX_DEPTH == 256


def test_depth_limit() -> None:
    assert canonical(_arrays(MAX_DEPTH)) == b"[" * 256 + b"]" * 256
    assert canonical(_objects(MAX_DEPTH)).count(b"{") == 256
    # A scalar inside the 256th level is not refused: only containers count.
    around: object = 1
    for _ in range(MAX_DEPTH):
        around = [around]
    assert canonical(around) == b"[" * 256 + b"1" + b"]" * 256
    mixed: object = _objects(MAX_DEPTH // 2)
    for _ in range(MAX_DEPTH // 2):
        mixed = [mixed]
    assert canonical(mixed).count(b"[") == 128
    for refused in (
        _arrays(MAX_DEPTH + 1),
        _objects(MAX_DEPTH + 1),
        [_objects(MAX_DEPTH)],
        {"a": _arrays(MAX_DEPTH)},
        _arrays(10 * sys.getrecursionlimit()),
    ):
        with pytest.raises(CanonicalEncodingError, match="more than 256 levels"):
            canonical(refused)


def test_depth_limit_ignores_the_call_stack() -> None:
    value = [_arrays(MAX_DEPTH - 1), _objects(MAX_DEPTH - 1)]
    expected = canonical(value)

    def deep(levels: int) -> bytes:
        return canonical(value) if levels == 0 else deep(levels - 1)

    # Call it with only a few frames left before the recursion limit.
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(1000)
    try:
        depth = 0
        frame = sys._getframe()
        while frame.f_back is not None:
            frame = frame.f_back
            depth += 1
        assert deep(1000 - depth - 20) == expected
    finally:
        sys.setrecursionlimit(limit)
    with pytest.raises(CanonicalEncodingError, match="more than 256 levels"):
        canonical([value, _arrays(MAX_DEPTH)])


def test_readers_types_give_the_same_text() -> None:
    # JSONB may hand back an int, a float or a Decimal for the same number.
    assert canonical(1e16) == canonical(10**16) == canonical(Decimal("1E+16"))
    assert canonical(-0.0) == canonical(0) == canonical(Decimal("-0"))
    assert canonical(2.5) == canonical(Decimal("2.50"))


def test_a_number_never_equals_a_string() -> None:
    assert canonical(2**60) != canonical(str(2**60))


def _reference(value: object) -> str:
    # The encoder's string and object rules as first written: json.dumps per
    # string, keys sorted by their UTF-16 encoding.
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return (
            "{"
            + ",".join(f"{_reference(k)}:{_reference(value[k])}" for k in keys)
            + "}"
        )
    if isinstance(value, list):
        return "[" + ",".join(_reference(item) for item in value) + "]"
    return json.dumps(value)


_TEXT = st.text(st.characters(exclude_categories=["Cs"], exclude_characters="\x00"))
_TREES = st.recursive(
    st.none() | st.booleans() | st.integers() | _TEXT,
    lambda inner: (
        st.lists(inner, max_size=4) | st.dictionaries(_TEXT, inner, max_size=6)
    ),
    max_leaves=20,
)


@given(value=_TREES)
@example(value={"\ue000": 1, "\U0001f600": 2, "z": 3, "\x7f": 4, "\x1f\u2028": "\x08"})
@example(value={"b": {"a": 1}, "a": ['\\"', "\u00e9"]})
def test_canonical_matches_the_reference_encoding(value: object) -> None:
    assert canonical(value) == _reference(value).encode()


@pytest.mark.parametrize(
    "value",
    [object(), b"x", {1: "a"}, {"a": {2.0: 1}}, float("nan"), Decimal("NaN")],
    ids=["object", "bytes", "int key", "nested float key", "nan", "decimal nan"],
)
def test_canonical_refuses_other_values(value: object) -> None:
    with pytest.raises(CanonicalEncodingError):
        canonical(value)


def test_canonical_error_names_no_value() -> None:
    with pytest.raises(CanonicalEncodingError) as info:
        canonical({"email": "ann@example.com\x00"})
    assert "ann@example.com" not in str(info.value)


@pytest.mark.parametrize("case", load("commitments.json"), ids=lambda c: c["group"])
def test_commitment_vectors(case: dict[str, str]) -> None:
    salt = bytes.fromhex(case["salt"])
    value = json.loads(case["value"])
    assert canonical(value) == case["canonical"].encode()
    assert commitment(case["group"], salt, value).hex() == case["commitment"]
    # The vector itself follows the documented preimage.
    group = case["group"].encode()
    preimage = (
        b"sqlalchemy-audit-trail/commit/v1\x00"
        + bytes([len(group)])
        + group
        + salt
        + case["canonical"].encode()
    )
    assert hashlib.sha256(preimage).hexdigest() == case["commitment"]


LEAVES = load("leaves.json")


LEAF_ROWS = {"transaction": transaction_leaf_row, "activity": activity_leaf_row}


def stored_row(row: dict[str, Any]) -> dict[str, Any]:
    """A vector row as a driver reads it back: timestamps and UUIDs typed."""
    typed = dict(row)
    for name in ("issued_at", "created_at"):
        if name in typed:
            typed[name] = datetime.fromisoformat(typed[name])
    for name in ("request_id", "correlation_id"):
        if typed.get(name) is not None:
            typed[name] = UUID(typed[name])
    return typed


@pytest.mark.parametrize("case", LEAVES, ids=[c["name"] for c in LEAVES])
def test_leaf_vectors(case: dict[str, str]) -> None:
    row = json.loads(case["row"])
    if "table" in case:
        row = LEAF_ROWS[case["table"]](stored_row(row))
    assert canonical(row) == case["canonical"].encode()
    assert leaf_hash(row).hex() == case["leaf"]
    preimage = b"\x00sqlalchemy-audit-trail/leaf/v1" + case["canonical"].encode()
    assert hashlib.sha256(preimage).hexdigest() == case["leaf"]


def test_commitment_checks_its_inputs() -> None:
    with pytest.raises(ValueError, match="salt"):
        commitment("label", b"short", "x")
    with pytest.raises(ValueError, match="255 bytes"):
        commitment("g" * 256, bytes(SALT_LENGTH), "x")


def test_seal_columns_commit_to_present_groups_with_fresh_salts() -> None:
    sealed = seal_columns({"label": "Doc", "changes": None, "payload": {"a": 1}})
    assert set(sealed) == {"seal_commitments", "seal_salts", "seal_erased"}
    assert set(sealed["seal_commitments"]) == {"label", "payload"}
    assert set(sealed["seal_salts"]) == {"label", "payload"}
    assert sealed["seal_erased"] is None
    again = seal_columns({"label": "Doc", "changes": None, "payload": {"a": 1}})
    assert again["seal_salts"]["label"] != sealed["seal_salts"]["label"]
    assert again["seal_commitments"]["label"] != sealed["seal_commitments"]["label"]


def test_seal_columns_of_a_row_without_groups() -> None:
    assert seal_columns({"actor": None}) == {
        "seal_commitments": {},
        "seal_salts": {},
        "seal_erased": None,
    }


def test_activity_groups() -> None:
    data = {
        "v": 1,
        "changes": {"a": [1, 2]},
        "context": {"actor_type": "user", "actor_label": "Ann", "path": "/x"},
    }
    assert activity_groups("Doc", data) == {
        "label": "Doc",
        "changes": {"a": [1, 2]},
        "payload": None,
        "state": None,
        "actor": {"actor_label": "Ann"},
    }
    assert activity_groups(None, {"v": 1, "context": {"path": "/x"}}) == {
        "label": None,
        "changes": None,
        "payload": None,
        "state": None,
        "actor": None,
    }


def test_a_row_without_state_commits_as_before() -> None:
    # The state group is committed only on rows that have data.state, so a
    # row without it has the commitments and leaf 0.7 gave it.
    data = {"v": 1, "changes": {"a": [1, 2]}, "context": {"actor_type": "user"}}
    sealed = seal_columns(activity_groups("Doc", data))
    assert set(sealed["seal_commitments"]) == {"label", "changes"}
    with_state = {**data, "state": {"a": 2, "tags": [3]}}
    sealed = seal_columns(activity_groups("Doc", with_state))
    assert set(sealed["seal_commitments"]) == {"label", "changes", "state"}
    assert clear_data(with_state) == clear_data(data)


def test_transaction_groups_use_postgres_inet_text() -> None:
    row = {"actor_type": "user", "remote_addr": "2001:DB8::0:1", "meta": {"t": 1}}
    assert transaction_groups(row) == {
        "actor": {"remote_addr": "2001:db8::1", "meta": {"t": 1}}
    }
    assert transaction_groups({"actor_type": "user"}) == {"actor": None}


@pytest.mark.parametrize(
    ("value", "text"),
    [
        ("10.0.0.1", "10.0.0.1"),
        ("10.0.0.1/32", "10.0.0.1"),
        ("10.0.0.1/8", "10.0.0.1/8"),
        ("::", "::"),
        ("::1", "::1"),
        ("1::", "1::"),
        ("1:0:0:2:0:0:0:3", "1:0:0:2::3"),
        ("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"),
        ("::ffff:1.2.3.4", "::ffff:1.2.3.4"),
        ("::102:304", "::1.2.3.4"),
        ("2001:DB8::1/128", "2001:db8::1"),
        ("2001:db8::1/64", "2001:db8::1/64"),
        ("1.2.3.4/0", "1.2.3.4/0"),
    ],
)
def test_inet_text(value: str, text: str) -> None:
    assert inet_text(value) == text


@pytest.mark.parametrize(
    "value",
    [
        # PostgreSQL stores these differently from what they look like.
        "01.2.3.4",
        "1.2.3/24",
        "10/8",
        "1.2.3.4.",
        "::1.2.3",
        "1.2.3.4/024",
        # PostgreSQL rejects these.
        " 1.2.3.4",
        "1.2.3.4\n",
        "1.2.3.4/33",
        "1.2.3.4/255.255.255.0",
        "fe80::1%eth0",
        "::1/0128",
        "1.2.3.4/",
        "not an address",
        "",
    ],
)
def test_inet_text_refuses_other_forms(value: str) -> None:
    with pytest.raises(CanonicalEncodingError) as info:
        inet_text(value)
    if value:
        assert value not in str(info.value)
