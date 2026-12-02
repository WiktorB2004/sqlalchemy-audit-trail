"""The hints of ``LedgerPermissionError``, against the ledger guide."""

from __future__ import annotations

import pickle
import re
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.exc import DBAPIError, ProgrammingError

from audit_trail import ledger
from audit_trail.ledger._permissions import (
    GUIDE,
    HINTS,
    Hint,
    hint_for,
    permission_errors,
)

ROOT = Path(__file__).parents[2]
SECTION = "### Permission errors"


def guide_rows() -> list[tuple[str, str, str]]:
    """The rows of the guide's "Permission errors" table, as markdown cells."""
    text = (ROOT / "docs" / "guides" / "ledger.md").read_text(encoding="utf-8")
    section = text.split(SECTION, 1)[1].split("\n#", 1)[0]
    rows = []
    for line in section.splitlines():
        if not line.startswith("| `"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split(" | ")]
        assert len(cells) == 3, line
        rows.append((cells[0], cells[1], cells[2]))
    return rows


def plain(cell: str) -> str:
    """A cell as the message says it: no code marks, links as their text."""
    return re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cell).replace("`", "")


def row_hint(error: str, who: str, fix: str) -> Hint:
    """The hint a guide row gives."""
    codes = re.findall(r"`([^`]+)`", error)
    found = re.fullmatch(r"permission denied for (\w+) (.+)", codes[0])
    assert found is not None, error
    kind, name = found.groups()
    names = (name, *codes[1:]) if kind == "function" else ()
    access = None
    if kind == "table":
        access = "read" if error.endswith("on a read") else "write"
        assert error.endswith(f"on a {access}"), error
    return Hint(kind, tuple(names), access, plain(who), plain(fix))


def test_the_hints_are_the_guides_table() -> None:
    rows = guide_rows()
    assert len(rows) == len(HINTS)
    for row, hint in zip(rows, HINTS, strict=True):
        assert row_hint(*row) == hint


@pytest.mark.parametrize(
    ("message", "statement", "who"),
    [
        (
            "permission denied for function audit_ledger_record_checkpoint",
            "SELECT 1",
            "the application role",
        ),
        (
            "permission denied for function audit_ledger_erase",
            "SELECT 1",
            "the eraser role, or the application with erase=True",
        ),
        (
            "permission denied for function audit_ledger_confirm_upgrade",
            "SELECT 1",
            "the owner only",
        ),
        (
            "permission denied for function audit_ledger_append_entries",
            "SELECT 1",
            "only the other ledger functions",
        ),
        ("permission denied for schema audit", "SELECT 1", "every role"),
        (
            "permission denied for table audit_ledger_node",
            "  WITH x AS (SELECT 1) SELECT * FROM x",
            "the application and reader roles",
        ),
        (
            "permission denied for table audit_ledger_entry",
            "\ndelete from audit.audit_ledger_entry",
            "the owner only",
        ),
        ("permission denied for database app", None, "the owner, with CREATE"),
    ],
)
def test_a_message_finds_its_hint(
    message: str, statement: str | None, who: str
) -> None:
    hint = hint_for(message, statement)
    assert hint is not None
    assert hint.who.startswith(who)


@pytest.mark.parametrize(
    "message",
    [
        "permission denied for function my_precondition",
        "permission denied for sequence s",
        "ledger: a ledger table is owned by another role than app",
    ],
)
def test_an_unknown_object_has_no_hint(message: str) -> None:
    assert hint_for(message, "SELECT 1") is None


class _Diag:
    def __init__(self, message: str, hint: str | None) -> None:
        self.message_primary = message
        self.message_hint = hint


class _Orig(Exception):
    def __init__(self, sqlstate: str, message: str, hint: str | None = None) -> None:
        super().__init__(f"decorated: {message}")
        self.sqlstate = sqlstate
        self.diag = _Diag(message, hint)


def _driver_error(orig: Exception, statement: str = "SELECT 1") -> DBAPIError:
    error: Any = ProgrammingError(statement, {}, orig)
    return error  # type: ignore[no-any-return]


def test_a_denied_call_raises_ledger_permission_error() -> None:
    error = _driver_error(
        _Orig("42501", "permission denied for function audit_ledger_append")
    )
    with pytest.raises(ledger.LedgerPermissionError) as raised, permission_errors():
        raise error
    assert isinstance(raised.value, PermissionError)
    assert raised.value.__cause__ is error
    assert str(raised.value) == (
        "permission denied for function audit_ledger_append. "
        "Who may do it: the application role. "
        "Fix: run ledger_grant_statements() for the role, as the owner. " + GUIDE
    )


def test_an_unknown_object_points_at_the_guide_and_keeps_the_servers_hint() -> None:
    error = _driver_error(
        _Orig(
            "42501",
            "ledger: schema audit is owned by a, not by b, which installs the ledger",
            "Install the ledger as the owner of its schema.",
        )
    )
    with pytest.raises(ledger.LedgerPermissionError) as raised, permission_errors():
        raise error
    assert str(raised.value) == (
        "ledger: schema audit is owned by a, not by b, which installs the ledger. "
        "Install the ledger as the owner of its schema. " + GUIDE
    )


def test_another_sqlstate_passes_through() -> None:
    error = _driver_error(_Orig("42P01", "relation x does not exist"))
    with pytest.raises(DBAPIError) as raised, permission_errors():
        raise error
    assert raised.value is error


def test_the_asyncpg_adapter_gives_the_message_of_its_cause() -> None:
    class AsyncpgError(Exception):
        message = "permission denied for schema audit"
        hint = None

    orig = Exception("<class 'AsyncpgError'>: permission denied for schema audit")
    orig.sqlstate = "42501"  # type: ignore[attr-defined]
    orig.__cause__ = AsyncpgError()
    with (
        pytest.raises(
            ledger.LedgerPermissionError,
            match=r"^permission denied for schema audit\. Who",
        ),
        permission_errors(),
    ):
        raise _driver_error(orig)


def test_the_error_is_still_the_sqlalchemy_error() -> None:
    orig = _Orig("42501", "permission denied for function audit_ledger_append")
    error = _driver_error(orig, "SELECT audit_ledger_append(%(chain)s)")
    error.params = {"chain": "box-1"}
    try:
        with permission_errors():
            raise error
    except DBAPIError as caught:
        raised = caught
    assert isinstance(raised, ledger.LedgerPermissionError)
    assert isinstance(raised, PermissionError)
    assert isinstance(raised, ProgrammingError)
    assert raised.statement == "SELECT audit_ledger_append(%(chain)s)"
    assert raised.params == {"chain": "box-1"}
    assert raised.orig is orig
    assert raised.__cause__ is error
    assert str(raised) == (
        "permission denied for function audit_ledger_append. "
        "Who may do it: the application role. "
        "Fix: run ledger_grant_statements() for the role, as the owner. " + GUIDE
    )


def test_the_error_pickles() -> None:
    error = ledger.LedgerPermissionError(
        "denied. " + GUIDE, "SELECT 1", {"a": 1}, Exception("denied"), code="f405"
    )
    copy = pickle.loads(pickle.dumps(error))
    assert type(copy) is ledger.LedgerPermissionError
    assert str(copy) == str(error)
    assert (copy.statement, copy.params, copy.code) == ("SELECT 1", {"a": 1}, "f405")
    assert str(copy.orig) == "denied"
