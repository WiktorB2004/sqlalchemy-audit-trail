"""Permission errors of the ledger's calls, explained.

A role missing a grant gets ``permission denied`` (SQLSTATE 42501) from
PostgreSQL. ``explains_permissions`` wraps a public call so that the driver
error comes back as ``LedgerPermissionError``, still a SQLAlchemy
``ProgrammingError``, whose message adds who may do what was denied and how
to fix it. The hints are ``HINTS``, which a test checks against the
"Permission errors" table of the ledger guide (``docs/guides/ledger.md``).
"""

from __future__ import annotations

import functools
import inspect
import re
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, ParamSpec, TypeVar, cast

from sqlalchemy.exc import DBAPIError, ProgrammingError

from audit_trail import _pg
from audit_trail.ledger import _schema

INSUFFICIENT_PRIVILEGE = "42501"
"""SQLSTATE of ``permission denied``, and of the ledger's own ownership checks."""

GUIDE = (
    'See "Permission errors" in the ledger guide: '
    "https://wiktorb2004.github.io/sqlalchemy-audit-trail/guides/ledger/#permission-errors."
)
"""Where the message points for the grants each ledger role needs."""

_DENIED = re.compile(r"permission denied for (\w+) (\S+)")
_WRITE = re.compile(r"\s*(INSERT|UPDATE|DELETE|TRUNCATE|MERGE)\b", re.IGNORECASE)

_P = ParamSpec("_P")
_R = TypeVar("_R")


class LedgerPermissionError(PermissionError, ProgrammingError):
    """A ledger call was denied a privilege (SQLSTATE 42501).

    It is both a ``PermissionError`` and a SQLAlchemy ``ProgrammingError``
    (so a ``DBAPIError``): code that caught the driver's error around a
    ledger call still catches it. It keeps that error's ``statement``,
    ``params`` and ``orig``, and the error is its ``__cause__``.

    The message is the server's, followed by who may do what was denied and
    the fix, as in the "Permission errors" table of the ledger guide; for
    an object the table does not list, it points at that table. The
    transaction is aborted: roll it back.
    """

    def __init__(
        self,
        message: str,
        statement: str | None,
        params: Any,
        orig: BaseException,
        hide_parameters: bool = False,
        connection_invalidated: bool = False,
        code: str | None = None,
        ismulti: bool | None = None,
    ) -> None:
        ProgrammingError.__init__(
            self,
            statement,
            params,
            orig,
            hide_parameters=hide_parameters,
            connection_invalidated=connection_invalidated,
            code=code,
            ismulti=ismulti,
        )
        self.args = (message,)

    @classmethod
    def wrap(cls, exc: DBAPIError) -> LedgerPermissionError:
        """The error for a driver error of SQLSTATE 42501, explained."""
        error = cls(
            explain(exc),
            exc.statement,
            exc.params,
            exc.orig if exc.orig is not None else exc,
            hide_parameters=exc.hide_parameters,
            connection_invalidated=exc.connection_invalidated,
            code=exc.__dict__.get("code"),
            ismulti=exc.ismulti,
        )
        error.detail = list(exc.detail)
        return error

    def __str__(self) -> str:
        return str(self.args[0])

    def __reduce__(self) -> tuple[Any, ...]:
        return (
            self.__class__,
            (
                self.args[0],
                self.statement,
                self.params,
                self.orig,
                self.hide_parameters,
                self.connection_invalidated,
                self.__dict__.get("code"),
                self.ismulti,
            ),
            {"detail": self.detail},
        )


@dataclass(frozen=True)
class Hint:
    """One row of the "Permission errors" table.

    Attributes:
        kind: The kind of object denied: ``function``, ``schema``,
            ``table`` or ``database``.
        names: The functions the row covers; empty for any object of the
            kind.
        access: For a table, ``read`` or ``write``; else ``None``.
        who: The roles that may do it.
        fix: What to run.
    """

    kind: str
    names: tuple[str, ...]
    access: str | None
    who: str
    fix: str


HINTS = (
    Hint(
        "function",
        (
            _schema.APPEND_FUNCTION,
            _schema.RECORD_CHECKPOINT_FUNCTION,
            _schema.RECORD_BUNDLE_MANIFEST_FUNCTION,
        ),
        None,
        "the application role",
        "run ledger_grant_statements() for the role, as the owner",
    ),
    Hint(
        "function",
        (_schema.ERASE_FUNCTION,),
        None,
        "the eraser role, or the application with erase=True",
        "run ledger_eraser_grant_statements(), or "
        "ledger_grant_statements(..., erase=True)",
    ),
    Hint(
        "function",
        (
            _schema.CREATE_CHAIN_FUNCTION,
            _schema.CHANGE_CONFIG_FUNCTION,
            _schema.RECORD_MAINTENANCE_FUNCTION,
            _schema.RECORD_RESTORE_FUNCTION,
            _schema.CONFIRM_UPGRADE_FUNCTION,
        ),
        None,
        "the owner only",
        "run the call as the ledger owner",
    ),
    Hint(
        "function",
        (
            _schema.APPEND_ENTRIES_FUNCTION,
            _schema.DETECT_RESTORE_FUNCTION,
            _schema.CLUSTER_IDENTITY_FUNCTION,
        ),
        None,
        "only the other ledger functions",
        "call the package, not the function",
    ),
    Hint(
        "schema",
        (),
        None,
        "every role that uses the ledger",
        "run the grant helper for the role: each grants USAGE",
    ),
    Hint(
        "table",
        (),
        "read",
        "the application and reader roles; the eraser reads audit_ledger_entry only",
        "run ledger_grant_statements() or ledger_reader_grant_statements(); "
        "an eraser reads the other tables only through a reader role",
    ),
    Hint(
        "table",
        (),
        "write",
        "the owner only",
        "write through the package's calls",
    ),
    Hint(
        "database",
        (),
        None,
        "the owner, with CREATE on the database",
        "GRANT CREATE ON DATABASE ... to the owner",
    ),
)
"""The hints, in the order of the guide's rows."""


@contextmanager
def permission_errors() -> Iterator[None]:
    """Raise a driver error of SQLSTATE 42501 as ``LedgerPermissionError``.

    Raises:
        LedgerPermissionError: A statement run inside was denied a
            privilege; the driver error is its ``__cause__``.
    """
    try:
        yield
    except DBAPIError as exc:
        if not _pg.is_sqlstate(exc, INSUFFICIENT_PRIVILEGE):
            raise
        raise LedgerPermissionError.wrap(exc) from exc


def explains_permissions(call: Callable[_P, _R]) -> Callable[_P, _R]:
    """Wrap a ledger call, sync or async, in ``permission_errors``."""
    if inspect.iscoroutinefunction(call):

        @functools.wraps(call)
        async def run_async(*args: Any, **kwargs: Any) -> Any:
            with permission_errors():
                return await call(*args, **kwargs)

        return cast("Callable[_P, _R]", run_async)

    @functools.wraps(call)
    def run(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        with permission_errors():
            return call(*args, **kwargs)

    return run


def explain(exc: DBAPIError) -> str:
    """The message of a ``LedgerPermissionError`` for a driver error."""
    message, server_hint = _server_message(exc)
    hint = hint_for(message, exc.statement)
    if hint is None:
        extra = f" {server_hint}" if server_hint else ""
        return f"{message}.{extra} {GUIDE}"
    return f"{message}. Who may do it: {hint.who}. Fix: {hint.fix}. {GUIDE}"


def hint_for(message: str, statement: str | None) -> Hint | None:
    """The hint for a ``permission denied`` message, or ``None``.

    Args:
        message: The server's message.
        statement: The statement denied, which tells a table read from a
            write.
    """
    found = _DENIED.search(message)
    if found is None:
        return None
    kind, name = found.groups()
    access = None
    if kind == "table":
        access = "write" if statement and _WRITE.match(statement) else "read"
    for hint in HINTS:
        if hint.kind != kind or hint.access != access:
            continue
        if not hint.names or name in hint.names:
            return hint
    return None


def _server_message(exc: DBAPIError) -> tuple[str, str | None]:
    """The server's message and hint, without the driver's decorations.

    psycopg gives them in ``diag``; asyncpg, through SQLAlchemy's adapter,
    on the error the adapter was raised from.
    """
    diag = getattr(exc.orig, "diag", None)
    message = getattr(diag, "message_primary", None)
    if message:
        return str(message), getattr(diag, "message_hint", None)
    cause = getattr(exc.orig, "__cause__", None)
    message = getattr(cause, "message", None)
    if message:
        return str(message), getattr(cause, "hint", None)
    return str(exc.orig), None
