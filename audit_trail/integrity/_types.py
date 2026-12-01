"""Column types of the integrity feature that SQLAlchemy does not have."""

from __future__ import annotations

from typing import Any

from sqlalchemy import JSON, Text, cast
from sqlalchemy.engine import Dialect
from sqlalchemy.sql.elements import BindParameter, ColumnElement
from sqlalchemy.types import TypeDecorator, UserDefinedType

from audit_trail.integrity._canonical import loads_exact


class _Xid8(UserDefinedType[int]):
    cache_ok = True

    def get_col_spec(self, **kw: Any) -> str:
        return "xid8"


class Xid8(TypeDecorator[int]):
    """PostgreSQL's 64-bit transaction id, as a Python ``int``.

    There is no cast from an integer type to ``xid8``, and psycopg sends a
    small int as ``int2``, so a bare ``CAST(:p AS xid8)`` fails. A value is
    therefore bound as ``str(int(value))`` and rendered as
    ``CAST(CAST(:p AS TEXT) AS xid8)``. Results are read with ``int()``.
    """

    impl = _Xid8
    cache_ok = True

    def bind_expression(self, bindvalue: BindParameter[int]) -> ColumnElement[int]:
        return cast(cast(bindvalue, Text), _Xid8())

    def process_bind_param(self, value: int | None, dialect: Dialect) -> Any:
        return None if value is None else str(int(value))

    def process_result_value(self, value: Any, dialect: Dialect) -> int | None:
        return None if value is None else int(value)


class ExactJSON(TypeDecorator[Any]):
    """A ``jsonb`` value read as text and parsed with ``loads_exact``.

    The host engine's ``json_deserializer`` reads numbers as binary64 floats
    and ints through ``int(str)``, which obeys ``sys.set_int_max_str_digits()``.
    Hashing needs every number exact, so the value is cast to ``TEXT`` in SQL
    and parsed here instead. Only for reading: use it through ``read_exactly``.
    """

    impl = Text
    cache_ok = True

    def process_result_value(self, value: Any, dialect: Dialect) -> Any:
        return None if value is None else loads_exact(value)


def read_exactly(column: ColumnElement[Any]) -> ColumnElement[Any]:
    """Select a JSON column through ``ExactJSON``, under its own name.

    Any other column is returned as it is.
    """
    if not isinstance(column.type, JSON):
        return column
    name = getattr(column, "name", None)
    exact = cast(column, ExactJSON())
    return exact.label(name) if name else exact
