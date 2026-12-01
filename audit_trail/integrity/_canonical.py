"""The canonical byte encoding of JSON values that commitments and leaves hash.

The writer encodes the values it is about to store, and the verifier the
values it reads back from JSONB, so the encoding must give the same bytes for
both. It is a custom format close to JCS (RFC 8785), not JCS: numbers are
written differently.

- ``None``, ``True`` and ``False`` are ``null``, ``true`` and ``false``.
- A string is quoted as ``json.dumps(..., ensure_ascii=False)`` quotes it:
  ``"`` and ``\\`` escaped, ``\\b \\f \\n \\r \\t`` short, other control
  characters as ``\\u00xx``, everything else as UTF-8. ``\\u0000`` and lone
  surrogates are refused, since JSONB rejects both.
- An int, float or ``Decimal`` is plain decimal text without exponent,
  trailing fraction zeros or a trailing dot, and ``-0`` is ``0``: ``1e16``
  is ``10000000000000000``, ``1.50`` is ``1.5``. JSONB reads ``-0.0`` back as
  ``0`` and an integral float of 1e16 or more as an int, and both give the
  same text. A number written with more than ``MAX_INT_DIGITS`` digits is
  refused, whatever ``sys.set_int_max_str_digits()`` says.
- An array or object nested deeper than ``MAX_DEPTH`` levels is refused; the
  top-level value is at depth 1. The encoder does not recurse, so the limit
  does not depend on the caller's stack or the recursion limit.
- An object's keys are sorted by their UTF-16 code units, as in JCS.
- No whitespace anywhere; the result is UTF-8.

A change to any of these rules needs a new context string in ``_commit``,
never an edit of the existing one.
"""

from __future__ import annotations

import json
import math
from collections.abc import Iterator, Mapping, Sequence
from decimal import Decimal
from json.encoder import encode_basestring
from operator import itemgetter
from typing import Any

MAX_INT_DIGITS = 4300
"""Most digits of an encoded number, a fixed limit of the format.

It equals Python's default ``str()`` limit for ints, but does not follow
``sys.set_int_max_str_digits()``: a host that lowers that setting still gets
the same encoding.
"""

MAX_DEPTH = 256
"""Most levels of arrays and objects nested in one another.

The top-level value is at depth 1, and the elements and member values of a
value at depth ``d`` are at depth ``d + 1``. An array or object at a depth
over ``MAX_DEPTH`` is refused, even an empty one; a value of another kind is
never refused for its depth. So 256 nested arrays encode, 257 do not.
"""

_INT_LIMIT = 10**MAX_INT_DIGITS
# An int below 2**2126 has at most 640 digits. sys.set_int_max_str_digits()
# takes 0 (no limit) or at least 640, so str() always converts such an int,
# and int() always reads text of at most 640 characters.
_STR_SAFE_BITS = 2126
_STR_SAFE_DIGITS = 640
_DONE = object()


class CanonicalEncodingError(ValueError):
    """A value has no canonical encoding.

    The message names the problem, never the value, which may be personal
    data.
    """


def canonical(value: object) -> bytes:
    """Encode a JSON value canonically.

    Args:
        value: ``None``, ``bool``, ``int``, ``float``, ``Decimal``, ``str``, a
            ``list`` or ``tuple`` of values, or a ``dict`` with ``str`` keys.

    Returns:
        The UTF-8 bytes of the encoding.

    Raises:
        CanonicalEncodingError: The value or a nested one has another type, is
            a non-finite number, a number of more than ``MAX_INT_DIGITS``
            digits, a string holding ``\\u0000`` or a lone surrogate, or an
            array or object nested more than ``MAX_DEPTH`` levels deep.
    """
    parts: list[str] = []
    _encode(value, parts)
    return "".join(parts).encode()


def loads_exact(text: str | bytes) -> Any:
    """Parse JSON text, reading every number exactly.

    The reader the spec asks for: stored JSON is read with this before it is
    encoded. A number with a fraction or an exponent is a ``Decimal``, never a
    binary64 float, so ``0.1234567890123456789`` keeps every digit. An
    integer is an ``int``, converted without ``str()``, so a host's
    ``sys.set_int_max_str_digits()`` does not apply; one of more than
    ``MAX_INT_DIGITS`` digits is read as a ``Decimal`` instead, which
    ``canonical`` refuses, rather than spending quadratic time on it.

    Args:
        text: JSON text, such as PostgreSQL's text of a ``jsonb`` value.

    Returns:
        The parsed value, with ``dict``, ``list``, ``str``, ``int``,
        ``Decimal``, ``bool`` and ``None``.

    Raises:
        ValueError: The text is not JSON.
        CanonicalEncodingError: The text nests deeper than the parser can go.
    """
    try:
        return json.loads(text, parse_float=Decimal, parse_int=_exact_int)
    except RecursionError:
        raise CanonicalEncodingError("cannot read a value nested this deeply") from None


def _exact_int(text: str) -> int | Decimal:
    if len(text) <= _STR_SAFE_DIGITS:
        return int(text)
    exact = Decimal(text)
    if len(text) - text.startswith("-") > MAX_INT_DIGITS:
        return exact
    # Decimal to int converts the digits directly, not through int(str).
    return int(exact)


def _encode(value: object, parts: list[str]) -> None:
    # A loop over a stack of the open arrays and objects, not recursion, so
    # the depth limit is the same however deep the caller's stack is.
    open_values: list[Iterator[object]] = []
    while True:
        inner = _write(value, parts)
        if inner is not None:
            if len(open_values) == MAX_DEPTH:
                raise CanonicalEncodingError(
                    f"cannot encode a value nested more than {MAX_DEPTH} levels deep"
                )
            open_values.append(inner)
        # The next value to write: the next one of the innermost open array or
        # object, closing each one that has no values left.
        while open_values:
            value = next(open_values[-1], _DONE)
            if value is not _DONE:
                break
            open_values.pop()
        else:
            return


def _write(value: object, parts: list[str]) -> Iterator[object] | None:
    """Write a value, or open an array or object and return its values."""
    # Most values of a leaf are exactly str or dict: skip the match for them.
    if type(value) is str:
        parts.append(_string(value))
        return None
    if type(value) is dict:
        return _object(value, parts)
    match value:
        case None:
            parts.append("null")
        case bool():  # before int: True is an int
            parts.append("true" if value else "false")
        case str():
            parts.append(_string(value))
        case int():
            parts.append(_int(value))
        case float():
            if not math.isfinite(value):
                raise CanonicalEncodingError("cannot encode a non-finite float")
            parts.append(_decimal(Decimal(repr(value))))
        case Decimal():
            if not value.is_finite():
                raise CanonicalEncodingError("cannot encode a non-finite Decimal")
            parts.append(_decimal(value))
        case Mapping():
            return _object(value, parts)
        case list() | tuple():
            return _array(value, parts)
        case _:
            raise CanonicalEncodingError(
                f"cannot encode a value of type {type(value).__qualname__}"
            )
    return None


def _int(value: int) -> str:
    value = int(value)  # a plain int, for subclasses such as IntEnum
    if value.bit_length() <= _STR_SAFE_BITS:
        return str(value)
    if not -_INT_LIMIT < value < _INT_LIMIT:
        raise CanonicalEncodingError(
            f"cannot encode an int of more than {MAX_INT_DIGITS} digits"
        )
    # Decimal(int) converts the int's binary digits, and format() writes the
    # Decimal's own: neither goes through str(int), so neither obeys
    # sys.set_int_max_str_digits().
    return format(Decimal(value), "f")


def _decimal(value: Decimal) -> str:
    if value.is_zero():
        return "0"
    # Count the digits of the text before writing it: Decimal("1E+999999999")
    # is small, its text is not.
    _sign, digits, exponent = value.as_tuple()
    assert isinstance(exponent, int)  # the callers pass finite values only
    length = len(digits)
    if exponent < 0:
        # Trailing zeros of the fraction are not written.
        kept = length
        while kept > 1 and digits[kept - 1] == 0 and length - kept < -exponent:
            kept -= 1
        exponent += length - kept
        length = kept
    if exponent >= 0:
        written = length + exponent
    else:
        written = max(length + exponent, 1) - exponent
    if written > MAX_INT_DIGITS:
        raise CanonicalEncodingError(
            f"cannot encode a Decimal of more than {MAX_INT_DIGITS} digits"
        )
    # format(..., "f") writes every digit and never rounds; normalize() would
    # round to the 28-digit context.
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text == "-0" else text


def _string(value: str) -> str:
    if "\x00" in value:
        raise CanonicalEncodingError("cannot encode a string holding \\u0000")
    if not value.isascii():
        try:
            value.encode()
        except UnicodeEncodeError:
            raise CanonicalEncodingError(
                "cannot encode a string holding a lone surrogate"
            ) from None
    # What json.dumps(value, ensure_ascii=False) returns for a str, without
    # building an encoder per call.
    return encode_basestring(value)


def _object(value: Mapping[object, object], parts: list[str]) -> Iterator[object]:
    keys: list[tuple[str, str]] = []
    ascii_keys = True
    for key in value:
        if not isinstance(key, str):
            raise CanonicalEncodingError(
                f"cannot encode an object key of type {type(key).__qualname__}"
            )
        # Refuses \u0000 and lone surrogates before any value is encoded.
        keys.append((key, _string(key)))
        ascii_keys = ascii_keys and key.isascii()
    if ascii_keys:
        # For ASCII, code point order is UTF-16 code unit order.
        keys.sort(key=_first)
    else:
        keys.sort(key=_utf16)
    return _members(value, keys, parts)


def _members(
    value: Mapping[object, object], keys: list[tuple[str, str]], parts: list[str]
) -> Iterator[object]:
    # Runs from the first next(), right after the object is opened.
    parts.append("{")
    for index, (key, encoded) in enumerate(keys):
        if index:
            parts.append(",")
        parts.append(encoded)
        parts.append(":")
        yield value[key]
    parts.append("}")


_first = itemgetter(0)


def _utf16(item: tuple[str, str]) -> bytes:
    return item[0].encode("utf-16-be")


def _array(value: Sequence[object], parts: list[str]) -> Iterator[object]:
    # Runs from the first next(), right after the array is opened.
    parts.append("[")
    for index, item in enumerate(value):
        if index:
            parts.append(",")
        yield item
    parts.append("]")
