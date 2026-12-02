"""Readable ``repr`` of the result dataclasses that carry raw bytes.

A hash shows as hex, a signature line as its key id, and a note or other
text of several lines as its first line, shortened. The repr is for people
reading logs and a REPL; it is not a way to keep a value: use the fields,
or ``to_note``, ``to_json`` and the like.
"""

from __future__ import annotations

import dataclasses
from typing import Any

from audit_trail.integrity._note import NoteSignature

_TEXT = 100
"""The longest text shown whole."""


def shown(value: object) -> str:
    """One field's value as the repr shows it."""
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).hex()
    if isinstance(value, NoteSignature):
        return repr(value.key_id)
    if isinstance(value, str):
        line, _sep, rest = value.partition("\n")
        if rest.strip() or len(line) > _TEXT:
            return repr(line[:_TEXT]) + "..."
        return repr(value)
    if isinstance(value, tuple):
        inner = ", ".join(shown(item) for item in value)
        return f"({inner},)" if len(value) == 1 else f"({inner})"
    if isinstance(value, list):
        return "[" + ", ".join(shown(item) for item in value) + "]"
    return repr(value)


def readable_repr(obj: Any) -> str:
    """``Class(field=value, ...)`` of a dataclass, each value ``shown``."""
    parts = ", ".join(
        f"{f.name}={shown(getattr(obj, f.name))}"
        for f in dataclasses.fields(obj)
        if f.repr
    )
    return f"{type(obj).__name__}({parts})"
