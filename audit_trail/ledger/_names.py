"""The names the ledger accepts: chains, types, reason codes and groups.

Nothing here imports SQLAlchemy, so the offline verifier can use it.
"""

from __future__ import annotations

import re

FIRST_INCARNATION = 1
"""The incarnation a new chain starts in."""

CHAIN_PATTERN = "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
"""A chain name: 1 to 64 ASCII letters, digits, ``.``, ``_`` and ``-``,
starting with a letter or digit. It is a line of the leaf input and part of
a checkpoint origin, so it holds no space, line break or ``/``."""

TYPE_PATTERN = "^[A-Za-z][A-Za-z0-9_.-]{0,127}$"
"""An entry type: 1 to 128 ASCII letters, digits, ``_``, ``.`` and ``-``,
starting with a letter."""

REASON_CODE_PATTERN = "^[A-Za-z][A-Za-z0-9_.-]{0,63}$"
"""A reason code of a chain's config: as a type, at most 64 characters."""

GROUP_PATTERN = "^[a-z][a-z0-9_]{0,63}$"
"""A payload group name: lowercase ASCII letters, digits and ``_``."""

PRECONDITION_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$"
"""The name of a precondition function, optionally schema-qualified."""

RESERVED_PREFIX = "ledger."
"""The prefix of the package's own entry types and reason codes, in any case."""

MAX_BATCH = 10_000
"""Most entries one append call takes: ``append_many`` and the append
function refuse more, and a session's buffer appends them in calls of at
most this many. The chain's lock is held from the first call to the commit
either way; the cap bounds what one statement does under it."""

MAX_ACTOR_LENGTH = 1024
"""Most characters in an entry's ``actor``."""

_CHAIN = re.compile(CHAIN_PATTERN)
_TYPE = re.compile(TYPE_PATTERN)
_REASON_CODE = re.compile(REASON_CODE_PATTERN)
_GROUP = re.compile(GROUP_PATTERN)
_PRECONDITION = re.compile(PRECONDITION_PATTERN)


def check_chain(chain: str) -> None:
    """Refuse a chain name that does not match ``CHAIN_PATTERN``.

    Raises:
        ValueError: It does not.
    """
    if not isinstance(chain, str) or not _CHAIN.fullmatch(chain):
        raise ValueError(f"a chain name must match {CHAIN_PATTERN}")


def check_type(value: str, *, package: bool = False) -> None:
    """Refuse an entry type that does not match ``TYPE_PATTERN``.

    Args:
        value: The type.
        package: The package's own type, which must have the reserved
            prefix; otherwise it must not.

    Raises:
        ValueError: It does not match, or has the wrong prefix.
    """
    if not isinstance(value, str) or not _TYPE.fullmatch(value):
        raise ValueError(f"an entry type must match {TYPE_PATTERN}")
    if is_reserved(value) != package:
        raise ValueError(
            f"entry types starting with {RESERVED_PREFIX!r} (in any case) are the "
            "package's own"
        )


def check_reason_code(value: str) -> None:
    """Refuse a host reason code: a bad pattern or the reserved prefix.

    Raises:
        ValueError: It is refused.
    """
    if not isinstance(value, str) or not _REASON_CODE.fullmatch(value):
        raise ValueError(f"a reason code must match {REASON_CODE_PATTERN}")
    if is_reserved(value):
        raise ValueError(
            f"reason codes starting with {RESERVED_PREFIX!r} (in any case) are the "
            "package's own"
        )


def check_group(value: str) -> None:
    """Refuse a payload group name that does not match ``GROUP_PATTERN``.

    Raises:
        ValueError: It does not.
    """
    if not isinstance(value, str) or not _GROUP.fullmatch(value):
        raise ValueError(f"a payload group name must match {GROUP_PATTERN}")


def check_precondition(value: str) -> None:
    """Refuse a precondition function name not matching ``PRECONDITION_PATTERN``.

    Raises:
        ValueError: It does not.
    """
    if not isinstance(value, str) or not _PRECONDITION.fullmatch(value):
        raise ValueError(
            f"a precondition function name must match {PRECONDITION_PATTERN}"
        )


def check_actor(actor: str | None) -> None:
    """Refuse an ``actor`` that is not ``None`` or text of at most
    ``MAX_ACTOR_LENGTH`` characters.

    Raises:
        TypeError: It is not a ``str`` or ``None``.
        ValueError: It is longer.
    """
    if actor is None:
        return
    if not isinstance(actor, str):
        raise TypeError("actor must be a str or None")
    if len(actor) > MAX_ACTOR_LENGTH:
        raise ValueError(f"an actor is at most {MAX_ACTOR_LENGTH} characters")


def is_reserved(value: str) -> bool:
    """Tell whether a type or code has the package's reserved prefix."""
    return value[: len(RESERVED_PREFIX)].lower() == RESERVED_PREFIX
