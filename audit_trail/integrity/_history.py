"""Key history: when each signing key was valid, by position in the chain.

A key that was rotated out, or found to be compromised, still verifies
cryptographically: whoever holds it can sign anything. The history says
from which block on its signatures stop counting. The host builds it from
its own records and passes it to ``verify(key_history=...)`` and
``record_checkpoint``; nothing here reads the database.

A position is a block ``seq``: a block's own for a block signature, the
``seq`` a checkpoint names for a checkpoint signature. A window limits which
blocks a key may attest, not when it signed: whoever holds a key can still
sign a statement naming an earlier block inside its window. Drop a
compromised key from the verifier used for newly received checkpoints.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum

from audit_trail.integrity._canonical import canonical
from audit_trail.integrity._codec import is_int
from audit_trail.integrity._sign import parse_vkey


class KeyProblem(StrEnum):
    """Why a signature falls outside its key's window."""

    NOT_VALID = "NOT_VALID"
    COMPROMISED = "COMPROMISED"


@dataclass(frozen=True)
class KeyWindow:
    """The blocks one key may sign.

    Attributes:
        valid_from: The first ``seq`` the key may sign.
        retired_at: The first ``seq`` it may no longer sign, after a planned
            rotation; ``None`` while it is in use.
        compromised_from: The first ``seq`` from which its signatures are not
            trusted, because someone else may hold it; ``None`` when it is
            not known to be compromised. Signatures below it still count.

    Raises:
        ValueError: A position is not an integer of at least 1, or
            ``retired_at`` is below ``valid_from``.
    """

    valid_from: int = 1
    retired_at: int | None = None
    compromised_from: int | None = None

    def __post_init__(self) -> None:
        for name in ("valid_from", "retired_at", "compromised_from"):
            value = getattr(self, name)
            if value is None and name != "valid_from":
                continue
            if not is_int(value) or value < 1:
                raise ValueError(f"{name} is a position (seq) of at least 1")
        if self.retired_at is not None and self.retired_at < self.valid_from:
            raise ValueError("retired_at is below valid_from")

    def problem(self, position: int) -> KeyProblem | None:
        """Why a signature at ``position`` does not count; ``None`` if it does."""
        if self.compromised_from is not None and position >= self.compromised_from:
            return KeyProblem.COMPROMISED
        if position < self.valid_from or (
            self.retired_at is not None and position >= self.retired_at
        ):
            return KeyProblem.NOT_VALID
        return None


class KeyHistory:
    """The window of every signing key, by ``key_id``.

    A signature by a key the history does not name does not count either:
    give every key the verifier knows a window.

    A window limits which blocks a key may attest, not when it signed: a
    checkpoint signature is judged at the ``seq`` the checkpoint names, so
    whoever holds a key can still sign a statement naming an earlier block
    inside its window. Drop a compromised key from the verifier used for
    newly received checkpoints (``record_checkpoint``).

    Args:
        windows: ``key_id`` (``name+hash``, as ``Signer.key_id`` gives it)
            to its window.

    Raises:
        ValueError: A key id is empty or a window is not a ``KeyWindow``.
    """

    def __init__(self, windows: Mapping[str, KeyWindow]) -> None:
        checked: dict[str, KeyWindow] = {}
        for key_id, window in windows.items():
            if not isinstance(key_id, str) or not key_id:
                raise ValueError("a key id is non-empty text")
            if not isinstance(window, KeyWindow):
                raise ValueError(f"the window of {key_id} is not a KeyWindow")
            checked[key_id] = window
        self._windows = checked

    @classmethod
    def from_vkeys(cls, vkeys: Iterable[str]) -> KeyHistory:
        """The history of keys that were never rotated: each verifier key
        may sign from block 1 on, with no end.

        For one key, or keys none of which was retired or compromised; give
        it the same verifier keys as the verifier. Once a key is rotated
        out, build the history with its window instead.

        Args:
            vkeys: The verifier keys, as ``Ed25519Signer.vkey`` and
                ``EcdsaP256Signer.vkey`` give them.

        Raises:
            ValueError: A key is not a verifier key.
        """
        windows: dict[str, KeyWindow] = {}
        for vkey in vkeys:
            if not isinstance(vkey, str):
                raise ValueError("a verifier key is text")
            key = parse_vkey(vkey, f"{vkey!r} is not a verifier key")
            windows[key.key_id] = KeyWindow()
        return cls(windows)

    @property
    def windows(self) -> dict[str, KeyWindow]:
        """The windows, by ``key_id``; a copy."""
        return dict(self._windows)

    def to_json(self) -> str:
        """The history as JSON text, for a file kept with the keys.

        ``{key_id: {"valid_from": n, "retired_at": n | null,
        "compromised_from": n | null}}``, canonically encoded: the form the
        command line's ``--key-history`` file holds, and ``history`` in a
        bundle's ``keys.json``. ``from_json`` reads it back.
        """
        return canonical(history_to_mapping(self)).decode("utf-8")

    @classmethod
    def from_json(cls, text: str) -> KeyHistory:
        """Read a history back from ``to_json``, or a key history file.

        The text need not be canonical: a file written by hand reads too. A
        window may leave out a field, which then takes its default.

        Args:
            text: The JSON text, as ``to_json`` gives it.

        Raises:
            ValueError: The text is not JSON (the JSON error is the cause),
                is not the form ``to_json`` writes, or a window is not valid.
        """
        try:
            value = json.loads(text)
        except (ValueError, RecursionError) as exc:
            raise ValueError("a key history is JSON text") from exc
        return history_from_mapping(value)

    def check(self, key_id: str, position: int) -> tuple[KeyProblem, str] | None:
        """Why ``key_id``'s signature at ``position`` does not count, and a
        sentence saying so; ``None`` when it counts."""
        window = self._windows.get(key_id)
        if window is None:
            return KeyProblem.NOT_VALID, f"the key history has no window for {key_id}"
        problem = window.problem(position)
        if problem is KeyProblem.COMPROMISED:
            return problem, (
                f"{key_id} is compromised from block {window.compromised_from}; "
                f"this signature is at {position}"
            )
        if problem is KeyProblem.NOT_VALID:
            end = "" if window.retired_at is None else f" to {window.retired_at}"
            return problem, (
                f"{key_id} may sign from block {window.valid_from}{end}; this "
                f"signature is at {position}"
            )
        return None

    def __repr__(self) -> str:
        return f"KeyHistory({self._windows!r})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, KeyHistory) and self._windows == other._windows


_WINDOW_FIELDS = ("valid_from", "retired_at", "compromised_from")


def history_to_mapping(history: KeyHistory) -> dict[str, dict[str, int | None]]:
    """The JSON form of a key history: ``{key_id: {valid_from, retired_at,
    compromised_from}}``, as a bundle's ``keys.json`` and the command line's
    key history file hold it."""
    return {
        key_id: {name: getattr(window, name) for name in _WINDOW_FIELDS}
        for key_id, window in history.windows.items()
    }


def history_from_mapping(value: object) -> KeyHistory:
    """The key history of its JSON form (``history_to_mapping``).

    A window may leave out a field, which then takes its default.

    Raises:
        ValueError: ``value`` is not that form, or a window is not valid.
    """
    if not isinstance(value, Mapping):
        raise ValueError("a key history is a JSON object of key windows")
    windows: dict[str, KeyWindow] = {}
    for key_id, window in value.items():
        if (
            not isinstance(key_id, str)
            or not isinstance(window, Mapping)
            or not set(window) <= set(_WINDOW_FIELDS)
        ):
            raise ValueError(f"the window of {key_id} is not valid")
        try:
            windows[key_id] = KeyWindow(**window)
        except TypeError:
            raise ValueError(f"the window of {key_id} is not valid") from None
    return KeyHistory(windows)
