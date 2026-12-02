"""What a caller may see of the audit log: ``Visibility`` and its rules.

A ``Visibility`` holds row rules and field rules. The row rules (allowlists,
exclusions and per-type verb rules) become one SQL condition on
``audit_activity``, so paging and counts only ever see the rows the caller
may see. The field rules name values to hide in the rows that are shown.

``narrow`` combines two of them into one that shows only what both show.
``UNRESTRICTED`` is the ``Visibility`` that restricts nothing, and
``Visibility.NOTHING`` the one that shows nothing.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, ClassVar, Final

from sqlalchemy import ColumnElement, and_, or_, true

from audit_trail.query import _check_collection, _member_of

if TYPE_CHECKING:
    from sqlalchemy import ColumnClause, Table

__all__ = ["UNRESTRICTED", "TypeRule", "Visibility"]

# The ``TransactionHeader`` fields that may be hidden: all but ``id``,
# ``issued_at`` and ``from_snapshot``.
_HEADER_FIELDS = frozenset(
    {
        "actor_type",
        "actor_id",
        "actor_label",
        "remote_addr",
        "user_agent",
        "method",
        "path",
        "channel",
        "auth_method",
        "request_id",
        "correlation_id",
        "scope_id",
        "meta",
    }
)

_META_PREFIX = "meta."


@dataclass(frozen=True)
class TypeRule:
    """Rules for the entries of one object type, on top of the global ones.

    A rule only hides more: an entry of the type must pass both the global
    rules and this one.

    Attributes:
        verbs: Allowed verbs for the type. ``None`` means no restriction; an
            empty collection hides every entry of the type. A verb not
            listed is hidden, so a verb added later stays hidden until it is
            allowed.
        exclude_verbs: Verbs hidden for the type.
        hidden_fields: Attribute keys of the type's ``data.changes`` and
            ``data.payload`` whose values are hidden.

    Raises:
        TypeError: A field is a ``str`` instead of a collection of them.
    """

    verbs: Collection[str] | None = None
    exclude_verbs: Collection[str] = ()
    hidden_fields: Collection[str] = ()

    def __post_init__(self) -> None:
        _check_collection(self.verbs, "verbs")
        _check_collection(self.exclude_verbs, "exclude_verbs")
        _check_collection(self.hidden_fields, "hidden_fields")


@dataclass(frozen=True)
class Visibility:
    """What the caller may see; applied to every row the query returns.

    The library knows nothing about the host's permissions: the host builds a
    ``Visibility`` from its own rules. It restricts both which transactions
    are listed and which of their entries a group shows.

    ``object_types``, ``verbs`` and ``scope_ids`` are sets of allowed values.
    ``None`` means no restriction; an empty collection allows nothing. A row
    whose column is ``NULL`` never passes a restriction that is set, so
    access control fails closed: with ``scope_ids={"t1"}``, entries without a
    scope are hidden.

    The exclusions hide the rows whose column is one of their values. They
    never hide a row whose column is ``NULL``.

    ``types`` adds rules for single object types (see ``TypeRule``). A type
    without a rule gets only the global rules.

    Attributes:
        object_types: Allowed ``object_type`` values.
        verbs: Allowed ``verb`` values.
        scope_ids: Allowed ``scope_id`` values.
        exclude_object_types: Hidden ``object_type`` values.
        exclude_verbs: Hidden ``verb`` values, for every type.
        hidden_fields: Attribute keys of ``data.changes`` and
            ``data.payload`` whose values are hidden, for every type.
        hidden_header_fields: Header fields whose values are hidden: names
            of ``TransactionHeader`` fields (``actor_id``, ``remote_addr``,
            ``meta``, ...; not ``id``, ``issued_at`` or ``from_snapshot``),
            or ``meta.<key>`` for one key of ``meta``.
        types: Rules per object type.
        mark_hidden: Whether a group says that some of its entries are
            hidden.

    Raises:
        TypeError: A collection field is a ``str`` instead of a collection of
            them, ``types`` is not a mapping, or one of its values is not a
            ``TypeRule``.
        ValueError: ``hidden_header_fields`` names an unknown header field.
    """

    NOTHING: ClassVar[Visibility]
    """A ``Visibility`` that allows no entry."""

    object_types: Collection[str] | None = None
    verbs: Collection[str] | None = None
    scope_ids: Collection[str] | None = None
    exclude_object_types: Collection[str] = ()
    exclude_verbs: Collection[str] = ()
    hidden_fields: Collection[str] = ()
    hidden_header_fields: Collection[str] = ()
    types: Mapping[str, TypeRule] = field(default_factory=dict)
    mark_hidden: bool = False

    def __post_init__(self) -> None:
        _check_collection(self.object_types, "object_types")
        _check_collection(self.verbs, "verbs")
        _check_collection(self.scope_ids, "scope_ids")
        _check_collection(self.exclude_object_types, "exclude_object_types")
        _check_collection(self.exclude_verbs, "exclude_verbs")
        _check_collection(self.hidden_fields, "hidden_fields")
        _check_collection(self.hidden_header_fields, "hidden_header_fields")
        for name in self.hidden_header_fields:
            _check_header_field(name)
        if not isinstance(self.types, Mapping):
            raise TypeError("types must be a mapping of object types to TypeRule")
        for object_type, rule in self.types.items():
            if not isinstance(rule, TypeRule):
                raise TypeError(f"types[{object_type!r}] must be a TypeRule")

    def predicate(self, table: Table) -> ColumnElement[bool]:
        """Return the SQL condition on ``audit_activity`` rows.

        Args:
            table: The ``audit_activity`` table.

        Returns:
            The condition; ``true()`` when nothing is restricted.
        """
        object_type, verb = table.c.object_type, table.c.verb
        conditions = [
            _member_of(object_type, self.object_types),
            _member_of(verb, self.verbs),
            _member_of(table.c.scope_id, self.scope_ids),
            _not_in(object_type, self.exclude_object_types),
            _not_in(verb, self.exclude_verbs),
        ]
        for name, rule in sorted(self.types.items()):
            allowed = [
                condition
                for condition in (
                    _member_of(verb, rule.verbs),
                    _not_in(verb, rule.exclude_verbs),
                )
                if condition is not None
            ]
            if allowed:
                conditions.append(
                    or_(object_type.is_distinct_from(name), and_(*allowed))
                )
        present = [condition for condition in conditions if condition is not None]
        return and_(*present) if present else true()

    def narrow(self, other: Visibility) -> Visibility:
        """Return a ``Visibility`` that shows only what both show.

        Allowlists intersect, globally and per type; exclusions and hidden
        fields add up; ``mark_hidden`` is set when either sets it. A type
        with a rule on one side only keeps that rule. ``UNRESTRICTED`` on
        either side returns the other side unchanged.

        Args:
            other: The other ``Visibility``.

        Returns:
            The combined ``Visibility``.
        """
        if other is UNRESTRICTED:
            return self
        if self is UNRESTRICTED:
            return other
        types = dict(self.types)
        for name, rule in other.types.items():
            mine = types.get(name)
            types[name] = rule if mine is None else _narrow_rule(mine, rule)
        return Visibility(
            object_types=_intersect(self.object_types, other.object_types),
            verbs=_intersect(self.verbs, other.verbs),
            scope_ids=_intersect(self.scope_ids, other.scope_ids),
            exclude_object_types=_union(
                self.exclude_object_types, other.exclude_object_types
            ),
            exclude_verbs=_union(self.exclude_verbs, other.exclude_verbs),
            hidden_fields=_union(self.hidden_fields, other.hidden_fields),
            hidden_header_fields=_union(
                self.hidden_header_fields, other.hidden_header_fields
            ),
            types=types,
            mark_hidden=self.mark_hidden or other.mark_hidden,
        )


Visibility.NOTHING = Visibility(object_types=frozenset())

UNRESTRICTED: Final[Visibility] = Visibility()
"""The ``Visibility`` that restricts nothing.

``narrow`` returns the other side unchanged when one side is
``UNRESTRICTED``. Compare with ``is``: an equal ``Visibility()`` is not it.
"""


def _narrow_rule(rule: TypeRule, other: TypeRule) -> TypeRule:
    return TypeRule(
        verbs=_intersect(rule.verbs, other.verbs),
        exclude_verbs=_union(rule.exclude_verbs, other.exclude_verbs),
        hidden_fields=_union(rule.hidden_fields, other.hidden_fields),
    )


def _intersect(
    values: Collection[str] | None, others: Collection[str] | None
) -> frozenset[str] | None:
    if values is None:
        return None if others is None else frozenset(others)
    if others is None:
        return frozenset(values)
    return frozenset(values) & frozenset(others)


def _union(values: Collection[str], others: Collection[str]) -> frozenset[str]:
    return frozenset(values) | frozenset(others)


def _not_in(
    column: ColumnClause[str], values: Collection[str]
) -> ColumnElement[bool] | None:
    # An exclusion: NULL passes, unlike `NOT IN`, which gives NULL for it.
    if not values:
        return None
    return or_(column.is_(None), column.not_in(sorted(values)))


def _check_header_field(name: str) -> None:
    if name in _HEADER_FIELDS:
        return
    if name.startswith(_META_PREFIX) and len(name) > len(_META_PREFIX):
        return
    raise ValueError(
        f"hidden_header_fields: {name!r} is not a header field, 'meta' or 'meta.<key>'"
    )
