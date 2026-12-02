"""What a caller may see of the audit log: ``Visibility`` and its rules.

A ``Visibility`` holds row rules and field rules. The row rules (allowlists,
exclusions and per-type verb rules) become one SQL condition on
``audit_activity``, so paging and counts only ever see the rows the caller
may see. The field rules name values to hide in the rows that are shown.

``narrow`` combines two of them into one that shows only what both show.
``UNRESTRICTED`` is the ``Visibility`` that restricts nothing, and
``Visibility.NOTHING`` the one that shows nothing.

A default for every read is set with ``AuditTrail(visibility=resolver)``: a
``VisibilityResolver`` that maps the caller's ``AuditContext`` to a
``Visibility``. ``by_actor_type`` builds one from a mapping of actor types.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field, fields
from typing import TYPE_CHECKING, ClassVar, Final, TypeAlias

from sqlalchemy import ColumnElement, and_, or_, true

from audit_trail.context import AuditContext
from audit_trail.query import _check_collection, _member_of

if TYPE_CHECKING:
    from sqlalchemy import ColumnClause, Table

__all__ = [
    "UNRESTRICTED",
    "TypeRule",
    "Visibility",
    "VisibilityResolver",
    "by_actor_type",
]

logger = logging.getLogger(__name__)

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


@dataclass(frozen=True, repr=False)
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

    def __repr__(self) -> str:
        return _repr(self)


@dataclass(frozen=True, repr=False)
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

    def __repr__(self) -> str:
        return _repr(self)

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

VisibilityResolver: TypeAlias = Callable[[AuditContext], Visibility]
"""Maps the caller's ``AuditContext`` to what the caller may see.

Set as ``AuditTrail(visibility=...)`` or ``LabelResolver(visibility=...)``,
it gives the default ``Visibility`` of every read. It must return a
``Visibility``; an exception it raises fails the read.
"""


def by_actor_type(
    mapping: Mapping[str, Visibility],
    *,
    default: Visibility = Visibility.NOTHING,
    same_scope: bool = False,
    unscoped: Collection[str] = (),
) -> VisibilityResolver:
    """Build a resolver that picks a ``Visibility`` by the caller's actor type.

    The resolver looks ``ctx.actor_type`` up in ``mapping``. An actor type
    that is not in it gets ``default``, which shows nothing unless given, and
    a warning is logged the first time each such type is seen.

    Example::

        audit = AuditTrail(
            engine,
            visibility=by_actor_type(
                {
                    "admin": UNRESTRICTED,
                    "user": Visibility(object_types={"Invoice"}),
                },
                same_scope=True,
                unscoped={"admin"},
            ),
        )

    Args:
        mapping: ``Visibility`` by actor type. ``StrEnum`` keys match their
            value.
        default: The ``Visibility`` of an actor type not in ``mapping``.
        same_scope: Narrow the ``Visibility`` to the caller's scope:
            ``scope_ids={ctx.scope_id}``, or nothing at all when the context
            has no ``scope_id``.
        unscoped: Actor types that ``same_scope`` leaves as they are, for
            example administrators who see every tenant.

    Returns:
        The resolver.

    Raises:
        TypeError: ``mapping`` is not a mapping, a key is not a ``str``, a
            value or ``default`` is not a ``Visibility``, or ``unscoped`` is a
            ``str`` or holds something other than ``str``.
    """
    if not isinstance(mapping, Mapping):
        raise TypeError("mapping must be a mapping of actor types to Visibility")
    for key, visibility in mapping.items():
        if not isinstance(key, str):
            raise TypeError(f"mapping: actor type {key!r} must be a str")
        if not isinstance(visibility, Visibility):
            raise TypeError(f"mapping[{key!r}] must be a Visibility")
    if not isinstance(default, Visibility):
        raise TypeError("default must be a Visibility")
    _check_collection(unscoped, "unscoped")
    for actor_type in unscoped:
        if not isinstance(actor_type, str):
            raise TypeError(f"unscoped: actor type {actor_type!r} must be a str")
    # A `StrEnum` member is equal to its value and hashes like it, so the
    # keys need no conversion.
    by_type = dict(mapping)
    free = frozenset(unscoped)
    unknown: set[str] = set()

    def resolve(ctx: AuditContext) -> Visibility:
        actor_type = ctx.actor_type
        visibility = by_type.get(actor_type)
        if visibility is None:
            visibility = default
            if actor_type not in unknown:
                unknown.add(actor_type)
                logger.warning(
                    "by_actor_type: no visibility for actor type %r, using the default",
                    actor_type,
                )
        if not same_scope or actor_type in free:
            return visibility
        scope_ids = frozenset({ctx.scope_id}) if ctx.scope_id else frozenset()
        return visibility.narrow(Visibility(scope_ids=scope_ids))

    return resolve


def _effective(
    resolver: VisibilityResolver | None,
    context: Callable[[], AuditContext],
    visibility: Visibility | None,
) -> Visibility | None:
    # What a read applies: the resolver's default narrowed by the per-call
    # `visibility`; `UNRESTRICTED` skips the default. `context` is only
    # called when the resolver is.
    if resolver is None or visibility is UNRESTRICTED:
        return visibility
    resolved = resolver(context())
    if not isinstance(resolved, Visibility):
        raise TypeError(
            "the visibility resolver must return a Visibility, got "
            f"{type(resolved).__name__}"
        )
    return resolved if visibility is None else resolved.narrow(visibility)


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


def _repr(rules: TypeRule | Visibility) -> str:
    # Only the fields that are set: a restriction that is not None, or a
    # collection, mapping or flag that is not empty.
    shown = []
    for item in fields(rules):
        value = getattr(rules, item.name)
        unset = value is None if item.default is None else not value
        if not unset:
            shown.append(f"{item.name}={_show(value)}")
    return f"{type(rules).__name__}({', '.join(shown)})"


def _show(value: object) -> str:
    if isinstance(value, Mapping):
        items = ", ".join(f"{key!r}: {value[key]!r}" for key in sorted(value))
        return f"{{{items}}}"
    if isinstance(value, Collection) and not isinstance(value, str):
        if not value:
            return "set()"
        return "{" + ", ".join(repr(item) for item in sorted(value)) + "}"
    return repr(value)
