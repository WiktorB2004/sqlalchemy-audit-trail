"""What a caller may see of the audit log: ``Visibility`` and its rules.

A ``Visibility`` holds row rules and field rules. The row rules (allowlists,
exclusions and per-type verb rules) become one SQL condition on
``audit_activity``, so paging and counts only ever see the rows the caller
may see. The field rules name values to hide in the rows that are shown:
they are masked in Python after the rows are read and compacted, and never
written back.

``narrow`` combines two of them into one that shows only what both show.
``UNRESTRICTED`` is the ``Visibility`` that restricts nothing, and
``Visibility.NOTHING`` the one that shows nothing.

A default for every read is set with ``AuditTrail(visibility=resolver)``: a
``VisibilityResolver`` that maps the caller's ``AuditContext`` to a
``Visibility``. ``by_actor_type`` builds one from a mapping of actor types.
"""

from __future__ import annotations

import dataclasses
import logging
import threading
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, fields
from typing import TYPE_CHECKING, Any, ClassVar, Final, TypeAlias, cast

from sqlalchemy import Column, ColumnElement, and_, or_, true
from sqlalchemy.orm import registry

from audit_trail.checks import _registry_of
from audit_trail.config import AuditOptions
from audit_trail.context import AuditContext
from audit_trail.diff import MASKED, _audited_columns, object_type_for
from audit_trail.mixin import Audited
from audit_trail.query import AccessCount, _check_collection, _member_of
from audit_trail.relations import _tracked, _TrackedAttribute

if TYPE_CHECKING:
    from sqlalchemy import ColumnClause, Table
    from sqlalchemy.orm import Mapper

    from audit_trail._compaction import ActivityRow, FieldChange
    from audit_trail.context import ContextSnapshot
    from audit_trail.query import TransactionHeader
    from audit_trail.serialization import JSONValue

__all__ = [
    "UNRESTRICTED",
    "TypeRule",
    "Visibility",
    "VisibilityResolver",
    "by_actor_type",
]

logger = logging.getLogger(__name__)

# How many unknown actor types a `by_actor_type` resolver warns about; later
# ones get the default without a warning.
_MAX_WARNED_TYPES: Final = 1024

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
        hidden_fields: Attribute keys of the type's ``data.changes``,
            ``data.payload`` and ``data.state`` whose values are hidden.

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

    The field rules mask values in what a read returns, after compaction, so
    compaction still works on the real values:

    - A hidden field (``hidden_fields``, or the ``hidden_fields`` of the
      entry's type rule) keeps its key in ``data.changes``, ``data.payload``
      and ``data.state``, and each of its non-null values becomes ``MASKED``
      (``"[hidden]"``): both sides of ``[old, new]``, every id of a
      relationship change, and a state value whole. ``None`` stays ``None``;
      a redacted, erased or hashed value is masked like any other. An update
      whose fields are all hidden is still shown.
    - A hidden header field is ``None`` on ``TransactionHeader`` and listed
      in its ``masked``, and is left out of each entry's ``data.context``.
      ``actor_id`` and ``scope_id`` also become ``MASKED`` in each entry's
      column of that name (when not ``None``), and ``correlation_id`` becomes
      ``None`` in it. ``meta`` hides all of ``meta``, ``meta.<key>`` one key
      of it. With ``actor_id`` hidden, ``access_summary`` returns a single
      count over all actors.

    Attributes:
        object_types: Allowed ``object_type`` values.
        verbs: Allowed ``verb`` values.
        scope_ids: Allowed ``scope_id`` values.
        exclude_object_types: Hidden ``object_type`` values.
        exclude_verbs: Hidden ``verb`` values, for every type.
        hidden_fields: Attribute keys of ``data.changes``, ``data.payload``
            and ``data.state`` whose values are hidden, for every type.
        hidden_header_fields: Header fields whose values are hidden: names
            of ``TransactionHeader`` fields (``actor_id``, ``remote_addr``,
            ``meta``, ...; not ``id``, ``issued_at`` or ``from_snapshot``),
            or ``meta.<key>`` for one key of ``meta``.
        types: Rules per object type.
        mark_hidden: Whether a group says that some of its entries are
            hidden: sets ``Group.partial`` on the groups of ``list_groups``,
            ``object_history`` and ``related`` whose transaction has entries
            that the row rules hide, at the cost of one more query per page,
            and ``Operation.partial`` on the operations of
            ``list_operations`` with such entries.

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
        # The two constants by name, so a role mapped to them reads as such.
        if self is UNRESTRICTED:
            return "UNRESTRICTED"
        if self is Visibility.NOTHING:
            return "Visibility.NOTHING"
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
        either side returns the other side unchanged. A result that allows
        no entry (an empty ``object_types``, ``verbs`` or ``scope_ids``) is
        ``Visibility.NOTHING`` itself, which shows the same: nothing.

        Args:
            other: The other ``Visibility``.

        Returns:
            The combined ``Visibility``.
        """
        if other is UNRESTRICTED:
            return _or_nothing(self)
        if self is UNRESTRICTED:
            return _or_nothing(other)
        types = dict(self.types)
        for name, rule in other.types.items():
            mine = types.get(name)
            types[name] = rule if mine is None else _narrow_rule(mine, rule)
        return _or_nothing(
            Visibility(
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

# What `by_actor_type(models=...)` takes: a registry or a declarative base,
# or a sequence of them.
_Models: TypeAlias = registry | type[Any] | Sequence[registry | type[Any]]


def by_actor_type(
    mapping: Mapping[str, Visibility],
    *,
    default: Visibility = Visibility.NOTHING,
    same_scope: bool = False,
    unscoped: Collection[str] = (),
    models: _Models | None = None,
) -> VisibilityResolver:
    """Build a resolver that picks a ``Visibility`` by the caller's actor type.

    The resolver looks ``ctx.actor_type`` up in ``mapping``. An actor type
    that is not in it gets ``default``, which shows nothing unless given, and
    a warning is logged the first time each such type is seen (for the
    first 1024 such types; later ones get no warning).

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

    With ``models``, the rules in each audited model's
    ``AuditOptions(visibility=...)`` are added too::

        class Invoice(Base, Audited):
            ...
            __audit__ = AuditOptions(
                visibility={"user": TypeRule(hidden_fields={"iban"})},
            )

        resolver = by_actor_type({"user": Visibility()}, models=Base)
        # "user" gets Visibility(types={"Invoice": TypeRule(hidden_fields={"iban"})})

    Each model rule is narrowed into its actor type's ``types[object_type]``,
    where ``object_type`` is the one the model's entries are written with
    (``AuditOptions.object_type`` or the class name). A model's rules are
    those of every ``__audit__`` up its MRO, narrowed together, so a
    subclass with its own ``__audit__`` keeps its bases' rules. Model rules
    only hide more: they also narrow an actor type mapped to
    ``UNRESTRICTED``, and an actor type named only in model rules is not in
    ``mapping``, so it gets ``default`` (narrowed by its model rules) and
    the warning.

    The models are read on the first call of the resolver, not when it is
    built, so the order of imports does not matter, and read again when a
    registry has gained or lost mappers since. A hidden field of a model
    rule, or of a ``types`` rule in ``mapping`` or ``default`` for a model's
    ``object_type``, that is not an audited attribute of that model (a
    column that is not excluded, or a collection relationship the model
    tracks) makes that call raise ``ValueError`` naming the model, the
    actor type and the field; so does every later call until it is fixed.
    ``check_models`` reports the model rules' fields without a resolver.

    Args:
        mapping: ``Visibility`` by actor type. ``StrEnum`` keys match their
            value.
        default: The ``Visibility`` of an actor type not in ``mapping``.
        same_scope: Narrow the ``Visibility`` to the caller's scope:
            ``scope_ids={ctx.scope_id}``, or nothing at all when the context
            has no ``scope_id``.
        unscoped: Actor types that ``same_scope`` leaves as they are, for
            example administrators who see every tenant.
        models: The registry of the audited models, a declarative base
            class using it, or a sequence of them, whose
            ``AuditOptions.visibility`` rules to add. Their mappers are
            configured when they are read. ``None`` adds no model rules.

    Returns:
        The resolver.

    Raises:
        TypeError: ``mapping`` is not a mapping, a key is not a ``str``, a
            value or ``default`` is not a ``Visibility``, ``unscoped`` is a
            ``str`` or holds something other than ``str``, or ``models`` is
            or holds something that is neither a registry nor a declarative
            base class.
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
    known = frozenset(mapping)
    registries = _registries_of(models)
    free = frozenset(unscoped)
    unknown: set[str] = set()
    lock = threading.Lock()
    read_lock = threading.Lock()
    # The number of mappers the model rules were read from (-1: not read
    # yet) and the visibility per actor type, replaced together.
    read: tuple[int, dict[str, Visibility]] = (-1 if registries else 0, dict(mapping))

    def mapper_count() -> int:
        return sum(len(reg.mappers) for reg in registries)

    def visibilities() -> dict[str, Visibility]:
        nonlocal read
        count, by_type = read
        if not registries or count == mapper_count():
            return by_type
        with read_lock:
            count, by_type = read
            if count == mapper_count():
                return by_type
            for reg in registries:
                reg.configure()
            count = mapper_count()
            by_type = dict(mapping)
            for actor_type, types in _model_rules(registries, mapping, default).items():
                base = by_type.get(actor_type, default)
                by_type[actor_type] = base.narrow(Visibility(types=types))
            read = (count, by_type)
            return by_type

    def first_seen(actor_type: str) -> bool:
        with lock:
            if actor_type in unknown or len(unknown) >= _MAX_WARNED_TYPES:
                return False
            unknown.add(actor_type)
            return True

    def resolve(ctx: AuditContext) -> Visibility:
        actor_type = ctx.actor_type
        visibility = visibilities().get(actor_type, default)
        if actor_type not in known and first_seen(actor_type):
            logger.warning(
                "by_actor_type: no visibility for actor type %r, using the default",
                actor_type,
            )
        if not same_scope or actor_type in free:
            return visibility
        scope_ids = frozenset({ctx.scope_id}) if ctx.scope_id else frozenset()
        return visibility.narrow(Visibility(scope_ids=scope_ids))

    return resolve


def _registries_of(models: _Models | None) -> tuple[registry, ...]:
    # The registries `models` names, each once, in order.
    if models is None:
        return ()
    given = list(models) if isinstance(models, Sequence) else [models]
    registries: dict[int, registry] = {}
    for item in given:
        reg = _registry_of(item)
        registries.setdefault(id(reg), reg)
    return tuple(registries.values())


def _model_rules(
    registries: Collection[registry],
    mapping: Mapping[str, Visibility],
    default: Visibility,
) -> dict[str, dict[str, TypeRule]]:
    # The `AuditOptions.visibility` rules of the audited models, as
    # {actor type: {object type: rule}}, after checking that every hidden
    # field they and the `types` rules of `mapping` and `default` name for a
    # model's object type is an audited attribute of that model.
    rules: dict[str, dict[str, TypeRule]] = {}
    attributes: dict[str, set[str]] = {}
    models_of: dict[str, list[Mapper[Any]]] = {}
    mappers = sorted(
        (
            mapper
            for reg in registries
            for mapper in reg.mappers
            if issubclass(mapper.class_, Audited)
        ),
        key=lambda mapper: (len(mapper.class_.__mro__), mapper.class_.__qualname__),
    )
    for mapper in mappers:
        cls = mapper.class_
        object_type = object_type_for(cls)
        audited = _audited_keys(mapper)
        attributes.setdefault(object_type, set()).update(audited)
        models_of.setdefault(object_type, []).append(mapper)
        for _owner, _actor_type, _hidden, message in _hidden_field_problems(
            mapper, audited
        ):
            raise ValueError(message)
        for actor_type, rule in _inherited_rules(cls).items():
            types = rules.setdefault(actor_type, {})
            mine = types.get(object_type)
            types[object_type] = rule if mine is None else _narrow_rule(mine, rule)
    given = [(f"mapping[{str(key)!r}]", value) for key, value in mapping.items()]
    for where, visibility in [*given, ("default", default)]:
        for object_type, rule in sorted(visibility.types.items()):
            known = attributes.get(object_type)
            if known is None:
                continue  # not a model's type, e.g. of custom events
            for hidden in sorted(rule.hidden_fields):
                if hidden not in known:
                    raise ValueError(
                        f"by_actor_type: {where}.types[{object_type!r}] hides "
                        f"{hidden!r}, which "
                        f"{_not_audited(models_of[object_type][0], hidden)}"
                    )
    return rules


def _own_options(cls: type[Any]) -> Iterator[tuple[type[Any], AuditOptions]]:
    # Each `__audit__` up the MRO of `cls`, with the class that declares it.
    for klass in cls.__mro__:
        options = vars(klass).get("__audit__")
        if isinstance(options, AuditOptions):
            yield klass, options


def _declared_rules(cls: type[Any]) -> Iterator[tuple[type[Any], str, TypeRule]]:
    # The visibility rules of every `__audit__` up the MRO of `cls`.
    for owner, options in _own_options(cls):
        for actor_type, rule in options.visibility.items():
            yield owner, str(actor_type), rule


def _inherited_rules(cls: type[Any]) -> dict[str, TypeRule]:
    # The model's rules by actor type: its own and its bases', narrowed
    # together, so a subclass's `__audit__` cannot drop a base's rule.
    rules: dict[str, TypeRule] = {}
    for _owner, actor_type, rule in _declared_rules(cls):
        mine = rules.get(actor_type)
        rules[actor_type] = rule if mine is None else _narrow_rule(mine, rule)
    return rules


def _hidden_field_problems(
    mapper: Mapper[Any], audited: frozenset[str]
) -> Iterator[tuple[type[Any], str, str, str]]:
    # (declaring class, actor type, field, message) for each hidden field of
    # the model's own and inherited rules that is not in `audited`. Also
    # used by `check_models`.
    for owner, actor_type, rule in _declared_rules(mapper.class_):
        for hidden in sorted(rule.hidden_fields):
            if hidden not in audited:
                yield (
                    owner,
                    actor_type,
                    hidden,
                    f"{owner.__qualname__}.__audit__.visibility[{actor_type!r}] "
                    f"hides {hidden!r}, which {_not_audited(mapper, hidden)}",
                )


def _tracked_collections(mapper: Mapper[Any]) -> frozenset[str]:
    # The collection relationships whose changes are written for the model:
    # named in `track_relationships` of an `__audit__` up its MRO, or passed
    # to `track_relationships()` on it or a base class.
    cls = mapper.class_
    names = {
        name
        for _owner, options in _own_options(cls)
        for name in options.track_relationships
    }
    return frozenset(
        key
        for key, prop in mapper.relationships.items()
        if prop.uselist
        and (
            key in names
            or any(_TrackedAttribute(klass, key) in _tracked for klass in cls.__mro__)
        )
    )


def _audited_keys(mapper: Mapper[Any]) -> frozenset[str]:
    # The keys an entity entry of the model can have in `data.changes`: its
    # audited columns and its tracked collection relationships.
    columns = {spec.key for spec in _audited_columns(mapper)}
    return frozenset(columns | _tracked_collections(mapper))


def _not_audited(mapper: Mapper[Any], key: str) -> str:
    # Why `key` is not in the model's `_audited_keys`, for an error message.
    model = mapper.class_.__qualname__
    prop = mapper.attrs.get(key)
    if prop is None:
        return f"is not an attribute of {model}"
    relationship = mapper.relationships.get(key)
    if relationship is not None and not relationship.uselist:
        return (
            f"is a scalar relationship of {model}; only collection "
            "relationships are audited"
        )
    if relationship is not None:
        return (
            f"is a collection relationship of {model} that is not tracked; "
            "name it in AuditOptions.track_relationships"
        )
    column = mapper.column_attrs.get(key)
    if column is not None and isinstance(column.columns[0], Column):
        return f'is excluded from the audit on {model} (info={{"audit": "exclude"}})'
    return f"is not an audited column or collection relationship of {model}"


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


def _or_nothing(visibility: Visibility) -> Visibility:
    # `Visibility.NOTHING` for a visibility whose allowlists let no row
    # through: no row means nothing to mask or mark, so it shows the same.
    allowlists = (visibility.object_types, visibility.verbs, visibility.scope_ids)
    if any(allowed is not None and not allowed for allowed in allowlists):
        return Visibility.NOTHING
    return visibility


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


def _hidden_fields(visibility: Visibility, object_type: str | None) -> frozenset[str]:
    # The fields `visibility` hides in the entries on objects of this type.
    fields = frozenset(visibility.hidden_fields)
    rule = None if object_type is None else visibility.types.get(object_type)
    if rule is not None:
        fields |= frozenset(rule.hidden_fields)
    return fields


def _mask_activity(row: ActivityRow, visibility: Visibility) -> ActivityRow:
    # A copy of `row` with the values `visibility` hides masked; `row` and
    # the values it shares with other rows are left as they are.
    fields = _hidden_fields(visibility, row["object_type"])
    header = frozenset(visibility.hidden_header_fields)
    if not fields and not header:
        return row
    masked = row.copy()
    data = row["data"].copy()
    if "changes" in data:
        data["changes"] = {
            key: _mask_change(change) if key in fields else change
            for key, change in data["changes"].items()
        }
    if "payload" in data:
        data["payload"] = {
            key: _mask_value(value) if key in fields else value
            for key, value in data["payload"].items()
        }
    if "state" in data:
        # A value is masked whole, also a collection's member ids.
        data["state"] = {
            key: _mask_value(value) if key in fields else value
            for key, value in data["state"].items()
        }
    if "context" in data:
        data["context"] = _mask_context(data["context"], header)
    masked["data"] = data
    if "actor_id" in header:
        masked["actor_id"] = _mask_value(row["actor_id"])
    if "scope_id" in header:
        masked["scope_id"] = _mask_value(row["scope_id"])
    if "correlation_id" in header:
        masked["correlation_id"] = None
    return masked


def _mask_header(
    header: TransactionHeader, visibility: Visibility
) -> TransactionHeader:
    # A copy of `header` with the fields `visibility` hides set to None.
    hidden = frozenset(visibility.hidden_header_fields)
    if not hidden:
        return header
    changes: dict[str, Any] = dict.fromkeys(hidden & _HEADER_FIELDS)
    if header.meta is not None and "meta" not in hidden:
        changes["meta"] = _without_keys(header.meta, hidden)
    return dataclasses.replace(header, masked=hidden, **changes)


def _mask_counts(
    counts: list[AccessCount], visibility: Visibility
) -> list[AccessCount]:
    # One count over all actors when `visibility` hides `actor_id`.
    if "actor_id" not in visibility.hidden_header_fields or not counts:
        return counts
    anyone = any(count.actor_id is not None for count in counts)
    return [
        AccessCount(
            actor_id=MASKED if anyone else None,
            entries=sum(count.entries for count in counts),
            first_at=min(count.first_at for count in counts),
            last_at=max(count.last_at for count in counts),
        )
    ]


def _mask_change(change: FieldChange) -> FieldChange:
    if isinstance(change, list):
        return [_mask_value(value) for value in change]
    return {
        "added": [MASKED for _ in change["added"]],
        "removed": [MASKED for _ in change["removed"]],
    }


def _mask_value(value: JSONValue) -> str | None:
    return None if value is None else MASKED


def _mask_context(context: ContextSnapshot, hidden: frozenset[str]) -> ContextSnapshot:
    # The snapshot's keys are header field names; `actor_id`, `scope_id`
    # and `correlation_id` are columns, never in the snapshot.
    kept: dict[str, object] = {
        key: value for key, value in context.items() if key not in hidden
    }
    meta = kept.get("meta")
    if isinstance(meta, dict):
        kept["meta"] = _without_keys(meta, hidden)
    return cast("ContextSnapshot", kept)


def _without_keys(meta: dict[str, Any], hidden: frozenset[str]) -> dict[str, Any]:
    # `meta` without the keys hidden as `meta.<key>`.
    return {
        key: value for key, value in meta.items() if _META_PREFIX + key not in hidden
    }
