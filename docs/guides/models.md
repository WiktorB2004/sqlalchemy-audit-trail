# Audited models

## Marking a model as audited

Mix `Audited` into a mapped class. Every column is audited unless its policy says otherwise; relationships are audited only when you name them.

```python
from sqlalchemy.orm import Mapped, mapped_column

from audit_trail import Audited, AuditOptions


class Customer(Base, Audited):
    __tablename__ = "customer"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str]
    email: Mapped[str] = mapped_column(info={"audit": "hash"})
    api_secret: Mapped[str] = mapped_column(info={"audit": "redact"})
    avatar: Mapped[bytes | None] = mapped_column(info={"audit": "exclude"})

    __audit__ = AuditOptions(label=lambda customer: customer.name)
```

Nothing is recorded until `AuditTrail.install()` has been called on the session factory you use (see the [quickstart](../quickstart.md)). Setting `session.info["audit_enabled"] = False` switches recording of `entity.*` entries off for one session of that factory, for example a data migration run with the application's sessions.

`Audited` also turns on SQLAlchemy's `active_history` for the audited columns, so assigning to an expired attribute loads its old value first and the diff has both sides.

## What an entry holds

| Verb | `data["changes"]` |
|---|---|
| `entity.created` | every audited column as `[null, value]`, empty ones too; `"<unknown>"` for a value SQL wrote and did not fetch back |
| `entity.updated` | the columns whose value really changed, as `[old, new]`, plus columns the UPDATE set by SQL (see below) |
| `entity.deleted` | every audited column as `[value, null]` |

An update that changes nothing (for example `Decimal("1.5")` to `Decimal("1.50")`, compared with the column type) writes no entry. One entry is written per object and flush; when you read the log, the rows of one object within one transaction are merged into its net change (see [querying](querying.md#compaction)).

Values are stored as JSON: `Decimal` as a string, `datetime` as ISO 8601, `UUID` in canonical form, an `Enum` as its value and `bytes` as `{"sha256": ..., "len": ...}`. Other types raise `UnserializableValueError` and abort the flush, rather than writing half an entry; pass `AuditTrail(json_encoder=...)`, a `json.JSONEncoder` subclass, to encode your own types.

## Column policies

Set the policy where the column is defined, with `mapped_column(info={"audit": ...})`:

| Policy | Stored |
|---|---|
| none | the value |
| `"redact"` | `"***"` for any non-null value; `null` stays `null`, so you still see that a value was set or cleared |
| `"hash"` | `hv<version>:<hex>`, an HMAC-SHA256 of the value under your `pseudonymize_key`; equal values give equal hashes, so you can correlate without storing the value |
| `"exclude"` | nothing; the column is left out |

`"hash"` needs `AuditTrail(pseudonymize_key=...)`; see [privacy](privacy.md#keys-and-rotation).

`AuditTrail(global_redact={"password", "token"})` redacts columns with those attribute keys or column names when they have no explicit policy. It is a safety net, not a replacement for policies: [`check_models()`](#checking-models-in-ci) still reports such columns.

## Options

`__audit__ = AuditOptions(...)` takes:

| Option | Meaning |
|---|---|
| `severity` | severity of the model's `entity.*` entries; `None` uses `AuditTrail(default_severity=...)`, which defaults to the lowest level |
| `verb_severity` | per-verb override, e.g. `{"entity.deleted": Severity.WARNING}` |
| `track_relationships` | names of collection relationships whose membership changes are recorded |
| `snapshot_on_load` | JSON columns copied on load, so in-place changes keep an old value |
| `object_type` | name stored in `object_type`; defaults to the class name |
| `label` | callable returning the object's label, stored in `object_label` |
| `scope` | callable returning the scope id (e.g. a tenant), stored in `scope_id` |
| `target` | callable returning the parent object as `Target(type, id)` or a `(type, id)` tuple |
| `visibility` | read rules per actor type, `{actor_type: TypeRule(...)}`, applied by `by_actor_type(..., models=Base)` (see [below](#visibility-rules)) |
| `record_state` | `"always"` or `"on_delete"`: store the row's state next to the diff (see [below](#row-state)) |

### Labels, scope and target

These callables run while the session flushes. They receive a read-only view of the instance and may only read attributes that are already loaded: reading an expired or unloaded attribute emits no SQL. Instead the library logs a warning on the `audit_trail.diff` logger (once per model, attribute and option) and falls back: `label` and `target` to `None`, `scope` to the context's `scope_id`. Any other exception from your callable aborts the flush.

```python
from audit_trail import AuditOptions, Target


class OrderItem(Base, Audited):
    __tablename__ = "order_item"

    id: Mapped[int] = mapped_column(primary_key=True)
    order_id: Mapped[int] = mapped_column(ForeignKey("order.id"))
    sku: Mapped[str]
    company_id: Mapped[int]

    __audit__ = AuditOptions(
        label=lambda item: item.sku,
        scope=lambda item: item.company_id,
        target=lambda item: Target("Order", item.order_id),
    )
```

Read foreign-key columns (`item.order_id`) rather than relationships (`item.order`), which are often not loaded.

`scope` returning `None` means "no scope"; the context's scope is used only when the option is not set. The `target` is the object's parent, for example the root of an aggregate: `object_history("Order", "5")` then lists the order's own entries and those of its items. The target is computed when each entry is written, also for `entity.deleted`.

### Relationships

Collection relationships named in `track_relationships` are recorded as `{"added": [ids], "removed": [ids]}`, with ids formatted like `object_id`:

```python
class Post(Base, Audited):
    __tablename__ = "post"

    id: Mapped[int] = mapped_column(primary_key=True)
    tags: Mapped[list[Tag]] = relationship(secondary=post_tags)

    __audit__ = AuditOptions(track_relationships={"tags"})
```

Changes are captured from the collection's append and remove events and merged to the net change, so appending and removing the same tag records nothing. Only collection relationships can be tracked, and only one side of a bidirectional relationship: tracking both sides would record every change twice, and `check_models()` reports it. See [limitations](../limitations.md#relationships) for what is not captured.

### Visibility rules

What some callers may not see of a model's entries can live on the model, next to its other options. `visibility` maps an actor type to a `TypeRule` (see [visibility](visibility.md#rules-on-models)):

```python
from audit_trail import (
    UNRESTRICTED,
    Audited,
    AuditOptions,
    AuditTrail,
    TypeRule,
    Visibility,
    by_actor_type,
)


class Invoice(Base, Audited):
    __tablename__ = "invoice"

    id: Mapped[int] = mapped_column(primary_key=True)
    iban: Mapped[str]

    __audit__ = AuditOptions(
        visibility={
            "user": TypeRule(hidden_fields={"iban"}),
            "support": TypeRule(exclude_verbs={"entity.deleted"}),
        },
    )


audit = AuditTrail(
    engine,
    visibility=by_actor_type(
        {"user": Visibility(), "support": Visibility(), "admin": UNRESTRICTED},
        models=Base,
    ),
)
```

`by_actor_type(..., models=Base)` adds each model's rules to that actor type's `Visibility` as `types[object_type]`, with the `object_type` the model's entries are written with. `models` also takes a registry, or a sequence of bases and registries when the models live in several. `audit.visibility_for(AuditContext(actor_type="user"))` shows the result.

- **Rules are inherited.** A model's rules are those of every `__audit__` up its class hierarchy, narrowed together: a subclass that sets its own `__audit__` (say, only a `label`) keeps its bases' rules, under its own `object_type`.
- **Rules only hide more.** A model rule also narrows an actor type mapped to `UNRESTRICTED` (in the example, an `admin` rule on `Invoice` would apply to admins). An actor type that is not in the mapping still gets `by_actor_type`'s `default`, which shows nothing.
- **The models are read on the first read of the trail,** not when the resolver is built, so the order of imports does not matter; they are read again when a registry gains mappers.
- **Hidden fields are checked.** Every hidden field must be an audited column or a tracked collection relationship (see [relationships](#relationships)) of the model. With `models=`, the same check applies to the mapping's (and `default`'s) `types` rules for a model's `object_type`, so a `types` rule naming a field that only a custom event of that `object_type` carries raises too. A field that fails makes the read raise a `ValueError` naming the model, the actor type and the field, until it is fixed; `check_models()` reports the model rules' fields as `unknown-hidden-field`, so CI catches them without building a resolver.

### Row state

A diff says what changed, not what the row looked like. With `record_state`, a model's entries also carry the row's state in `data["state"]`:

```python
class Contract(Base, Audited):
    __tablename__ = "contract"

    id: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[str]
    terms: Mapped[str] = mapped_column(deferred=True)
    parties: Mapped[list[Party]] = relationship(secondary=contract_parties)

    __audit__ = AuditOptions(
        track_relationships={"parties"},
        record_state="always",
    )
```

| Mode | Entries with a state |
|---|---|
| `"always"` | every `entity.*` entry: the state after the change, for `entity.deleted` the state before it |
| `"on_delete"` | `entity.deleted` only, so the record of a deleted row is complete |
| `None` (default) | none |

- **What it holds.** Every audited column under its [policy](#column-policies): `"exclude"` columns are left out, `"redact"` ones are `"***"` and `"hash"` ones hashed. Tracked collections (see [relationships](#relationships)) are the sorted ids of their members.
- **Nothing is missing.** Before the flush, the library loads the columns and tracked collections that are not loaded (deferred or expired) of each object whose entry will carry a state, also when a collection is `lazy="raise"`, and only for objects that will get an entry: an update of an excluded column alone loads nothing. Columns are set as committed values, so pending changes stay. A collection is not loaded into the object: only its member ids are read, kept on the side for the entry, with its pending changes applied. The flush does exactly what it does without the option, so a `passive_deletes=True` collection is still left to the database's `ON DELETE CASCADE`.
- **Objects loaded before the flush.** An object whose columns and tracked collections are all loaded needs no loading, so its state is built from memory. Objects the flush deletes as orphans of a `delete-orphan` cascade are loaded the same way, before their rows are deleted. The diff in `data["changes"]` stays as it is without the option, so a deleted object's deferred column that was never loaded is still `"<unknown>"` there. Only values SQL writes during the flush and does not fetch back (see [below](#timestamps-and-other-columns-set-by-sql)) are `"<unknown>"` in the state too, so an `entity.deleted` state never holds it.
- **A row that is already gone.** The row of an object being deleted or updated may be gone before the flush: deleted by SQL earlier in the same transaction, by another transaction (a double-clicked Delete, a retry), or by a bulk statement. For an object expired by a commit, plain SQLAlchemy already raises `ObjectDeletedError` when it flushes the delete, with or without the option. The option adds its own load only for what is unloaded on an otherwise loaded object: an unloaded tracked collection (the usual case, since a delete handler rarely touches its collections), a deferred column, or a column expired on its own with `expire(obj, ["name"])`. Then the state cannot be complete, and what happens follows [`AuditTrail(on_error=...)`](events.md). With `"log"` (the default) the entry is written without `data["state"]` and with `data["state_missing"] = "row_gone"`, and a warning naming the model and the id is logged on `audit_trail.listener`; the other objects of the flush get their full states, and a `data["state"]` that is present is always complete, never a partial state. With `"raise"` the flush raises SQLAlchemy's `ObjectDeletedError` naming the model and the id, and nothing is written. The flush's own `DELETE` of that row then matches no row, which SQLAlchemy warns about as it does without the option. With `"always"`, an update that changes a column of a gone row still fails in SQLAlchemy with `StaleDataError`, since its `UPDATE` matches no row. An update that only changes a tracked collection runs no `UPDATE` of the object's row (a many-to-one collection updates its members' foreign keys, a many-to-many one its association table), so its `entity.updated` entry is written like a delete's (in practice for removed members: adding a member usually fails first on its foreign key to the gone row): without `data["state"]`, with `data["state_missing"] = "row_gone"` and its `data["changes"]`, or the flush raises with `"raise"`. `state_at` raises `ValueError` when the entry it would read is such an update. `data["state_missing"]` is an ordinary key: `scrub()` keeps it (it holds no personal data), compaction keeps it when the newest row of the merged ones has it, and with integrity it is part of the entry's sealed leaf, so it cannot be removed unnoticed.
- **Regular collections only.** A `write_only` or `dynamic` collection never holds its members in memory, so a model with `record_state` cannot track one: configuring it raises `ValueError` naming the model and the relationship once a trail is installed, every flush of the model raises it, and `check_models()` reports it as `state-collection`.
- **No extra entries.** An update that changes nothing still writes no entry.
- **Reading.** `audit.query.state_at(session, "Contract", "7", at)` (and `astate_at`) returns the state of a record at a point in time, for a model with `"always"`: the state of the newest `entity.*` entry at or before `at`, or `None` when there is none or it is an `entity.deleted`. It applies the default visibility and masks hidden fields, and returns `None` when the caller may not see that entry. It raises `ValueError` when a mapped `Audited` model with that `object_type` is imported and does not use `"always"` (the models are read on the first call and again when a mapper is added), and when the entry has no state (it was written before the option was set, or has `state_missing`). An entry's `created_at` is the start of its database transaction. See [querying](querying.md#row-state).
- **Cost.** `"always"` stores the row next to the diff, so the model's entries are about twice as large. Loading takes one `SELECT ... WHERE pk IN (...)` per model for the unloaded columns, and one per tracked relationship for the member ids of the unloaded collections, over all the flush's objects of that model (in batches of 500), not one per object: deleting a parent whose delete cascades to 20 children with deferred columns costs one extra `SELECT` for the children, not 20.
- **Privacy.** The state stores every audited column on every entry, not only those that changed: a value set once stays in every later entry. Column policies, [visibility](visibility.md) (`hidden_fields` masks a state value whole) and [`scrub()`](privacy.md) (which erases every state value) cover the state as they cover the diff.
- **Integrity.** With [integrity](integrity.md), the state is an erasable part of its entry, as the payload is: it has its own salted commitment, `scrub()` deletes its salt and stamps it, and the erasure journal and `reapply_erasures()` cover it. Entries without a state commit exactly as before. A [bundle](integrity.md#exporting-a-bundle) whose rows include a state is bundle version 2, which a 0.7 verifier refuses; every other bundle stays version 1. Upgrade every sealer and verifier to 0.8 before you turn the option on with integrity: a 0.7 sealer hashes the state into the leaf, so 0.8's `verify()` fails the blocks it sealed with `ROOT_MISMATCH` for good, and no later fix or scrub can undo that (see [the integrity guide](integrity.md#before-turning-on-row-state)).

### JSON columns

A JSON column changed in place (`obj.settings["theme"] = "dark"`) is a special case:

- a plain `JSON`/`JSONB` column: SQLAlchemy does not see the change at all, so neither does the audit trail;
- `MutableDict.as_mutable(JSONB)` (or `MutableList`): the change is saved, but the old value is gone, and the entry stores `["<unknown>", new]`;
- `MutableDict` plus `snapshot_on_load={"settings"}`: the library deep-copies the column whenever the instance is loaded or refreshed, and the entry has the real old value. The copy costs memory and time on every load of the model.

Assigning a new object (`obj.settings = {**obj.settings, "theme": "dark"}`) always records both values.

### Timestamps and other columns set by SQL

A column the UPDATE sets on its own goes into an `entity.updated` entry only next to another change of the same object. That covers `onupdate`, `server_onupdate`, `Computed` and the mapper's `version_id_col`. A change of only such columns, or of only excluded columns, writes no entry.

- `onupdate=func.now()` is a SQL expression. SQLAlchemy does not fetch the new value back unless the mapper sets `eager_defaults=True`; the default `"auto"` fetches on INSERT only. Without it the entry stores `[old, "<unknown>"]`.
- `onupdate=datetime.now` (a Python callable) and the version counter are in memory, so the entry stores `[old, new]`.
- `server_onupdate`, triggers and `Computed` are recorded only with `eager_defaults=True`, and only when the value changed.

For real `updated_at` values in the log, use `eager_defaults=True` or a Python callable. To keep a timestamp out of the log, give it `info={"audit": "exclude"}`; that also leaves it out of `entity.created`.

Assigning a SQL expression yourself (`order.placed_at = func.now()`) is a change on its own: the entry stores `[old, "<unknown>"]`, since the new value is never fetched back. See [limitations](../limitations.md#columns-set-by-sql).

## Object ids

`object_id` is a string: `str(pk)` for a single-column key (a UUID in lowercase canonical form), and a compact JSON array of strings for a composite key, e.g. `["a","1"]`. To query by id, format it with the same functions the library uses:

```python
from audit_trail.diff import object_id_for, object_id_of

object_id_for(Order, 5)  # "5"
object_id_for(Membership, (3, "x"))  # '["3","x"]'
object_id_of(order)  # from an instance
```

## Checking models in CI

`check_models()` inspects every mapped class of a registry and returns all problems at once:

```python
from audit_trail import check_models


def test_audited_models() -> None:
    errors = [issue for issue in check_models(Base) if issue.level == "error"]
    assert not errors, "\n".join(map(str, errors))
```

| Code | Level | Problem |
|---|---|---|
| `sensitive-column` | error | a column whose name looks sensitive (`password`, `token`, `secret`, `*_key`, ...) has no explicit policy |
| `relationship-both-sides` | error | both sides of one relationship are tracked |
| `unknown-relationship` | error | `track_relationships` names something that is not a collection relationship |
| `unknown-hidden-field` | error | a `visibility` rule hides a field that is not an audited column or tracked collection of the model (see [visibility rules](#visibility-rules)) |
| `state-collection` | error | a model with `record_state` tracks a `write_only` or `dynamic` collection (see [row state](#row-state)) |
| `json-in-place` | warning | a JSON column is neither `Mutable` nor in `snapshot_on_load` |

A column whose name only looks sensitive can be allowed with `check_models(Base, allow_names={"Invoice.token_count"})`.

## Sessions with binds

A session without a default bind, configured with `binds` per model or table, works as SQLAlchemy resolves it (`Session.get_bind`, including an override of it in a `Session` subclass):

- An `entity.*` entry, and a `log(obj=...)` entry, go on the connection the object is flushed on, resolved from its base mapper: in the same database transaction as the object's rows.
- `log()` without `obj`, and the queries of `trail.query`, use the connection for the audit tables: their bind in `binds`, else the session's default bind. With neither, they raise `UnboundExecutionError`.

```python
from sqlalchemy.orm import sessionmaker

tables = trail.tables
Session = sessionmaker(
    binds={
        Base: engine,
        tables.activity: engine,  # for log() without obj and trail.query
        tables.transaction: engine,
    }
)
trail.install(Session)
```

When one flush writes objects bound to different databases, each database gets its entries and an `audit_transaction` row of its own, in its transaction there, so one commit has one `transaction_id` per database. The audit tables must exist in each of them. Horizontal sharding (`ShardedSession`) is not supported.
