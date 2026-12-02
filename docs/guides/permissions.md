# Database roles and permissions

The application only ever inserts into and reads from the audit tables. Everything else (creating tables and partitions, dropping expired partitions, scrubbing) can run under a separate role, so that the role your application connects with cannot rewrite or delete the audit log.

The SQL below is [`examples/roles.sql`](https://github.com/WiktorB2004/sqlalchemy-audit-trail/blob/main/examples/roles.sql) from the repository; the test suite runs it and tries every operation under each role. Replace `app` with your database name, and the role names as you like.

## Roles

```sql
--8<-- "examples/roles.sql:roles"
```

- `audit_maintenance` owns the audit schema and tables. It runs the audit migration, `ensure_partitions`, `drop_expired` and scrubbing.
- `app_user` is the role your application connects with.

## Grants for the application

Once the maintenance role has created the tables, it grants the application role what it needs, for example at the end of the same migration:

```sql
--8<-- "examples/roles.sql:grants"
```

## What each operation needs

| Operation | Needs |
|---|---|
| Writing entries: the session listener, `log()`/`alog()`, durable events | `USAGE` on the schema, `INSERT` and `SELECT` on both tables (`SELECT` for `INSERT ... RETURNING`) |
| `audit.query.*`, `LabelResolver`, `health()` | `USAGE` on the schema, `SELECT` on both tables |
| `create_audit_tables()` | `CREATE` on the database: it runs `CREATE SCHEMA IF NOT EXISTS`, which PostgreSQL checks even when the schema exists. The role that runs it owns the tables it creates |
| `ensure_partitions()`, `auto_create_partitions=True`, `drop_expired()` | ownership of both parent tables: PostgreSQL requires the owner to create, detach or drop partitions |
| `scrub()`, `scrub_actor()` | `SELECT` and `INSERT` on both tables (the scrub records itself as an `audit.scrubbed` entry), and `UPDATE` of the columns it erases: `object_label` and `data` of `audit_activity`, `actor_label`, `remote_addr`, `user_agent` and `meta` of `audit_transaction` |

Grants on the partitioned parents are enough: PostgreSQL checks privileges on the table a statement names, not on the partitions it reaches, so partitions created later need no grants. The id columns are identity columns, which need no sequence privileges.

Keep `auto_create_partitions` off (the default) for an application that connects as `app_user`: it cannot create partitions.

## A scrub-only role

If scrubbing should run under a role that cannot manage partitions, give it `UPDATE` of the erased columns, without ownership:

```sql
--8<-- "examples/roles.sql:scrubber"
```

Before 0.4.0 this role had `UPDATE` on the whole tables. A column grant does not narrow a table grant, so on an existing install run the `REVOKE` above before the column grants. Even narrowed, the role can rewrite the whole `data` column, since the scrub rewrites it with `jsonb_set`; keep it for admin tasks.

## With integrity

[Tamper evidence](integrity.md) adds two roles and narrows the others. Run these after `migrations.add_integrity()`.

The application loses its table-wide `INSERT`: it may insert every column except `id` and `xid`, so it cannot backdate a row into a range the sealer has already sealed. A column grant does not narrow a table grant, so the `REVOKE` comes first:

```sql
--8<-- "examples/roles.sql:integrity"
```

The scrub-only role gets the same `INSERT` columns, `UPDATE` of the two columns a scrub changes besides the erased ones, and `SELECT` on the block table, which `reapply_erasures()` reads to check the erasure journal against the chain after a restore:

```sql
--8<-- "examples/roles.sql:integrity-scrubber"
```

The sealer reads the audit tables and appends blocks; it never updates or deletes anything. `export_checkpoint(require_replicated=True)` needs `pg_monitor`, since the standbys' `sync_state` and WAL positions in `pg_stat_replication` are hidden from other roles: without it, every such export fails with `NO_SYNC_STANDBY`. Leave the grant out if you do not use it. On a managed service, whether you may grant `pg_monitor` depends on the provider; some let only their own admin role grant it:

```sql
--8<-- "examples/roles.sql:sealer"
```

The verifier only reads. `verify()` reads each partition by name, and PostgreSQL checks the privileges of a partition read by name on the partition itself, so the grant covers every table in the schema, and the default privileges cover the partitions created later:

```sql
--8<-- "examples/roles.sql:verifier"
```

| Role | May | May not |
|---|---|---|
| `app_user` | insert entries (no `id`, no `xid`), read them, `health()` | update or delete entries, write blocks, seal, scrub |
| `audit_scrubber` | `scrub()`, `scrub_actor()`, `reapply_erasures()` | update `verb`, `xid`, `seal_commitments`, `actor_id` or any other column it does not erase; delete; write blocks |
| `audit_sealer` | `seal()`, `health()`, `export_checkpoint()`, `declare_fork()` | update or delete blocks or entries, insert entries |
| `audit_verifier` | `verify()`, `health()` | write anything |
| `audit_maintenance` | as before, plus `write_genesis()`, retire blocks in `drop_expired()`, `acknowledge()` | (owner of the tables) |

After a `pg_restore`, the tables must be owned by `audit_maintenance` again, and the `ALTER DEFAULT PRIVILEGES FOR ROLE audit_maintenance` above must be run by a member of that role; see [restores](integrity.md#restores-and-forks).

Nobody gets `UPDATE` or `DELETE` on `audit_seal_block`. The maintenance role owns it, like the audit tables, so it could change both: run the sealer under its own role, and see the [limitations](../limitations.md#tamper-evidence) for what a table owner or superuser can still do.

## The evidence ledger

The [evidence ledger](ledger.md) has its own tables and `SECURITY DEFINER` functions, which run as the role that owns them. Run `create_ledger_tables()` as that role, such as `audit_maintenance`, in a schema it owns and where no other role has `CREATE`; it refuses ledger tables owned by another role, a schema owned by another role, and a schema where another role or `PUBLIC` has `CREATE`. Then grant the other roles what the package lists, as the owner, and again after each upgrade that runs `create_ledger_tables()`:

```python
from sqlalchemy import text

from audit_trail import ledger

tables = ledger.build_ledger_tables(schema="audit")
with owner_engine.begin() as conn:
    for statement in (
        *ledger.ledger_grant_statements(tables, "app_user"),
        *ledger.ledger_eraser_grant_statements(tables, "ledger_eraser"),
        *ledger.ledger_reader_grant_statements(tables, "ledger_verifier"),
    ):
        conn.execute(text(statement))
```

| Role | May | May not |
|---|---|---|
| the owner (`audit_maintenance`) | everything: `create_chain()`, `change_config()`, `record_maintenance()`, `record_restore()`, `confirm_upgrade()`, and what the others may | (owner of the tables and functions) |
| `app_user`, with `ledger_grant_statements()` | `append()`, `append_many()`, `add()`, `record_checkpoint()`, `record_bundle_manifest()`, and every read: `verify()`, proofs, `prepare_checkpoint()`, `erasure_journal()`, `export_bundle()` | insert, update or delete rows; write a `ledger.` entry other than a checkpoint or bundle manifest; erase; create a chain or change its config |
| `ledger_eraser`, with `ledger_eraser_grant_statements()` | `erase()` | append, record a checkpoint, delete payload rows itself, change the config; `verify()`, `erasure_journal()` and the other reads, which need `SELECT` on all five tables |
| `ledger_verifier`, with `ledger_reader_grant_statements()` | every read: `verify()`, proofs, `prepare_checkpoint()`, `erasure_journal()`, `export_bundle()` | append, `add()`, record a checkpoint or a bundle manifest, erase, create a chain or change its config, insert, update or delete rows |

`ledger_grant_statements(tables, "app_user", erase=True)` lets the application erase instead of a separate role. All three helpers revoke `EXECUTE` on the functions the role must not call, and every privilege on the five tables before they grant `SELECT`, in case `ALTER DEFAULT PRIVILEGES` granted them. A read-only verifier or auditor needs only `USAGE` on the schema and `SELECT` on the five `audit_ledger_*` tables: give it what `ledger_reader_grant_statements()` lists, which also revokes `EXECUTE` on every ledger function.

An eraser that should also verify or read the journal gets the reader grant through a role: run `ledger_reader_grant_statements()` for a role such as `ledger_verifier`, then `GRANT ledger_verifier TO ledger_eraser`. Do not run two helpers for one role: each revokes what the other grants.

## Using two roles from Python

Each role gets its own engine and `AuditTrail`, with the same `schema`, severities and indexes:

```python
from sqlalchemy import create_engine

from audit_trail import AuditTrail

# The application
audit = AuditTrail(create_engine(APP_DATABASE_URL), events=[BillingEvent])
audit.install(SessionLocal)

# The maintenance job (see Operations)
maintenance = AuditTrail(
    create_engine(MAINTENANCE_DATABASE_URL), allow_scrub=True, events=[]
)
maintenance.maintenance.ensure_partitions()
```

Scrubbing is refused unless the `AuditTrail` has `allow_scrub=True`, so the application's `AuditTrail` cannot scrub even if its role were allowed to.
