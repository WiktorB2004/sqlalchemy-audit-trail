# Operations

The library gives you the maintenance functions; scheduling them is up to you (cron, a Kubernetes CronJob, Celery beat, APScheduler, ...). There is no command-line tool: a maintenance job is a short script.

## A maintenance job

Use an `AuditTrail` on an engine with the [maintenance role](permissions.md), with the same schema, severities and indexes as your application's:

```python
"""Audit maintenance, run daily."""

import logging
import sys
from datetime import timedelta

from sqlalchemy import create_engine

from audit_trail import AuditTrail, Severity
from audit_trail.maintenance import PartitionLockTimeoutError

RETENTION = {
    Severity.INFO: timedelta(days=90),
    Severity.NOTICE: timedelta(days=365),
    Severity.WARNING: timedelta(days=3 * 365),
    Severity.CRITICAL: None,  # kept forever
}


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    audit = AuditTrail(create_engine(MAINTENANCE_DATABASE_URL), events=[])
    try:
        audit.maintenance.ensure_partitions(months_ahead=3)
        audit.maintenance.drop_expired(RETENTION)
    except PartitionLockTimeoutError:
        logging.warning("a lock was not granted in time; the next run retries")
    report = audit.maintenance.health()
    if not report.ok:
        logging.error("audit partitions need attention: %s", report)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

### `ensure_partitions`

Run it at least daily, with `months_ahead=3` (the default). A missed run is harmless while partitions exist for months ahead; `health()` flags coverage dropping below `min_months_ahead` (2 by default) long before writes would fail. Running it at application start as well is fine: it is idempotent, and concurrent calls are serialized. It needs the maintenance role, though, so an application connecting as `app_user` should leave it to the job.

### `drop_expired`

Run it daily or weekly. Partitions are monthly, so a partition is dropped once its whole month is older than the retention. Schedule it outside peak hours: each detach waits for transactions that are using the audit tables, and a long-running transaction makes the call stop with `PartitionLockTimeoutError` after `lock_timeout` (5 seconds by default). That is expected; what was dropped stays dropped, and the next run continues. `ensure_partitions` and `drop_expired` take the same advisory lock, so they never run at the same time.

Every severity you use should have a key in the retention mapping, with `None` for "keep forever"; one that is missing is kept, with a warning in the log. A severity that must never be dropped gets `KEEP` instead (see [severities that are never dropped](partitions.md#severities-that-are-never-dropped)).

### Connection poolers

`DETACH PARTITION ... CONCURRENTLY` cannot run in a transaction, so `drop_expired` holds its advisory lock and `lock_timeout` on the database session for the whole call. Behind a pooler in transaction or statement mode, such as PgBouncer with `pool_mode=transaction`, one client's statements can reach different server connections, and the lock would be left on one of them. `drop_expired` checks that its statements stay on one server connection, before it takes the lock and before each DDL statement, and otherwise stops with a `PartitionError` that says it needs a direct or session-pooled connection. Point the maintenance job at PostgreSQL directly, or at a PgBouncer database with `pool_mode=session`.

`ensure_partitions` holds its lock and `lock_timeout` for one transaction only, so it also works through a transaction-mode pooler.

### `health`

`health()` only reads the catalog, so any role that can see the audit tables can run it, for example a monitoring probe that alerts when `report.ok` is false:

- coverage below the threshold: `ensure_partitions` has not been running;
- `pending_detach`: a `drop_expired` was interrupted; the next run finishes it;
- `orphaned`: a detached table was left behind by a crash between the detach and the drop. Check the name and drop it by hand.

### With integrity

With [tamper evidence](integrity.md) on, three more jobs run, each under its own [role](permissions.md#with-integrity):

- `seal()` every minute, under the sealer role. `health()` flags it when it lags (`report.seal`);
- `export_checkpoint()` hourly or daily, stored off the database host;
- `verify()` daily, under the verifier role, ideally from another machine.

`drop_expired()` then seals, verifies and writes a retire block before each drop, on a second connection from the maintenance engine's pool. It still needs a direct or session-pooled connection (see [connection poolers](#connection-poolers)), and behind a transaction-mode pooler it refuses before writing any retire block.

## Logging

The library logs on `audit_trail` and its child loggers. Alert on errors from:

- `audit_trail.writer`: audit entries that were not written, for example because a partition was missing (with `on_error="log"`, the business transaction went on without them);
- `audit_trail.listener`: warnings about bulk `UPDATE`/`DELETE` statements that bypassed the audit trail, and about entries written without a [row state](models.md#row-state) because the row was already gone;
- `audit_trail.diff`: `label`, `scope` or `target` options that read attributes that were not loaded.

## Shutdown

If the library built the durable engine (you did not pass `durable_engine`), close its pool on shutdown with `audit.dispose()`, or `await audit.adispose()` for an async engine.
