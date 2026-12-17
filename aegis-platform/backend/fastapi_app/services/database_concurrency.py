from __future__ import annotations

import time


def update_with_sqlite_lock_retry(queryset, *, timeout_seconds: float = 2.0, **values) -> int:
    """Run a conditional UPDATE, retrying only transient SQLite lock errors.

    PostgreSQL executes the same single conditional statement without a retry
    loop. SQLite can report a table lock instead of waiting for a concurrent
    writer; the unchanged WHERE predicate remains the atomic claim arbiter.
    Persistent locks and all unrelated database errors propagate.
    """
    from django.db import OperationalError, connection

    deadline = time.monotonic() + timeout_seconds
    attempt = 0
    while True:
        try:
            return queryset.update(**values)
        except OperationalError as exc:
            if connection.vendor != 'sqlite' or 'locked' not in str(exc).lower():
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.005 * (attempt + 1), 0.05, remaining))
            attempt += 1
