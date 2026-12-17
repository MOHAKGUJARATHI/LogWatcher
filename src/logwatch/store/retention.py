"""Sample and count retention management."""

from datetime import timedelta

from logwatch.store.db import Store


def purge_samples(store: Store, older_than_days: int = 7) -> int:
    """Delete stored samples older than ``older_than_days`` and return deleted count.

    Leaves ``templates``, ``hourly_counts``, and ``alerts`` untouched.
    """
    cutoff = store.now_utc() - timedelta(days=older_than_days)
    deleted = store.delete_samples_before(cutoff)
    store.commit()
    return deleted
