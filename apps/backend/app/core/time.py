"""Naive-UTC time helper shared across services and repositories.

SQLAlchemy `DateTime` columns in this schema are stored without tz info, so
every write site needs the same dance: take `dt.datetime.now(dt.UTC)` and
strip the tzinfo before handing it to the ORM. Centralising the dance keeps
the call sites one-line and means a future "switch to tz-aware columns"
migration is a single-file edit instead of a grep-and-replace.
"""

from __future__ import annotations

import datetime as dt


def utcnow_naive() -> dt.datetime:
    """Return the current UTC time with `tzinfo` stripped."""
    return dt.datetime.now(dt.UTC).replace(tzinfo=None)
