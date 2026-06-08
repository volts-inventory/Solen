"""Quiet-hours gate for outbound webhook delivery.

Per-org schedule: while the current UTC hour falls inside
`[start, end)`, only `critical` severity alerts fire the webhook —
everything else is dropped at the dispatch boundary. `start > end`
expresses a window that wraps midnight (e.g. 22..07 = 22:00..07:00).
Both bounds `None` opts the org out entirely.

The gate operates strictly at dispatch — alerts are still recorded,
so an operator opening the console mid-window sees the same data
they would otherwise. We just don't page anyone in the middle of
the night unless the severity is `critical`.
"""

from __future__ import annotations

import datetime as dt

from ..core.time import utcnow_naive

CRITICAL_BYPASS_SEVERITY = 'critical'


def in_quiet_hours(
    start: int | None,
    end: int | None,
    *,
    now: dt.datetime | None = None,
) -> bool:
    """Return True iff the current UTC hour falls inside the window.

    `start == end` is treated as disabled (an empty window). `None`
    on either side disables too.
    """
    if start is None or end is None:
        return False
    if start == end:
        return False
    now = now or utcnow_naive()
    hour = now.hour
    if start < end:
        return start <= hour < end
    # Window wraps midnight.
    return hour >= start or hour < end


def should_dispatch_in_quiet_hours(severity: str) -> bool:
    """Return True iff `severity` is allowed to page during quiet hours."""
    return severity == CRITICAL_BYPASS_SEVERITY
