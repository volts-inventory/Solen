"""Aggregated stats for the operator overview card.

Computes summary counters from the `alerts` and `agents` tables. Kept as
a service rather than a private API helper so the console can call it
without reaching into a router module.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..core.severity import SEVERITY_ORDER
from ..core.time import utcnow_naive
from ..db.models import Agent, Alert
from ..schemas import StatsResponse, StatsTimeseriesBucket, StatsTimeseriesResponse

_SEVERITY_KEYS = SEVERITY_ORDER
_STATE_KEYS = ('new', 'acked', 'resolved', 'suppressed')
_ONLINE_WINDOW = dt.timedelta(minutes=5)
_STALE_WINDOW = dt.timedelta(hours=24)


def compute_stats(db: Session, org_id: int) -> StatsResponse:
    """24-hour alert + agent fleet roll-up for an org.

    Cheap to compute against the existing indexes (`org_id`,
    `received_at`, `severity`, `state`) — no separate stats table.
    """
    now = utcnow_naive()
    cutoff_24h = now - _STALE_WINDOW
    online_cutoff = now - _ONLINE_WINDOW
    stale_cutoff = now - _STALE_WINDOW

    sev_rows = (
        db.query(Alert.severity, func.count(Alert.id))
        .filter(Alert.org_id == org_id, Alert.received_at >= cutoff_24h)
        .group_by(Alert.severity)
        .all()
    )
    state_rows = (
        db.query(Alert.state, func.count(Alert.id))
        .filter(Alert.org_id == org_id, Alert.received_at >= cutoff_24h)
        .group_by(Alert.state)
        .all()
    )
    by_sev = {s: 0 for s in _SEVERITY_KEYS}
    by_state = {s: 0 for s in _STATE_KEYS}
    for sev, n in sev_rows:
        by_sev[sev] = by_sev.get(sev, 0) + n
    for st, n in state_rows:
        by_state[st or 'new'] = by_state.get(st or 'new', 0) + n
    total_24h = sum(by_sev.values())

    agents_total = (
        db.query(func.count(Agent.id)).filter(Agent.org_id == org_id).scalar() or 0
    )
    agents_online = (
        db.query(func.count(Agent.id))
        .filter(Agent.org_id == org_id, Agent.last_seen_at >= online_cutoff)
        .scalar()
        or 0
    )
    # `stale` = never checked in OR last seen more than 24h ago.
    agents_stale = (
        db.query(func.count(Agent.id))
        .filter(
            Agent.org_id == org_id,
            (Agent.last_seen_at.is_(None)) | (Agent.last_seen_at < stale_cutoff),
        )
        .scalar()
        or 0
    )

    return StatsResponse(
        alerts_24h_total=total_24h,
        alerts_24h_by_severity=by_sev,
        alerts_24h_by_state=by_state,
        agents_total=int(agents_total),
        agents_online=int(agents_online),
        agents_stale=int(agents_stale),
    )


def compute_severity_timeseries(
    db: Session, org_id: int, *, hours: int = 24
) -> StatsTimeseriesResponse:
    """Hourly histogram of alert counts bucketed by severity.

    The output has exactly `hours` rows — older buckets first — even when
    some buckets are empty. We materialize empty rows so frontend charts
    don't need to gap-fill in their own template code.
    """
    hours = max(1, min(int(hours), 24 * 14))  # clamp 1h..14d
    now = utcnow_naive().replace(minute=0, second=0, microsecond=0)
    start = now - dt.timedelta(hours=hours - 1)

    rows = (
        db.query(Alert.received_at, Alert.severity)
        .filter(Alert.org_id == org_id, Alert.received_at >= start)
        .all()
    )

    # Pre-seed empty buckets so output is dense and ordered.
    bucket_index: dict[dt.datetime, dict[str, int]] = {}
    for h in range(hours):
        ts = start + dt.timedelta(hours=h)
        bucket_index[ts] = {s: 0 for s in _SEVERITY_KEYS}

    for received_at, severity in rows:
        if received_at is None:
            continue
        # Floor to the hour to match the bucket key shape.
        floored = received_at.replace(minute=0, second=0, microsecond=0)
        counts = bucket_index.get(floored)
        if counts is None:
            continue
        sev = severity if severity in _SEVERITY_KEYS else 'info'
        counts[sev] += 1

    buckets = [
        StatsTimeseriesBucket(bucket_start=ts.isoformat(), counts=counts)
        for ts, counts in sorted(bucket_index.items())
    ]
    return StatsTimeseriesResponse(hours=hours, buckets=buckets)
