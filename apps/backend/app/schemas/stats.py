"""Aggregated stats schemas."""

from __future__ import annotations

from pydantic import BaseModel


class StatsTimeseriesBucket(BaseModel):
    """One time-bucketed row in the severity histogram.

    `bucket_start` is an ISO-8601 UTC timestamp marking the start of the
    bucket; `counts` is the per-severity count of alerts whose
    `received_at` falls inside the bucket.
    """

    bucket_start: str
    counts: dict[str, int]


class StatsTimeseriesResponse(BaseModel):
    """Hourly severity histogram for the last N hours."""

    hours: int
    buckets: list[StatsTimeseriesBucket]


class StatsResponse(BaseModel):
    """Cheap summary numbers for the operator overview card.

    `alerts_24h` counts alerts received in the last 24 hours bucketed by
    severity and triage state. `agents` counts the agent fleet with a
    rough online/stale split (`online` = last_seen within 5 minutes,
    `stale` = last_seen older than 24h or never).
    """

    alerts_24h_total: int
    alerts_24h_by_severity: dict[str, int]
    alerts_24h_by_state: dict[str, int]
    agents_total: int
    agents_online: int
    agents_stale: int
