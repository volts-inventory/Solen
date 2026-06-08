"""Threat-hunting query schemas.

The hunt API runs over the `alerts` table — the historical event store
where every detection (inference / drift / ioa / ioc / memory_anomaly)
lands. A hunt narrows by time range, kind, severity (exact or floor),
agent, free-text payload search, and MITRE technique, and returns the
matched rows plus facet aggregations so an analyst sees the *shape* of
activity, not just a flat list.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class HuntResultItem(BaseModel):
    id: str
    agent_id: str
    kind: str
    severity: str
    label: int | None
    proba: float | None
    ts: int | None
    received_at: str
    state: str
    technique: str | None
    payload: dict[str, Any]


class HuntFacets(BaseModel):
    # Each facet maps a bucket label to its count over the *matched* set.
    by_kind: dict[str, int]
    by_severity: dict[str, int]
    # Top-N MITRE techniques, ordered desc by count, as (technique, count).
    by_technique: list[tuple[str, int]]


class HuntResponse(BaseModel):
    items: list[HuntResultItem]
    total: int
    facets: HuntFacets
