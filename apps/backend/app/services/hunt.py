"""Threat-hunting query layer over the alert event store.

The `alerts` table already persists every detection with its full
`payload`, so we treat it as the historical event store rather than
standing up a second table. `hunt()` applies the SQL-expressible
filters (org, kind, severity, agent, time range) in the query, then does
the payload-dependent filtering (free-text `q`, MITRE `technique`,
`min_severity` floor) in Python over a bounded candidate set — the same
SQLite-and-Postgres-safe approach suppression matching uses, avoiding
driver-specific JSON SQL.

Faceting (`by_kind` / `by_severity` / `by_technique`) is computed over
the full matched set (not just the returned page) so the analyst sees
the true shape of activity; the `items` list is then paginated.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter
from typing import Any

from sqlalchemy.orm import Session

# Reuse the canonical severity ordering so `min_severity` means the same
# floor everywhere (webhook dispatch, hunt, risk, stats).
from ..core.severity import SEVERITY_RANK as _SEVERITY_ORDER
from ..db.models import Alert

# Upper bound on rows we pull into Python for payload-side filtering and
# faceting. Generous enough for real hunts; protects against an
# unbounded scan on a multi-million-row table.
_CANDIDATE_CAP = 5000
# How many MITRE techniques to surface in the by_technique facet.
_TECHNIQUE_TOP_N = 20


class InvalidTimeError(ValueError):
    """Raised when a `since`/`until` operator input is neither epoch-int nor
    parseable ISO-8601, so the endpoint can map it to a 422 rather than
    letting a raw `ValueError` escape as a 500.
    """


def _parse_time(value: int | str | None) -> int | None:
    """Coerce an epoch-seconds int or an ISO-8601 string to epoch seconds.

    Raises `InvalidTimeError` for malformed input (neither an epoch int nor
    parseable ISO-8601) so the caller can return a clean 422.
    """
    if value is None:
        return None
    if isinstance(value, int):
        return value
    s = str(value).strip()
    if not s:
        return None
    try:
        return int(s)
    except ValueError:
        pass
    # ISO-8601 — accept a trailing 'Z'.
    iso = s.replace('Z', '+00:00')
    try:
        parsed = dt.datetime.fromisoformat(iso)
    except ValueError as e:
        raise InvalidTimeError(s) from e
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.UTC)
    return int(parsed.timestamp())


def _technique_of(payload: dict[str, Any] | None) -> str | None:
    """Extract the MITRE technique recorded in a payload, if any.

    Primary key is `mitre_technique`; we also accept a bare `mitre` /
    `technique` field so events written by slightly different producers
    still facet correctly.
    """
    if not isinstance(payload, dict):
        return None
    for key in ('mitre_technique', 'technique', 'mitre'):
        v = payload.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def _payload_matches_q(payload: dict[str, Any] | None, needle: str) -> bool:
    """True if the lowercased needle appears anywhere in the payload JSON."""
    import json

    if payload is None:
        return False
    try:
        blob = json.dumps(payload, sort_keys=True, default=str).lower()
    except (TypeError, ValueError):
        return False
    return needle in blob


def hunt(
    db: Session,
    org_id: int,
    *,
    since: int | str | None = None,
    until: int | str | None = None,
    kind: str | None = None,
    severity: str | None = None,
    min_severity: str | None = None,
    agent_id: str | None = None,
    q: str | None = None,
    technique: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    """Run a hunt over the org's alerts.

    Returns `{items, total, facets}` where `total` is the size of the
    full matched set (pre-pagination) and `facets` aggregates that set
    by kind, severity, and MITRE technique.
    """
    since_e = _parse_time(since)
    until_e = _parse_time(until)

    query = db.query(Alert).filter(Alert.org_id == org_id)
    if kind:
        query = query.filter(Alert.kind == kind)
    if severity:
        query = query.filter(Alert.severity == severity)
    if agent_id:
        query = query.filter(Alert.agent_id == agent_id)
    if since_e is not None:
        query = query.filter(Alert.ts >= since_e)
    if until_e is not None:
        query = query.filter(Alert.ts <= until_e)

    candidates = (
        query.order_by(Alert.received_at.desc()).limit(_CANDIDATE_CAP).all()
    )

    # Python-side filters that can't be expressed portably in SQL.
    floor = _SEVERITY_ORDER.get(min_severity, None) if min_severity else None
    needle = q.strip().lower() if q and q.strip() else None
    tech_needle = technique.strip().lower() if technique and technique.strip() else None

    matched: list[Alert] = []
    for row in candidates:
        if floor is not None and _SEVERITY_ORDER.get(row.severity, 0) < floor:
            continue
        row_tech = _technique_of(row.payload)
        if tech_needle is not None:
            if row_tech is None or tech_needle not in row_tech.lower():
                continue
        if needle is not None and not _payload_matches_q(row.payload, needle):
            continue
        matched.append(row)

    total = len(matched)

    by_kind: Counter[str] = Counter()
    by_severity: Counter[str] = Counter()
    by_technique: Counter[str] = Counter()
    for row in matched:
        by_kind[str(row.kind)] += 1
        by_severity[str(row.severity)] += 1
        tech = _technique_of(row.payload)
        if tech is not None:
            by_technique[tech] += 1

    page = matched[max(0, offset): max(0, offset) + max(1, limit)]
    items: list[dict[str, Any]] = [
        {
            'id': row.id,
            'agent_id': row.agent_id,
            'kind': row.kind,
            'severity': row.severity,
            'label': row.label,
            'proba': row.proba,
            'ts': row.ts,
            'received_at': row.received_at.isoformat() if row.received_at else '',
            'state': row.state,
            'technique': _technique_of(row.payload),
            'payload': row.payload or {},
        }
        for row in page
    ]

    return {
        'items': items,
        'total': total,
        'facets': {
            'by_kind': dict(by_kind),
            'by_severity': dict(by_severity),
            'by_technique': by_technique.most_common(_TECHNIQUE_TOP_N),
        },
    }
