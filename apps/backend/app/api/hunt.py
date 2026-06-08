"""Threat-hunting query API (operator, org-scoped via `X-Org-Token`).

`GET /v1/admin/hunt` runs an ad-hoc query over the alert event store and
returns matched rows plus facet aggregations (by kind / severity / MITRE
technique) so an analyst can see the shape of activity. All filtering is
org-scoped; the heavy lifting lives in `services/hunt.py`.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..core.auth import authenticate_org
from ..db.models import Organization
from ..db.session import get_db
from ..schemas import HuntFacets, HuntResponse, HuntResultItem
from ..services.hunt import InvalidTimeError
from ..services.hunt import hunt as run_hunt

router = APIRouter(prefix='/v1')


@router.get('/admin/hunt', response_model=HuntResponse)
def hunt_alerts(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    since: str | None = Query(default=None, description='epoch seconds or ISO-8601'),
    until: str | None = Query(default=None, description='epoch seconds or ISO-8601'),
    kind: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    min_severity: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    q: str | None = Query(default=None, description='free-text over payload'),
    technique: str | None = Query(default=None, description='MITRE technique substring'),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> HuntResponse:
    try:
        result = run_hunt(
            db,
            org.id,
            since=since,
            until=until,
            kind=kind,
            severity=severity,
            min_severity=min_severity,
            agent_id=agent_id,
            q=q,
            technique=technique,
            limit=limit,
            offset=offset,
        )
    except InvalidTimeError as e:
        # Malformed operator `since`/`until` is bad input, not a server fault.
        raise HTTPException(status_code=422, detail='invalid_time_format') from e
    facets = result['facets']
    return HuntResponse(
        items=[HuntResultItem(**item) for item in result['items']],
        total=result['total'],
        facets=HuntFacets(
            by_kind=facets['by_kind'],
            by_severity=facets['by_severity'],
            by_technique=facets['by_technique'],
        ),
    )
