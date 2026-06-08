"""Alert ingestion API.

Two endpoints:

* `POST /v1/alerts/batch` — agent-authenticated batch upload, idempotent
  via `(agent_id, idempotency_key)`. The agent computes a stable hash of
  the event so retries after a network hiccup don't double-store.
* `GET /v1/alerts` — paginated, tenant-scoped read for the console. The
  caller is the agent itself today (so it only ever sees its own org's
  alerts); operator/admin auth lands with JWT in a follow-up.
"""

from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from sqlalchemy.orm import Session

from ..core.auth import authenticate_agent_by_header
from ..core.config import get_settings
from ..db.models import Agent, Organization
from ..db.session import get_db
from ..repositories.alerts import AlertRepository
from ..schemas import (
    AlertBatchRequest,
    AlertBatchResponse,
    AlertListResponse,
)
from ..services.quiet_hours import in_quiet_hours, should_dispatch_in_quiet_hours
from ..services.response import ResponseService
from ..services.serializers import alert_to_out
from ..services.webhook import dispatch_alerts, should_dispatch

router = APIRouter(prefix='/v1')


@router.post('/alerts/batch', response_model=AlertBatchResponse)
def post_alerts_batch(
    body: AlertBatchRequest,
    background: BackgroundTasks,
    agent: Agent = Depends(authenticate_agent_by_header),
    db: Session = Depends(get_db),
) -> AlertBatchResponse:
    repo = AlertRepository(db)
    inserted, dupes, coalesced = repo.insert_batch(agent, body.alerts)

    # Auto-response runs inline before the webhook fan-out: it only
    # enqueues DB rows (the agent executes them on its next poll), so it
    # can't extend batch latency the way a network call would. Scoped to
    # rows that landed in `new` — suppressed/coalesced rows shouldn't
    # auto-fire. The service is best-effort and never raises.
    ResponseService(db).evaluate(
        agent, [r for r in inserted if (r.state or 'new') == 'new']
    )

    cfg = get_settings()
    if cfg.webhook_url and inserted:
        # Skip rows that an active suppression rule already triaged off
        # the queue — re-paging the operator for an alert the system
        # has already auto-handled defeats the point of the rule.
        org = db.query(Organization).filter(Organization.id == agent.org_id).first()
        quiet = bool(org) and in_quiet_hours(
            org.webhook_quiet_hours_start,
            org.webhook_quiet_hours_end,
        )
        notable = [
            alert_to_out(row, include_operator_fields=True).model_dump()
            for row in inserted
            if (row.state or 'new') == 'new'
            and should_dispatch(row.severity, cfg.webhook_min_severity)
            and (not quiet or should_dispatch_in_quiet_hours(row.severity))
        ]
        if notable:
            # Queued post-response so a slow webhook target never
            # extends the agent's batch upload latency.
            background.add_task(dispatch_alerts, notable)

    return AlertBatchResponse(
        accepted=len(inserted),
        duplicates=dupes,
        coalesced=coalesced,
        ids=[r.id for r in inserted],
    )


@router.get('/alerts', response_model=AlertListResponse)
def list_alerts(
    agent: Agent = Depends(authenticate_agent_by_header),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    kind: str | None = Query(default=None),
    severity: str | None = Query(default=None),
) -> AlertListResponse:
    """List the requesting agent's own alerts.

    Cross-agent listing inside the same org belongs on the operator API
    (under `/v1/admin`) which lands once JWT auth is wired. Until then we
    intentionally scope to `agent.id` so a stolen agent key can't read
    its peers' alerts.
    """
    repo = AlertRepository(db)
    items, total = repo.list_for_org(
        agent.org_id,
        limit=limit,
        offset=offset,
        kind=kind,
        severity=severity,
        agent_id=agent.id,
    )
    return AlertListResponse(
        items=[alert_to_out(r) for r in items],
        total=total,
        limit=limit,
        offset=offset,
    )


