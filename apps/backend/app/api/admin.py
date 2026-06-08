"""Operator-side endpoints (org-scoped via `X-Org-Token`).

These are the read paths the console will eventually consume. JWT auth
+ RBAC roles are tracked as a follow-up; for now we accept the same
`X-Org-Token` the operator already uses to provision policies, and
limit results to that org.
"""

from __future__ import annotations

import asyncio
import csv
import datetime as dt
import io
import json
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import and_, func, or_
from sqlalchemy.orm import Session

from ..core.auth import authenticate_org, resolve_org_by_token
from ..core.config import get_settings
from ..core.security import hash_org_token
from ..core.time import utcnow_naive
from ..db.models import Agent, Alert, AlertSuppressionRule, Organization
from ..db.session import get_db, get_session_factory
from ..repositories.alerts import AlertRepository
from ..repositories.audit import (
    ACTION_AGENT_DECOMMISSIONED,
    ACTION_AGENT_TAGS_BULK,
    ACTION_ALERT_ASSIGNED,
    ACTION_ALERT_NOTE_SET,
    ACTION_ALERT_PURGE,
    ACTION_ALERT_STATE_BULK_CHANGED,
    ACTION_ALERT_STATE_CHANGED,
    ACTION_ALERT_VIEW_CREATE,
    ACTION_ALERT_VIEW_DELETE,
    ACTION_COALESCE_WINDOW_UPDATED,
    ACTION_QUIET_HOURS_UPDATED,
    ACTION_RETENTION_UPDATED,
    ACTION_SUPPRESSION_RULE_CREATE,
    ACTION_SUPPRESSION_RULE_DELETE,
    ACTION_TOKEN_ROTATED,
    ACTION_WEBHOOK_TEST,
    AuditRepository,
)
from ..repositories.saved_views import (
    AlertSavedViewRepository,
    SavedViewLimitExceeded,
    SavedViewNameConflict,
)
from ..repositories.suppression import SuppressionRuleRepository, rule_matches
from ..schemas import (
    AgentDossierResponse,
    AgentListResponse,
    AgentOut,
    AgentTagsBulkResponse,
    AgentTagsBulkUpdate,
    AgentTagsUpdate,
    AlertAssignUpdate,
    AlertBulkStateResponse,
    AlertBulkStateUpdate,
    AlertDetailResponse,
    AlertListResponse,
    AlertNoteUpdate,
    AlertOut,
    AlertPurgeRequest,
    AlertPurgeResponse,
    AlertSavedViewIn,
    AlertSavedViewListResponse,
    AlertSavedViewOut,
    AlertStateUpdate,
    AuditEventOut,
    AuditListResponse,
    CoalesceWindowSettings,
    QuietHoursSettings,
    RetentionSettings,
    StatsResponse,
    StatsTimeseriesResponse,
    SuppressionRuleIn,
    SuppressionRuleListResponse,
    SuppressionRuleOut,
    SuppressionRulePreviewRequest,
    SuppressionRulePreviewResponse,
    SuppressionRulePreviewSample,
    TokenRotateRequest,
    TokenRotateResponse,
    WebhookTestRequest,
    WebhookTestResponse,
    WhoamiResponse,
)
from ..services.retention import run_retention_purge_for_org
from ..services.risk import compute_agent_risk_scores, risk_band
from ..services.serializers import alert_to_out
from ..services.stats import compute_severity_timeseries, compute_stats
from ..services.webhook import deliver_alert

router = APIRouter(prefix='/v1')

# Hard cap on how many recent alerts a single suppression-rule preview will
# materialize. Mirrors the hunt service's `_CANDIDATE_CAP`: a week of alerts on
# a busy org would otherwise pull the whole window into memory on an
# operator-triggerable route. When the cap is hit we still scan the most-recent
# `PREVIEW_SCAN_CAP` rows and flag the response so the counts aren't misleading.
PREVIEW_SCAN_CAP = 5000


def _to_out(row: Agent, risk: float | None = None) -> AgentOut:
    return AgentOut(
        id=row.id,
        org_id=row.org_id,
        hostname=row.hostname,
        os=row.os,
        policy_version=row.policy_version,
        created_at=row.created_at.isoformat() if row.created_at else '',
        last_seen_at=row.last_seen_at.isoformat() if row.last_seen_at else None,
        tags=list(row.tags or []),
        decommissioned_at=row.decommissioned_at.isoformat() if row.decommissioned_at else None,
        risk_score=risk,
        risk_band=risk_band(risk) if risk is not None else None,
    )


def _normalize_tags(tags: list[str]) -> list[str]:
    """Strip, lowercase, dedupe, and bound the tag set."""
    seen: list[str] = []
    for t in tags:
        cleaned = (t or '').strip().lower()
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
        if len(seen) >= 32:  # bounded so a runaway client can't blow up the row
            break
    return seen


@router.get('/agents', response_model=AgentListResponse)
def list_agents(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    tag: str | None = Query(default=None, description='Filter to agents whose tag list contains this value.'),
) -> AgentListResponse:
    q = db.query(Agent).filter(Agent.org_id == org.id).order_by(Agent.created_at.desc())
    if tag:
        # JSON-membership is awkward to express portably across SQLite +
        # Postgres, so we filter in Python. The materialized set is bounded
        # (we stop scanning once we've collected enough rows to fill the
        # requested page) so a large fleet can't force an unbounded
        # materialization; large tenants can move to a dedicated tag column.
        needle = tag.strip().lower()
        # Bound how many candidate rows we ever pull into memory.
        scan_cap = offset + limit + 1
        matched: list[Agent] = []
        for r in q.yield_per(500):
            if needle in (r.tags or []):
                matched.append(r)
                if len(matched) >= scan_cap:
                    break
        # `total` is reported as the count we could see within the cap; an
        # exact count would defeat the bound. Operators paginate from here.
        total = len(matched)
        rows = matched[offset:offset + limit]
    else:
        total = q.count()
        rows = q.limit(limit).offset(offset).all()
    # Scope the risk aggregation to just the agents on this page rather than
    # scanning every open alert in the org per request.
    risk_scores = compute_agent_risk_scores(db, org.id, agent_ids=[r.id for r in rows])
    return AgentListResponse(
        items=[_to_out(r, risk=risk_scores.get(r.id, 0.0)) for r in rows],
        total=total,
    )


@router.post('/admin/agents/{agent_id}/decommission', response_model=AgentOut)
def decommission_agent(
    agent_id: str,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AgentOut:
    """Decommission an agent so it can no longer authenticate.

    Idempotent: calling on an already-decommissioned agent returns 200
    with the original timestamp. Alert history is preserved.
    """
    agent = (
        db.query(Agent)
        .filter(Agent.org_id == org.id, Agent.id == agent_id)
        .first()
    )
    if agent is None:
        raise HTTPException(status_code=404, detail='agent_not_found')
    if agent.decommissioned_at is None:
        agent.decommissioned_at = utcnow_naive()
        db.add(agent)
        db.commit()
        db.refresh(agent)
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_AGENT_DECOMMISSIONED,
            target_type='agent',
            target_id=agent.id,
            details={'hostname': agent.hostname},
        )
    return _to_out(agent)


@router.put('/admin/agents/{agent_id}/tags', response_model=AgentOut)
def set_agent_tags(
    agent_id: str,
    body: AgentTagsUpdate,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AgentOut:
    """Replace the tag set on an agent. Operator-only."""
    agent = (
        db.query(Agent)
        .filter(Agent.org_id == org.id, Agent.id == agent_id)
        .first()
    )
    if agent is None:
        raise HTTPException(status_code=404, detail='agent_not_found')
    agent.tags = _normalize_tags(body.tags)
    db.add(agent)
    db.commit()
    db.refresh(agent)
    return _to_out(agent)


@router.patch('/admin/agents/tags/bulk', response_model=AgentTagsBulkResponse)
def bulk_update_agent_tags(
    body: AgentTagsBulkUpdate,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AgentTagsBulkResponse:
    """Add or remove one tag across many agents in a single call.

    Per-agent normalisation still applies — duplicate adds are no-ops,
    removes on agents that don't carry the tag are no-ops too. Agents
    that aren't in the calling org are reported in `missing` so a
    misclick on a fleet-wide UI doesn't fail silently.
    """
    needle = body.tag.strip().lower()
    if not needle:
        raise HTTPException(status_code=422, detail='empty_tag')
    rows = (
        db.query(Agent)
        .filter(Agent.org_id == org.id, Agent.id.in_(body.agent_ids))
        .all()
    )
    found_ids = {r.id for r in rows}
    changed = 0
    for agent in rows:
        existing = list(agent.tags or [])
        if body.op == 'add' and needle not in existing:
            # `_normalize_tags` drops the new tag if the agent is already at the
            # 32-tag cap, so compare the normalized result against the prior list
            # and only count / persist when it actually differs.
            updated = _normalize_tags([*existing, needle])
            if updated != _normalize_tags(existing):
                agent.tags = updated
                changed += 1
        elif body.op == 'remove' and needle in existing:
            agent.tags = _normalize_tags([t for t in existing if t != needle])
            changed += 1
    if changed:
        db.commit()
    missing = [i for i in body.agent_ids if i not in found_ids]
    if changed:
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_AGENT_TAGS_BULK,
            target_type='agent',
            target_id=None,
            details={
                'op': body.op,
                'tag': needle,
                'count': changed,
                'ids': sorted(found_ids),
            },
        )
    return AgentTagsBulkResponse(updated=changed, missing=missing)


@router.get('/admin/agents/{agent_id}/dossier', response_model=AgentDossierResponse)
def agent_dossier(
    agent_id: str,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    alert_limit: int = Query(default=50, ge=1, le=200),
    audit_limit: int = Query(default=50, ge=1, le=200),
) -> AgentDossierResponse:
    """Aggregated read for one agent: identity, risk, recent alerts, and audit trail.

    The dossier is the operator's "what's going on with this host?" page
    — used both during incident response and when sanity-checking a
    fleet roll-out. The audit slice is scoped to events whose target
    is this agent OR one of its returned alerts so cross-host noise
    doesn't drown the trail.
    """
    agent = (
        db.query(Agent)
        .filter(Agent.org_id == org.id, Agent.id == agent_id)
        .first()
    )
    if agent is None:
        raise HTTPException(status_code=404, detail='agent_not_found')

    repo = AlertRepository(db)
    alerts = repo.recent_neighbours(
        org.id, agent_id=agent.id, exclude_id=None, limit=alert_limit
    )
    alert_ids = [a.id for a in alerts]
    audit_rows = AuditRepository(db).list_for_agent(
        org.id, agent.id, alert_ids, limit=audit_limit
    )

    risk_scores = compute_agent_risk_scores(db, org.id, agent_ids=[agent.id])
    score = risk_scores.get(agent.id, 0.0)

    return AgentDossierResponse(
        agent=_to_out(agent, risk=score),
        risk_score=score,
        risk_band=risk_band(score),
        recent_alerts=[alert_to_out(r, include_operator_fields=True) for r in alerts],
        recent_audit=[
            AuditEventOut(
                id=row.id,
                org_id=row.org_id,
                ts=row.ts.isoformat() if row.ts else '',
                actor=row.actor,
                action=row.action,
                target_type=row.target_type,
                target_id=row.target_id,
                details=row.details or {},
            )
            for row in audit_rows
        ],
    )


@router.get('/admin/alerts', response_model=AlertListResponse)
def admin_list_alerts(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    kind: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    state: str | None = Query(default=None),
    since: int | None = Query(default=None, ge=0),
    until: int | None = Query(default=None, ge=0),
    q: str | None = Query(
        default=None,
        max_length=200,
        description='Free-text search across alert payload, kind, and operator note.',
    ),
    assignee: str | None = Query(
        default=None,
        max_length=120,
        description='Filter by assignee. Pass empty string to surface unassigned rows.',
    ),
) -> AlertListResponse:
    """Operator-side alert listing scoped to the supplied `X-Org-Token`.

    Unlike the agent's `GET /v1/alerts`, this can filter by any
    `agent_id` inside the same org — that's the operator console's read
    path. JWT roles arrive in the next wave; until then the org token is
    the trust boundary.

    `since` and `until` bound the agent-reported `ts` (epoch seconds);
    `state` filters by triage state (`new|acked|resolved|suppressed`);
    `q` is a case-insensitive substring match across the JSON payload,
    `kind`, and the operator triage note.
    """
    repo = AlertRepository(db)
    items, total = repo.list_for_org(
        org.id,
        limit=limit,
        offset=offset,
        kind=kind,
        severity=severity,
        agent_id=agent_id,
        state=state,
        since=since,
        until=until,
        q=q,
        assignee=assignee,
    )
    return AlertListResponse(
        items=[alert_to_out(r, include_operator_fields=True) for r in items],
        total=total,
        limit=limit,
        offset=offset,
    )


# Leading characters a spreadsheet may interpret as a formula. A cell that
# starts with one of these is neutralized by prefixing a single quote, so an
# agent-controlled field (kind/fingerprint/idempotency_key) or operator note
# can't smuggle a `=HYPERLINK(...)` / `+cmd` formula into Excel/Sheets.
_CSV_FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r')


def _csv_safe(value: object) -> object:
    """Neutralize CSV formula injection for string cells; pass others through."""
    if isinstance(value, str) and value and value[0] in _CSV_FORMULA_PREFIXES:
        return "'" + value
    return value


_CSV_COLUMNS = (
    'id',
    'received_at',
    'ts',
    'agent_id',
    'kind',
    'severity',
    'state',
    'label',
    'proba',
    'idempotency_key',
    'note',
    'fingerprint',
    'occurrence_count',
    'last_seen_at',
    'assignee',
)


@router.get('/admin/alerts.csv')
def admin_export_alerts_csv(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    kind: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    agent_id: str | None = Query(default=None),
    state: str | None = Query(default=None),
    since: int | None = Query(default=None, ge=0),
    until: int | None = Query(default=None, ge=0),
    q: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=10_000, ge=1, le=100_000),
) -> StreamingResponse:
    """CSV export of filtered alerts.

    Filters mirror `GET /v1/admin/alerts`. The export is hard-capped at
    100k rows so a runaway query can't melt the worker; operators
    needing more should narrow the time window.
    """
    repo = AlertRepository(db)

    def gen():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(_CSV_COLUMNS)
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)

        page_size = 500
        offset = 0
        remaining = limit
        while remaining > 0:
            chunk_limit = min(page_size, remaining)
            items, _total = repo.list_for_org(
                org.id,
                limit=chunk_limit,
                offset=offset,
                kind=kind,
                severity=severity,
                agent_id=agent_id,
                state=state,
                since=since,
                until=until,
                q=q,
            )
            if not items:
                break
            for row in items:
                writer.writerow([_csv_safe(cell) for cell in (
                    row.id,
                    row.received_at.isoformat() if row.received_at else '',
                    row.ts if row.ts is not None else '',
                    row.agent_id,
                    row.kind,
                    row.severity,
                    row.state or 'new',
                    row.label if row.label is not None else '',
                    f'{row.proba:.6f}' if row.proba is not None else '',
                    row.idempotency_key,
                    row.note or '',
                    row.fingerprint or '',
                    row.occurrence_count or 1,
                    row.last_seen_at.isoformat() if row.last_seen_at else '',
                    row.assignee or '',
                )])
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)
            offset += chunk_limit
            remaining -= chunk_limit
            if len(items) < chunk_limit:
                break

    filename = f'solen-alerts-{dt.date.today().isoformat()}.csv'
    headers = {'Content-Disposition': f'attachment; filename="{filename}"'}
    return StreamingResponse(gen(), media_type='text/csv', headers=headers)


@router.get('/admin/alerts/{alert_id}', response_model=AlertDetailResponse)
def admin_alert_detail(
    alert_id: str,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    neighbour_limit: int = Query(default=10, ge=1, le=50),
) -> AlertDetailResponse:
    """One-alert detail view with fingerprint history and recent neighbours.

    Drives the console's `/console/alerts/{id}` page: same fingerprint
    shows the noise cluster, same agent shows the surrounding activity
    on the host. Both lists exclude the row being viewed.
    """
    repo = AlertRepository(db)
    row = repo.get_for_org(org.id, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail='alert_not_found')
    fingerprint_history = repo.fingerprint_history(
        org.id,
        agent_id=row.agent_id,
        fingerprint=row.fingerprint,
        exclude_id=row.id,
        limit=neighbour_limit,
    )
    neighbours = repo.recent_neighbours(
        org.id,
        agent_id=row.agent_id,
        exclude_id=row.id,
        limit=neighbour_limit,
    )
    return AlertDetailResponse(
        alert=alert_to_out(row, include_operator_fields=True),
        fingerprint_history=[
            alert_to_out(r, include_operator_fields=True) for r in fingerprint_history
        ],
        recent_neighbours=[
            alert_to_out(r, include_operator_fields=True) for r in neighbours
        ],
    )


@router.patch('/admin/alerts/{alert_id}/state', response_model=AlertOut)
def update_alert_state(
    alert_id: str,
    body: AlertStateUpdate,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AlertOut:
    """Transition an alert's triage state.

    States are `new` (default on ingest), `acked` (operator has seen it),
    `resolved` (action taken), and `suppressed` (false positive / known
    benign). The endpoint is idempotent — patching to the current state
    returns the same row unchanged.
    """
    repo = AlertRepository(db)
    existing = repo.get_for_org(org.id, alert_id)
    if existing is None:
        raise HTTPException(status_code=404, detail='alert_not_found')
    prev_state = existing.state or 'new'
    row = repo.set_state(org.id, alert_id, body.state)
    assert row is not None  # existing was just resolved above
    if prev_state != body.state:
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_ALERT_STATE_CHANGED,
            target_type='alert',
            target_id=row.id,
            details={'from': prev_state, 'to': body.state},
        )
    return alert_to_out(row, include_operator_fields=True)


@router.patch('/admin/alerts/state', response_model=AlertBulkStateResponse)
def bulk_update_alert_state(
    body: AlertBulkStateUpdate,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AlertBulkStateResponse:
    """Transition many alerts to the same triage state in one call.

    Returns the number of rows updated and the list of supplied IDs that
    didn't resolve to an alert in this org. A single audit event
    captures the batch with the requested state and the IDs touched.
    """
    repo = AlertRepository(db)
    changed, missing = repo.set_state_bulk(org.id, body.ids, body.state)
    if changed:
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_ALERT_STATE_BULK_CHANGED,
            target_type='alert',
            target_id=None,
            details={
                'state': body.state,
                'ids': [row.id for row in changed],
                'count': len(changed),
            },
        )
    return AlertBulkStateResponse(updated=len(changed), missing=missing)


@router.patch('/admin/alerts/{alert_id}/note', response_model=AlertOut)
def update_alert_note(
    alert_id: str,
    body: AlertNoteUpdate,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AlertOut:
    """Attach or clear an operator triage note on an alert."""
    repo = AlertRepository(db)
    existing = repo.get_for_org(org.id, alert_id)
    if existing is None:
        raise HTTPException(status_code=404, detail='alert_not_found')
    prev_note = existing.note
    row = repo.set_note(org.id, alert_id, body.note)
    assert row is not None
    if (prev_note or None) != (row.note or None):
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_ALERT_NOTE_SET,
            target_type='alert',
            target_id=row.id,
            details={'cleared': row.note is None},
        )
    return alert_to_out(row, include_operator_fields=True)


@router.patch('/admin/alerts/{alert_id}/assignee', response_model=AlertOut)
def update_alert_assignee(
    alert_id: str,
    body: AlertAssignUpdate,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AlertOut:
    """Route an alert to a named operator (or clear the routing).

    Free-form string (an email, a slug, a Slack handle). Clears with
    `null` or empty string. The audit row captures only whether the
    assignee changed and the new value's presence — not the raw
    string the operator used.
    """
    repo = AlertRepository(db)
    existing = repo.get_for_org(org.id, alert_id)
    if existing is None:
        raise HTTPException(status_code=404, detail='alert_not_found')
    prev = existing.assignee
    row = repo.set_assignee(org.id, alert_id, body.assignee)
    assert row is not None
    if (prev or None) != (row.assignee or None):
        # Record only presence/changed flags — the raw assignee is free-form
        # operator-supplied text (an email / handle), so keep it out of the
        # durable audit trail to match the docstring above.
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_ALERT_ASSIGNED,
            target_type='alert',
            target_id=row.id,
            details={
                'had_assignee': prev is not None,
                'cleared': row.assignee is None,
                'changed': True,
            },
        )
    return alert_to_out(row, include_operator_fields=True)


@router.post('/admin/tokens/rotate', response_model=TokenRotateResponse)
def rotate_org_token(
    body: TokenRotateRequest,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> TokenRotateResponse:
    """Rotate the calling org's `X-Org-Token`.

    The new token is returned exactly once. The previous token keeps
    authenticating for `grace_secs` (default 5 minutes, max 1 hour) so
    in-flight clients don't immediately fail. Subsequent rotations
    overwrite the previous token — only one outstanding grace value
    exists per org at a time.
    """
    new_token = secrets.token_hex(32)
    now = utcnow_naive()
    grace_until = now + dt.timedelta(seconds=body.grace_secs)

    # Carry the *hash* of the outgoing token into the grace slot. Tokens are
    # stored hashed at rest, so we keep the prior hash (back-filling it from the
    # legacy plaintext column if this row predates hashing) rather than the
    # plaintext, which is never re-read after issue.
    prior_hash = org.org_token_hash
    if prior_hash is None and org.org_token:
        prior_hash = hash_org_token(org.org_token)
    org.prev_org_token = None  # plaintext no longer retained
    org.prev_org_token_hash = prior_hash
    org.prev_org_token_expires_at = grace_until
    org.org_token = None  # plaintext returned to caller once, not stored
    org.org_token_hash = hash_org_token(new_token)
    db.add(org)
    db.commit()
    db.refresh(org)

    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_TOKEN_ROTATED,
        target_type='org',
        target_id=str(org.id),
        details={'grace_secs': body.grace_secs},
    )

    return TokenRotateResponse(
        org_token=new_token,
        grace_expires_at=grace_until.isoformat(),
    )


@router.get('/admin/stats', response_model=StatsResponse)
def admin_stats(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> StatsResponse:
    return compute_stats(db, org.id)


@router.get('/admin/stats/timeseries', response_model=StatsTimeseriesResponse)
def admin_stats_timeseries(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    hours: int = Query(default=24, ge=1, le=336),
) -> StatsTimeseriesResponse:
    """Hourly severity histogram for dashboard graphs (last `hours` hours)."""
    return compute_severity_timeseries(db, org.id, hours=hours)


@router.post('/admin/alerts/purge', response_model=AlertPurgeResponse)
def admin_purge_alerts(
    body: AlertPurgeRequest,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AlertPurgeResponse:
    """Delete alerts older than `older_than_days` for the calling org.

    Useful for self-hosted operators who need to enforce a retention
    window manually. A background scheduler will land later; this
    endpoint is the dependable lever in the meantime.
    """
    cutoff = utcnow_naive() - dt.timedelta(days=body.older_than_days)
    purged = AlertRepository(db).purge_older_than(org.id, cutoff)
    if purged:
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_ALERT_PURGE,
            target_type='alert',
            target_id=None,
            details={
                'older_than_days': body.older_than_days,
                'cutoff': cutoff.isoformat(),
                'purged': purged,
            },
        )
    return AlertPurgeResponse(purged=purged, cutoff=cutoff.isoformat())


@router.get('/admin/audit', response_model=AuditListResponse)
def list_audit_events(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None),
) -> AuditListResponse:
    """Recent operator-initiated changes for the org. Sorted newest first."""
    items, total = AuditRepository(db).list_for_org(
        org.id, limit=limit, offset=offset, action=action
    )
    out = [
        AuditEventOut(
            id=row.id,
            org_id=row.org_id,
            ts=row.ts.isoformat() if row.ts else '',
            actor=row.actor,
            action=row.action,
            target_type=row.target_type,
            target_id=row.target_id,
            details=row.details or {},
        )
        for row in items
    ]
    return AuditListResponse(items=out, total=total, limit=limit, offset=offset)


@router.get('/admin/alerts/stream')
async def admin_alerts_stream(
    request: Request,
    org: Organization = Depends(authenticate_org),
    poll_secs: float = Query(default=2.0, ge=0.5, le=30.0),
) -> StreamingResponse:
    """Server-Sent Events stream of new alerts for the operator console.

    Each connection polls the database every `poll_secs` and emits one
    `data:` line per alert whose `received_at` is newer than the last
    cursor. The cursor starts at "now" so reconnecting clients only see
    fresh activity (the existing list endpoint backfills history).

    Implementation note: a poll loop is intentionally simple — a single
    operator console rarely keeps more than a handful of tabs open. A
    Postgres `LISTEN/NOTIFY` (or Redis pub/sub) sidecar is the path
    forward when many concurrent operators come online.
    """
    org_id = org.id  # captured before the loop opens its own session
    # The token the caller connected with — re-resolved each poll so a
    # revoked/rotated token stops the stream rather than streaming forever
    # off the connect-time auth. (Connect-time auth ran via the dependency;
    # we only need the raw value here for the per-iteration recheck.)
    conn_token = request.headers.get('X-Org-Token')
    # Composite cursor `(received_at, id)`: a strict `received_at > cursor`
    # would silently skip the second of two alerts sharing the same
    # `received_at` timestamp. We tie-break on `id` so every row is emitted
    # exactly once. Seed `id` to '' so the first poll picks up everything
    # strictly after connect time.
    cursor_ts = utcnow_naive()
    cursor_id = ''
    factory = get_session_factory()

    async def gen():
        nonlocal cursor_ts, cursor_id
        # Heartbeat comments keep some proxies (and curl --no-buffer) from
        # closing the idle TCP connection during quiet stretches.
        yield ': solen-stream-open\n\n'
        while True:
            if await request.is_disconnected():
                return
            db: Session = factory()
            rows: list[Alert] = []
            try:
                # Re-validate the connect-time token still maps to the same
                # org. Use the same resolver as connect-time auth so a token
                # in its post-rotation grace window (`prev_org_token`) keeps
                # streaming — matching `org_token` alone would prematurely cut
                # off a validly in-grace client. The stream ends only if the
                # token no longer resolves (revoked / grace expired) or now
                # maps to a different org.
                try:
                    resolved = resolve_org_by_token(db, conn_token)
                    still_valid = resolved.id == org_id
                except HTTPException:
                    still_valid = False
                if not still_valid:
                    yield 'event: stream_end\ndata: {"reason":"token_revoked"}\n\n'
                    return
                # `(received_at, id) > (cursor_ts, cursor_id)` lexicographically:
                # everything strictly after the last emitted row, with the `id`
                # tie-break so equal-timestamp rows aren't dropped.
                rows = (
                    db.query(Alert)
                    .filter(
                        Alert.org_id == org_id,
                        or_(
                            Alert.received_at > cursor_ts,
                            and_(
                                Alert.received_at == cursor_ts,
                                Alert.id > cursor_id,
                            ),
                        ),
                    )
                    .order_by(Alert.received_at.asc(), Alert.id.asc())
                    .limit(100)
                    .all()
                )
                for row in rows:
                    cursor_ts = row.received_at
                    cursor_id = row.id
                    payload = alert_to_out(row, include_operator_fields=True).model_dump()
                    yield f'event: alert\ndata: {json.dumps(payload, default=str)}\n\n'
            finally:
                db.close()
            if not rows:
                yield ': keep-alive\n\n'
            await asyncio.sleep(poll_secs)

    headers = {
        'Cache-Control': 'no-cache',
        'X-Accel-Buffering': 'no',  # disable nginx response buffering
    }
    return StreamingResponse(gen(), media_type='text/event-stream', headers=headers)


def _suppression_to_out(row) -> SuppressionRuleOut:
    return SuppressionRuleOut(
        id=row.id,
        org_id=row.org_id,
        name=row.name,
        match_kind=row.match_kind,
        match_severity=row.match_severity,
        match_agent_id=row.match_agent_id,
        match_payload_substring=row.match_payload_substring,
        target_state=row.target_state,
        reason=row.reason,
        active=row.active,
        created_at=row.created_at.isoformat() if row.created_at else '',
        expires_at=row.expires_at.isoformat() if row.expires_at else None,
    )


@router.post('/admin/suppression_rules', response_model=SuppressionRuleOut, status_code=201)
def create_suppression_rule(
    body: SuppressionRuleIn,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> SuppressionRuleOut:
    """Create an org-scoped suppression rule.

    Rules are consulted at alert ingest time: the first matching rule
    wins and transitions the alert to `target_state` (default
    `suppressed`) with `reason` tagged onto the triage note. Rules
    with no criteria are rejected at the schema layer — empty matchers
    would silently swallow every incoming alert.
    """
    try:
        row = SuppressionRuleRepository(db).create(org.id, body)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_SUPPRESSION_RULE_CREATE,
        target_type='suppression_rule',
        target_id=str(row.id),
        details={
            'name': row.name,
            'target_state': row.target_state,
            'match_kind': row.match_kind,
            'match_severity': row.match_severity,
            'match_agent_id': row.match_agent_id,
            'match_payload_substring': row.match_payload_substring,
        },
    )
    return _suppression_to_out(row)


@router.get('/admin/suppression_rules', response_model=SuppressionRuleListResponse)
def list_suppression_rules(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> SuppressionRuleListResponse:
    rows = SuppressionRuleRepository(db).list(org.id)
    return SuppressionRuleListResponse(
        items=[_suppression_to_out(r) for r in rows],
        total=len(rows),
    )


@router.post('/admin/suppression_rules/preview', response_model=SuppressionRulePreviewResponse)
def preview_suppression_rule(
    body: SuppressionRulePreviewRequest,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> SuppressionRulePreviewResponse:
    """Dry-run a candidate rule against recent alerts without persisting.

    Operators use this to verify a rule's blast radius before turning it
    on — "this matcher would have eaten 380 of last week's alerts" is
    valuable feedback when the alternative is finding out in production.
    The scan runs over the configured `hours` window (default 24h, max
    1 week) and returns a count plus a 25-row sample. The scan is capped
    at `PREVIEW_SCAN_CAP` most-recent rows so a busy org can't be used to
    materialize a week of alerts into memory; when the window holds more
    than the cap, `scanned_cap_hit` is set so the operator knows the
    `scanned`/`would_match` counts cover only the capped slice.
    """
    cutoff = utcnow_naive() - dt.timedelta(hours=body.hours)
    rows = (
        db.query(Alert)
        .filter(Alert.org_id == org.id, Alert.received_at >= cutoff)
        .order_by(Alert.received_at.desc())
        .limit(PREVIEW_SCAN_CAP + 1)
        .all()
    )
    scanned_cap_hit = len(rows) > PREVIEW_SCAN_CAP
    if scanned_cap_hit:
        rows = rows[:PREVIEW_SCAN_CAP]
    # Build an in-memory rule (not committed) so `rule_matches` can run
    # against it without distinguishing between persisted vs candidate.
    rule_in = body.rule
    candidate = AlertSuppressionRule(
        org_id=org.id,
        name=rule_in.name,
        match_kind=rule_in.match_kind,
        match_severity=rule_in.match_severity,
        match_agent_id=rule_in.match_agent_id,
        match_payload_substring=rule_in.match_payload_substring,
        target_state=rule_in.target_state,
        reason=rule_in.reason,
        active=True,
    )
    matched: list[Alert] = []
    for row in rows:
        if rule_matches(
            candidate,
            kind=row.kind,
            severity=row.severity,
            agent_id=row.agent_id,
            payload=row.payload,
        ):
            matched.append(row)
    sample = [
        SuppressionRulePreviewSample(
            id=r.id,
            received_at=r.received_at.isoformat() if r.received_at else '',
            kind=r.kind,
            severity=r.severity,
            state=r.state or 'new',
            agent_id=r.agent_id,
        )
        for r in matched[:25]
    ]
    return SuppressionRulePreviewResponse(
        scanned=len(rows),
        would_match=len(matched),
        sample=sample,
        scanned_cap_hit=scanned_cap_hit,
    )


@router.get('/admin/whoami', response_model=WhoamiResponse)
def whoami(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> WhoamiResponse:
    """Identity card for the calling org token.

    Returns the bare-minimum fingerprint the SPA needs to confirm "I'm
    signed in as X" — org name, agent count, whether a previously
    rotated token is still within its grace window, and the current
    triage settings. Cheap query: two counts plus a single org row.
    """
    total = (
        db.query(func.count(Agent.id))
        .filter(Agent.org_id == org.id)
        .scalar()
        or 0
    )
    decommissioned = (
        db.query(func.count(Agent.id))
        .filter(Agent.org_id == org.id, Agent.decommissioned_at.isnot(None))
        .scalar()
        or 0
    )
    now = utcnow_naive()
    # The hardened rotation no longer retains the prior token in plaintext
    # (`prev_org_token` is cleared); the indexed `prev_org_token_hash` is what
    # signals an in-grace prior token, so gate on the hash being present.
    grace_active = bool(
        org.prev_org_token_hash
        and org.prev_org_token_expires_at
        and org.prev_org_token_expires_at > now
    )
    return WhoamiResponse(
        org_id=org.id,
        org_name=org.name,
        agent_count=int(total),
        decommissioned_agent_count=int(decommissioned),
        has_grace_token=grace_active,
        grace_expires_at=org.prev_org_token_expires_at.isoformat()
        if grace_active and org.prev_org_token_expires_at
        else None,
        retention_days=org.alert_retention_days,
        quiet_hours_start=org.webhook_quiet_hours_start,
        quiet_hours_end=org.webhook_quiet_hours_end,
        coalesce_window_secs=org.coalesce_window_secs,
    )


@router.post('/admin/webhook/test', response_model=WebhookTestResponse)
def test_webhook(
    body: WebhookTestRequest,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> WebhookTestResponse:
    """Send a synthetic alert through the real webhook dispatcher.

    The payload is clearly marked `kind='solen.webhook_test'` so a
    receiver can filter it out of any downstream pipeline. Returns
    whether the dispatcher reached a 2xx receiver, or why it was skipped.

    This is an intentional sanity-check path, so it deliberately
    BYPASSES the severity and quiet-hours dispatch gates (`should_dispatch`
    / quiet-hours) — a midnight test, or a test at a severity below
    `webhook_min_severity`, still proves end-to-end delivery. To keep the
    synchronous handler latency bounded the delivery uses a SINGLE attempt
    (no retries/backoff): worst case is one `webhook_timeout_secs`, not
    the multi-retry budget the background fan-out uses. The route is also
    rate-limited per org in the middleware so it can't be used to drive
    repeated blocking deliveries.
    """
    cfg = get_settings()
    if not cfg.webhook_url:
        return WebhookTestResponse(
            delivered=False, skipped_reason='no_webhook_url', severity=body.severity
        )

    synthetic = {
        'id': 'test-' + secrets.token_hex(4),
        'agent_id': 'webhook-test',
        'idempotency_key': 'webhook-test-' + secrets.token_hex(4),
        'kind': 'solen.webhook_test',
        'severity': body.severity,
        'label': None,
        'proba': None,
        'ts': int(utcnow_naive().timestamp()),
        'received_at': utcnow_naive().isoformat(),
        'payload': {'note': 'synthetic alert from /v1/admin/webhook/test'},
        'state': 'new',
        'note': None,
        'fingerprint': None,
        'occurrence_count': 1,
        'last_seen_at': None,
    }
    delivered = deliver_alert(synthetic, max_attempts=1)
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_WEBHOOK_TEST,
        target_type='org',
        target_id=str(org.id),
        details={'severity': body.severity, 'delivered': delivered},
    )
    return WebhookTestResponse(delivered=delivered, severity=body.severity)


@router.get('/admin/retention', response_model=RetentionSettings)
def get_retention(
    org: Organization = Depends(authenticate_org),
) -> RetentionSettings:
    """Return the org's current retention setting (or `null` if unset)."""
    return RetentionSettings(alert_retention_days=org.alert_retention_days)


@router.put('/admin/retention', response_model=RetentionSettings)
def set_retention(
    body: RetentionSettings,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> RetentionSettings:
    """Set the org's retention window in days. Pass `null` to disable."""
    previous = org.alert_retention_days
    org.alert_retention_days = body.alert_retention_days
    db.add(org)
    db.commit()
    db.refresh(org)
    if previous != org.alert_retention_days:
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_RETENTION_UPDATED,
            target_type='org',
            target_id=str(org.id),
            details={'from': previous, 'to': org.alert_retention_days},
        )
    return RetentionSettings(alert_retention_days=org.alert_retention_days)


@router.get('/admin/quiet_hours', response_model=QuietHoursSettings)
def get_quiet_hours(
    org: Organization = Depends(authenticate_org),
) -> QuietHoursSettings:
    return QuietHoursSettings(
        start=org.webhook_quiet_hours_start,
        end=org.webhook_quiet_hours_end,
    )


@router.put('/admin/quiet_hours', response_model=QuietHoursSettings)
def set_quiet_hours(
    body: QuietHoursSettings,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> QuietHoursSettings:
    """Set the org's webhook quiet-hours window (UTC hours, 0..23)."""
    prev = (org.webhook_quiet_hours_start, org.webhook_quiet_hours_end)
    org.webhook_quiet_hours_start = body.start
    org.webhook_quiet_hours_end = body.end
    db.add(org)
    db.commit()
    db.refresh(org)
    if prev != (org.webhook_quiet_hours_start, org.webhook_quiet_hours_end):
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_QUIET_HOURS_UPDATED,
            target_type='org',
            target_id=str(org.id),
            details={
                'from': {'start': prev[0], 'end': prev[1]},
                'to': {'start': body.start, 'end': body.end},
            },
        )
    return QuietHoursSettings(
        start=org.webhook_quiet_hours_start,
        end=org.webhook_quiet_hours_end,
    )


@router.get('/admin/coalesce_window', response_model=CoalesceWindowSettings)
def get_coalesce_window(
    org: Organization = Depends(authenticate_org),
) -> CoalesceWindowSettings:
    return CoalesceWindowSettings(coalesce_window_secs=org.coalesce_window_secs)


@router.put('/admin/coalesce_window', response_model=CoalesceWindowSettings)
def set_coalesce_window(
    body: CoalesceWindowSettings,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> CoalesceWindowSettings:
    """Override the fingerprint-coalesce window for this org. `null` reverts to the global default."""
    previous = org.coalesce_window_secs
    org.coalesce_window_secs = body.coalesce_window_secs
    db.add(org)
    db.commit()
    db.refresh(org)
    if previous != org.coalesce_window_secs:
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_COALESCE_WINDOW_UPDATED,
            target_type='org',
            target_id=str(org.id),
            details={'from': previous, 'to': org.coalesce_window_secs},
        )
    return CoalesceWindowSettings(coalesce_window_secs=org.coalesce_window_secs)


@router.post('/admin/retention/run')
def trigger_retention_run(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> dict[str, object]:
    """Manually trigger the retention sweep for the *calling* org only.

    Runs the same per-org purge the background scheduler does, but scoped
    to the authenticated org — it never triggers the system-wide sweep or
    leaks another org's result. Returns the calling org's result (if its
    retention window is set), so operators can see what landed before
    walking away from the console."""
    result = run_retention_purge_for_org(db, org.id)
    results = [result] if result is not None else []
    return {'results': results, 'count': len(results)}


def _view_to_out(row) -> AlertSavedViewOut:
    return AlertSavedViewOut(
        id=row.id,
        org_id=row.org_id,
        name=row.name,
        query=row.query or '',
        created_at=row.created_at.isoformat() if row.created_at else '',
    )


@router.get('/admin/alert_views', response_model=AlertSavedViewListResponse)
def list_alert_views(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AlertSavedViewListResponse:
    rows = AlertSavedViewRepository(db).list(org.id)
    return AlertSavedViewListResponse(
        items=[_view_to_out(r) for r in rows], total=len(rows)
    )


@router.post('/admin/alert_views', response_model=AlertSavedViewOut, status_code=201)
def create_alert_view(
    body: AlertSavedViewIn,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> AlertSavedViewOut:
    """Save a filter preset for one-click recall from the alerts page."""
    repo = AlertSavedViewRepository(db)
    try:
        row = repo.create(org.id, body)
    except SavedViewLimitExceeded as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    except SavedViewNameConflict as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_ALERT_VIEW_CREATE,
        target_type='alert_view',
        target_id=str(row.id),
        details={'name': row.name},
    )
    return _view_to_out(row)


@router.delete('/admin/alert_views/{view_id}', status_code=204)
def delete_alert_view(
    view_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> Response:
    repo = AlertSavedViewRepository(db)
    target = repo.get(org.id, view_id)
    if target is None:
        raise HTTPException(status_code=404, detail='alert_view_not_found')
    name = target.name
    repo.delete(org.id, view_id)
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_ALERT_VIEW_DELETE,
        target_type='alert_view',
        target_id=str(view_id),
        details={'name': name},
    )
    return Response(status_code=204)


@router.delete('/admin/suppression_rules/{rule_id}', status_code=204)
def delete_suppression_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> Response:
    repo = SuppressionRuleRepository(db)
    target = repo.get(org.id, rule_id)
    if target is None:
        raise HTTPException(status_code=404, detail='suppression_rule_not_found')
    name = target.name
    repo.delete(org.id, rule_id)
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_SUPPRESSION_RULE_DELETE,
        target_type='suppression_rule',
        target_id=str(rule_id),
        details={'name': name},
    )
    return Response(status_code=204)
