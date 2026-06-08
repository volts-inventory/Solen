"""Live-inspection probes: operator enqueues, agent drains.

Two surfaces:

* **Operator** (`X-Org-Token`): enqueue a probe on one of the org's
  agents, list probes for an agent, fetch one probe by id. Mutating
  actions (`action.kill_pid`, `action.quarantine_file`) require
  `confirm=true` in the body — defense-in-depth so a misclick or
  forgery can't take down a process.
* **Agent** (`X-Agent-Id` + `X-API-Key`): pull pending probes for the
  authenticating agent, post the result back. The agent never sees
  another agent's probes; the auth dependency already enforces that
  but we double-check `agent_id` ownership on the result write.

Every enqueue and every completion writes an audit row so a reviewer
can reconstruct who told a host to do what, and what came back.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..core.auth import authenticate_agent, authenticate_org
from ..db.models import Agent, AgentProbe, AuditEvent, Organization
from ..db.session import get_db
from ..repositories.audit import (
    ACTION_PROBE_COMPLETED,
    ACTION_PROBE_ENQUEUED,
    AuditRepository,
)
from ..repositories.probes import ProbeRepository
from ..schemas import (
    ACTION_KINDS,
    PendingProbeOut,
    PendingProbesResponse,
    ProbeListResponse,
    ProbeOut,
    ProbeRequest,
    ProbeResultIn,
)

router = APIRouter(prefix='/v1')


def _to_out(row: AgentProbe) -> ProbeOut:
    return ProbeOut(
        id=row.id,
        org_id=row.org_id,
        agent_id=row.agent_id,
        kind=row.kind,
        params=row.params or {},
        status=row.status,
        requested_by=row.requested_by,
        requested_at=row.requested_at.isoformat() if row.requested_at else '',
        expires_at=row.expires_at.isoformat() if row.expires_at else '',
        dispatched_at=row.dispatched_at.isoformat() if row.dispatched_at else None,
        completed_at=row.completed_at.isoformat() if row.completed_at else None,
        result=row.result,
        error=row.error,
    )


@router.post('/admin/agents/{agent_id}/probes', response_model=ProbeOut, status_code=201)
def enqueue_probe(
    agent_id: str,
    body: ProbeRequest,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ProbeOut:
    """Queue an inspection probe (or a mutating action) on the agent.

    Mutating actions refuse to enqueue without `confirm=true` so a
    forged or mis-clicked request can't ship a kill order. The agent
    will execute the probe on its next poll; results land back via
    `POST /v1/agents/{id}/probes/{probe_id}/result`.
    """
    agent = (
        db.query(Agent)
        .filter(Agent.org_id == org.id, Agent.id == agent_id)
        .first()
    )
    if agent is None:
        raise HTTPException(status_code=404, detail='agent_not_found')
    if agent.decommissioned_at is not None:
        raise HTTPException(status_code=409, detail='agent_decommissioned')
    if body.kind in ACTION_KINDS and not body.confirm:
        raise HTTPException(
            status_code=400,
            detail='confirm_required_for_action',
        )

    # Enqueue the (possibly destructive) probe and write its audit row in ONE
    # transaction, mirroring services/response.py: flush the probe to assign
    # its id, stage the audit row, then a single commit lands both. If the
    # commit fails the probe is rolled back too — a live action never outlives
    # a missing audit trail.
    row = ProbeRepository(db).enqueue(
        org_id=org.id,
        agent_id=agent.id,
        kind=body.kind,
        params=body.params,
        ttl_secs=body.ttl_secs,
        requested_by='operator',
        commit=False,
    )
    db.add(
        AuditEvent(
            org_id=org.id,
            actor='org_token',
            action=ACTION_PROBE_ENQUEUED,
            target_type='agent',
            target_id=agent.id,
            details={
                'probe_id': row.id,
                'kind': row.kind,
                'params_keys': sorted((row.params or {}).keys()),
                'ttl_secs': body.ttl_secs,
            },
        )
    )
    db.commit()
    db.refresh(row)
    return _to_out(row)


@router.get('/admin/agents/{agent_id}/probes', response_model=ProbeListResponse)
def list_agent_probes(
    agent_id: str,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    limit: int = Query(default=50, ge=1, le=200),
    status: str | None = Query(default=None),
) -> ProbeListResponse:
    """Recent probes for one agent. Use `?status=` to slice by lifecycle."""
    agent = (
        db.query(Agent)
        .filter(Agent.org_id == org.id, Agent.id == agent_id)
        .first()
    )
    if agent is None:
        raise HTTPException(status_code=404, detail='agent_not_found')
    repo = ProbeRepository(db)
    # Sweep stale rows so the operator never sees a 'pending' that's
    # secretly past its deadline.
    repo.expire_overdue(agent_id=agent.id)
    items, total = repo.list_for_agent(org.id, agent.id, limit=limit, status=status)
    return ProbeListResponse(items=[_to_out(r) for r in items], total=total)


@router.get('/admin/probes/{probe_id}', response_model=ProbeOut)
def get_probe(
    probe_id: str,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ProbeOut:
    row = ProbeRepository(db).get_for_org(org.id, probe_id)
    if row is None:
        raise HTTPException(status_code=404, detail='probe_not_found')
    return _to_out(row)


# ---------------------------------------------------------------------------
# Agent-facing endpoints
# ---------------------------------------------------------------------------


@router.get('/agents/{agent_id}/probes/pending', response_model=PendingProbesResponse)
def pending_probes(
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
    limit: int = Query(default=5, ge=1, le=50),
) -> PendingProbesResponse:
    """Hand the agent its next batch of pending probes (and mark them dispatched).

    Stale probes whose `expires_at` already passed are flushed to
    `expired` here so an agent that comes back online after a long
    outage doesn't suddenly run a stale order.
    """
    rows = ProbeRepository(db).claim_pending(agent_id=agent.id, limit=limit)
    return PendingProbesResponse(
        items=[
            PendingProbeOut(id=r.id, kind=r.kind, params=r.params or {})
            for r in rows
        ],
    )


@router.post('/agents/{agent_id}/probes/{probe_id}/result', response_model=ProbeOut)
def deliver_probe_result(
    probe_id: str,
    body: ProbeResultIn,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
) -> ProbeOut:
    """Agent-side delivery of a probe result.

    Refuses to write into a probe owned by a different agent (auth
    pinned `agent_id`). Re-deliveries for already-terminal rows are
    idempotent no-ops.
    """
    repo = ProbeRepository(db)
    row = repo.record_result(
        agent_id=agent.id,
        probe_id=probe_id,
        result=body.result,
        error=body.error,
    )
    if row is None:
        raise HTTPException(status_code=404, detail='probe_not_found')
    AuditRepository(db).record(
        org_id=row.org_id,
        action=ACTION_PROBE_COMPLETED,
        target_type='agent',
        target_id=agent.id,
        actor='agent',
        details={
            'probe_id': row.id,
            'kind': row.kind,
            'status': row.status,
            'has_error': bool(row.error),
        },
    )
    return _to_out(row)
