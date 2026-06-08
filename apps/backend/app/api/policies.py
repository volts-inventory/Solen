"""Policy CRUD + agent-side polling.

The org-management surface (`POST/GET/DELETE /v1/policies`) is currently
unauthenticated for development convenience: production deployments
will gate it behind operator JWT in a follow-up. The agent-facing poll
endpoint (`GET /v1/agents/{id}/policy`) is authenticated as the agent
and supports `If-None-Match` for cheap caching: when the active policy
version matches the supplied ETag we return 304 with no body.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core.auth import authenticate_agent, authenticate_org
from ..db.models import Agent, Organization
from ..db.session import get_db
from ..repositories.audit import (
    ACTION_POLICY_ACTIVATE,
    ACTION_POLICY_CREATE,
    ACTION_POLICY_DEACTIVATE,
    ACTION_POLICY_DELETE,
    AuditRepository,
)
from ..repositories.policies import ActivePolicyConflictError, PolicyRepository
from ..schemas import PolicyIn, PolicyListResponse, PolicyOut

router = APIRouter(prefix='/v1')


def _to_out(row) -> PolicyOut:
    return PolicyOut(
        id=row.id,
        org_id=row.org_id,
        version=row.version,
        rules=row.rules or {},
        description=row.description,
        active=row.active,
        created_at=row.created_at.isoformat() if row.created_at else '',
    )


@router.post('/policies', response_model=PolicyOut, status_code=201)
def create_policy(
    body: PolicyIn,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> PolicyOut:
    repo = PolicyRepository(db)
    if any(p.version == body.version for p in repo.list(org.id)):
        raise HTTPException(status_code=409, detail='version_already_exists')
    try:
        row = repo.create(org.id, body)
    except ActivePolicyConflictError as e:
        # create(active=True) activates inline, which can race the one-active
        # partial unique index; surface a clean 409 rather than a 500.
        raise HTTPException(status_code=409, detail='active_policy_conflict') from e
    except IntegrityError as e:
        # The Python pre-check above can't see a concurrent same-version
        # create; the second writer trips `uq_policies_org_version`. Roll back
        # so the request returns cleanly, and surface the same 409 as the
        # pre-check rather than a raw 500.
        db.rollback()
        raise HTTPException(status_code=409, detail='version_already_exists') from e
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_POLICY_CREATE,
        target_type='policy',
        target_id=row.id,
        details={'version': row.version, 'active': row.active},
    )
    return _to_out(row)


@router.get('/policies', response_model=PolicyListResponse)
def list_policies(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> PolicyListResponse:
    rows = PolicyRepository(db).list(org.id)
    return PolicyListResponse(items=[_to_out(r) for r in rows], total=len(rows))


@router.post('/policies/{policy_id}/activate', response_model=PolicyOut)
def activate_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> PolicyOut:
    try:
        row = PolicyRepository(db).activate(org.id, policy_id)
    except ActivePolicyConflictError as e:
        # A concurrent activate tripped the one-active-per-org partial unique
        # index; surface a clean 409 instead of a raw IntegrityError 500.
        raise HTTPException(status_code=409, detail='active_policy_conflict') from e
    if row is None:
        raise HTTPException(status_code=404, detail='policy_not_found')
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_POLICY_ACTIVATE,
        target_type='policy',
        target_id=row.id,
        details={'version': row.version},
    )
    return _to_out(row)


@router.post('/policies/{policy_id}/deactivate', response_model=PolicyOut)
def deactivate_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> PolicyOut:
    """Mark a policy inactive. Idempotent — calling on an already-inactive
    policy is a no-op that still returns 200 with the current row.
    """
    repo = PolicyRepository(db)
    target = repo.get(org.id, policy_id)
    if target is None:
        raise HTTPException(status_code=404, detail='policy_not_found')
    was_active = target.active
    row = repo.deactivate(org.id, policy_id)
    assert row is not None
    if was_active:
        AuditRepository(db).record(
            org_id=org.id,
            action=ACTION_POLICY_DEACTIVATE,
            target_type='policy',
            target_id=row.id,
            details={'version': row.version},
        )
    return _to_out(row)


@router.delete('/policies/{policy_id}', status_code=204)
def delete_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> Response:
    repo = PolicyRepository(db)
    target = repo.get(org.id, policy_id)
    if target is None:
        raise HTTPException(status_code=404, detail='policy_not_found')
    version = target.version
    repo.delete(org.id, policy_id)
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_POLICY_DELETE,
        target_type='policy',
        target_id=policy_id,
        details={'version': version},
    )
    return Response(status_code=204)


def _etag(version: str) -> str:
    """RFC 7232 strong-ETag form. Quoted, to match what well-behaved proxies expect."""
    return f'"{version}"'


@router.get('/agents/{agent_id}/policy', response_model=None)
def get_agent_policy(
    response: Response,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
    if_none_match: str | None = Header(default=None, alias='If-None-Match'),
):
    """Return the active policy for the agent's org.

    If `If-None-Match` matches the active policy version a 304 is
    returned with no body — agents poll cheaply. The ETag is always
    emitted in RFC-7232 quoted form (`"v9"`); we accept both quoted and
    unquoted client values.
    """
    active = PolicyRepository(db).get_active(agent.org_id)
    if active is None:
        response.headers['ETag'] = _etag('v0')
        return {'version': 'v0', 'rules': {}}

    client_tag = if_none_match.strip().strip('"') if if_none_match else None
    if client_tag == active.version:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={'ETag': _etag(active.version)})

    response.headers['ETag'] = _etag(active.version)
    return {
        'version': active.version,
        'rules': active.rules or {},
        'description': active.description,
    }
