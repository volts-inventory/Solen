"""Auto-response policy CRUD (operator, org-scoped via `X-Org-Token`).

A response policy opts an org into automatic, audited responses: when an
ingested alert matches, the backend enqueues a probe/action on the
alert's agent. The whole layer defaults OFF — a freshly created policy is
`enabled=False, dry_run=True`, so nothing auto-fires until an operator
explicitly flips both. Create and delete are audited, mirroring the
suppression-rule CRUD precedent.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy.orm import Session

from ..core.auth import authenticate_org
from ..db.models import Organization, ResponsePolicy
from ..db.session import get_db
from ..repositories.audit import (
    ACTION_RESPONSE_POLICY_CREATE,
    ACTION_RESPONSE_POLICY_DELETE,
    AuditRepository,
)
from ..repositories.response import ResponsePolicyRepository
from ..schemas import (
    ResponsePolicyIn,
    ResponsePolicyListResponse,
    ResponsePolicyOut,
)

router = APIRouter(prefix='/v1')


def _to_out(row: ResponsePolicy) -> ResponsePolicyOut:
    return ResponsePolicyOut(
        id=row.id,
        org_id=row.org_id,
        name=row.name,
        match_kind=row.match_kind,
        match_severity=row.match_severity,
        match_min_proba=row.match_min_proba,
        match_driver=row.match_driver,
        action_kind=row.action_kind,
        action_params=row.action_params or {},
        params_from_payload=row.params_from_payload or {},
        enabled=row.enabled,
        dry_run=row.dry_run,
        rate_limit_per_hour=row.rate_limit_per_hour,
        ttl_secs=row.ttl_secs,
        created_at=row.created_at.isoformat() if row.created_at else '',
    )


@router.post('/admin/response-policies', response_model=ResponsePolicyOut, status_code=201)
def create_response_policy(
    body: ResponsePolicyIn,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ResponsePolicyOut:
    """Create an org-scoped auto-response policy.

    Default safety: the new policy is created `enabled=False,
    dry_run=True` unless the operator explicitly opts in. Policies with
    no matcher are rejected at the schema layer — an empty matcher would
    auto-respond to every alert.
    """
    try:
        row = ResponsePolicyRepository(db).create(org.id, body)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_RESPONSE_POLICY_CREATE,
        target_type='response_policy',
        target_id=str(row.id),
        details={
            'name': row.name,
            'action_kind': row.action_kind,
            'enabled': row.enabled,
            'dry_run': row.dry_run,
            'match_kind': row.match_kind,
            'match_severity': row.match_severity,
            'match_min_proba': row.match_min_proba,
            'match_driver': row.match_driver,
        },
    )
    return _to_out(row)


@router.get('/admin/response-policies', response_model=ResponsePolicyListResponse)
def list_response_policies(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ResponsePolicyListResponse:
    rows = ResponsePolicyRepository(db).list(org.id)
    return ResponsePolicyListResponse(
        items=[_to_out(r) for r in rows],
        total=len(rows),
    )


@router.get('/admin/response-policies/{policy_id}', response_model=ResponsePolicyOut)
def get_response_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ResponsePolicyOut:
    row = ResponsePolicyRepository(db).get(org.id, policy_id)
    if row is None:
        raise HTTPException(status_code=404, detail='response_policy_not_found')
    return _to_out(row)


@router.delete('/admin/response-policies/{policy_id}', status_code=204)
def delete_response_policy(
    policy_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> Response:
    repo = ResponsePolicyRepository(db)
    target = repo.get(org.id, policy_id)
    if target is None:
        raise HTTPException(status_code=404, detail='response_policy_not_found')
    name = target.name
    repo.delete(org.id, policy_id)
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_RESPONSE_POLICY_DELETE,
        target_type='response_policy',
        target_id=str(policy_id),
        details={'name': name},
    )
    return Response(status_code=204)
