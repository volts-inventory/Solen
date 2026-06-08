"""Agent enrollment + heartbeat endpoints.

Enrollment mints a fresh 256-bit API key, stores its argon2id hash, and
returns the plaintext exactly once. Heartbeat verifies the key against
the hash via the shared `authenticate_agent` dependency (which is
constant-time even for unknown agent ids — see `core/auth.py`). The
heartbeat response now carries the active policy version for the
agent's org so well-behaved agents can short-circuit policy polls.
"""

from __future__ import annotations

import hmac
import secrets

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..core.auth import authenticate_agent, resolve_org_by_token
from ..core.config import get_settings
from ..core.security import hash_api_key, hash_org_token
from ..core.time import utcnow_naive
from ..db.models import Agent, Organization
from ..db.session import get_db
from ..repositories.policies import PolicyRepository
from ..schemas import (
    EnrollRequest,
    EnrollResponse,
    HeartbeatRequest,
    HeartbeatResponse,
)

router = APIRouter(prefix='/v1')


def _get_or_seed_org(db: Session, org_token: str) -> Organization | None:
    # Resolve an existing org by hashed token (constant-time, indexed). Reuse
    # the shared resolver so hashing/grace/legacy-backfill stay in one place.
    try:
        return resolve_org_by_token(db, org_token)
    except HTTPException:
        pass
    cfg = get_settings()
    # Self-provision the default org from `SOLEN_DEFAULT_ORG_TOKEN`. Compare
    # constant-time (`hmac.compare_digest`) so this unauthenticated endpoint
    # isn't a timing oracle for the configured token.
    if cfg.default_org_token and hmac.compare_digest(org_token, cfg.default_org_token):
        org = Organization(
            name=cfg.default_org_name,
            org_token_hash=hash_org_token(cfg.default_org_token),
        )
        db.add(org)
        db.commit()
        db.refresh(org)
        return org
    return None


@router.post('/agents/enroll', response_model=EnrollResponse)
def enroll(req: EnrollRequest, db: Session = Depends(get_db)) -> EnrollResponse:
    org = _get_or_seed_org(db, req.org_token)
    if not org:
        raise HTTPException(status_code=401, detail='invalid_org_token')

    api_key = secrets.token_hex(32)  # 64-char hex = 256 bits of entropy
    agent = Agent(
        org_id=org.id,
        hostname=req.hostname,
        os=req.os or '',
        api_key_hash=hash_api_key(api_key),
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)

    active = PolicyRepository(db).get_active(org.id)
    if active is not None:
        policy = {
            'version': active.version,
            'rules': active.rules or {},
        }
    else:
        # Bootstrap policy for fresh orgs. Empty dict (NOT a list) so the
        # shape matches the active-policy reply and agents can cache one
        # decoder path. Stable `v0` so polling can short-circuit on it too.
        policy = {'version': 'v0', 'rules': {}}
    return EnrollResponse(agent_id=agent.id, api_key=api_key, policy=policy)


@router.post('/agents/{agent_id}/heartbeat', response_model=HeartbeatResponse)
def heartbeat(
    req: HeartbeatRequest,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
) -> HeartbeatResponse:
    agent.last_seen_at = utcnow_naive()
    if req.policy_version is not None:
        agent.policy_version = req.policy_version
    db.add(agent)
    db.commit()

    active = PolicyRepository(db).get_active(agent.org_id)
    return HeartbeatResponse(
        status='ok',
        policy_version=active.version if active else None,
    )
