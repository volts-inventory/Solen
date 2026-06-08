"""Agent authentication dependency.

The control plane authenticates agents by `X-API-Key` against the argon2
hash stored in the `agents.api_key_hash` column. The dependency below
runs the verify in **both** branches (real hash vs. a precomputed dummy
hash) so the response time doesn't reveal whether the requested
`agent_id` exists. Without this the server leaks valid agent IDs over
the wire — see `tests/backend/test_enroll.py::
test_heartbeat_unknown_agent_runs_argon2_to_avoid_timing_oracle`.
"""

from __future__ import annotations

import hmac

from fastapi import Depends, Header, HTTPException, Path, status
from sqlalchemy.orm import Session

from ..db.models import Agent, Organization
from ..db.session import get_db
from .security import hash_api_key, hash_org_token, org_tokens_match, verify_api_key
from .time import utcnow_naive

_DUMMY_HASH: str | None = None


def _dummy_hash() -> str:
    """Lazy-built dummy argon2 hash used for constant-time verify on missing rows."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_api_key('dummy-never-matches')
    return _DUMMY_HASH


def authenticate_agent(
    agent_id: str = Path(...),
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Agent:
    """FastAPI dependency: resolve the requesting `Agent` or raise.

    - 401 if no `X-API-Key` header.
    - 403 if the agent doesn't exist OR the key doesn't match. Both branches
      run argon2 verify so timing is constant.
    """
    if not x_api_key:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail='missing_api_key')

    agent = db.query(Agent).filter(Agent.id == agent_id).first()
    stored_hash = agent.api_key_hash if agent else _dummy_hash()
    key_ok = verify_api_key(stored_hash, x_api_key)
    if not agent or not key_ok:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail='invalid_api_key')
    if agent.decommissioned_at is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail='agent_decommissioned')
    return agent


def authenticate_agent_by_header(
    x_agent_id: str | None = Header(default=None, alias='X-Agent-Id'),
    x_api_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Agent:
    """Variant that takes the agent id from the `X-Agent-Id` header.

    Used by endpoints that don't carry the id in the path (e.g. the alert
    batch endpoint, where the agent is the implicit subject of the batch).
    """
    if not x_agent_id or not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail='missing_credentials',
        )
    agent = db.query(Agent).filter(Agent.id == x_agent_id).first()
    stored_hash = agent.api_key_hash if agent else _dummy_hash()
    key_ok = verify_api_key(stored_hash, x_api_key)
    if not agent or not key_ok:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail='invalid_api_key')
    if agent.decommissioned_at is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail='agent_decommissioned')
    return agent


def resolve_org_by_token(db: Session, token: str | None) -> Organization:
    """Look up an Organization by `org_token`. Raises 401 on missing or unknown token.

    Shared between the org-scoped admin API (`X-Org-Token` header) and the
    console (cookie). Centralizing here keeps the trust boundary in one
    place — once JWT roles land we extend this helper rather than chasing
    duplicated `_resolve_org` blocks across routers.

    Also accepts a recently-rotated `prev_org_token` while it's still
    inside its grace window, so a token rotation doesn't immediately
    invalidate scripts that already loaded the old value.

    Tokens are stored as a keyed HMAC-SHA256 (`org_token_hash`); we look up by
    that hash so the plaintext is never compared against the DB. The grace-path
    match additionally goes through `hmac.compare_digest` so it stays
    constant-time. Legacy rows that predate the hash columns (NULL
    `org_token_hash`) fall back to the plaintext column once, via a constant-time
    compare, so an in-place upgrade keeps working until rows are re-hashed.
    """
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail='missing_org_token')

    token_hash = hash_org_token(token)
    org = (
        db.query(Organization)
        .filter(Organization.org_token_hash == token_hash)
        .first()
    )
    if org is None:
        org = (
            db.query(Organization)
            .filter(Organization.prev_org_token_hash == token_hash)
            .first()
        )
        if org is not None and not org_tokens_match(org.prev_org_token_hash, token):
            org = None
        if org is not None:
            now = utcnow_naive()
            if org.prev_org_token_expires_at is None or org.prev_org_token_expires_at < now:
                org = None
    if org is None:
        # Legacy fallback: rows written before the hash columns existed (0020
        # adds them NULL and relies on this lazy backfill) still carry only the
        # plaintext token. We deliberately do NOT do a SQL `org_token == token`
        # equality — that pushes a non-constant-time comparison onto an indexed
        # plaintext column. Instead load only the un-hashed candidates (a tiny,
        # shrinking set that empties as each org re-auths) and compare each
        # plaintext constant-time, then backfill the hash so the next lookup
        # takes the indexed hash path.
        candidates = (
            db.query(Organization)
            .filter(
                Organization.org_token_hash.is_(None),
                Organization.org_token.isnot(None),
            )
            .all()
        )
        for legacy in candidates:
            if hmac.compare_digest(legacy.org_token, token):
                legacy.org_token_hash = token_hash
                db.add(legacy)
                db.commit()
                org = legacy
                break
    if not org:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail='invalid_org_token')
    return org


def authenticate_org(
    x_org_token: str | None = Header(default=None, alias='X-Org-Token'),
    db: Session = Depends(get_db),
) -> Organization:
    """FastAPI dependency wrapper for org-token-authenticated admin endpoints."""
    return resolve_org_by_token(db, x_org_token)
