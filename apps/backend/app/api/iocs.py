"""Threat-intel IOC feed: operator CRUD + agent distribution.

Two surfaces, mirroring the policy split:

* **Operator** (`X-Org-Token`): create, bulk-import, list, and delete
  org-scoped indicators under `/v1/admin/iocs`. Create/delete/bulk are
  audited via the `ioc.*` action constants.
* **Agent** (`X-API-Key`): poll the org's *active* indicator set from
  `GET /v1/agents/{id}/iocs` in the cache-friendly shape the agent
  stores locally. The response carries a strong RFC-7232 ETag derived
  from the active set; an `If-None-Match` that matches returns 304 with
  no body, so agents poll cheaply.
"""

from __future__ import annotations

import hashlib
import json

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core.auth import authenticate_agent, authenticate_org
from ..db.models import Agent, Organization, ThreatIndicator
from ..db.session import get_db
from ..repositories.audit import (
    ACTION_IOC_BULK_IMPORT,
    ACTION_IOC_CREATE,
    ACTION_IOC_DELETE,
    ACTION_IOC_ENFORCE,
    ACTION_IOC_FEED_IMPORT,
    AuditRepository,
)
from ..repositories.iocs import ThreatIndicatorRepository
from ..schemas import (
    ThreatFeedImportIn,
    ThreatFeedImportResponse,
    ThreatIndicatorBulkIn,
    ThreatIndicatorBulkResponse,
    ThreatIndicatorEnforceIn,
    ThreatIndicatorIn,
    ThreatIndicatorListResponse,
    ThreatIndicatorOut,
)
from ..services import threatfeeds

router = APIRouter(prefix='/v1')


def _to_out(row: ThreatIndicator) -> ThreatIndicatorOut:
    return ThreatIndicatorOut(
        id=row.id,
        org_id=row.org_id,
        ioc_type=row.ioc_type,
        value=row.value,
        severity=row.severity,
        mitre=row.mitre,
        description=row.description,
        active=row.active,
        source=row.source,
        enforce=row.enforce,
        created_at=row.created_at.isoformat() if row.created_at else '',
    )


@router.post('/admin/iocs', response_model=ThreatIndicatorOut, status_code=201)
def create_ioc(
    body: ThreatIndicatorIn,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ThreatIndicatorOut:
    repo = ThreatIndicatorRepository(db)
    if any(
        r.ioc_type == body.ioc_type and r.value == body.value
        for r in repo.list(org.id)
    ):
        raise HTTPException(status_code=409, detail='indicator_already_exists')
    try:
        row = repo.create(org.id, body)
    except IntegrityError as e:
        # The Python pre-check above can't see a concurrent same-indicator
        # create; the second writer trips `uq_threat_indicators_org_type_value`.
        # Roll back so the request returns cleanly, and surface the same 409 as
        # the pre-check rather than a raw 500.
        db.rollback()
        raise HTTPException(status_code=409, detail='indicator_already_exists') from e
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_IOC_CREATE,
        target_type='threat_indicator',
        target_id=str(row.id),
        details={
            'ioc_type': row.ioc_type,
            'value': row.value,
            'severity': row.severity,
            'mitre': row.mitre,
        },
    )
    return _to_out(row)


@router.post('/admin/iocs/bulk', response_model=ThreatIndicatorBulkResponse)
def bulk_import_iocs(
    body: ThreatIndicatorBulkIn,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ThreatIndicatorBulkResponse:
    """Import many indicators at once, upserting on `(org, type, value)`.

    Re-importing the same indicator refreshes its metadata rather than
    duplicating it, so an operator can re-sync a feed without churn.
    """
    repo = ThreatIndicatorRepository(db)
    affected = repo.bulk_upsert(org.id, body.indicators)
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_IOC_BULK_IMPORT,
        target_type='threat_indicator',
        target_id=None,
        details={'imported': len(affected)},
    )
    total = len(repo.list(org.id))
    return ThreatIndicatorBulkResponse(imported=len(affected), total=total)


@router.post('/admin/iocs/import', response_model=ThreatFeedImportResponse)
def import_feed(
    body: ThreatFeedImportIn,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ThreatFeedImportResponse:
    """Import indicators from a STIX 2.1 bundle or CSV payload.

    Format-driven, not feed-specific: any source that exports STIX or CSV is
    ingestible. Imported indicators are tagged with `source` and land
    `enforce=False` (detection-only) — they never drive exec prevention until
    an operator promotes them via `POST /admin/iocs/{id}/enforce`. `replace`
    clears this source's prior indicators first (a clean feed re-sync),
    leaving operator-entered and other feeds' indicators untouched.
    """
    if body.format == 'stix':
        indicators, skipped = threatfeeds.parse_stix_bundle(body.data, body.source)
    else:
        indicators, skipped = threatfeeds.parse_csv(body.data, body.source)

    imported = threatfeeds.import_indicators(
        db, org.id, indicators, source=body.source, replace=body.replace
    )
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_IOC_FEED_IMPORT,
        target_type='threat_indicator',
        target_id=None,
        details={
            'format': body.format,
            'source': body.source,
            'imported': imported,
            'skipped': skipped,
            'replace': body.replace,
        },
    )
    total = len(ThreatIndicatorRepository(db).list(org.id))
    return ThreatFeedImportResponse(
        imported=imported, skipped=skipped, source=body.source, total=total
    )


@router.post('/admin/iocs/{indicator_id}/enforce', response_model=ThreatIndicatorOut)
def set_ioc_enforce(
    indicator_id: int,
    body: ThreatIndicatorEnforceIn,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ThreatIndicatorOut:
    """Promote/demote an indicator's exec-prevention eligibility.

    This is the deliberate, audited human step that lets a (typically
    feed-imported, detection-only) indicator start driving the agent's
    fanotify exec blocker. Detection/alerting is unaffected either way.
    """
    repo = ThreatIndicatorRepository(db)
    row = repo.set_enforce(org.id, indicator_id, body.enforce)
    if row is None:
        raise HTTPException(status_code=404, detail='indicator_not_found')
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_IOC_ENFORCE,
        target_type='threat_indicator',
        target_id=str(indicator_id),
        details={'ioc_type': row.ioc_type, 'value': row.value, 'enforce': body.enforce},
    )
    return _to_out(row)


@router.get('/admin/iocs', response_model=ThreatIndicatorListResponse)
def list_iocs(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ThreatIndicatorListResponse:
    rows = ThreatIndicatorRepository(db).list(org.id)
    return ThreatIndicatorListResponse(
        items=[_to_out(r) for r in rows],
        total=len(rows),
    )


@router.delete('/admin/iocs/{indicator_id}', status_code=204)
def delete_ioc(
    indicator_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> Response:
    repo = ThreatIndicatorRepository(db)
    target = repo.get(org.id, indicator_id)
    if target is None:
        raise HTTPException(status_code=404, detail='indicator_not_found')
    ioc_type = target.ioc_type
    value = target.value
    repo.delete(org.id, indicator_id)
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_IOC_DELETE,
        target_type='threat_indicator',
        target_id=str(indicator_id),
        details={'ioc_type': ioc_type, 'value': value},
    )
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# Agent-facing distribution
# ---------------------------------------------------------------------------


def _build_feed(rows: list[ThreatIndicator]) -> dict:
    """Shape the active indicators into the cache the agent stores.

    `{"sha256":[...], "domains":[...], "ips":[...], "meta": {...},
      "enforce": {"sha256":[...]}}` — the flat lists drive *detection*
    (the agent matches all active indicators); the separate `enforce`
    subset (indicators an operator promoted with `enforce=true`) is the
    only set the agent's fanotify exec blocker draws from, so imported
    feed intel never blocks execution until it's deliberately promoted.
    """
    sha256: list[str] = []
    domains: list[str] = []
    ips: list[str] = []
    meta: dict[str, dict] = {}
    enforce_sha256: list[str] = []
    for r in rows:
        value = str(r.value)
        if r.ioc_type == 'sha256':
            # Canonicalize to lowercase hex so detection + enforce comparisons
            # are case-correct regardless of how the indicator was ingested
            # (operator entry is normalized at the schema, but feed imports and
            # legacy rows may carry mixed case).
            low = value.lower()
            sha256.append(low)
            if bool(r.enforce):
                enforce_sha256.append(low)
        elif r.ioc_type == 'domain':
            domains.append(value)
        elif r.ioc_type == 'ip':
            ips.append(value)
        meta[value] = {
            'severity': r.severity,
            'mitre': r.mitre,
            'description': r.description,
        }
    return {
        'sha256': sha256, 'domains': domains, 'ips': ips, 'meta': meta,
        'enforce': {'sha256': enforce_sha256},
    }


def _feed_etag(feed: dict) -> str:
    """RFC 7232 strong-ETag derived from the active feed content.

    A stable hash over the canonical JSON of the feed: any change to the
    active set (add/remove/retire/metadata) changes the digest, so an
    agent's cached ETag stops matching exactly when its cache is stale.
    """
    blob = json.dumps(feed, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return f'"{hashlib.sha256(blob).hexdigest()[:32]}"'


@router.get('/agents/{agent_id}/iocs', response_model=None)
def get_agent_iocs(
    response: Response,
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
    if_none_match: str | None = Header(default=None, alias='If-None-Match'),
):
    """Return the active IOC feed for the agent's org.

    The ETag is a strong hash of the active set. When `If-None-Match`
    matches we return 304 with no body so agents poll cheaply; both
    quoted and unquoted client values are accepted.
    """
    rows = ThreatIndicatorRepository(db).list_active(agent.org_id)
    feed = _build_feed(rows)
    etag = _feed_etag(feed)

    client_tag = if_none_match.strip().strip('"') if if_none_match else None
    if client_tag is not None and client_tag == etag.strip('"'):
        return Response(
            status_code=status.HTTP_304_NOT_MODIFIED,
            headers={'ETag': etag},
        )

    response.headers['ETag'] = etag
    return feed
