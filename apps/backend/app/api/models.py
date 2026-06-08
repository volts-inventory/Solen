"""Detector model registry: operator retrain/promote + agent distribution.

Two surfaces, mirroring the IOC split:

* **Operator** (`X-Org-Token`): retrain a candidate from corroborated
  telemetry, list the registry, and promote a candidate to active under
  `/v1/admin/models`. Retrain/promote are audited via `model.*` actions.
* **Agent** (`X-API-Key`): fetch the org's *active* model from
  `GET /v1/agents/{id}/model`, with a strong ETag (the sha256 of the exact
  served canonical bytes) so the agent's model updater can verify the
  checksum and poll cheaply.

Retraining is the only thing that *creates* a model; promotion is the only
thing that lets one reach agents. An automated retrain can never silently
change every agent's detector — it sits as a candidate until a human acts.
"""

from __future__ import annotations

import hashlib

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from ..core.auth import authenticate_agent, authenticate_org
from ..db.models import Agent, ModelArtifact, Organization
from ..db.session import get_db
from ..repositories.audit import (
    ACTION_MODEL_PROMOTE,
    ACTION_MODEL_RETRAIN,
    AuditRepository,
)
from ..repositories.model_artifacts import (
    ActiveModelConflictError,
    ModelArtifactRepository,
)
from ..schemas import (
    ModelArtifactListResponse,
    ModelArtifactOut,
    RetrainRequest,
    RetrainResponse,
)
from ..services import retrain as retrain_service

router = APIRouter(prefix='/v1')

# Minimum held-out quality a candidate must clear before it can be promoted to
# the org's active detector (so a never-validated or weak model can't silently
# reach every agent). An operator may still promote a sub-threshold candidate
# with an explicit, audited `override_quality_gate=true`.
MIN_PROMOTE_PRECISION = 0.7
MIN_PROMOTE_RECALL = 0.5
MAX_PROMOTE_FPR = 0.1


def _quality_gate_failures(metrics: dict) -> list[str]:
    """Return the list of reasons a candidate fails the promotion gate (empty
    when it passes)."""
    failures: list[str] = []
    if metrics.get('reliable') is not True:
        failures.append('metrics flagged unreliable (too few labels per split)')
    precision = metrics.get('precision')
    recall = metrics.get('recall')
    fpr = metrics.get('fpr')
    if not isinstance(precision, (int, float)) or precision < MIN_PROMOTE_PRECISION:
        failures.append(f'precision {precision} < {MIN_PROMOTE_PRECISION}')
    if not isinstance(recall, (int, float)) or recall < MIN_PROMOTE_RECALL:
        failures.append(f'recall {recall} < {MIN_PROMOTE_RECALL}')
    if not isinstance(fpr, (int, float)) or fpr > MAX_PROMOTE_FPR:
        failures.append(f'fpr {fpr} > {MAX_PROMOTE_FPR}')
    return failures


def _to_out(row: ModelArtifact) -> ModelArtifactOut:
    return ModelArtifactOut(
        id=row.id,
        org_id=row.org_id,
        status=row.status,
        sha256=row.sha256,
        metrics=row.metrics or {},
        n_samples=row.n_samples,
        n_positive=row.n_positive,
        n_negative=row.n_negative,
        notes=row.notes,
        created_at=row.created_at.isoformat() if row.created_at else '',
        promoted_at=row.promoted_at.isoformat() if row.promoted_at else None,
    )


@router.post('/admin/models/retrain', response_model=RetrainResponse)
def retrain_model(
    body: RetrainRequest,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> RetrainResponse:
    """Retrain a candidate detector model from corroborated telemetry.

    Features come from `inference` alerts; labels are derived by IOA/IOC/
    memory-anomaly co-occurrence (semi-supervised). Returns 422 when
    corroboration yields too few labels to train safely. The result is a
    *candidate* — it does not affect agents until promoted.
    """
    try:
        content, sha256, metrics, ds = retrain_service.retrain(
            db, org.id,
            window_hours=body.window_hours,
            cooccurrence_seconds=body.cooccurrence_seconds,
            seed=body.seed,
        )
    except retrain_service.InsufficientLabelsError as e:
        raise HTTPException(
            status_code=422,
            detail={
                'error': 'insufficient_labels',
                'n_positive': e.n_positive,
                'n_negative': e.n_negative,
                'min_positive': retrain_service.MIN_POSITIVE,
                'min_negative': retrain_service.MIN_NEGATIVE,
            },
        ) from e

    repo = ModelArtifactRepository(db)
    row = repo.create_candidate(
        org.id,
        content=content,
        sha256=sha256,
        metrics=metrics,
        n_samples=len(ds.labeled_X),
        n_positive=ds.n_positive,
        n_negative=ds.n_negative,
        notes=body.notes,
    )
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_MODEL_RETRAIN,
        target_type='model_artifact',
        target_id=str(row.id),
        details={
            'sha256': sha256,
            'n_positive': ds.n_positive,
            'n_negative': ds.n_negative,
            'n_unlabeled': len(ds.unlabeled_X),
            'metrics': {k: metrics[k] for k in ('precision', 'recall', 'fpr', 'accuracy')},
        },
    )
    return RetrainResponse(
        artifact=_to_out(row),
        n_labeled=len(ds.labeled_X),
        n_positive=ds.n_positive,
        n_negative=ds.n_negative,
        n_unlabeled=len(ds.unlabeled_X),
    )


@router.get('/admin/models', response_model=ModelArtifactListResponse)
def list_models(
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ModelArtifactListResponse:
    repo = ModelArtifactRepository(db)
    rows = repo.list(org.id)
    active = next((r for r in rows if r.status == 'active'), None)
    return ModelArtifactListResponse(
        items=[_to_out(r) for r in rows],
        total=len(rows),
        active_id=active.id if active else None,
    )


@router.get('/admin/models/{artifact_id}', response_model=ModelArtifactOut)
def get_model(
    artifact_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
) -> ModelArtifactOut:
    row = ModelArtifactRepository(db).get(org.id, artifact_id)
    if row is None:
        raise HTTPException(status_code=404, detail='model_not_found')
    return _to_out(row)


@router.post('/admin/models/{artifact_id}/promote', response_model=ModelArtifactOut)
def promote_model(
    artifact_id: int,
    db: Session = Depends(get_db),
    org: Organization = Depends(authenticate_org),
    override_quality_gate: bool = Query(
        default=False,
        description='Promote a candidate that fails the quality gate (audited).',
    ),
) -> ModelArtifactOut:
    """Promote a candidate to the org's active model (archiving the prior one).

    This is the deliberate, audited human gate: until a candidate is promoted,
    no agent receives it. At most one model is active per org. A candidate must
    clear the held-out quality gate (reliable metrics + precision/recall/FPR
    thresholds); a sub-threshold candidate is rejected with 422 unless the
    operator passes `override_quality_gate=true`, which is recorded in the
    audit row.
    """
    repo = ModelArtifactRepository(db)
    candidate = repo.get(org.id, artifact_id)
    if candidate is None:
        raise HTTPException(status_code=404, detail='model_not_found')
    # Skip the gate for an already-active artifact (idempotent re-promote) and
    # when explicitly overridden.
    gate_failures: list[str] = []
    if candidate.status != 'active':
        gate_failures = _quality_gate_failures(candidate.metrics or {})
    if gate_failures and not override_quality_gate:
        raise HTTPException(
            status_code=422,
            detail={'error': 'quality_gate_failed', 'reasons': gate_failures},
        )
    try:
        row = repo.promote(org.id, artifact_id)
    except ActiveModelConflictError as e:
        # A concurrent promote lost the at-most-one-active race (the Postgres
        # partial unique index rejected this writer). Surface a clean 409
        # instead of letting the repo's wrapped IntegrityError 500. Mirrors
        # the policy activate endpoint's `active_policy_conflict` handling.
        raise HTTPException(status_code=409, detail='active_model_conflict') from e
    if row is None:
        raise HTTPException(status_code=404, detail='model_not_found')
    AuditRepository(db).record(
        org_id=org.id,
        action=ACTION_MODEL_PROMOTE,
        target_type='model_artifact',
        target_id=str(artifact_id),
        details={
            'sha256': row.sha256,
            'quality_gate_overridden': bool(gate_failures) and override_quality_gate,
            'quality_gate_failures': gate_failures,
        },
    )
    return _to_out(row)


# ---------------------------------------------------------------------------
# Agent-facing distribution
# ---------------------------------------------------------------------------


@router.get('/agents/{agent_id}/model', response_model=None)
def get_agent_model(
    agent: Agent = Depends(authenticate_agent),
    db: Session = Depends(get_db),
    if_none_match: str | None = Header(default=None, alias='If-None-Match'),
) -> Response:
    """Serve the org's active model JSON to the agent's model updater.

    The ETag is the sha256 of the EXACT canonical bytes being served, so the
    body always matches its ETag and the agent's checksum verification is
    sound. Under Postgres ``content`` is JSONB and float round-trip can make
    the re-serialized canonical bytes hash differently from the stored
    ``sha256`` (which was computed at retrain time); hashing the served bytes
    keeps the response self-consistent regardless of JSONB normalization. The
    stored sha256 is still returned in the admin/registry views for audit.
    404 when the org has no active model yet (the agent keeps its bundled
    model). A matching `If-None-Match` returns 304 so polling is cheap.
    """
    active = ModelArtifactRepository(db).get_active(agent.org_id)
    if active is None:
        raise HTTPException(status_code=404, detail='no_active_model')

    # Serve the EXACT canonical bytes and derive the ETag from THEM. FastAPI's
    # default JSON serialization differs from the canonical form (sorted keys,
    # compact separators) used by `canonical_sha256`, so returning
    # `active.content` would let the served body hash to something other than
    # the ETag. We emit the canonical JSON string directly and hash it.
    body = retrain_service.canonical_json(active.content)
    served_sha = hashlib.sha256(body).hexdigest()
    etag = f'"{served_sha}"'

    client_tag = if_none_match.strip().strip('"') if if_none_match else None
    if client_tag is not None and client_tag == served_sha:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={'ETag': etag})

    return Response(
        content=body,
        media_type='application/json',
        headers={'ETag': etag},
    )
