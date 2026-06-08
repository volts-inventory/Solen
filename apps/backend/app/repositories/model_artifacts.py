"""Persistence for the org model registry (`model_artifacts`).

A retrain inserts a `candidate`; `promote` flips one candidate to `active`
and archives whatever was active before — enforcing the invariant that an
org has at most one `active` detector model at a time. Agents only ever
fetch the `active` artifact.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db.models import ModelArtifact


class ActiveModelConflictError(Exception):
    """Raised when a concurrent promote loses the at-most-one-active race.

    The Postgres partial unique index (`uq_model_artifacts_one_active_per_org`)
    rejects the second writer; we surface this as a clean conflict rather than
    a raw `IntegrityError` bubbling up as a 500.
    """


class ModelArtifactRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create_candidate(
        self,
        org_id: int,
        *,
        content: dict,
        sha256: str,
        metrics: dict,
        n_samples: int,
        n_positive: int,
        n_negative: int,
        notes: str | None = None,
    ) -> ModelArtifact:
        row = ModelArtifact(
            org_id=org_id,
            status='candidate',
            content=content,
            sha256=sha256,
            metrics=metrics,
            n_samples=n_samples,
            n_positive=n_positive,
            n_negative=n_negative,
            notes=notes,
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def list(self, org_id: int) -> list[ModelArtifact]:
        return (
            self.db.query(ModelArtifact)
            .filter(ModelArtifact.org_id == org_id)
            .order_by(ModelArtifact.created_at.desc(), ModelArtifact.id.desc())
            .all()
        )

    def get(self, org_id: int, artifact_id: int) -> ModelArtifact | None:
        return (
            self.db.query(ModelArtifact)
            .filter(
                ModelArtifact.org_id == org_id,
                ModelArtifact.id == artifact_id,
            )
            .first()
        )

    def get_active(self, org_id: int) -> ModelArtifact | None:
        return (
            self.db.query(ModelArtifact)
            .filter(
                ModelArtifact.org_id == org_id,
                ModelArtifact.status == 'active',
            )
            .order_by(ModelArtifact.promoted_at.desc(), ModelArtifact.id.desc())
            .first()
        )

    def promote(self, org_id: int, artifact_id: int) -> ModelArtifact | None:
        """Make `artifact_id` the org's active model, archiving the prior one.

        Idempotent on an already-active artifact. Returns the promoted row,
        or None if it doesn't exist.
        """
        target = self.get(org_id, artifact_id)
        if target is None:
            return None
        if target.status == 'active':
            return target
        # Archive every currently-active artifact for this org first, so the
        # at-most-one-active invariant holds even if a prior bug left two. Lock
        # the active row(s) FOR UPDATE on Postgres so a concurrent promote
        # serializes behind us rather than both flipping past the read; the
        # partial unique index is the backstop if the lock isn't available.
        is_postgres = self.db.bind is not None and self.db.bind.dialect.name == 'postgresql'
        active_q = self.db.query(ModelArtifact).filter(
            ModelArtifact.org_id == org_id,
            ModelArtifact.status == 'active',
        )
        if is_postgres:
            active_q = active_q.with_for_update()
        for row in active_q.all():
            row.status = 'archived'
        target.status = 'active'
        target.promoted_at = dt.datetime.now(dt.UTC).replace(tzinfo=None)
        # The Python archive-loop above guards the invariant for SQLite (which
        # the test path uses and where the partial index isn't enforced). Under
        # Postgres a concurrent promote can still race past the read and trip
        # `uq_model_artifacts_one_active_per_org`; catch it and surface a clean
        # conflict instead of letting the raw IntegrityError 500 the request.
        try:
            self.db.commit()
        except IntegrityError as e:
            self.db.rollback()
            raise ActiveModelConflictError('another model was promoted concurrently') from e
        self.db.refresh(target)
        return target
