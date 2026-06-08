"""Persistence for per-org saved alert filter views."""

from __future__ import annotations

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db.models import AlertSavedView
from ..schemas.saved_views import AlertSavedViewIn

# Per-org limit so the table can't be used as a free-form key/value store.
MAX_VIEWS_PER_ORG = 20


class SavedViewLimitExceeded(Exception):
    """Raised when an org tries to save more than `MAX_VIEWS_PER_ORG` views."""


class SavedViewNameConflict(Exception):
    """Raised when a name collides with an existing view in the same org."""


class AlertSavedViewRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def list(self, org_id: int) -> list[AlertSavedView]:
        return (
            self.db.query(AlertSavedView)
            .filter(AlertSavedView.org_id == org_id)
            .order_by(AlertSavedView.created_at.desc())
            .all()
        )

    def create(self, org_id: int, body: AlertSavedViewIn) -> AlertSavedView:
        existing = self.list(org_id)
        if len(existing) >= MAX_VIEWS_PER_ORG:
            raise SavedViewLimitExceeded(
                f'org has {len(existing)} views; limit is {MAX_VIEWS_PER_ORG}'
            )
        name = body.name.strip()
        if any(v.name == name for v in existing):
            raise SavedViewNameConflict(f'view named {name!r} already exists')
        row = AlertSavedView(org_id=org_id, name=name, query=body.query)
        self.db.add(row)
        try:
            self.db.commit()
        except IntegrityError as e:
            # The Python pre-check above can't see a concurrent same-name
            # create; the second writer trips `uq_alert_saved_views_org_name`.
            # Roll back and surface the same conflict the router maps to 409,
            # mirroring the IOC/policy create paths (which would otherwise 500).
            self.db.rollback()
            raise SavedViewNameConflict(f'view named {name!r} already exists') from e
        self.db.refresh(row)
        return row

    def get(self, org_id: int, view_id: int) -> AlertSavedView | None:
        return (
            self.db.query(AlertSavedView)
            .filter(AlertSavedView.org_id == org_id, AlertSavedView.id == view_id)
            .first()
        )

    def delete(self, org_id: int, view_id: int) -> bool:
        row = self.get(org_id, view_id)
        if row is None:
            return False
        self.db.delete(row)
        self.db.commit()
        return True
