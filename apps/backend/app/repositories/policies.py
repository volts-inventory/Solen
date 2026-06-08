"""Policy persistence + activation rules.

A policy is a versioned bundle of rules scoped to an organization. At
most one policy per org is `active=True` at a time; activating a new
policy deactivates the previous active row inside a single
transaction. Agents poll the active policy via
`GET /v1/agents/{id}/policy`.
"""

from __future__ import annotations

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db.models import Policy
from ..schemas import PolicyIn


class ActivePolicyConflictError(Exception):
    """Raised when a concurrent activate loses the at-most-one-active race.

    The Postgres partial unique index (`uq_policies_one_active_per_org`)
    rejects the second writer; we surface this as a clean conflict rather
    than letting a raw `IntegrityError` bubble up as a 500.
    """


class PolicyRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, org_id: int, body: PolicyIn) -> Policy:
        row = Policy(
            org_id=org_id,
            version=body.version,
            rules=body.rules,
            description=body.description,
            active=False,
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        if body.active:
            self.activate(org_id, row.id)
            self.db.refresh(row)
        return row

    def list(self, org_id: int) -> list[Policy]:
        return (
            self.db.query(Policy)
            .filter(Policy.org_id == org_id)
            .order_by(Policy.created_at.desc())
            .all()
        )

    def get(self, org_id: int, policy_id: int) -> Policy | None:
        return (
            self.db.query(Policy)
            .filter(Policy.org_id == org_id, Policy.id == policy_id)
            .first()
        )

    def get_active(self, org_id: int) -> Policy | None:
        return (
            self.db.query(Policy)
            .filter(Policy.org_id == org_id, Policy.active.is_(True))
            .first()
        )

    def activate(self, org_id: int, policy_id: int) -> Policy | None:
        target = self.get(org_id, policy_id)
        if target is None:
            return None
        # Lock the currently-active row(s) FOR UPDATE on Postgres so a
        # concurrent activate serializes behind us instead of both flipping
        # past the read; the partial unique index is the backstop. Then
        # deactivate them in the same transaction so we never hold two actives.
        is_postgres = self.db.bind is not None and self.db.bind.dialect.name == 'postgresql'
        active_q = self.db.query(Policy).filter(
            Policy.org_id == org_id,
            Policy.active.is_(True),
            Policy.id != policy_id,
        )
        if is_postgres:
            active_q.with_for_update().all()
        active_q.update({Policy.active: False})
        target.active = True
        self.db.add(target)
        # The deactivate-then-activate above keeps the invariant for the common
        # path, but a concurrent activate can still race past it and trip the
        # `uq_policies_one_active_per_org` partial unique index under Postgres;
        # surface that as a clean conflict instead of a raw IntegrityError 500.
        try:
            self.db.commit()
        except IntegrityError as e:
            self.db.rollback()
            raise ActivePolicyConflictError('another policy was activated concurrently') from e
        self.db.refresh(target)
        return target

    def deactivate(self, org_id: int, policy_id: int) -> Policy | None:
        """Mark a policy inactive. Idempotent — returns the row whether it
        was active before or not, or `None` if it doesn't exist.
        """
        target = self.get(org_id, policy_id)
        if target is None:
            return None
        target.active = False
        self.db.add(target)
        self.db.commit()
        self.db.refresh(target)
        return target

    def delete(self, org_id: int, policy_id: int) -> bool:
        row = self.get(org_id, policy_id)
        if row is None:
            return False
        self.db.delete(row)
        self.db.commit()
        return True
