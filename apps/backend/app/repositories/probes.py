"""Persistence for the live-inspection probe queue.

The repository holds three operator-facing reads (`get`, `list_for_agent`,
the per-id detail) plus two agent-facing mutations:

* `claim_pending(agent_id, ...)` flips a small batch of `pending` rows
  to `dispatched` and returns them. The `dispatched_at` stamp is set
  here so a later sweep can detect agents that pulled but never
  delivered.
* `record_result(probe_id, ...)` lands the result and flips the row to
  `completed` or `failed`. Always checks the agent owns the row to
  prevent one agent from writing into another agent's probe.

`expire_overdue` runs from the same call sites that hand out pending
work — keeping it lazy means we don't need a separate scheduler.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy.orm import Session

from ..core.time import utcnow_naive
from ..db.models import AgentProbe


class ProbeRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def enqueue(
        self,
        *,
        org_id: int,
        agent_id: str,
        kind: str,
        params: dict[str, Any],
        ttl_secs: int,
        requested_by: str,
        commit: bool = True,
    ) -> AgentProbe:
        """Enqueue a probe. Returns the row.

        Pass `commit=False` to flush (assign the id) without committing, so a
        caller can land the probe and a paired audit row in one transaction —
        a failed audit commit then rolls the probe enqueue back too, never
        leaving a destructive action live with no audit trail.
        """
        now = utcnow_naive()
        row = AgentProbe(
            org_id=org_id,
            agent_id=agent_id,
            kind=kind,
            params=params,
            status='pending',
            requested_by=requested_by,
            requested_at=now,
            expires_at=now + dt.timedelta(seconds=ttl_secs),
        )
        self.db.add(row)
        if commit:
            self.db.commit()
            self.db.refresh(row)
        else:
            self.db.flush()
        return row

    def get_for_org(self, org_id: int, probe_id: str) -> AgentProbe | None:
        return (
            self.db.query(AgentProbe)
            .filter(AgentProbe.org_id == org_id, AgentProbe.id == probe_id)
            .first()
        )

    def list_for_agent(
        self,
        org_id: int,
        agent_id: str,
        *,
        limit: int = 50,
        status: str | None = None,
    ) -> tuple[list[AgentProbe], int]:
        q = (
            self.db.query(AgentProbe)
            .filter(AgentProbe.org_id == org_id, AgentProbe.agent_id == agent_id)
        )
        if status:
            q = q.filter(AgentProbe.status == status)
        total = q.count()
        items = q.order_by(AgentProbe.requested_at.desc()).limit(max(1, min(limit, 200))).all()
        return items, total

    def expire_overdue(self, *, agent_id: str | None = None, now: dt.datetime | None = None) -> int:
        """Move any pending probe whose `expires_at` has passed to `expired`.

        Scoped by `agent_id` when called from the agent's pull path; called
        unscoped from the operator listing so the SPA never shows a row
        that's secretly still going to fire. Returns the count moved.
        """
        now = now or utcnow_naive()
        q = self.db.query(AgentProbe).filter(
            AgentProbe.status == 'pending',
            AgentProbe.expires_at < now,
        )
        if agent_id is not None:
            q = q.filter(AgentProbe.agent_id == agent_id)
        rows = q.all()
        for row in rows:
            row.status = 'expired'
            row.completed_at = now
            row.error = 'expired before agent picked it up'
        if rows:
            self.db.commit()
        return len(rows)

    def claim_pending(
        self,
        *,
        agent_id: str,
        limit: int = 5,
        now: dt.datetime | None = None,
    ) -> list[AgentProbe]:
        """Hand the next batch of pending work to the agent and mark it dispatched.

        Concurrency: two concurrent polls (a retry racing the original, or two
        backends) could otherwise both read the same `pending` rows and
        double-dispatch a *mutating* action. We take `FOR UPDATE SKIP LOCKED`
        on Postgres so each row is claimed by exactly one poll; the other poll
        skips the locked rows and gets the next batch (or nothing). SQLite
        (tests) is single-writer so the race can't occur there.
        """
        now = now or utcnow_naive()
        self.expire_overdue(agent_id=agent_id, now=now)
        is_postgres = self.db.bind is not None and self.db.bind.dialect.name == 'postgresql'
        q = (
            self.db.query(AgentProbe)
            .filter(
                AgentProbe.agent_id == agent_id,
                AgentProbe.status == 'pending',
                AgentProbe.expires_at >= now,
            )
            .order_by(AgentProbe.requested_at.asc())
            .limit(max(1, min(limit, 50)))
        )
        if is_postgres:
            q = q.with_for_update(skip_locked=True)
        rows = q.all()
        for row in rows:
            row.status = 'dispatched'
            row.dispatched_at = now
        if rows:
            self.db.commit()
            for row in rows:
                self.db.refresh(row)
        return rows

    def record_result(
        self,
        *,
        agent_id: str,
        probe_id: str,
        result: dict[str, Any] | None,
        error: str | None,
        now: dt.datetime | None = None,
    ) -> AgentProbe | None:
        """Land a probe result. Returns the row, or None on miss / wrong owner.

        We refuse to update probes already in a terminal state — re-deliver
        races (agent retries the POST) become idempotent no-ops instead of
        flipping a `completed` back into a half-different shape.
        """
        now = now or utcnow_naive()
        row = self.db.query(AgentProbe).filter(AgentProbe.id == probe_id).first()
        if row is None or row.agent_id != agent_id:
            return None
        if row.status in {'completed', 'failed', 'expired'}:
            return row
        row.status = 'failed' if error else 'completed'
        row.result = result
        row.error = error
        row.completed_at = now
        self.db.commit()
        self.db.refresh(row)
        return row
