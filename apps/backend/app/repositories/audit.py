"""Append-only audit log of org-token mutations.

Every operator action that changes server state goes through
`AuditRepository.record(...)` so a reviewer can reconstruct who did
what and when. The table is write-once — there is no update API and
the read path is intentionally limited to filtered listing. Failures
to persist an audit row are intentionally surfaced (rather than
swallowed) so a "successful" mutation always has a paired audit row.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..db.models import AuditEvent

# Action constants. Centralized so callers don't sprinkle string typos
# across routers; new actions add a constant here.
ACTION_POLICY_CREATE = 'policy.create'
ACTION_POLICY_ACTIVATE = 'policy.activate'
ACTION_POLICY_DEACTIVATE = 'policy.deactivate'
ACTION_POLICY_DELETE = 'policy.delete'
ACTION_ALERT_STATE_CHANGED = 'alert.state_changed'
ACTION_ALERT_STATE_BULK_CHANGED = 'alert.state_bulk_changed'
ACTION_ALERT_NOTE_SET = 'alert.note_set'
ACTION_ALERT_PURGE = 'alert.purge'
ACTION_AGENT_DECOMMISSIONED = 'agent.decommissioned'
ACTION_TOKEN_ROTATED = 'token.rotated'
ACTION_SUPPRESSION_RULE_CREATE = 'suppression_rule.create'
ACTION_SUPPRESSION_RULE_DELETE = 'suppression_rule.delete'
ACTION_RETENTION_UPDATED = 'retention.updated'
ACTION_QUIET_HOURS_UPDATED = 'quiet_hours.updated'
ACTION_COALESCE_WINDOW_UPDATED = 'coalesce_window.updated'
ACTION_PROBE_ENQUEUED = 'probe.enqueued'
ACTION_PROBE_COMPLETED = 'probe.completed'
ACTION_RESPONSE_POLICY_CREATE = 'response_policy.create'
ACTION_RESPONSE_POLICY_DELETE = 'response_policy.delete'
ACTION_RESPONSE_TRIGGERED = 'response.triggered'
ACTION_RESPONSE_SIMULATED = 'response.simulated'
ACTION_RESPONSE_SKIPPED = 'response.skipped'
ACTION_IOC_CREATE = 'ioc.create'
ACTION_IOC_DELETE = 'ioc.delete'
ACTION_IOC_BULK_IMPORT = 'ioc.bulk_import'
ACTION_IOC_FEED_IMPORT = 'ioc.feed_import'
ACTION_IOC_ENFORCE = 'ioc.enforce'
ACTION_MODEL_RETRAIN = 'model.retrain'
ACTION_MODEL_PROMOTE = 'model.promote'
ACTION_WEBHOOK_TEST = 'webhook.test'
ACTION_ALERT_ASSIGNED = 'alert.assigned'
ACTION_ALERT_VIEW_CREATE = 'alert_view.create'
ACTION_ALERT_VIEW_DELETE = 'alert_view.delete'
ACTION_AGENT_TAGS_BULK = 'agent.tags_bulk'


class AuditRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def record(
        self,
        *,
        org_id: int,
        action: str,
        target_type: str | None = None,
        target_id: str | None = None,
        details: dict[str, Any] | None = None,
        actor: str = 'org_token',
    ) -> AuditEvent:
        row = AuditEvent(
            org_id=org_id,
            actor=actor,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            details=details or {},
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def list_for_org(
        self,
        org_id: int,
        *,
        limit: int = 100,
        offset: int = 0,
        action: str | None = None,
    ) -> tuple[list[AuditEvent], int]:
        q = self.db.query(AuditEvent).filter(AuditEvent.org_id == org_id)
        if action:
            q = q.filter(AuditEvent.action == action)
        total = q.count()
        items = (
            q.order_by(AuditEvent.ts.desc())
            .limit(max(1, min(limit, 500)))
            .offset(max(0, offset))
            .all()
        )
        return items, total

    def list_for_agent(
        self,
        org_id: int,
        agent_id: str,
        alert_ids: list[str],
        *,
        limit: int = 100,
    ) -> list[AuditEvent]:
        """Events directly targeting this agent or one of its alerts.

        `alert_ids` is the set of alert IDs the caller already gathered
        for the dossier; we filter audit rows whose `target_type='alert'`
        falls into that set so we don't bring in events about a
        different host's alerts.
        """
        from sqlalchemy import and_, or_

        clauses = [
            and_(AuditEvent.target_type == 'agent', AuditEvent.target_id == agent_id),
        ]
        if alert_ids:
            clauses.append(
                and_(
                    AuditEvent.target_type == 'alert',
                    AuditEvent.target_id.in_(alert_ids),
                )
            )
        q = (
            self.db.query(AuditEvent)
            .filter(AuditEvent.org_id == org_id)
            .filter(or_(*clauses))
            .order_by(AuditEvent.ts.desc())
            .limit(max(1, min(limit, 500)))
        )
        return q.all()
