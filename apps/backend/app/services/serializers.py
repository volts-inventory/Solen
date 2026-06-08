"""Shared row→DTO converters.

The admin and alert-ingestion routers both need to turn an `Alert` ORM
row into an `AlertOut` response model and the two copies drifted as we
added columns (note, fingerprint, occurrence_count, last_seen_at). One
function, one canonical shape.
"""

from __future__ import annotations

from ..db.models import Alert
from ..schemas import AlertOut


def alert_to_out(row: Alert, *, include_operator_fields: bool = False) -> AlertOut:
    """Convert an `Alert` ORM row into its public response shape.

    Operator-only triage fields (`assignee`, `note`) are operator routing
    and MUST NOT leak to the agent-facing API: `GET /v1/alerts` serves an
    agent its own alerts and an agent has no business seeing who an
    operator routed the alert to, or the operator's free-form triage note.
    Those fields are included only when `include_operator_fields=True`,
    which the admin/console paths pass and the agent path does not.
    """
    return AlertOut(
        id=row.id,
        agent_id=row.agent_id,
        idempotency_key=row.idempotency_key,
        kind=row.kind,
        severity=row.severity,
        label=row.label,
        proba=row.proba,
        ts=row.ts,
        received_at=row.received_at.isoformat() if row.received_at else '',
        payload=row.payload or {},
        state=row.state or 'new',
        note=row.note if include_operator_fields else None,
        fingerprint=row.fingerprint,
        occurrence_count=row.occurrence_count or 1,
        last_seen_at=row.last_seen_at.isoformat() if row.last_seen_at else None,
        assignee=row.assignee if include_operator_fields else None,
    )
