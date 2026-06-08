"""Per-agent dossier schemas."""

from __future__ import annotations

from pydantic import BaseModel

from .agents import AgentOut
from .alerts import AlertOut
from .audit import AuditEventOut


class AgentDossierResponse(BaseModel):
    """One-stop view of a single agent.

    `recent_alerts` is the most recent alert rows on this agent.
    `recent_audit` is the operator-initiated changes scoped to this
    agent (decommission, tag updates, alert state changes on its
    alerts) — the trail an incident responder needs to reconstruct
    "what did people do to this host?".
    """

    agent: AgentOut
    risk_score: float
    risk_band: str
    recent_alerts: list[AlertOut]
    recent_audit: list[AuditEventOut]
