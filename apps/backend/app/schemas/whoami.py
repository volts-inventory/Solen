"""`whoami` response for the operator console.

Returned by `GET /v1/admin/whoami`. The SPA renders these fields on the
Settings page so the operator can confirm which org they're signed in
as, how many agents the token covers, and whether a previously-rotated
token is still inside its grace window.
"""

from __future__ import annotations

from pydantic import BaseModel


class WhoamiResponse(BaseModel):
    org_id: int
    org_name: str
    agent_count: int
    decommissioned_agent_count: int
    has_grace_token: bool
    grace_expires_at: str | None
    retention_days: int | None
    quiet_hours_start: int | None
    quiet_hours_end: int | None
    coalesce_window_secs: int | None
