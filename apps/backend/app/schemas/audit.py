"""Audit log schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class AuditEventOut(BaseModel):
    id: str
    org_id: int
    ts: str
    actor: str
    action: str
    target_type: str | None
    target_id: str | None
    details: dict[str, Any]


class AuditListResponse(BaseModel):
    items: list[AuditEventOut]
    total: int
    limit: int
    offset: int
