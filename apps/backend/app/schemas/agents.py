"""Operator-facing agent schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AgentOut(BaseModel):
    id: str
    org_id: int
    hostname: str
    os: str | None
    policy_version: str | None
    created_at: str
    last_seen_at: str | None
    tags: list[str] = []
    decommissioned_at: str | None = None
    # Rolling severity-weighted risk score over open alerts on this
    # agent. Populated by the listing endpoint; left `None` on the
    # decommission/tags responses where the cost of the per-agent
    # query isn't justified.
    risk_score: float | None = None
    risk_band: str | None = None


class AgentListResponse(BaseModel):
    items: list[AgentOut]
    total: int


class AgentTagsUpdate(BaseModel):
    tags: list[str] = Field(default_factory=list)


class AgentTagsBulkUpdate(BaseModel):
    """Add or remove a tag across many agents in one call.

    `op='add'` appends `tag` to every listed agent that doesn't already
    carry it; `op='remove'` strips it where present. The per-agent tag
    list is still bounded by `_normalize_tags` so the operation can't
    blow the 32-tag cap.
    """

    agent_ids: list[str] = Field(..., min_length=1, max_length=500)
    tag: str = Field(..., min_length=1, max_length=64)
    op: str = Field(..., pattern=r'^(add|remove)$')


class AgentTagsBulkResponse(BaseModel):
    updated: int
    missing: list[str]
