"""Enrollment + heartbeat schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class EnrollRequest(BaseModel):
    org_token: str
    # `max_length` mirrors the column widths (`agents.hostname` String(255),
    # `agents.os` String(100)) so oversized agent input is a clean 422 instead
    # of a Postgres DataError/500 at insert time.
    hostname: str = Field(max_length=255)
    os: str | None = Field(default=None, max_length=100)


class EnrollResponse(BaseModel):
    agent_id: str
    api_key: str
    policy: dict[str, Any] | None = None


class HeartbeatRequest(BaseModel):
    uptime: int | None = None
    version: str | None = None
    metrics: dict[str, Any] | None = None
    # Mirrors `agents.policy_version` String(64): oversized -> 422, not 500.
    policy_version: str | None = Field(default=None, max_length=64)


class HeartbeatResponse(BaseModel):
    status: str = 'ok'
    policy_version: str | None = None
