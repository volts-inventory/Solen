"""Policy CRUD schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class PolicyIn(BaseModel):
    version: str = Field(..., min_length=1, max_length=64)
    rules: dict[str, Any] = Field(default_factory=dict)
    description: str | None = Field(default=None, max_length=500)
    active: bool = False


class PolicyOut(BaseModel):
    id: int
    org_id: int
    version: str
    rules: dict[str, Any]
    description: str | None
    active: bool
    created_at: str


class PolicyListResponse(BaseModel):
    items: list[PolicyOut]
    total: int
