"""Org token rotation schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field


class TokenRotateRequest(BaseModel):
    grace_secs: int = Field(default=300, ge=0, le=3600)


class TokenRotateResponse(BaseModel):
    org_token: str
    grace_expires_at: str
