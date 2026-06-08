"""Saved alert filter views — operator quick-pick presets."""

from __future__ import annotations

from pydantic import BaseModel, Field


class AlertSavedViewIn(BaseModel):
    """Operator request to save a filter as a named view.

    `query` is the URL query string the SPA assembled (e.g.
    `severity=high&state=new`). We don't parse it server-side — the SPA
    is the source of truth for the filter vocabulary. Length bounded so
    the row can't grow unbounded.
    """

    name: str = Field(..., min_length=1, max_length=200)
    query: str = Field(default='', max_length=1000)


class AlertSavedViewOut(BaseModel):
    id: int
    org_id: int
    name: str
    query: str
    created_at: str


class AlertSavedViewListResponse(BaseModel):
    items: list[AlertSavedViewOut]
    total: int
