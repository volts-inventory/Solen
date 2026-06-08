"""Per-org alert coalesce-window schema."""

from __future__ import annotations

from pydantic import BaseModel, Field


class CoalesceWindowSettings(BaseModel):
    """Override the fingerprint-coalesce window for one org.

    `None` falls back to the global default (24h). Bounds (60s..30d) match
    `coalesce_window_for_org` so a runaway value can't disable coalescing
    entirely (`0`) or extend it forever.
    """

    coalesce_window_secs: int | None = Field(default=None, ge=60, le=60 * 60 * 24 * 30)
