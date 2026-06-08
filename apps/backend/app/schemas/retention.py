"""Per-org alert retention schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field


class RetentionSettings(BaseModel):
    """How many days of alert history the org wants kept.

    `None` opts the org out of the background retention scheduler.
    The bounds (1..3650 days) mirror the manual `/v1/admin/alerts/purge`
    endpoint so an operator can't accidentally configure a one-second
    retention or a million-year one.
    """

    alert_retention_days: int | None = Field(default=None, ge=1, le=3650)
