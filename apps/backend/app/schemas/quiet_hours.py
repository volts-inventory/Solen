"""Quiet-hours schema for the org-scoped webhook gate."""

from __future__ import annotations

from pydantic import BaseModel, Field, model_validator


class QuietHoursSettings(BaseModel):
    """Hours expressed in UTC (0..23).

    `start == end` collapses to a disabled gate — pass both as `None`
    if you want to disable explicitly. `start > end` wraps midnight
    (e.g. `start=22, end=7` = 22:00..07:00 UTC).
    """

    start: int | None = Field(default=None, ge=0, le=23)
    end: int | None = Field(default=None, ge=0, le=23)

    @model_validator(mode='after')
    def _both_or_neither(self) -> 'QuietHoursSettings':
        if (self.start is None) != (self.end is None):
            raise ValueError('start and end must both be set or both be null')
        return self
