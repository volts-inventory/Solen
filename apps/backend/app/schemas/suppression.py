"""Alert suppression rule schemas.

A suppression rule narrows by any subset of `(kind, severity,
agent_id, payload substring)` and auto-transitions matching incoming
alerts to `target_state` (default `suppressed`). At least one
criterion must be non-null at creation time — an empty matcher would
silently swallow every alert and is rejected with a 422.
"""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator, model_validator

from .alerts import ALLOWED_ALERT_STATES, ALLOWED_SEVERITIES


class SuppressionRuleIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    match_kind: str | None = Field(default=None, max_length=64)
    match_severity: str | None = Field(default=None, max_length=16)
    match_agent_id: str | None = Field(default=None, max_length=36)
    match_payload_substring: str | None = Field(default=None, max_length=200)
    target_state: str = Field(default='suppressed', max_length=16)
    reason: str | None = Field(default=None, max_length=500)
    active: bool = True
    expires_at: str | None = None  # ISO-8601; parsed in the repository

    @field_validator('target_state')
    @classmethod
    def _check_target_state(cls, v: str) -> str:
        if v not in ALLOWED_ALERT_STATES:
            raise ValueError(f'target_state must be one of {sorted(ALLOWED_ALERT_STATES)}')
        return v

    @field_validator('match_severity')
    @classmethod
    def _check_severity(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if v not in ALLOWED_SEVERITIES:
            raise ValueError(f'match_severity must be one of {sorted(ALLOWED_SEVERITIES)}')
        return v

    @model_validator(mode='after')
    def _at_least_one_criterion(self) -> 'SuppressionRuleIn':
        if not any(
            [
                self.match_kind,
                self.match_severity,
                self.match_agent_id,
                self.match_payload_substring,
            ]
        ):
            raise ValueError('at least one match criterion required')
        return self


class SuppressionRuleOut(BaseModel):
    id: int
    org_id: int
    name: str
    match_kind: str | None
    match_severity: str | None
    match_agent_id: str | None
    match_payload_substring: str | None
    target_state: str
    reason: str | None
    active: bool
    created_at: str
    expires_at: str | None


class SuppressionRuleListResponse(BaseModel):
    items: list[SuppressionRuleOut]
    total: int


class SuppressionRulePreviewRequest(BaseModel):
    """Operator request to simulate a candidate rule against recent alerts.

    Wraps a `SuppressionRuleIn` so the same matcher validation runs.
    `hours` bounds how far back the preview scans (1h..168h).
    """

    rule: SuppressionRuleIn
    hours: int = Field(default=24, ge=1, le=168)


class SuppressionRulePreviewSample(BaseModel):
    id: str
    received_at: str
    kind: str
    severity: str
    state: str
    agent_id: str


class SuppressionRulePreviewResponse(BaseModel):
    """Read-only summary of what a rule would have done.

    `would_match` is the count of alerts in the scanned window whose
    `(kind, severity, agent, payload)` the proposed rule covers. The
    sample is capped at 25 rows so a preview never returns a giant
    response — operators are looking at the shape, not the full list.

    `scanned_cap_hit` is `True` when the window held more alerts than the
    scan cap, so `scanned`/`would_match` reflect only the most-recent
    capped slice rather than the entire window — surfaced so the counts
    aren't silently misleading.
    """

    scanned: int
    would_match: int
    sample: list[SuppressionRulePreviewSample]
    scanned_cap_hit: bool = False
