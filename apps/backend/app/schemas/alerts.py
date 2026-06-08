"""Alert ingestion + listing schemas."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALLOWED_SEVERITIES = {'info', 'low', 'medium', 'high', 'critical'}
ALLOWED_ALERT_STATES = {'new', 'acked', 'resolved', 'suppressed'}

# Cap the serialized size of a single alert. `extra='allow'` lets an agent
# attach arbitrary payload fields; without a bound a compromised agent could
# store hundreds of MB per 500-alert batch. 64KB is generous for a feature
# vector + explain list.
MAX_ALERT_PAYLOAD_BYTES = 64 * 1024


class AlertIn(BaseModel):
    model_config = ConfigDict(extra='allow')

    idempotency_key: str = Field(..., min_length=1, max_length=64)
    ts: int | None = None
    kind: str = Field(..., min_length=1, max_length=64)
    severity: str = 'info'
    label: int | None = None
    proba: float | None = None
    features: dict[str, Any] | None = None
    explain: list[dict[str, Any]] | None = None
    raw: dict[str, Any] | None = None

    @field_validator('severity')
    @classmethod
    def _check_severity(cls, v: str) -> str:
        if v not in ALLOWED_SEVERITIES:
            raise ValueError(f'severity must be one of {sorted(ALLOWED_SEVERITIES)}')
        return v

    @model_validator(mode='after')
    def _bound_payload_size(self) -> 'AlertIn':
        try:
            size = len(json.dumps(self.model_dump(mode='json'), default=str).encode('utf-8'))
        except (TypeError, ValueError) as e:
            raise ValueError('alert payload is not JSON-serializable') from e
        if size > MAX_ALERT_PAYLOAD_BYTES:
            raise ValueError(
                f'alert too large ({size} bytes > {MAX_ALERT_PAYLOAD_BYTES} limit)'
            )
        return self


class AlertBatchRequest(BaseModel):
    alerts: list[AlertIn] = Field(..., min_length=1, max_length=500)


class AlertBatchResponse(BaseModel):
    accepted: int
    duplicates: int
    # Incoming alerts that merged onto an existing open row via
    # `(agent_id, fingerprint)` instead of creating a new alert.
    coalesced: int = 0
    ids: list[str]


class AlertOut(BaseModel):
    id: str
    agent_id: str
    idempotency_key: str
    kind: str
    severity: str
    label: int | None
    proba: float | None
    ts: int | None
    received_at: str
    payload: dict[str, Any]
    state: str = 'new'
    note: str | None = None
    fingerprint: str | None = None
    occurrence_count: int = 1
    last_seen_at: str | None = None
    assignee: str | None = None


class AlertListResponse(BaseModel):
    items: list[AlertOut]
    total: int
    limit: int
    offset: int


class AlertDetailResponse(BaseModel):
    """Deep view of a single alert.

    `fingerprint_history` is the small set of other rows sharing this
    alert's `fingerprint` (same shape, possibly different times).
    `recent_neighbours` is the most recent alerts from the same agent
    irrespective of fingerprint — the operator's "what else is this
    host doing right now?" context.
    """

    alert: AlertOut
    fingerprint_history: list[AlertOut]
    recent_neighbours: list[AlertOut]


class AlertStateUpdate(BaseModel):
    state: str = Field(..., min_length=1, max_length=16)

    @field_validator('state')
    @classmethod
    def _check_state(cls, v: str) -> str:
        if v not in ALLOWED_ALERT_STATES:
            raise ValueError(f'state must be one of {sorted(ALLOWED_ALERT_STATES)}')
        return v


class AlertBulkStateUpdate(BaseModel):
    """Operator request to transition many alerts to the same state at once."""

    ids: list[str] = Field(..., min_length=1, max_length=500)
    state: str = Field(..., min_length=1, max_length=16)

    @field_validator('state')
    @classmethod
    def _check_state(cls, v: str) -> str:
        if v not in ALLOWED_ALERT_STATES:
            raise ValueError(f'state must be one of {sorted(ALLOWED_ALERT_STATES)}')
        return v


class AlertBulkStateResponse(BaseModel):
    updated: int
    missing: list[str]


class AlertNoteUpdate(BaseModel):
    """Operator request to attach or clear a triage note on an alert.

    Pass `note=""` (or `null`) to clear an existing note. Notes are
    truncated server-side at 2000 characters.
    """

    note: str | None = Field(default=None, max_length=2000)


class AlertAssignUpdate(BaseModel):
    """Assign or clear the operator on an alert.

    Pass `assignee=None` (or an empty string) to clear. The 120-char
    cap mirrors the column width — a runaway value can't expand the
    row. Whitespace is stripped server-side before persisting.
    """

    assignee: str | None = Field(default=None, max_length=120)


class AlertPurgeRequest(BaseModel):
    """Delete alerts older than `older_than_days` for the calling org."""

    older_than_days: int = Field(..., ge=1, le=3650)


class AlertPurgeResponse(BaseModel):
    purged: int
    cutoff: str
