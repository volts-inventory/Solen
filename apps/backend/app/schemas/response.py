"""Auto-response policy schemas.

A response policy is an org-scoped matcher consulted at alert ingest
time. When every non-null matcher matches an incoming `new` alert, the
backend enqueues the configured probe/action on the alert's agent via
the same queue the operator drives manually.

Default safety: a freshly created policy is `enabled=False,
dry_run=True` — nothing auto-fires until an operator explicitly flips
both. At least one matcher must be non-null at creation; an empty
matcher would fire on every alert and is rejected with a 422.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

from .alerts import ALLOWED_SEVERITIES
from .probes import ALLOWED_PROBE_KINDS


class ResponsePolicyIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    # Matchers — any subset; at least one must be non-null.
    match_kind: str | None = Field(default=None, max_length=64)
    match_severity: str | None = Field(default=None, max_length=16)
    match_min_proba: float | None = Field(default=None, ge=0.0, le=1.0)
    match_driver: str | None = Field(default=None, max_length=200)
    # Action.
    action_kind: str = Field(..., min_length=1, max_length=64)
    action_params: dict[str, Any] = Field(default_factory=dict)
    params_from_payload: dict[str, str] = Field(default_factory=dict)
    # Controls. Default safety: disabled + dry-run.
    enabled: bool = False
    dry_run: bool = True
    rate_limit_per_hour: int = Field(default=10, ge=0)
    ttl_secs: int = Field(default=300, ge=30, le=3600)

    @field_validator('match_severity')
    @classmethod
    def _check_severity(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if v not in ALLOWED_SEVERITIES:
            raise ValueError(f'match_severity must be one of {sorted(ALLOWED_SEVERITIES)}')
        return v

    @field_validator('action_kind')
    @classmethod
    def _check_action_kind(cls, v: str) -> str:
        if v not in ALLOWED_PROBE_KINDS:
            raise ValueError(f'action_kind must be one of {sorted(ALLOWED_PROBE_KINDS)}')
        return v

    @model_validator(mode='after')
    def _at_least_one_matcher(self) -> 'ResponsePolicyIn':
        if not any(
            [
                self.match_kind,
                self.match_severity,
                self.match_min_proba is not None,
                self.match_driver,
            ]
        ):
            raise ValueError('at least one match criterion required')
        return self


class ResponsePolicyOut(BaseModel):
    id: int
    org_id: int
    name: str
    match_kind: str | None
    match_severity: str | None
    match_min_proba: float | None
    match_driver: str | None
    action_kind: str
    action_params: dict[str, Any]
    params_from_payload: dict[str, str]
    enabled: bool
    dry_run: bool
    rate_limit_per_hour: int
    ttl_secs: int
    created_at: str


class ResponsePolicyListResponse(BaseModel):
    items: list[ResponsePolicyOut]
    total: int
