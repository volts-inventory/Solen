"""Threat-intel IOC (indicator of compromise) schemas.

An indicator is an org-scoped atom of threat intel — a file hash,
domain, or IP an operator wants the fleet to flag. Operators import
them via the admin API; agents poll the org's *active* set and cache it
locally. `value` validation is type-aware: a `sha256` indicator is
lower-cased and length-checked so the agent can compare against
canonical hex digests without per-agent normalization.
"""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator, model_validator

from .alerts import ALLOWED_SEVERITIES

ALLOWED_IOC_TYPES = {'sha256', 'domain', 'ip'}


class ThreatIndicatorIn(BaseModel):
    ioc_type: str = Field(..., min_length=1, max_length=16)
    value: str = Field(..., min_length=1, max_length=512)
    severity: str = 'high'
    mitre: str | None = Field(default=None, max_length=32)
    description: str | None = Field(default=None, max_length=500)
    active: bool = True
    source: str = Field(default='operator', max_length=64)
    # Whether this indicator may drive synchronous exec prevention (not just
    # detection). Default False — imported feed intel is detect-only until an
    # operator promotes it.
    enforce: bool = False

    @field_validator('ioc_type')
    @classmethod
    def _check_type(cls, v: str) -> str:
        if v not in ALLOWED_IOC_TYPES:
            raise ValueError(f'ioc_type must be one of {sorted(ALLOWED_IOC_TYPES)}')
        return v

    @field_validator('severity')
    @classmethod
    def _check_severity(cls, v: str) -> str:
        if v not in ALLOWED_SEVERITIES:
            raise ValueError(f'severity must be one of {sorted(ALLOWED_SEVERITIES)}')
        return v

    @field_validator('value')
    @classmethod
    def _strip_value(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError('value must not be empty')
        return v

    @model_validator(mode='after')
    def _normalize_value(self) -> 'ThreatIndicatorIn':
        # sha256 indicators are lower-cased + length-checked so the agent
        # compares against a canonical 64-char hex digest.
        if self.ioc_type == 'sha256':
            low = self.value.lower()
            if len(low) != 64 or any(c not in '0123456789abcdef' for c in low):
                raise ValueError('sha256 value must be a 64-char hex digest')
            object.__setattr__(self, 'value', low)
        return self


class ThreatIndicatorBulkIn(BaseModel):
    indicators: list[ThreatIndicatorIn] = Field(..., min_length=1, max_length=1000)


class ThreatIndicatorOut(BaseModel):
    id: int
    org_id: int
    ioc_type: str
    value: str
    severity: str
    mitre: str | None
    description: str | None
    active: bool
    source: str
    enforce: bool
    created_at: str


class ThreatIndicatorListResponse(BaseModel):
    items: list[ThreatIndicatorOut]
    total: int


class ThreatIndicatorBulkResponse(BaseModel):
    imported: int
    total: int


class ThreatFeedImportIn(BaseModel):
    """Import indicators from a feed payload (STIX 2.1 bundle or CSV).

    The connector is format-driven, not feed-specific: any source that can
    export STIX or CSV can be ingested. Imported indicators are tagged with
    `source` and land with `enforce=False` (detect-only) — they never drive
    exec prevention until an operator promotes them.
    """

    format: str = Field(..., description="'stix' or 'csv'")
    data: str = Field(
        ...,
        min_length=1,
        max_length=8_000_000,
        description='Raw STIX-JSON or CSV text',
    )
    source: str = Field(default='feed:import', max_length=64)
    # When True, replace this source's existing indicators with the imported
    # set (a clean feed re-sync); otherwise upsert and leave others.
    replace: bool = False

    @field_validator('format')
    @classmethod
    def _check_format(cls, v: str) -> str:
        v = v.strip().lower()
        if v not in {'stix', 'csv'}:
            raise ValueError("format must be 'stix' or 'csv'")
        return v


class ThreatFeedImportResponse(BaseModel):
    imported: int
    skipped: int
    source: str
    total: int


class ThreatIndicatorEnforceIn(BaseModel):
    enforce: bool
