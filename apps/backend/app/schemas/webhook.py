"""Webhook test endpoint schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from .alerts import ALLOWED_SEVERITIES


class WebhookTestRequest(BaseModel):
    """Operator request to send a synthetic alert through the webhook path.

    Useful for verifying Slack / HMAC integrations end-to-end before a
    real high-severity event arrives. `severity` defaults to `high` to
    sail through the standard `webhook_min_severity` gate.
    """

    severity: str = Field(default='high')

    @field_validator('severity')
    @classmethod
    def _check_severity(cls, v: str) -> str:
        if v not in ALLOWED_SEVERITIES:
            raise ValueError(f'severity must be one of {sorted(ALLOWED_SEVERITIES)}')
        return v


class WebhookTestResponse(BaseModel):
    """Outcome of a synthetic delivery.

    `delivered` is `True` only when the receiver returned 2xx. `skipped`
    is set when no webhook URL is configured (we don't error in that
    case so the operator can run the test as a quick sanity-check).
    """

    delivered: bool
    skipped_reason: str | None = None
    severity: str
