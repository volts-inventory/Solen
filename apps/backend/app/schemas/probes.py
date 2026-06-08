"""Schemas for the live-inspection probe surface.

A probe is an operator-issued command the agent runs on its host. The
`kind` is a fixed enum on the server side — agents only execute kinds
they recognise — so the operator can't smuggle arbitrary code through
this surface; mutating actions still travel through the same channel
but are namespaced under `action.*`.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field, field_validator

# Cap the serialized probe result so a compromised/buggy agent can't store an
# unbounded blob per probe row. 256KB is generous for process/connection dumps.
MAX_PROBE_RESULT_BYTES = 256 * 1024

# Read-only inspection probes. Anything that just returns data.
READ_ONLY_PROBE_KINDS = {
    'probe.processes',
    'probe.connections',
    'probe.listening_ports',
    'probe.self_check',
    'probe.system',
}

# Mutating actions. Each has its own param shape that the agent's
# handler validates again before doing anything.
ACTION_KINDS = {
    'action.kill_pid',
    'action.quarantine_file',
}

ALLOWED_PROBE_KINDS = READ_ONLY_PROBE_KINDS | ACTION_KINDS

# Wall-clock states a row can hold. `expired` is set by the dispatcher
# when an agent never picks up a pending probe; the agent never sees
# expired rows.
ALLOWED_PROBE_STATUSES = {'pending', 'dispatched', 'completed', 'failed', 'expired'}


class ProbeRequest(BaseModel):
    """Operator request to enqueue a probe on an agent."""

    kind: str = Field(..., min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    # Default 5 min: long enough for the agent's polling interval (≤30s
    # in normal config, the inference loop tick) but short enough that
    # an agent that was offline for a coffee break doesn't suddenly run
    # an old kill order.
    ttl_secs: int = Field(default=300, ge=10, le=3600)
    # Mutating actions require explicit `confirm=true` so a misclick or
    # a stray accidental call can't kill a process. Read-only probes
    # ignore this field.
    confirm: bool = False

    @field_validator('kind')
    @classmethod
    def _check_kind(cls, v: str) -> str:
        if v not in ALLOWED_PROBE_KINDS:
            raise ValueError(f'kind must be one of {sorted(ALLOWED_PROBE_KINDS)}')
        return v


class ProbeResultIn(BaseModel):
    """Agent-side delivery of a probe result.

    `error` populated → status flips to `failed`; otherwise `completed`.
    `result` is free-form JSON (per-probe-kind shape) so the SPA can
    render whatever the handler chose to ship back.
    """

    result: dict[str, Any] | None = None
    error: str | None = Field(default=None, max_length=2000)

    @field_validator('result')
    @classmethod
    def _bound_result_size(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is None:
            return v
        try:
            size = len(json.dumps(v, default=str).encode('utf-8'))
        except (TypeError, ValueError) as e:
            raise ValueError('result is not JSON-serializable') from e
        if size > MAX_PROBE_RESULT_BYTES:
            raise ValueError(
                f'result too large ({size} bytes > {MAX_PROBE_RESULT_BYTES} limit)'
            )
        return v


class ProbeOut(BaseModel):
    id: str
    org_id: int
    agent_id: str
    kind: str
    params: dict[str, Any]
    status: str
    requested_by: str
    requested_at: str
    expires_at: str
    dispatched_at: str | None
    completed_at: str | None
    result: dict[str, Any] | None
    error: str | None


class ProbeListResponse(BaseModel):
    items: list[ProbeOut]
    total: int


class PendingProbeOut(BaseModel):
    """The shape the agent receives for an in-flight probe.

    Only the fields the agent's executor needs — no audit metadata, no
    operator identity, no expiry timestamp (the server already gates
    that on dispatch).
    """

    id: str
    kind: str
    params: dict[str, Any]


class PendingProbesResponse(BaseModel):
    items: list[PendingProbeOut]
