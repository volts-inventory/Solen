"""Auto-response service — the actuator behind response policies.

`ResponseService.evaluate` runs inline at alert ingest (after the batch
is persisted). For each freshly-inserted `new` alert it consults the
org's `enabled` response policies; every policy whose matchers clear
either enqueues a probe/action on the alert's agent (live mode) or, in
`dry_run`, records an audit row describing what *would* have fired.

Guardrails short-circuit a fire and audit a `response.skipped` reason:

* a destructive `action.kill_pid` with a missing / non-int / `<= 1` pid,
* a required action param that didn't resolve, and
* a per-org hourly rate limit on all auto-issued probes — a deliberately
  fleet-wide cap so one misfiring policy can't sweep an org, even across
  multiple policies.

The whole pass is best-effort: one malformed policy must never break
ingest, so each policy is evaluated under its own try/except and
`evaluate` never raises.
"""

from __future__ import annotations

import datetime as dt
import os
from typing import Any

from sqlalchemy.orm import Session

from ..db.models import Agent, AgentProbe, Alert, AuditEvent, ResponsePolicy
from ..repositories.audit import (
    ACTION_RESPONSE_SIMULATED,
    ACTION_RESPONSE_SKIPPED,
    ACTION_RESPONSE_TRIGGERED,
)
from ..repositories.probes import ProbeRepository
from ..repositories.response import ResponsePolicyRepository, policy_matches

# The marker we stamp on every auto-issued probe's `requested_by`. The
# rate-limit count keys off this so manual operator probes never count
# against the policy budget.
AUTO_RESPONSE_ACTOR = 'auto-response'

# Required param per action kind. Read-only probes need nothing.
_REQUIRED_PARAMS: dict[str, str] = {
    'action.kill_pid': 'pid',
    'action.quarantine_file': 'path',
}

# System paths a quarantine action must never touch even if an alert payload
# (which is agent-controlled) tries to steer it there. A compromised agent
# could otherwise craft a payload that makes auto-response quarantine a
# critical binary/dir and brick the host. Prefix match on the resolved path.
_QUARANTINE_PATH_DENYLIST = (
    '/',
    '/bin',
    '/sbin',
    '/usr',
    '/lib',
    '/lib64',
    '/etc',
    '/boot',
    '/dev',
    '/proc',
    '/sys',
    '/var',
    '/root',
    '/home',
    'c:\\windows',
    'c:\\program files',
)


def _path_is_denied(path: str) -> bool:
    """True if `path` is a protected system location we refuse to quarantine.

    Matches the root and any protected top-level directory (or a child of one),
    so e.g. `/etc/passwd` and `/usr/bin/python` are denied while `/tmp/x` and
    `/opt/app/x` (not on the list) are allowed.

    The path is normalized (collapsing `.`/`..` segments on both separators)
    before matching so a traversal like `/tmp/../etc/passwd` can't slip past a
    prefix check by resolving to a protected file. Any path that still contains
    a `..` segment after normalization (e.g. a leading `../`) is denied
    outright — we never quarantine something that escapes upward.
    """
    raw = path.strip().lower()
    # Normalize on both separators: turn backslashes into forward slashes so
    # `os.path.normpath` (POSIX in tests) collapses Windows-style traversals
    # too, then collapse `.`/`..` segments.
    norm = os.path.normpath(raw.replace('\\', '/'))
    # A residual `..` (e.g. a path that climbs above its root) can never be
    # safely allowed.
    if norm == '..' or norm.startswith('../') or '/../' in norm or norm.endswith('/..'):
        return True
    norm = norm.rstrip('/') or '/'
    for denied in _QUARANTINE_PATH_DENYLIST:
        # Normalize denylist entries onto the same forward-slash form as `norm`
        # so Windows paths (`c:\windows`) match too.
        d = denied.lower().replace('\\', '/')
        if norm == d:
            return True
        if d == '/':
            # The bare root only matches itself (handled above), never as a
            # prefix — otherwise every absolute path would be denied.
            continue
        if norm.startswith(d + '/'):
            return True
    return False


def _resolve_path(payload: dict[str, Any] | None, path: str) -> Any:
    """Resolve a dotted path against the alert payload. Returns None on miss."""
    if not payload:
        return None
    cur: Any = payload
    for part in path.split('.'):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


class ResponseService:
    def __init__(self, db: Session) -> None:
        self.db = db

    def evaluate(self, agent: Agent, alerts: list[Alert]) -> None:
        """Best-effort: enqueue/simulate auto-responses for `new` alerts."""
        if not alerts:
            return
        # Re-check the agent hasn't been decommissioned between ingest and this
        # (inline, but logically separate) pass. A decommissioned agent must
        # never have a destructive action enqueued against it.
        self.db.refresh(agent)
        if agent.decommissioned_at is not None:
            return
        policies = ResponsePolicyRepository(self.db).list_active(agent.org_id)
        if not policies:
            return
        any_work = False
        for alert in alerts:
            if (alert.state or 'new') != 'new':
                continue
            for policy in policies:
                # Wrap each policy in a SAVEPOINT so a single failing policy
                # rolls back only its own work — a bare `rollback()` would
                # discard every other policy's pending state in the surrounding
                # transaction. `_evaluate_one` only flushes; the savepoint (and
                # the single final commit below) own the durable boundary.
                sp = self.db.begin_nested()
                try:
                    self._evaluate_one(agent, alert, policy)
                    if sp.is_active:
                        sp.commit()
                    any_work = True
                except Exception:
                    # A single bad policy must never break ingest.
                    if sp.is_active:
                        sp.rollback()
        if any_work:
            self.db.commit()

    def _evaluate_one(
        self, agent: Agent, alert: Alert, policy: ResponsePolicy
    ) -> None:
        payload: dict[str, Any] = alert.payload or {}
        if not policy_matches(
            policy,
            kind=alert.kind,
            severity=alert.severity,
            proba=alert.proba,
            payload=payload,
        ):
            return

        params, payload_sourced = self._build_params(policy, payload)

        skip_reason = self._guardrail_reason(policy, params, payload_sourced)
        if skip_reason is not None:
            self._audit(
                agent.org_id,
                ACTION_RESPONSE_SKIPPED,
                alert,
                policy,
                {'reason': skip_reason, 'kind': policy.action_kind},
            )
            return

        if policy.dry_run:
            self._audit(
                agent.org_id,
                ACTION_RESPONSE_SIMULATED,
                alert,
                policy,
                {
                    'kind': policy.action_kind,
                    'params_keys': sorted(params.keys()),
                },
            )
            return

        # Enqueue the (destructive) probe and stage its audit row in the SAME
        # savepoint: flush the probe to assign its id, stage the audit row.
        # The caller's savepoint commit (and single final commit) land both
        # atomically — a live action never outlives a missing audit trail, and
        # a flush-only boundary here keeps per-policy savepoint isolation.
        probe = ProbeRepository(self.db).enqueue(
            org_id=agent.org_id,
            agent_id=agent.id,
            kind=policy.action_kind,
            params=params,
            ttl_secs=policy.ttl_secs,
            requested_by=AUTO_RESPONSE_ACTOR,
            commit=False,
        )
        self._stage_audit(
            agent.org_id,
            ACTION_RESPONSE_TRIGGERED,
            alert,
            policy,
            {
                'probe_id': probe.id,
                'kind': policy.action_kind,
                'params_keys': sorted(params.keys()),
            },
        )
        self.db.flush()

    def _build_params(
        self, policy: ResponsePolicy, payload: dict[str, Any]
    ) -> tuple[dict[str, Any], set[str]]:
        """Literal template merged with values pulled from the payload.

        Returns `(params, payload_sourced_keys)` so guardrails can tell which
        param values originated from the agent-controlled alert payload (and
        thus can't be trusted to steer a destructive action).
        """
        params: dict[str, Any] = dict(policy.action_params or {})
        payload_sourced: set[str] = set()
        for param, path in (policy.params_from_payload or {}).items():
            value = _resolve_path(payload, path)
            if value is not None:
                params[param] = value
                payload_sourced.add(param)
        return params, payload_sourced

    def _guardrail_reason(
        self,
        policy: ResponsePolicy,
        params: dict[str, Any],
        payload_sourced: set[str] | None = None,
    ) -> str | None:
        """Return a skip reason, or None when the action is safe to fire."""
        kind = policy.action_kind
        payload_sourced = payload_sourced or set()

        # Required param presence for known actions.
        required = _REQUIRED_PARAMS.get(kind)
        if required is not None and params.get(required) in (None, ''):
            return f'missing required param {required!r}'

        # quarantine_file: the `path` must come from an operator-fixed literal,
        # never from the agent-controlled alert payload — and never point at a
        # protected system location. A compromised agent could otherwise steer
        # auto-quarantine to brick its own host.
        if kind == 'action.quarantine_file':
            path = params.get('path')
            if 'path' in payload_sourced:
                return 'quarantine path must be an operator-fixed literal (not payload-sourced)'
            if not isinstance(path, str) or not path.strip():
                return 'quarantine path missing or non-string'
            if _path_is_denied(path):
                return f'quarantine path {path!r} is a protected system location'

        # kill_pid sanity: must be an int > 1 (never reap pid 0/1), and — like
        # quarantine's path — must be an operator-fixed literal. `alert.payload`
        # is agent-controlled, so a compromised agent could otherwise steer an
        # auto-fired kill to any PID > 1 on the host.
        if kind == 'action.kill_pid':
            pid = params.get('pid')
            if 'pid' in payload_sourced:
                return 'kill_pid pid must be operator-fixed, not payload-sourced'
            if isinstance(pid, bool) or not isinstance(pid, int):
                return 'pid missing or non-int'
            if pid <= 1:
                return f'pid {pid} is protected (<= 1)'

        # Per-org hourly cap on all auto-issued probes (fleet-wide safety).
        if self._rate_limited(policy):
            return f'rate limit exceeded ({policy.rate_limit_per_hour}/hour)'

        return None

    def _rate_limited(self, policy: ResponsePolicy) -> bool:
        if policy.rate_limit_per_hour <= 0:
            # 0 means "never auto-fire live" — treat as always limited.
            return True
        now = dt.datetime.now(dt.UTC).replace(tzinfo=None)
        cutoff = now - dt.timedelta(hours=1)
        # Lock the org's recent auto-issued probe rows for the duration of this
        # transaction so two concurrent evaluations can't both read a count
        # under the cap and then both enqueue (a count-then-commit race). On
        # Postgres `with_for_update` serializes the readers; SQLite (tests) is
        # single-writer so the race can't occur there anyway.
        # NOTE: residual — `with_for_update` here only serializes evaluations
        # that touch overlapping rows; a fully airtight cap would use a
        # dedicated per-org counter row locked FOR UPDATE. This bounds the
        # window to concurrent in-flight transactions, which is the practical
        # exposure for an inline ingest-time evaluator.
        q = (
            self.db.query(AgentProbe.id)
            .filter(
                AgentProbe.org_id == policy.org_id,
                AgentProbe.requested_by == AUTO_RESPONSE_ACTOR,
                AgentProbe.requested_at >= cutoff,
            )
        )
        if self.db.bind is not None and self.db.bind.dialect.name == 'postgresql':
            q = q.with_for_update()
        recent = q.count()
        return recent >= int(policy.rate_limit_per_hour)

    def _audit_details(
        self, alert: Alert, policy: ResponsePolicy, extra: dict[str, Any]
    ) -> dict[str, Any]:
        details: dict[str, Any] = {
            'alert_id': alert.id,
            'policy_id': policy.id,
        }
        details.update(extra)
        return details

    def _audit(
        self,
        org_id: int,
        action: str,
        alert: Alert,
        policy: ResponsePolicy,
        extra: dict[str, Any],
    ) -> None:
        """Stage an audit row for the skipped/simulated paths.

        Staged (not committed) so it lands inside the caller's per-policy
        savepoint and the single final `evaluate` commit — committing here
        would break savepoint isolation across policies.
        """
        self._stage_audit(org_id, action, alert, policy, extra)

    def _stage_audit(
        self,
        org_id: int,
        action: str,
        alert: Alert,
        policy: ResponsePolicy,
        extra: dict[str, Any],
    ) -> None:
        """Stage an audit row WITHOUT committing, so the caller can commit it
        together with the probe enqueue in a single transaction (the triggered
        path's action + audit atomicity).
        """
        row = AuditEvent(
            org_id=org_id,
            actor=AUTO_RESPONSE_ACTOR,
            action=action,
            target_type='agent',
            target_id=alert.agent_id,
            details=self._audit_details(alert, policy, extra),
        )
        self.db.add(row)
