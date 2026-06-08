"""Auto-response policy persistence and matching.

A response policy is an org-scoped matcher consulted at alert ingest
time. Each policy narrows by any subset of (kind, severity, min-proba,
driver) and, when every non-null matcher matches, the service layer
enqueues the configured probe/action onto the agent's probe queue.

Disabled policies never match — the active check is done in Python
(`list_active`) so the same code path works on SQLite (tests) and
Postgres (prod) without driver-specific rewriting. `policy_matches`
mirrors `suppression.rule_matches`: a pure function with no DB access.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..db.models import ResponsePolicy
from ..schemas.response import ResponsePolicyIn


class ResponsePolicyRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, org_id: int, body: ResponsePolicyIn) -> ResponsePolicy:
        row = ResponsePolicy(
            org_id=org_id,
            name=body.name,
            match_kind=body.match_kind,
            match_severity=body.match_severity,
            match_min_proba=body.match_min_proba,
            match_driver=body.match_driver,
            action_kind=body.action_kind,
            action_params=body.action_params,
            params_from_payload=body.params_from_payload,
            enabled=body.enabled,
            dry_run=body.dry_run,
            rate_limit_per_hour=body.rate_limit_per_hour,
            ttl_secs=body.ttl_secs,
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def list(self, org_id: int) -> list[ResponsePolicy]:
        return (
            self.db.query(ResponsePolicy)
            .filter(ResponsePolicy.org_id == org_id)
            .order_by(ResponsePolicy.created_at.desc())
            .all()
        )

    def list_active(self, org_id: int) -> list[ResponsePolicy]:
        """Return enabled policies for the org, ordered by creation."""
        return (
            self.db.query(ResponsePolicy)
            .filter(
                ResponsePolicy.org_id == org_id,
                ResponsePolicy.enabled.is_(True),
            )
            .order_by(ResponsePolicy.created_at.asc())
            .all()
        )

    def get(self, org_id: int, policy_id: int) -> ResponsePolicy | None:
        return (
            self.db.query(ResponsePolicy)
            .filter(
                ResponsePolicy.org_id == org_id,
                ResponsePolicy.id == policy_id,
            )
            .first()
        )

    def delete(self, org_id: int, policy_id: int) -> bool:
        row = self.get(org_id, policy_id)
        if row is None:
            return False
        self.db.delete(row)
        self.db.commit()
        return True


def _driver_matches(needle: str, payload: dict[str, Any] | None) -> bool:
    """True if `needle` (substring) appears in any explain entry `name`
    or in any feature key of the payload.

    Mirrors how `compute_fingerprint` reads the explain list — drivers
    are the named top features of the model's decision. We also check
    `features` keys so a policy can target a driver the agent surfaced as
    a feature rather than an explain entry — but only when that feature
    actually fired (a non-zero value). The inference payload carries every
    feature key (most of them 0.0), so matching on key presence alone
    would fire on essentially every alert; requiring a truthy value keeps
    "driver" meaning "this signal contributed".
    """
    if not payload:
        return False
    low = needle.lower()
    explain = payload.get('explain')
    if isinstance(explain, list):
        for entry in explain:
            if isinstance(entry, dict):
                name = entry.get('name')
                if isinstance(name, str) and low in name.lower():
                    return True
    features = payload.get('features')
    if isinstance(features, dict):
        for key, value in features.items():
            if isinstance(key, str) and low in key.lower():
                try:
                    if float(value) != 0.0:
                        return True
                except (TypeError, ValueError):
                    # Non-numeric feature value — treat presence as a match.
                    return True
    return False


def policy_matches(
    policy: ResponsePolicy,
    *,
    kind: str,
    severity: str,
    proba: float | None,
    payload: dict[str, Any] | None,
) -> bool:
    """Pure matcher — every non-null criterion must match.

    `match_min_proba` means `proba >= match_min_proba` (a missing proba
    never clears the bar). `match_driver` is a substring checked against
    the payload's explain names / feature keys.
    """
    if policy.match_kind and policy.match_kind != kind:
        return False
    if policy.match_severity and policy.match_severity != severity:
        return False
    if policy.match_min_proba is not None:
        if proba is None or proba < policy.match_min_proba:
            return False
    if policy.match_driver:
        if not _driver_matches(policy.match_driver, payload):
            return False
    return True
