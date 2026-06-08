"""Alert suppression rule persistence and matching.

A suppression rule is an org-scoped matcher consulted at alert
ingest time. Each rule narrows by any subset of (kind, severity,
agent_id, payload-substring) and, when it matches, transitions the
incoming alert to `target_state` (default `suppressed`) before it
ever reaches the operator queue.

Rules with `active=False` or `expires_at < now` never match. The
active/expiry predicate is pushed into SQL (`active AND (expires_at IS
NULL OR expires_at > now)`) so `list_active` only loads live rows on
every ingest batch; the same `or_` expression renders on both SQLite
(tests) and Postgres (prod) without driver-specific rewriting.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..core.time import utcnow_naive
from ..db.models import AlertSuppressionRule
from ..schemas.suppression import SuppressionRuleIn


def _parse_expires_at(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        # `fromisoformat` accepts the `Z` suffix on 3.11+, but we also
        # tolerate a plain ISO string with no zone so callers don't have
        # to pick a tz library.
        s = value.replace('Z', '+00:00')
        parsed = dt.datetime.fromisoformat(s)
    except ValueError as e:
        raise ValueError(f'invalid expires_at: {e}') from e
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(dt.UTC).replace(tzinfo=None)
    return parsed


class SuppressionRuleRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, org_id: int, body: SuppressionRuleIn) -> AlertSuppressionRule:
        row = AlertSuppressionRule(
            org_id=org_id,
            name=body.name,
            match_kind=body.match_kind,
            match_severity=body.match_severity,
            match_agent_id=body.match_agent_id,
            match_payload_substring=body.match_payload_substring,
            target_state=body.target_state,
            reason=body.reason,
            active=body.active,
            expires_at=_parse_expires_at(body.expires_at),
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def list(self, org_id: int) -> list[AlertSuppressionRule]:
        return (
            self.db.query(AlertSuppressionRule)
            .filter(AlertSuppressionRule.org_id == org_id)
            .order_by(AlertSuppressionRule.created_at.desc())
            .all()
        )

    def get(self, org_id: int, rule_id: int) -> AlertSuppressionRule | None:
        return (
            self.db.query(AlertSuppressionRule)
            .filter(
                AlertSuppressionRule.org_id == org_id,
                AlertSuppressionRule.id == rule_id,
            )
            .first()
        )

    def delete(self, org_id: int, rule_id: int) -> bool:
        row = self.get(org_id, rule_id)
        if row is None:
            return False
        self.db.delete(row)
        self.db.commit()
        return True

    def list_active(self, org_id: int, now: dt.datetime | None = None) -> list[AlertSuppressionRule]:
        """Return rules that are active and not expired, ordered by creation.

        The expiry predicate is pushed into SQL (`expires_at IS NULL OR
        expires_at > :now`) rather than filtered in Python, so the query only
        scans live rows on every ingest batch instead of loading the org's
        entire active history. `or_` renders identically on SQLite (tests) and
        Postgres (prod).
        """
        now = now or utcnow_naive()
        return (
            self.db.query(AlertSuppressionRule)
            .filter(
                AlertSuppressionRule.org_id == org_id,
                AlertSuppressionRule.active.is_(True),
                or_(
                    AlertSuppressionRule.expires_at.is_(None),
                    AlertSuppressionRule.expires_at > now,
                ),
            )
            .all()
        )


def rule_matches(
    rule: AlertSuppressionRule,
    *,
    kind: str,
    severity: str,
    agent_id: str,
    payload: dict[str, Any] | None,
) -> bool:
    """Pure matcher — every criterion that's set must match.

    The substring check stringifies the payload via `json.dumps` so it
    works identically with the SQL `JSON`/`JSONB` types. Payload may
    be `None` when the alert has no extra context, in which case the
    substring criterion (if set) is treated as unmatched.
    """
    if rule.match_kind and rule.match_kind != kind:
        return False
    if rule.match_severity and rule.match_severity != severity:
        return False
    if rule.match_agent_id and rule.match_agent_id != agent_id:
        return False
    if rule.match_payload_substring:
        needle = rule.match_payload_substring.lower()
        if payload is None:
            return False
        try:
            haystack = json.dumps(payload, default=str).lower()
        except (TypeError, ValueError):
            return False
        if needle not in haystack:
            return False
    return True
