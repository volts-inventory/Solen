"""Alert persistence.

Lives behind the API layer so endpoint code stays thin and the dedup
contract is implemented exactly once. The batch insert path is
idempotent at two layers:

* `(agent_id, idempotency_key)` rejects exact-retransmit duplicates.
* `(agent_id, fingerprint)` collapses *similar* events onto an existing
  open alert, incrementing its `occurrence_count` and advancing
  `last_seen_at` instead of paging the operator again.

We intentionally do NOT use Postgres `ON CONFLICT DO NOTHING` — the SQLite
test backend doesn't support it the same way and the agent batch size is
bounded at 500, so the per-row pre-check is cheap.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from typing import Iterable

from sqlalchemy import String, cast, func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..core.time import utcnow_naive
from ..db.models import Agent, Alert, Organization
from ..schemas import AlertIn
from .suppression import SuppressionRuleRepository, rule_matches

# Fields that are promoted to indexed columns on Alert. Excluded from the
# JSON `payload` so we don't store the same bytes twice and so retries
# can't desync the column from the payload copy.
_PROMOTED_FIELDS = {
    'idempotency_key',
    'kind',
    'severity',
    'label',
    'proba',
    'ts',
}

# Window inside which a matching fingerprint coalesces onto an
# existing alert. Anything older fires a fresh alert so a re-occurrence
# after a long quiet period is still surfaced. Orgs may override via
# `organizations.coalesce_window_secs`.
FINGERPRINT_COALESCE_WINDOW = dt.timedelta(hours=24)
COALESCE_WINDOW_MIN_SECS = 60
COALESCE_WINDOW_MAX_SECS = 60 * 60 * 24 * 30  # 30 days


def coalesce_window_for_org(org: Organization | None) -> dt.timedelta:
    """Return the effective coalesce window for an org, falling back to the global default."""
    if org is not None and org.coalesce_window_secs:
        secs = max(COALESCE_WINDOW_MIN_SECS, min(int(org.coalesce_window_secs), COALESCE_WINDOW_MAX_SECS))
        return dt.timedelta(seconds=secs)
    return FINGERPRINT_COALESCE_WINDOW
# Triage states that keep an open "incident" we can extend. Once a
# row is `resolved` or `suppressed` we treat the case as closed and a
# new event creates a fresh row.
_OPEN_STATES = ('new', 'acked')


def compute_fingerprint(
    *, agent_id: str, kind: str, severity: str, payload: dict | None
) -> tuple[str, bool]:
    """Return `(fingerprint, coalesce_eligible)` for grouping similar alerts.

    The fingerprint covers `(agent_id, kind, severity)` plus — when
    present — the ordered top-feature names from the explain payload.
    `coalesce_eligible` is True only when the payload has structure
    worth grouping on (explicit `fingerprint` field or an `explain`
    list). Naive payloads with no signal are always fingerprinted (so
    surfaces that group them can still do so) but never auto-merge —
    we don't want to coalesce semantically unrelated events that
    happen to share `(agent_id, kind, severity)`.
    """
    h = hashlib.sha256()
    h.update(agent_id.encode('utf-8'))
    h.update(b'\x00')
    h.update(kind.encode('utf-8'))
    h.update(b'\x00')
    h.update(severity.encode('utf-8'))
    drivers: list[str] = []
    eligible = False
    if isinstance(payload, dict):
        explicit = payload.get('fingerprint')
        if isinstance(explicit, str) and explicit:
            h.update(b'\x00')
            h.update(explicit.encode('utf-8'))
            eligible = True
        explain = payload.get('explain')
        if isinstance(explain, list):
            for entry in explain:
                if isinstance(entry, dict) and isinstance(entry.get('name'), str):
                    drivers.append(entry['name'])
            if drivers:
                eligible = True
    if drivers:
        h.update(b'\x00')
        h.update(json.dumps(drivers, sort_keys=False).encode('utf-8'))
    return h.hexdigest()[:16], eligible


class AlertRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def insert_batch(
        self,
        agent: Agent,
        alerts: Iterable[AlertIn],
    ) -> tuple[list[Alert], int, int]:
        """Insert each alert, deduping by idempotency and coalescing by fingerprint.

        Concurrency: a parallel batch from the same agent could pass our
        pre-check and then race the unique index. We catch the resulting
        `IntegrityError` per-row, count it as a duplicate, and continue.
        Returns `(inserted_rows, duplicate_count, coalesced_count)`.
        """
        alerts_list = list(alerts)
        is_postgres = self.db.bind is not None and self.db.bind.dialect.name == 'postgresql'
        keys = [a.idempotency_key for a in alerts_list]
        existing: set[str] = set()
        if keys:
            rows = (
                self.db.query(Alert.idempotency_key)
                .filter(Alert.agent_id == agent.id)
                .filter(Alert.idempotency_key.in_(keys))
                .all()
            )
            existing = {r[0] for r in rows}

        active_rules = SuppressionRuleRepository(self.db).list_active(agent.org_id)
        now = utcnow_naive()
        # Reuse the agent's already-loaded `organization` relationship instead of
        # firing a second `Organization` SELECT per ingest batch on the hot path.
        org = agent.organization
        coalesce_cutoff = now - coalesce_window_for_org(org)

        inserted: list[Alert] = []
        dupes = 0
        coalesced = 0
        seen_in_batch: set[str] = set()
        coalesced_this_batch: dict[str, Alert] = {}
        for a in alerts_list:
            if a.idempotency_key in existing or a.idempotency_key in seen_in_batch:
                dupes += 1
                continue
            seen_in_batch.add(a.idempotency_key)
            payload = a.model_dump(mode='json', exclude=_PROMOTED_FIELDS)
            initial_state = 'new'
            initial_note: str | None = None
            for rule in active_rules:
                if rule_matches(
                    rule,
                    kind=a.kind,
                    severity=a.severity,
                    agent_id=agent.id,
                    payload=payload,
                ):
                    initial_state = rule.target_state
                    initial_note = (
                        f'auto-{rule.target_state} by rule #{rule.id} ({rule.name})'
                    )
                    if rule.reason:
                        initial_note = f'{initial_note}: {rule.reason}'
                    break

            fingerprint, coalesce_eligible = compute_fingerprint(
                agent_id=agent.id,
                kind=a.kind,
                severity=a.severity,
                payload=payload,
            )

            # Coalesce only when:
            #  * the payload had enough structure to group on (explain /
            #    explicit fingerprint), AND
            #  * this alert would otherwise land in `new`.
            # An auto-suppressed alert shouldn't pollute the count on an
            # already-open incident.
            existing_open: Alert | None = None
            if coalesce_eligible and initial_state == 'new':
                existing_open = coalesced_this_batch.get(fingerprint)
                if existing_open is None:
                    # Lock the candidate open incident for the duration of this
                    # transaction (Postgres) so a concurrent batch can't read
                    # the same row, both increment, and lose one count — or
                    # reopen a row another txn just resolved. Re-checking the
                    # open state happens under the same lock via the filter.
                    q = (
                        self.db.query(Alert)
                        .filter(
                            Alert.agent_id == agent.id,
                            Alert.fingerprint == fingerprint,
                            Alert.state.in_(_OPEN_STATES),
                            Alert.received_at >= coalesce_cutoff,
                        )
                        .order_by(Alert.received_at.desc())
                    )
                    if is_postgres:
                        q = q.with_for_update()
                    existing_open = q.first()
            if existing_open is not None:
                # Atomic increment so the read-modify-write can't drop a
                # concurrent increment. We also re-assert the row is still open
                # in the WHERE clause so a row resolved between the locked read
                # and here isn't silently re-extended.
                updated = (
                    self.db.query(Alert)
                    .filter(
                        Alert.id == existing_open.id,
                        Alert.state.in_(_OPEN_STATES),
                    )
                    .update(
                        {
                            Alert.occurrence_count: Alert.occurrence_count + 1,
                            Alert.last_seen_at: now,
                        },
                        synchronize_session=False,
                    )
                )
                if updated:
                    self.db.expire(existing_open)
                    coalesced_this_batch[fingerprint] = existing_open
                    coalesced += 1
                    continue
                # The candidate got resolved out from under us; fall through and
                # create a fresh alert below instead of re-opening it.

            row = Alert(
                org_id=agent.org_id,
                agent_id=agent.id,
                idempotency_key=a.idempotency_key,
                kind=a.kind,
                severity=a.severity,
                label=a.label,
                proba=a.proba,
                ts=a.ts,
                payload=payload,
                state=initial_state,
                note=initial_note,
                fingerprint=fingerprint,
                occurrence_count=1,
                last_seen_at=now,
            )
            # Per-row SAVEPOINT for the idempotency unique-constraint race: a
            # concurrent insert of the same (agent_id, idempotency_key) trips
            # the unique index. We catch it per row and continue WITHOUT
            # discarding the rest of the batch — the batch commits once, below.
            sp = self.db.begin_nested()
            try:
                self.db.add(row)
                self.db.flush()
                sp.commit()
            except IntegrityError:
                sp.rollback()
                dupes += 1
                continue
            inserted.append(row)
            if coalesce_eligible and initial_state == 'new':
                coalesced_this_batch[fingerprint] = row

        # Single commit for the whole batch — a 500-alert batch is now one fsync
        # and one atomic unit, not 500 separate commits.
        self.db.commit()
        for row in inserted:
            self.db.refresh(row)
        return inserted, dupes, coalesced

    def list_for_org(
        self,
        org_id: int,
        *,
        limit: int = 50,
        offset: int = 0,
        kind: str | None = None,
        severity: str | None = None,
        agent_id: str | None = None,
        state: str | None = None,
        since: int | None = None,
        until: int | None = None,
        q: str | None = None,
        assignee: str | None = None,
    ) -> tuple[list[Alert], int]:
        query = self.db.query(Alert).filter(Alert.org_id == org_id)
        if kind:
            query = query.filter(Alert.kind == kind)
        if severity:
            query = query.filter(Alert.severity == severity)
        if agent_id:
            query = query.filter(Alert.agent_id == agent_id)
        if state:
            query = query.filter(Alert.state == state)
        if assignee is not None:
            # `set_assignee` persists a `.strip()`-ed value, so strip the filter
            # value too — otherwise `?assignee=alice%20` never matches the stored
            # `alice`. Empty string (or whitespace-only post-strip) is the
            # canonical "unassigned" filter — surfaces the operator's "what's
            # still on nobody's plate" slice without collision against a named
            # operator called "".
            assignee = assignee.strip()
            if assignee == '':
                query = query.filter(Alert.assignee.is_(None))
            else:
                query = query.filter(Alert.assignee == assignee)
        # `since` / `until` are epoch seconds and bound the agent-reported `ts`,
        # not the server-side `received_at`. Filtering on `ts` lines up with how
        # operators reason about "events that happened between X and Y".
        if since is not None:
            query = query.filter(Alert.ts >= since)
        if until is not None:
            query = query.filter(Alert.ts <= until)
        if q:
            # Free-text search across the JSON payload + kind + note.
            # JSON is cast to TEXT and LIKE-scanned — not as fast as a
            # dedicated full-text index, but it works identically on
            # SQLite (tests) and Postgres (jsonb::text). Operators with
            # millions of alerts should narrow with severity/time first.
            # NOTE: a GIN/pg_trgm index would make this sub-linear on
            # Postgres; left as a follow-up migration.
            # Escape LIKE metacharacters (`%`, `_`, and the escape char itself)
            # so a needle containing them matches literally instead of turning
            # into a wildcard over-match (and an expensive leading-`%` scan).
            cleaned = q.strip().lower()
            escaped = (
                cleaned.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
            )
            needle = f'%{escaped}%'
            payload_text = func.lower(cast(Alert.payload, String))
            kind_text = func.lower(Alert.kind)
            note_text = func.coalesce(func.lower(Alert.note), '')
            query = query.filter(
                or_(
                    payload_text.like(needle, escape='\\'),
                    kind_text.like(needle, escape='\\'),
                    note_text.like(needle, escape='\\'),
                )
            )
        total = query.count()
        items = (
            query.order_by(Alert.received_at.desc())
            .limit(max(1, min(limit, 500)))
            .offset(max(0, offset))
            .all()
        )
        return items, total

    def set_state_bulk(
        self,
        org_id: int,
        ids: list[str],
        state: str,
    ) -> tuple[list[Alert], list[str]]:
        """Update many alerts to the same state. Returns (changed_rows, missing_ids).

        Already-matching rows are returned in `changed_rows` so the caller can
        decide whether to audit them; only rows whose org doesn't match (or that
        don't exist) end up in `missing_ids`.
        """
        if not ids:
            return [], []
        # Cap the id set the same way the schema / other paths bound their
        # inputs, so an oversized request can't build a giant IN (...) clause.
        ids = ids[:500]
        rows = (
            self.db.query(Alert)
            .filter(Alert.org_id == org_id, Alert.id.in_(ids))
            .all()
        )
        found_ids = {r.id for r in rows}
        for row in rows:
            row.state = state
        self.db.commit()
        for row in rows:
            self.db.refresh(row)
        missing = [i for i in ids if i not in found_ids]
        return rows, missing

    def purge_older_than(
        self, org_id: int, cutoff: dt.datetime, *, chunk_size: int = 5000
    ) -> int:
        """Delete alerts whose `received_at` is strictly before `cutoff`.

        Returns the number of rows removed. Scoped to a single org so an
        operator can't accidentally truncate another tenant's data. Deletes in
        bounded chunks so a large retention run doesn't build one giant
        transaction / long lock — each chunk commits before the next.
        """
        total = 0
        while True:
            ids = [
                r[0]
                for r in (
                    self.db.query(Alert.id)
                    .filter(Alert.org_id == org_id, Alert.received_at < cutoff)
                    .limit(chunk_size)
                    .all()
                )
            ]
            if not ids:
                break
            deleted = (
                self.db.query(Alert)
                .filter(Alert.id.in_(ids))
                .delete(synchronize_session=False)
            )
            self.db.commit()
            total += int(deleted)
            if len(ids) < chunk_size:
                break
        return total

    def set_assignee(self, org_id: int, alert_id: str, assignee: str | None) -> Alert | None:
        """Set or clear the operator assignee on an alert."""
        row = self.get_for_org(org_id, alert_id)
        if row is None:
            return None
        cleaned = (assignee or '').strip()
        row.assignee = cleaned or None
        self.db.commit()
        self.db.refresh(row)
        return row

    def set_note(self, org_id: int, alert_id: str, note: str | None) -> Alert | None:
        """Attach or clear an operator triage note."""
        row = self.get_for_org(org_id, alert_id)
        if row is None:
            return None
        cleaned = (note or '').strip()
        row.note = cleaned or None
        self.db.commit()
        self.db.refresh(row)
        return row

    def get_for_org(self, org_id: int, alert_id: str) -> Alert | None:
        return (
            self.db.query(Alert)
            .filter(Alert.org_id == org_id, Alert.id == alert_id)
            .first()
        )

    def fingerprint_history(
        self,
        org_id: int,
        *,
        agent_id: str,
        fingerprint: str | None,
        exclude_id: str | None = None,
        limit: int = 10,
    ) -> list[Alert]:
        """Other rows in this org sharing the same fingerprint for this agent."""
        if not fingerprint:
            return []
        q = (
            self.db.query(Alert)
            .filter(
                Alert.org_id == org_id,
                Alert.agent_id == agent_id,
                Alert.fingerprint == fingerprint,
            )
        )
        if exclude_id is not None:
            q = q.filter(Alert.id != exclude_id)
        return q.order_by(Alert.received_at.desc()).limit(limit).all()

    def recent_neighbours(
        self,
        org_id: int,
        *,
        agent_id: str,
        exclude_id: str | None = None,
        limit: int = 10,
    ) -> list[Alert]:
        """Most recent alerts from the same agent (any fingerprint)."""
        q = (
            self.db.query(Alert)
            .filter(Alert.org_id == org_id, Alert.agent_id == agent_id)
        )
        if exclude_id is not None:
            q = q.filter(Alert.id != exclude_id)
        return q.order_by(Alert.received_at.desc()).limit(limit).all()

    def set_state(self, org_id: int, alert_id: str, state: str) -> Alert | None:
        """Update an alert's triage state. Returns the row, or None if missing."""
        row = self.get_for_org(org_id, alert_id)
        if row is None:
            return None
        row.state = state
        self.db.commit()
        self.db.refresh(row)
        return row
