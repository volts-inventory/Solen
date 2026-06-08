"""Background alert retention scheduler.

Walks every organization with `alert_retention_days` set and purges
alerts whose `received_at` is older than that TTL. The actual delete
is reused from `AlertRepository.purge_older_than` so the per-org
manual purge endpoint and the scheduler share the same code path.

The scheduler runs inside the FastAPI lifespan as a single asyncio
task; the interval is configurable via `SOLEN_RETENTION_INTERVAL_SECS`
(default 1h). Each tick is wrapped in a try/except so a transient DB
hiccup never crashes the process — the next tick re-tries.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import logging
from typing import Any

from sqlalchemy.orm import Session

from ..core.time import utcnow_naive
from ..db.models import Organization
from ..db.session import get_session_factory
from ..repositories.alerts import AlertRepository
from ..repositories.audit import ACTION_ALERT_PURGE, AuditRepository

_log = logging.getLogger('solen.retention')


def run_retention_purge(db: Session) -> list[dict[str, Any]]:
    """Purge expired alerts for every org with a retention window set.

    Returns a list of `{'org_id', 'days', 'purged', 'cutoff'}` rows so
    the caller (tests, admin endpoint) can introspect what happened.
    """
    now = utcnow_naive()
    results: list[dict[str, Any]] = []
    orgs = (
        db.query(Organization)
        .filter(Organization.alert_retention_days.isnot(None))
        .all()
    )
    for org in orgs:
        result = _purge_one(db, org_id=org.id, days=int(org.alert_retention_days or 0), now=now)
        if result is not None:
            results.append(result)
    return results


def run_retention_purge_for_org(db: Session, org_id: int) -> dict[str, Any] | None:
    """Purge expired alerts for a single org (the caller's own).

    Mirrors one iteration of `run_retention_purge` but is scoped to
    `org_id` so the operator-facing endpoint can never trigger the
    system-wide sweep or observe other orgs' results. Returns the same
    `{'org_id', 'days', 'purged', 'cutoff'}` row, or `None` if the org
    has no positive retention window set (a no-op opt-out).
    """
    now = dt.datetime.now(dt.UTC).replace(tzinfo=None)
    org = db.query(Organization).filter(Organization.id == org_id).first()
    if org is None:
        return None
    return _purge_one(db, org_id=org.id, days=int(org.alert_retention_days or 0), now=now)


def _purge_one(db: Session, *, org_id: int, days: int, now: dt.datetime) -> dict[str, Any] | None:
    """Purge a single org's expired alerts and audit the delete.

    Returns the result row, or `None` when the org opted out (`days <= 0`).
    Shared by the system-wide sweep and the org-scoped manual trigger so
    both share the same delete + audit code path.
    """
    if days <= 0:
        return None
    cutoff = now - dt.timedelta(days=days)
    purged = AlertRepository(db).purge_older_than(org_id, cutoff)
    if purged:
        AuditRepository(db).record(
            org_id=org_id,
            action=ACTION_ALERT_PURGE,
            target_type='alert',
            target_id=None,
            actor='retention_scheduler',
            details={
                'older_than_days': days,
                'cutoff': cutoff.isoformat(),
                'purged': purged,
                'source': 'scheduler',
            },
        )
    return {
        'org_id': org_id,
        'days': days,
        'purged': purged,
        'cutoff': cutoff.isoformat(),
    }


async def retention_scheduler_loop(interval_secs: float, stop: asyncio.Event) -> None:
    """Run `run_retention_purge` every `interval_secs` until `stop` is set."""
    factory = get_session_factory()
    while not stop.is_set():
        db = factory()
        try:
            results = run_retention_purge(db)
            if results:
                _log.info('retention sweep complete results=%s', results)
        except Exception as e:  # never crash the scheduler on a DB hiccup
            _log.warning('retention sweep error: %s', e)
        finally:
            db.close()
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval_secs)
        except asyncio.TimeoutError:
            pass
