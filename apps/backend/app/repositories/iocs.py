"""Threat-intel IOC persistence.

An indicator is an org-scoped IOC (file hash, domain, IP). Operators
import them via the admin API; agents poll the org's *active* set via
`GET /v1/agents/{id}/iocs`. The `(org_id, ioc_type, value)` unique
constraint makes `bulk_upsert` idempotent — re-importing the same
indicator updates the existing row's metadata rather than inserting a
duplicate, so an operator can re-sync a feed without churn.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from ..db.models import ThreatIndicator
from ..schemas.iocs import ThreatIndicatorIn


def normalize_ioc_value(ioc_type: str, value: str) -> str:
    """Canonicalize an indicator value so case/whitespace variants collapse.

    Hashes and domains are case-insensitive, so we lowercase + strip them;
    this stops `ABC...` and `abc...` (or a value with stray whitespace) from
    each bypassing the `(org_id, ioc_type, value)` unique constraint and
    creating duplicate indicators. Other types are only whitespace-stripped.
    """
    v = (value or '').strip()
    if ioc_type in ('sha256', 'domain'):
        return v.lower()
    return v


class ThreatIndicatorRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def create(self, org_id: int, body: ThreatIndicatorIn) -> ThreatIndicator:
        row = ThreatIndicator(
            org_id=org_id,
            ioc_type=body.ioc_type,
            value=normalize_ioc_value(body.ioc_type, body.value),
            severity=body.severity,
            mitre=body.mitre,
            description=body.description,
            active=body.active,
            source=body.source,
            enforce=body.enforce,
        )
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def list(self, org_id: int) -> list[ThreatIndicator]:
        return (
            self.db.query(ThreatIndicator)
            .filter(ThreatIndicator.org_id == org_id)
            .order_by(ThreatIndicator.created_at.desc())
            .all()
        )

    def list_active(self, org_id: int) -> list[ThreatIndicator]:
        return (
            self.db.query(ThreatIndicator)
            .filter(
                ThreatIndicator.org_id == org_id,
                ThreatIndicator.active.is_(True),
            )
            .order_by(ThreatIndicator.created_at.asc())
            .all()
        )

    def get(self, org_id: int, indicator_id: int) -> ThreatIndicator | None:
        return (
            self.db.query(ThreatIndicator)
            .filter(
                ThreatIndicator.org_id == org_id,
                ThreatIndicator.id == indicator_id,
            )
            .first()
        )

    def delete(self, org_id: int, indicator_id: int) -> bool:
        row = self.get(org_id, indicator_id)
        if row is None:
            return False
        self.db.delete(row)
        self.db.commit()
        return True

    def bulk_upsert(
        self,
        org_id: int,
        bodies: list[ThreatIndicatorIn],
        *,
        preserve_enforce: dict[tuple[str, str], bool] | None = None,
    ) -> list[ThreatIndicator]:
        """Import many indicators at once, upserting on (org, type, value).

        Existing rows have their metadata (severity/mitre/description/
        active) refreshed; new rows are inserted. De-dupes within the
        batch so a list carrying the same `(type, value)` twice doesn't
        race the unique index. Returns the affected rows.

        Owns the single transaction commit. When a `replace` re-sync has
        already flushed (uncommitted) deletes, this commit makes the
        delete+upsert atomic — a failure here rolls the deletes back too.

        `preserve_enforce` carries an operator's enforce promotion across a
        `replace` re-sync (where the prior rows were deleted, so their
        enforce flag can't be read off `existing`): a `(type, value)` mapped
        to True is re-inserted with `enforce=True`.
        """
        preserve_enforce = {
            (k[0], normalize_ioc_value(k[0], k[1])): v
            for k, v in (preserve_enforce or {}).items()
        }
        existing = {
            (r.ioc_type, r.value): r
            for r in self.db.query(ThreatIndicator)
            .filter(ThreatIndicator.org_id == org_id)
            .all()
        }
        # Normalize the existing map's keys too, so a pre-existing mixed-case
        # row is matched (and updated) rather than duplicated by a normalized
        # incoming value.
        existing = {
            (k[0], normalize_ioc_value(k[0], k[1])): v for k, v in existing.items()
        }
        affected: dict[tuple[str, str], ThreatIndicator] = {}
        for body in bodies:
            norm_value = normalize_ioc_value(body.ioc_type, body.value)
            key = (body.ioc_type, norm_value)
            row = affected.get(key) or existing.get(key)
            if row is None:
                row = ThreatIndicator(org_id=org_id, ioc_type=body.ioc_type, value=norm_value)
                self.db.add(row)
            row.severity = body.severity
            row.mitre = body.mitre
            row.description = body.description
            row.active = body.active
            row.source = body.source
            # Preserve an operator's enforce promotion across re-imports: a
            # feed re-sync (enforce=False) must never silently DEMOTE an
            # indicator the operator deliberately promoted. Only ever raise.
            # In a `replace` re-sync the prior row was deleted, so the
            # promotion is recovered from `preserve_enforce` instead.
            if body.enforce or preserve_enforce.get(key):
                row.enforce = True
            elif row.enforce is None:
                row.enforce = False
            affected[key] = row
        self.db.commit()
        for row in affected.values():
            self.db.refresh(row)
        return list(affected.values())

    def set_enforce(
        self, org_id: int, indicator_id: int, enforce: bool
    ) -> ThreatIndicator | None:
        """Promote/demote an indicator's exec-prevention eligibility."""
        row = self.get(org_id, indicator_id)
        if row is None:
            return None
        row.enforce = enforce
        self.db.commit()
        self.db.refresh(row)
        return row

    def enforce_map_for_source(
        self, org_id: int, source: str
    ) -> dict[tuple[str, str], bool]:
        """Snapshot the (ioc_type, value) -> enforce flag for one source.

        Used by a `replace` re-sync to carry operator promotions across the
        delete+re-insert, so a feed re-sync never silently demotes a hash the
        operator deliberately promoted to enforce.
        """
        return {
            (r.ioc_type, r.value): bool(r.enforce)
            for r in self.db.query(ThreatIndicator)
            .filter(
                ThreatIndicator.org_id == org_id,
                ThreatIndicator.source == source,
            )
            .all()
        }

    def delete_by_source(self, org_id: int, source: str, *, commit: bool = True) -> int:
        """Delete all of one source's indicators (a clean feed re-sync).

        Operator-entered indicators (source='operator') and other feeds are
        untouched. Returns the number removed.

        Pass `commit=False` to flush the deletes into the transaction without
        committing — the caller (a `replace` import) then lets `bulk_upsert`
        own the single commit, so a failed re-insert rolls the deletes back
        and the source's rows are never left deleted with nothing inserted.
        """
        rows = (
            self.db.query(ThreatIndicator)
            .filter(
                ThreatIndicator.org_id == org_id,
                ThreatIndicator.source == source,
            )
            .all()
        )
        for row in rows:
            self.db.delete(row)
        if commit:
            self.db.commit()
        else:
            self.db.flush()
        return len(rows)
