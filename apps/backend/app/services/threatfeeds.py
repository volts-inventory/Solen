"""Format-driven threat-intel import: STIX 2.1 bundles and CSV.

Rather than a bespoke connector per vendor, the importer parses the two
formats nearly every feed can export — STIX 2.1 indicator bundles and CSV —
into validated `ThreatIndicatorIn` rows. abuse.ch, OTX, MISP, and most TI
platforms can emit one of these, so a single importer covers them all.

Both parsers are pure and defensive: a malformed indicator is skipped (and
counted), never fatal. Imported indicators are tagged with a caller-supplied
`source` and land with `enforce=False` — detection-only until an operator
promotes them, so an external feed can never auto-drive exec prevention.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any

from pydantic import ValidationError
from sqlalchemy.orm import Session

from ..repositories.iocs import ThreatIndicatorRepository
from ..schemas import ThreatIndicatorIn

# STIX pattern fragments we understand. SHA-256 only for hashes (our ioc_type
# set is sha256/domain/ip); MD5/SHA-1 in a pattern are skipped.
_STIX_SHA256 = re.compile(r"file:hashes\.(?:'?SHA-?256'?|\"SHA-?256\")\s*=\s*'([0-9A-Fa-f]{64})'")
_STIX_IPV4 = re.compile(r"ipv4-addr:value\s*=\s*'([^']+)'")
_STIX_IPV6 = re.compile(r"ipv6-addr:value\s*=\s*'([^']+)'")
_STIX_DOMAIN = re.compile(r"domain-name:value\s*=\s*'([^']+)'")

_IPV4 = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}$')
_SHA256_HEX = re.compile(r'^[0-9a-fA-F]{64}$')

# Feed-specific ceiling on parsed indicators per import. The 8MB `data` cap
# bounds the *payload* size, but a dense CSV/STIX bundle can still expand to
# hundreds of thousands of rows — all upserted in one transaction. This caps
# the parsed LIST (the direct bulk path caps at 1000; a feed file is allowed
# more headroom but not unbounded). Indicators beyond the ceiling are dropped
# and counted as skipped so the operator sees the truncation.
MAX_FEED_INDICATORS = 50_000


def _mitre_from_stix(obj: dict[str, Any]) -> str | None:
    """Pull a MITRE technique id (e.g. T1105) from a STIX object if present."""
    for ref in obj.get('external_references') or []:
        if not isinstance(ref, dict):
            continue
        if str(ref.get('source_name', '')).lower().startswith('mitre'):
            ext = ref.get('external_id')
            if isinstance(ext, str) and ext.startswith('T'):
                return ext
    return None


def _indicators_from_pattern(
    pattern: str, severity: str, mitre: str | None, desc: str | None, source: str
) -> list[ThreatIndicatorIn]:
    """Turn one STIX indicator `pattern` into zero+ validated indicators."""
    found: list[tuple[str, str]] = []
    for m in _STIX_SHA256.finditer(pattern):
        found.append(('sha256', m.group(1)))
    for rx in (_STIX_IPV4, _STIX_IPV6):
        for m in rx.finditer(pattern):
            found.append(('ip', m.group(1)))
    for m in _STIX_DOMAIN.finditer(pattern):
        found.append(('domain', m.group(1)))

    out: list[ThreatIndicatorIn] = []
    for ioc_type, value in found:
        try:
            out.append(
                ThreatIndicatorIn(
                    ioc_type=ioc_type, value=value, severity=severity,
                    mitre=mitre, description=desc, source=source, enforce=False,
                )
            )
        except ValidationError:
            continue
    return out


def parse_stix_bundle(data: str | dict[str, Any], source: str) -> tuple[list[ThreatIndicatorIn], int]:
    """Parse a STIX 2.1 bundle into indicators. Returns (indicators, skipped)."""
    try:
        bundle = data if isinstance(data, dict) else json.loads(data)
    except (ValueError, TypeError):
        return [], 0
    objects = bundle.get('objects') if isinstance(bundle, dict) else None
    if not isinstance(objects, list):
        return [], 0

    indicators: list[ThreatIndicatorIn] = []
    skipped = 0
    for obj in objects:
        if not isinstance(obj, dict) or obj.get('type') != 'indicator':
            continue
        pattern = obj.get('pattern')
        if not isinstance(pattern, str):
            skipped += 1
            continue
        labels = obj.get('labels') or []
        severity = 'critical' if 'malicious-activity' in labels else 'high'
        parsed = _indicators_from_pattern(
            pattern, severity, _mitre_from_stix(obj),
            obj.get('name') or obj.get('description'), source,
        )
        if not parsed:
            skipped += 1
        for ind in parsed:
            if len(indicators) >= MAX_FEED_INDICATORS:
                # Ceiling hit: count the rest as skipped rather than upserting
                # an unbounded set in one transaction.
                skipped += 1
                continue
            indicators.append(ind)
    return indicators, skipped


def _autodetect_type(value: str) -> str | None:
    if _SHA256_HEX.match(value):
        return 'sha256'
    if _IPV4.match(value) or (':' in value and '.' not in value):
        return 'ip'
    if '.' in value:
        return 'domain'
    return None


def parse_csv(data: str, source: str) -> tuple[list[ThreatIndicatorIn], int]:
    """Parse CSV intel into indicators. Returns (indicators, skipped).

    Recognizes (case-insensitive) columns: type/ioc_type, value/indicator/ioc,
    severity, mitre, description. When there's no type column the type is
    auto-detected from the value (64-hex → sha256, dotted-quad → ip, else
    domain). Malformed rows are skipped and counted.
    """
    indicators: list[ThreatIndicatorIn] = []
    skipped = 0
    try:
        reader = csv.DictReader(io.StringIO(data))
        if reader.fieldnames is None:
            return [], 0
        cols = {c.lower().strip(): c for c in reader.fieldnames}
        type_col = cols.get('type') or cols.get('ioc_type')
        value_col = cols.get('value') or cols.get('indicator') or cols.get('ioc')
        if value_col is None:
            return [], 0
        for row in reader:
            try:
                value = (row.get(value_col) or '').strip()
                if not value or value.startswith('#'):
                    skipped += 1
                    continue
                ioc_type = (row.get(type_col) or '').strip().lower() if type_col else ''
                if not ioc_type:
                    detected = _autodetect_type(value)
                    if detected is None:
                        skipped += 1
                        continue
                    ioc_type = detected
                if len(indicators) >= MAX_FEED_INDICATORS:
                    # Ceiling hit: count the remaining rows as skipped rather
                    # than upserting an unbounded set in one transaction.
                    skipped += 1
                    continue
                indicators.append(
                    ThreatIndicatorIn(
                        ioc_type=ioc_type, value=value,
                        severity=(row.get(cols.get('severity', '')) or 'high').strip() or 'high',
                        mitre=(row.get(cols.get('mitre', '')) or None),
                        description=(row.get(cols.get('description', '')) or None),
                        source=source, enforce=False,
                    )
                )
            except (ValidationError, KeyError):
                skipped += 1
                continue
    except (csv.Error, ValueError):
        return indicators, skipped
    return indicators, skipped


def import_indicators(
    db: Session,
    org_id: int,
    indicators: list[ThreatIndicatorIn],
    *,
    source: str,
    replace: bool = False,
) -> int:
    """Upsert parsed indicators for an org. Returns the number affected.

    `replace` first clears this source's existing rows (a clean re-sync),
    leaving operator-entered and other feeds' indicators untouched. Imported
    rows keep `enforce=False`; only an operator promotion flips that — but a
    `replace` re-sync must NOT silently demote an indicator the operator
    promoted, so the source's existing enforce flags are snapshotted before
    the delete and re-applied on re-insert.

    The delete + upsert run in a single transaction (the delete is flushed,
    not committed; `bulk_upsert` owns the commit), so a failed re-insert
    rolls the delete back rather than leaving the source's rows gone.
    """
    repo = ThreatIndicatorRepository(db)
    if replace:
        preserve = repo.enforce_map_for_source(org_id, source)
        deleted = repo.delete_by_source(org_id, source, commit=False)
        if not indicators:
            # Nothing to re-insert; commit the delete on its own.
            if deleted:
                db.commit()
            return 0
        affected = repo.bulk_upsert(org_id, indicators, preserve_enforce=preserve)
        return len(affected)
    if not indicators:
        return 0
    affected = repo.bulk_upsert(org_id, indicators)
    return len(affected)


__all__ = ['MAX_FEED_INDICATORS', 'parse_stix_bundle', 'parse_csv', 'import_indicators']
