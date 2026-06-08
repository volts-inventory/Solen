"""Per-agent rolling risk score.

For each agent in the org, compute a single number summarizing recent
alert activity:

    score = Σ severity_weight(a) * exp(-age_hours(a) / HALF_LIFE_HOURS)

over alerts received in the last `window_hours`, restricted to rows
still in an open triage state (`new` or `acked`). Resolved /
suppressed alerts deliberately don't contribute — the operator has
already adjudicated them.

The result is unitless. The console renders thresholds against fixed
breakpoints (cold / warm / hot) so operators don't have to memorize
the scale.
"""

from __future__ import annotations

import datetime as dt
import math

from sqlalchemy.orm import Session

from ..core.severity import SEVERITY_RANK
from ..core.time import utcnow_naive
from ..db.models import Alert

# Weights chosen so a single critical alert outweighs many lows; tuned
# against the sample distribution the test scenarios produce. The keys are
# validated against `core.severity.SEVERITY_RANK` (the single source of truth
# for the severity vocabulary) at import time so a newly-added severity fails
# loudly here instead of silently scoring at the default weight.
SEVERITY_WEIGHTS = {
    'info': 0.1,
    'low': 1.0,
    'medium': 3.0,
    'high': 8.0,
    'critical': 20.0,
}
if set(SEVERITY_WEIGHTS) != set(SEVERITY_RANK):
    missing = set(SEVERITY_RANK) - set(SEVERITY_WEIGHTS)
    extra = set(SEVERITY_WEIGHTS) - set(SEVERITY_RANK)
    raise RuntimeError(
        'SEVERITY_WEIGHTS is out of sync with core.severity.SEVERITY_RANK '
        f'(missing={sorted(missing)}, unexpected={sorted(extra)})'
    )
HALF_LIFE_HOURS = 24.0
DEFAULT_WINDOW_HOURS = 7 * 24

# Display thresholds — exposed so the template can render the same way
# the admin API would describe a score.
RISK_BAND_WARM = 5.0
RISK_BAND_HOT = 20.0


def risk_band(score: float) -> str:
    """Return `'cold' | 'warm' | 'hot'` for UI badges."""
    if score >= RISK_BAND_HOT:
        return 'hot'
    if score >= RISK_BAND_WARM:
        return 'warm'
    return 'cold'


def compute_agent_risk_scores(
    db: Session,
    org_id: int,
    *,
    window_hours: int = DEFAULT_WINDOW_HOURS,
    now: dt.datetime | None = None,
    agent_ids: list[str] | None = None,
) -> dict[str, float]:
    """Compute the per-agent risk score for an org. Keys are agent IDs.

    Pass `agent_ids` to scope the alert scan to just the agents a caller is
    about to render (a paginated list / a single dossier) — otherwise this
    scans every open alert in the org on each request. An empty list returns
    `{}` without touching the DB.
    """
    now = now or utcnow_naive()
    cutoff = now - dt.timedelta(hours=window_hours)
    if agent_ids is not None and not agent_ids:
        return {}
    query = (
        db.query(Alert.agent_id, Alert.severity, Alert.received_at, Alert.occurrence_count)
        .filter(
            Alert.org_id == org_id,
            Alert.received_at >= cutoff,
            Alert.state.in_(('new', 'acked')),
        )
    )
    if agent_ids is not None:
        query = query.filter(Alert.agent_id.in_(agent_ids))
    rows = query.all()
    scores: dict[str, float] = {}
    for agent_id, severity, received_at, occurrences in rows:
        if received_at is None:
            continue
        weight = SEVERITY_WEIGHTS.get(severity or 'info', 0.1)
        age_h = max(0.0, (now - received_at).total_seconds() / 3600.0)
        decay = math.exp(-age_h / HALF_LIFE_HOURS)
        # Dampen the occurrence multiplier with log1p so a single noisy,
        # flapping rule (huge `occurrence_count`) can't linearly dominate the
        # score; an order-of-magnitude burst adds a bounded, sub-linear bump.
        occ = max(1, occurrences or 1)
        occ_factor = 1.0 + math.log1p(occ - 1)
        scores[agent_id] = scores.get(agent_id, 0.0) + weight * decay * occ_factor
    return {k: round(v, 2) for k, v in scores.items()}
