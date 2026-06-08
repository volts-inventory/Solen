"""Severity ordering shared across webhook gating, risk scoring, and stats.

We previously had three slightly-different copies of the same idea: the
webhook module ranked severities with an integer dict, the risk service
weighted them with floats, and the stats service walked a tuple in the
canonical order. The integer rank below is the one source of truth; callers
that need weights or a list derive them from it.
"""

from __future__ import annotations

SEVERITY_RANK: dict[str, int] = {
    'info': 0,
    'low': 1,
    'medium': 2,
    'high': 3,
    'critical': 4,
}

SEVERITY_ORDER: tuple[str, ...] = tuple(
    name for name, _ in sorted(SEVERITY_RANK.items(), key=lambda kv: kv[1])
)


def severity_at_or_above(severity: str, floor: str) -> bool:
    """Return True when `severity` ranks at or above `floor`.

    Unknown severities are treated as `info` (rank 0) so a typo never
    silently elevates an alert past the dispatch gate.
    """
    cur = SEVERITY_RANK.get(severity, 0)
    base = SEVERITY_RANK.get(floor, SEVERITY_RANK['high'])
    return cur >= base
