// Single rendering of a risk score across the SPA. The thresholds are
// duplicated from the backend's `services/risk.py` constants — keeping
// the values literal here means the SPA stays free of API roundtrips
// just to label a number, but they need to track the backend on changes.

interface Props {
  score: number | null | undefined;
  band?: 'cold' | 'warm' | 'hot' | null;
}

function bandFor(score: number | null | undefined): 'cold' | 'warm' | 'hot' {
  if (score === null || score === undefined) return 'cold';
  if (score >= 20) return 'hot';
  if (score >= 5) return 'warm';
  return 'cold';
}

export function RiskBadge({ score, band }: Props) {
  if (score === null || score === undefined) return <span className="muted">—</span>;
  const resolved = band ?? bandFor(score);
  const label = score.toFixed(1);
  if (resolved === 'hot') {
    return <span className="badge sev-critical" title={`Risk ${label}`}>{label}</span>;
  }
  if (resolved === 'warm') {
    return <span className="badge sev-high" title={`Risk ${label}`}>{label}</span>;
  }
  return <span className="pill" title={`Risk ${label}`}>{label}</span>;
}
