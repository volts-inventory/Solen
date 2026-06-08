import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { api } from '../api/client';
import type { Agent } from '../api/types';
import { ErrorBanner } from '../components/ErrorBanner';
import { RiskBadge } from '../components/RiskBadge';
import { formatDate } from '../format';

export function AgentsPage() {
  const [items, setItems] = useState<Agent[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<unknown>(null);
  const [tag, setTag] = useState('');
  const [appliedTag, setAppliedTag] = useState<string | undefined>(undefined);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    api
      .listAgents({ limit: 200, tag: appliedTag })
      .then((res) => {
        if (cancelled) return;
        // Backend already returns risk-aware data; sort hot → cold here so the
        // tag-filter case (which the backend doesn't pre-sort) lines up too.
        const sorted = [...res.items].sort(
          (a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0),
        );
        setItems(sorted);
        setTotal(res.total);
      })
      .catch((e) => {
        if (!cancelled) setError(e);
      });
    return () => {
      cancelled = true;
    };
  }, [appliedTag]);

  return (
    <>
      <h1>Agents <span className="pill">{total}</span></h1>
      <ErrorBanner error={error} />
      <form
        className="filters"
        onSubmit={(ev) => {
          ev.preventDefault();
          setAppliedTag(tag.trim() || undefined);
        }}
      >
        <label className="inline">
          <span>Filter by tag</span>
          <input value={tag} onChange={(e) => setTag(e.target.value)} placeholder="e.g. prod" />
        </label>
        <button type="submit">Apply</button>
        {appliedTag && (
          <button
            type="button"
            className="secondary"
            onClick={() => {
              setTag('');
              setAppliedTag(undefined);
            }}
          >
            Reset
          </button>
        )}
      </form>
      {items === null ? (
        <div className="empty">Loading…</div>
      ) : items.length === 0 ? (
        <div className="empty">No agents enrolled yet.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Hostname</th>
              <th title="Severity-weighted rolling score over open alerts in the last 7 days.">Risk</th>
              <th>OS</th>
              <th>Policy</th>
              <th>Created</th>
              <th>Last seen</th>
              <th>Tags</th>
              <th>ID</th>
            </tr>
          </thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id}>
                <td>
                  <Link to={`/agents/${a.id}`}>{a.hostname}</Link>
                  {a.decommissioned_at && (
                    <> <span className="badge sev-info">decommissioned</span></>
                  )}
                </td>
                <td><RiskBadge score={a.risk_score} band={a.risk_band} /></td>
                <td>{a.os || '—'}</td>
                <td>{a.policy_version ? <code>{a.policy_version}</code> : <span className="muted">—</span>}</td>
                <td>{formatDate(a.created_at)}</td>
                <td>{a.last_seen_at ? formatDate(a.last_seen_at) : 'never'}</td>
                <td>
                  {(a.tags || []).map((t) => (
                    <span key={t} className="pill" style={{ marginRight: 4 }}>{t}</span>
                  ))}
                </td>
                <td><code>{a.id.slice(0, 8)}…</code></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
