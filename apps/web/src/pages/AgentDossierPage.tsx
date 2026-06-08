import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';

import { api, isAbortError } from '../api/client';
import type { AgentDossier } from '../api/types';
import { ErrorBanner } from '../components/ErrorBanner';
import { InspectPanel } from '../components/InspectPanel';
import { RiskBadge } from '../components/RiskBadge';
import { SeverityBadge } from '../components/SeverityBadge';
import { formatDate, formatDateTime, shortId } from '../format';

export function AgentDossierPage() {
  const { id } = useParams<{ id: string }>();
  const [dossier, setDossier] = useState<AgentDossier | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [decommissioning, setDecommissioning] = useState(false);

  useEffect(() => {
    if (!id) return;
    const controller = new AbortController();
    setError(null);
    setDossier(null);
    api
      .agentDossier(id, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setDossier(res);
      })
      .catch((e) => {
        if (!isAbortError(e) && !controller.signal.aborted) setError(e);
      });
    return () => {
      controller.abort();
    };
  }, [id]);

  async function onDecommission() {
    if (!dossier) return;
    if (!window.confirm(`Decommission ${dossier.agent.hostname}? The agent will stop authenticating.`)) {
      return;
    }
    setDecommissioning(true);
    try {
      await api.decommissionAgent(dossier.agent.id);
      const refreshed = await api.agentDossier(dossier.agent.id);
      setDossier(refreshed);
    } catch (e) {
      setError(e);
    } finally {
      setDecommissioning(false);
    }
  }

  if (error) {
    return (
      <>
        <p><Link to="/agents" className="muted">← back to agents</Link></p>
        <ErrorBanner error={error} />
      </>
    );
  }

  if (!dossier) {
    return <div className="empty">Loading…</div>;
  }

  const { agent, recent_alerts, recent_audit, risk_score, risk_band } = dossier;

  return (
    <>
      <p><Link to="/agents" className="muted">← back to agents</Link></p>
      <h1>
        {agent.hostname}{' '}
        {agent.decommissioned_at && <span className="badge sev-info">decommissioned</span>}{' '}
        <RiskBadge score={risk_score} band={risk_band} />
      </h1>

      <div className="stats">
        <div className="stat">
          <div className="label">OS</div>
          <div className="num small">{agent.os || '—'}</div>
        </div>
        <div className="stat">
          <div className="label">Policy</div>
          <div className="num small">
            {agent.policy_version ? <code>{agent.policy_version}</code> : '—'}
          </div>
        </div>
        <div className="stat">
          <div className="label">Last seen</div>
          <div className="num small">{agent.last_seen_at ? formatDateTime(agent.last_seen_at) : 'never'}</div>
        </div>
        <div className="stat">
          <div className="label">Created</div>
          <div className="num small">{formatDate(agent.created_at)}</div>
        </div>
        <div className="stat">
          <div className="label">Tags</div>
          <div className="breakdown">
            {(agent.tags || []).length === 0 && <span className="muted">none</span>}
            {(agent.tags || []).map((t) => (
              <span key={t} className="pill" style={{ marginRight: 4 }}>{t}</span>
            ))}
          </div>
        </div>
        <div className="stat">
          <div className="label">ID</div>
          <div className="num small"><code>{agent.id}</code></div>
        </div>
      </div>

      <InspectPanel agentId={agent.id} />

      <h2>Recent alerts <span className="pill">{recent_alerts.length}</span></h2>
      {recent_alerts.length === 0 ? (
        <div className="empty">No alerts on this agent yet.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Received</th>
              <th>Kind</th>
              <th>Severity</th>
              <th>State</th>
              <th>Count</th>
              <th>ID</th>
            </tr>
          </thead>
          <tbody>
            {recent_alerts.map((a) => (
              <tr key={a.id}>
                <td>{formatDateTime(a.received_at)}</td>
                <td><code>{a.kind}</code></td>
                <td><SeverityBadge severity={a.severity} /></td>
                <td><code>{a.state}</code></td>
                <td>{a.occurrence_count > 1 ? `×${a.occurrence_count}` : 1}</td>
                <td><Link to={`/alerts/${a.id}`}><code>{shortId(a.id)}</code></Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2>Audit trail <span className="pill">{recent_audit.length}</span></h2>
      {recent_audit.length === 0 ? (
        <div className="empty">No audit events for this agent.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>Action</th>
              <th>Actor</th>
              <th>Target</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {recent_audit.map((ev) => (
              <tr key={ev.id}>
                <td>{formatDateTime(ev.ts)}</td>
                <td><code>{ev.action}</code></td>
                <td>{ev.actor}</td>
                <td>
                  {ev.target_type || '—'}{' '}
                  {ev.target_id && <code>{shortId(ev.target_id, 12)}</code>}
                </td>
                <td>
                  {ev.details && Object.keys(ev.details).length > 0 ? (
                    <code style={{ whiteSpace: 'nowrap' }}>{JSON.stringify(ev.details)}</code>
                  ) : (
                    '—'
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {!agent.decommissioned_at && (
        <div style={{ marginTop: 24 }}>
          <button className="secondary" disabled={decommissioning} onClick={onDecommission}>
            {decommissioning ? 'Decommissioning…' : 'Decommission this agent'}
          </button>
        </div>
      )}
    </>
  );
}
