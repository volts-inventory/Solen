import { FormEvent, useEffect, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';

import { api, isAbortError } from '../api/client';
import type { AlertDetail, AlertState } from '../api/types';
import { ErrorBanner } from '../components/ErrorBanner';
import { SeverityBadge } from '../components/SeverityBadge';
import { formatDateTime, shortId } from '../format';

const STATES: AlertState[] = ['new', 'acked', 'resolved', 'suppressed'];

interface ExplainEntry {
  name?: string;
  value?: number | string;
  weight?: number;
  impact?: number;
}

function readExplain(payload: Record<string, unknown> | undefined): ExplainEntry[] {
  if (!payload) return [];
  const raw = payload['explain'];
  if (!Array.isArray(raw)) return [];
  return raw.filter((e): e is ExplainEntry => typeof e === 'object' && e !== null);
}

function readFeatures(payload: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!payload) return {};
  const raw = payload['features'];
  if (!raw || typeof raw !== 'object') return {};
  return raw as Record<string, unknown>;
}

function fmt(value: unknown, digits = 3): string {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'number') return value.toFixed(digits);
  return String(value);
}

export function AlertDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [detail, setDetail] = useState<AlertDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [savingTriage, setSavingTriage] = useState(false);
  const [draftState, setDraftState] = useState<AlertState>('new');
  const [draftNote, setDraftNote] = useState<string>('');
  const [draftAssignee, setDraftAssignee] = useState<string>('');
  // Tracks which alert id is currently mounted so the async post-save refetch
  // can bail if the operator has navigated to a different alert mid-save.
  const currentId = useRef<string | undefined>(id);
  currentId.current = id;

  useEffect(() => {
    if (!id) return;
    const controller = new AbortController();
    setError(null);
    setDetail(null);
    // Clear any busy state from a save that was in flight on the previous
    // alert; otherwise the Apply button can stay stuck disabled after the
    // operator navigates to a different alert mid-save.
    setSavingTriage(false);
    api
      .alertDetail(id, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setDetail(res);
        setDraftState(res.alert.state);
        setDraftNote(res.alert.note || '');
        setDraftAssignee(res.alert.assignee || '');
      })
      .catch((e) => {
        if (!isAbortError(e) && !controller.signal.aborted) setError(e);
      });
    return () => {
      controller.abort();
    };
  }, [id]);

  async function onSubmit(ev: FormEvent<HTMLFormElement>) {
    ev.preventDefault();
    if (!detail) return;
    // Snapshot the id being saved up front so the catch/finally guards compare
    // against it (not the live `detail` closure) — a late error must land on
    // the view the operator is actually looking at, not whichever alert
    // happens to be in `detail` by the time the promise settles.
    const savedId = detail.alert.id;
    setSavingTriage(true);
    setError(null);
    try {
      const tasks: Promise<unknown>[] = [];
      if (draftState !== detail.alert.state) {
        tasks.push(api.setAlertState(savedId, draftState));
      }
      const cleaned = draftNote.trim() ? draftNote.trim() : null;
      if (cleaned !== detail.alert.note) {
        tasks.push(api.setAlertNote(savedId, cleaned));
      }
      const cleanedAssignee = draftAssignee.trim() ? draftAssignee.trim() : null;
      if (cleanedAssignee !== detail.alert.assignee) {
        tasks.push(api.setAlertAssignee(savedId, cleanedAssignee));
      }
      await Promise.all(tasks);
      const refreshed = await api.alertDetail(savedId);
      // The operator may have navigated to a different alert while the save
      // was in flight; if so, don't overwrite the now-current alert's view
      // with this (stale) one's data.
      if (currentId.current !== savedId) return;
      setDetail(refreshed);
      setDraftState(refreshed.alert.state);
      setDraftNote(refreshed.alert.note || '');
      setDraftAssignee(refreshed.alert.assignee || '');
    } catch (e) {
      if (!isAbortError(e) && currentId.current === savedId) setError(e);
    } finally {
      if (currentId.current === savedId) setSavingTriage(false);
    }
  }

  if (error) {
    return (
      <>
        <p><Link to="/alerts" className="muted">← back to alerts</Link></p>
        <ErrorBanner error={error} />
      </>
    );
  }
  if (!detail) {
    return <div className="empty">Loading…</div>;
  }

  const { alert, fingerprint_history, recent_neighbours } = detail;
  const explain = readExplain(alert.payload);
  const features = readFeatures(alert.payload);

  return (
    <>
      <p><Link to="/alerts" className="muted">← back to alerts</Link></p>
      <h1>
        {alert.kind} <SeverityBadge severity={alert.severity} />{' '}
        <span className="pill">{alert.state}</span>
        {alert.occurrence_count > 1 && (
          <> <span className="pill" title={`Fired ${alert.occurrence_count} times`}>×{alert.occurrence_count}</span></>
        )}
      </h1>

      <div className="stats">
        <div className="stat">
          <div className="label">First seen</div>
          <div className="num small">{formatDateTime(alert.received_at)}</div>
        </div>
        <div className="stat">
          <div className="label">Last seen</div>
          <div className="num small">{alert.last_seen_at ? formatDateTime(alert.last_seen_at) : '—'}</div>
        </div>
        <div className="stat">
          <div className="label">Proba</div>
          <div className="num">{alert.proba !== null ? alert.proba.toFixed(3) : '—'}</div>
        </div>
        <div className="stat">
          <div className="label">Label</div>
          <div className="num">{alert.label !== null ? alert.label : '—'}</div>
        </div>
        <div className="stat">
          <div className="label">Agent</div>
          <div className="num small">
            <Link to={`/agents/${alert.agent_id}`}><code>{alert.agent_id}</code></Link>
          </div>
        </div>
        <div className="stat">
          <div className="label">Fingerprint</div>
          <div className="num small"><code>{alert.fingerprint || '—'}</code></div>
        </div>
      </div>

      <h2>Drivers</h2>
      {explain.length === 0 ? (
        <div className="empty">No explain payload — the agent didn't ship per-feature drivers.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Feature</th>
              <th style={{ width: 100 }}>Value</th>
              <th style={{ width: 100 }}>Weight</th>
              <th style={{ width: 100 }}>Impact</th>
            </tr>
          </thead>
          <tbody>
            {explain.map((d, i) => (
              <tr key={i}>
                <td><code>{d.name || '—'}</code></td>
                <td>{fmt(d.value)}</td>
                <td>{typeof d.weight === 'number' ? (d.weight >= 0 ? '+' : '') + d.weight.toFixed(3) : '—'}</td>
                <td>{fmt(d.impact)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2>Features</h2>
      {Object.keys(features).length === 0 ? (
        <div className="empty">No raw features attached.</div>
      ) : (
        <table>
          <thead>
            <tr><th>Name</th><th>Value</th></tr>
          </thead>
          <tbody>
            {Object.entries(features).sort(([a], [b]) => a.localeCompare(b)).map(([name, value]) => (
              <tr key={name}>
                <td><code>{name}</code></td>
                <td>{fmt(value)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2>Triage</h2>
      <form onSubmit={onSubmit}>
        <div className="filters" style={{ marginBottom: 0 }}>
          <label className="inline">
            <span>State</span>
            <select value={draftState} onChange={(e) => setDraftState(e.target.value as AlertState)}>
              {STATES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </label>
          <label className="inline">
            <span>Assignee</span>
            <input
              value={draftAssignee}
              onChange={(e) => setDraftAssignee(e.target.value)}
              placeholder="email, slug…"
            />
          </label>
          <label className="inline" style={{ flex: 1, minWidth: 320 }}>
            <span>Note</span>
            <input value={draftNote} onChange={(e) => setDraftNote(e.target.value)} />
          </label>
          <button type="submit" disabled={savingTriage}>
            {savingTriage ? 'Saving…' : 'Apply'}
          </button>
        </div>
      </form>

      <h2>Same fingerprint <span className="pill">{fingerprint_history.length}</span></h2>
      {fingerprint_history.length === 0 ? (
        <div className="empty">No other alerts share this fingerprint on this agent.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Received</th>
              <th>State</th>
              <th>Count</th>
              <th>Severity</th>
              <th>ID</th>
            </tr>
          </thead>
          <tbody>
            {fingerprint_history.map((r) => (
              <tr key={r.id}>
                <td>{formatDateTime(r.received_at)}</td>
                <td><code>{r.state}</code></td>
                <td>×{r.occurrence_count}</td>
                <td><SeverityBadge severity={r.severity} /></td>
                <td><Link to={`/alerts/${r.id}`}><code>{shortId(r.id)}</code></Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h2>Recent on this agent <span className="pill">{recent_neighbours.length}</span></h2>
      {recent_neighbours.length === 0 ? (
        <div className="empty">No other recent alerts from this agent.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Received</th>
              <th>Kind</th>
              <th>Severity</th>
              <th>State</th>
              <th>ID</th>
            </tr>
          </thead>
          <tbody>
            {recent_neighbours.map((r) => (
              <tr key={r.id}>
                <td>{formatDateTime(r.received_at)}</td>
                <td><code>{r.kind}</code></td>
                <td><SeverityBadge severity={r.severity} /></td>
                <td><code>{r.state}</code></td>
                <td><Link to={`/alerts/${r.id}`}><code>{shortId(r.id)}</code></Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
