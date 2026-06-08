import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';

import { api, isAbortError } from '../api/client';
import type { Alert, AlertSavedView, AlertState } from '../api/types';
import { useAuth } from '../auth';
import { ErrorBanner } from '../components/ErrorBanner';
import { SeverityBadge } from '../components/SeverityBadge';
import { formatDateTime, shortId } from '../format';

const SEVERITIES = ['', 'info', 'low', 'medium', 'high', 'critical'];
const STATES = ['', 'new', 'acked', 'resolved', 'suppressed'];
const APPLY_STATES: AlertState[] = ['acked', 'resolved', 'suppressed', 'new'];

// The filter keys the URL/saved-views are allowed to carry. Anything else
// (a stale param, a hand-edited saved view) is dropped rather than forwarded
// to the API verbatim.
const KNOWN_FILTER_KEYS = [
  'q',
  'kind',
  'severity',
  'state',
  'agent_id',
  'assignee',
  'unassigned',
  'limit',
] as const;

const DEFAULT_LIMIT = 50;
const MIN_LIMIT = 1;
const MAX_LIMIT = 500;

// The limit form enforces 1..500, but a hand-edited URL or saved view can
// carry anything. Clamp it so we never ask the API for 999999 rows (or 0).
function clampLimit(raw: string | null): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_LIMIT;
  return Math.min(Math.max(Math.trunc(n), MIN_LIMIT), MAX_LIMIT);
}

// Drop keys we don't recognise from an incoming query string (URL/saved view)
// so unknown params can't ride along to the API.
function sanitizeQuery(raw: string): URLSearchParams {
  const src = new URLSearchParams(raw);
  const next = new URLSearchParams();
  for (const key of KNOWN_FILTER_KEYS) {
    const value = src.get(key);
    if (value === null) continue;
    if (key === 'limit') {
      next.set('limit', String(clampLimit(value)));
    } else {
      next.set(key, value);
    }
  }
  return next;
}

export function AlertsPage() {
  const { token } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const filters = useMemo(() => {
    const get = (k: string) => searchParams.get(k) || '';
    return {
      q: get('q'),
      kind: get('kind'),
      severity: get('severity'),
      state: get('state'),
      agent_id: get('agent_id'),
      assignee: get('assignee'),
      // sentinel for "show only unassigned"; routed as `?assignee=` on the API.
      unassigned: searchParams.get('unassigned') === '1',
      limit: clampLimit(searchParams.get('limit')),
    };
  }, [searchParams]);

  const [items, setItems] = useState<Alert[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<unknown>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkState, setBulkState] = useState<AlertState>('acked');
  const [bulkBusy, setBulkBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Monotonic generation token shared by the load effect and applyBulk's
  // refetch. A stale response (older filter load, or a bulk refetch that
  // raced a newer filter change) checks this before committing to state so it
  // can never clobber a newer load. The matching AbortController lets us abort
  // the in-flight request on cleanup rather than just ignoring it.
  const loadGen = useRef(0);
  const loadAbort = useRef<AbortController | null>(null);

  const [views, setViews] = useState<AlertSavedView[]>([]);
  const [saveViewName, setSaveViewName] = useState('');
  const [liveBadge, setLiveBadge] = useState(0);
  const [liveOn, setLiveOn] = useState(true);
  // 'connected' once the stream is open; 'reconnecting' while we back off
  // after a drop / stream_end frame. Surfaced next to the Live toggle so a
  // dead stream is never silent.
  const [liveStatus, setLiveStatus] = useState<'connected' | 'reconnecting'>('reconnecting');

  const refreshViews = useCallback((signal?: AbortSignal) => {
    api
      .listAlertViews(signal)
      .then((res) => setViews(res.items))
      .catch((e) => {
        if (!isAbortError(e)) setError(e);
      });
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    refreshViews(controller.signal);
    return () => controller.abort();
  }, [refreshViews]);

  useEffect(() => {
    if (!liveOn) {
      setLiveStatus('reconnecting');
      return;
    }
    if (!token) {
      setLiveStatus('reconnecting');
      return;
    }
    let cancelled = false;
    let controller: AbortController | null = null;
    let retryTimer: number | null = null;
    let attempt = 0;
    setLiveStatus('reconnecting');

    // The backend filters only by org and emits an explicit `event: stream_end`
    // frame on token rotation/revocation. Without a reconnect loop the badge
    // dies permanently after any blip; with one, a transient drop just shows a
    // "reconnecting" pill and recovers. Backoff is capped so a hard-down
    // backend can't turn into a reconnect storm.
    const BASE_DELAY_MS = 1000;
    const MAX_DELAY_MS = 30_000;
    // Only treat a connection as "healthy" (and reset backoff) once it has
    // stayed up this long. A server that accepts then instantly closes keeps
    // escalating instead of reconnecting at the base delay every second.
    const STABLE_MS = 30_000;
    let connectedAt = 0;

    async function connect() {
      if (cancelled) return;
      controller = new AbortController();
      try {
        const res = await fetch('/v1/admin/alerts/stream', {
          headers: { 'X-Org-Token': token!, Accept: 'text/event-stream' },
          signal: controller.signal,
        });
        if (cancelled) return;
        if (!res.ok || !res.body) {
          scheduleReconnect();
          return;
        }
        connectedAt = Date.now();
        setLiveStatus('connected');
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        let ended = false;
        while (!cancelled) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          // SSE frames are separated by a blank line; each frame may have
          // multiple lines but the only payload we read is `data: ...`.
          let idx;
          while ((idx = buffer.indexOf('\n\n')) !== -1) {
            const frame = buffer.slice(0, idx);
            buffer = buffer.slice(idx + 2);
            if (frame.startsWith('event: stream_end')) {
              // Backend closed the stream deliberately (token rotation /
              // revocation). Reconnect with the current context token; an
              // actual rotation re-runs this effect (token dep) with the
              // fresh value.
              ended = true;
              break;
            }
            if (!frame.startsWith('event: alert')) continue;
            setLiveBadge((n) => n + 1);
          }
          if (ended) break;
        }
        // Reader drained (backend restart / laptop sleep) or stream_end —
        // reconnect unless we were torn down.
        if (!cancelled) scheduleReconnect();
      } catch {
        // Network blip / aborted fetch — reconnect unless torn down.
        if (!cancelled) scheduleReconnect();
      }
    }

    function scheduleReconnect() {
      if (cancelled) return;
      setLiveStatus('reconnecting');
      // Reset backoff only if the previous connection stayed up a while, so a
      // long-lived stream that blips recovers fast while a flapping one keeps
      // backing off toward the cap.
      if (connectedAt && Date.now() - connectedAt >= STABLE_MS) attempt = 0;
      connectedAt = 0;
      const delay = Math.min(BASE_DELAY_MS * 2 ** attempt, MAX_DELAY_MS);
      attempt += 1;
      retryTimer = window.setTimeout(connect, delay);
    }

    connect();

    return () => {
      cancelled = true;
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      controller?.abort();
    };
    // Re-run on token change so a rotation tears down the stale stream/timer
    // (cleanup above) and reconnects with the fresh token, rather than the
    // reconnect loop reusing the value captured at first connect.
  }, [liveOn, token]);

  function refreshFromLive() {
    setLiveBadge(0);
    setSearchParams(new URLSearchParams(searchParams), { replace: true });
  }

  // Local form state mirrors the URL filters but only commits on submit so
  // typing in the search box doesn't refire on every keystroke.
  const [draft, setDraft] = useState(filters);
  useEffect(() => setDraft(filters), [filters]);

  useEffect(() => {
    const gen = ++loadGen.current;
    const controller = new AbortController();
    loadAbort.current?.abort();
    loadAbort.current = controller;
    setError(null);
    setNotice(null);
    setItems(null);
    // Any (re)load clears the pending-new count: the freshly loaded list
    // already reflects everything that arrived, so a stale "N new" badge
    // against a new filter would just mislead.
    setLiveBadge(0);
    api
      .listAlerts(
        {
          limit: filters.limit,
          kind: filters.kind || undefined,
          severity: filters.severity || undefined,
          state: filters.state || undefined,
          agent_id: filters.agent_id || undefined,
          q: filters.q || undefined,
          assignee: filters.unassigned ? '' : filters.assignee || undefined,
        },
        controller.signal,
      )
      .then((res) => {
        if (gen !== loadGen.current) return;
        setItems(res.items);
        setTotal(res.total);
        setSelected(new Set());
      })
      .catch((e) => {
        if (isAbortError(e) || gen !== loadGen.current) return;
        setError(e);
      });
    return () => {
      controller.abort();
    };
  }, [filters]);

  function applyFilters(ev: FormEvent<HTMLFormElement>) {
    ev.preventDefault();
    const next = new URLSearchParams();
    for (const [k, v] of Object.entries(draft)) {
      if (v === '' || v === undefined || v === null || v === false) continue;
      if (k === 'unassigned') {
        next.set('unassigned', '1');
      } else {
        next.set(k, String(v));
      }
    }
    setSearchParams(next, { replace: true });
  }

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleAll(checked: boolean) {
    if (!items) return;
    setSelected(checked ? new Set(items.map((a) => a.id)) : new Set());
  }

  async function applyBulk() {
    if (selected.size === 0) return;
    const ids = [...selected];
    setBulkBusy(true);
    setError(null);
    setNotice(null);
    // Tie the refresh to the same generation token as the load effect so a
    // slow refetch can't clobber a newer filter load that started meanwhile.
    const gen = ++loadGen.current;
    const controller = new AbortController();
    loadAbort.current?.abort();
    loadAbort.current = controller;
    try {
      const result = await api.bulkAlertState(ids, bulkState);
      // Refresh the visible page so the new states are reflected.
      const res = await api.listAlerts(
        {
          limit: filters.limit,
          kind: filters.kind || undefined,
          severity: filters.severity || undefined,
          state: filters.state || undefined,
          agent_id: filters.agent_id || undefined,
          q: filters.q || undefined,
          assignee: filters.unassigned ? '' : filters.assignee || undefined,
        },
        controller.signal,
      );
      if (gen !== loadGen.current) return;
      setItems(res.items);
      setTotal(res.total);
      setSelected(new Set());
      // Surface partial failures: the backend reports ids it couldn't find.
      const missing = result.missing?.length ?? 0;
      if (missing > 0) {
        setNotice(
          `Updated ${result.updated} of ${ids.length}; ${missing} not found (may have been deleted or aged out).`,
        );
      }
    } catch (e) {
      if (!isAbortError(e) && gen === loadGen.current) setError(e);
    } finally {
      if (gen === loadGen.current) setBulkBusy(false);
    }
  }

  async function saveCurrentAsView() {
    const name = saveViewName.trim();
    if (!name) return;
    setError(null);
    try {
      await api.createAlertView({ name, query: searchParams.toString() });
      setSaveViewName('');
      refreshViews();
    } catch (e) {
      setError(e);
    }
  }

  function applyView(view: AlertSavedView) {
    setSearchParams(sanitizeQuery(view.query), { replace: true });
  }

  async function deleteView(view: AlertSavedView) {
    if (!window.confirm(`Delete saved view "${view.name}"?`)) return;
    setError(null);
    try {
      await api.deleteAlertView(view.id);
      refreshViews();
    } catch (e) {
      setError(e);
    }
  }

  return (
    <>
      <h1>
        Alerts <span className="pill">{total}</span>
        {liveBadge > 0 && (
          <>
            {' '}
            <button
              type="button"
              className="secondary"
              style={{ marginLeft: 8, padding: '2px 10px', fontSize: 12 }}
              onClick={refreshFromLive}
              title="New alerts arrived org-wide since this page loaded. The live stream isn't filtered, so some may not match your current filters — click to refresh."
            >
              {liveBadge} new (org-wide) — refresh
            </button>
          </>
        )}
        <label className="inline" style={{ marginLeft: 16, fontSize: 12, color: 'var(--muted)' }}>
          <input
            type="checkbox"
            checked={liveOn}
            onChange={(e) => setLiveOn(e.target.checked)}
          />
          <span style={{ marginLeft: 6 }}>Live</span>
        </label>
        {liveOn && liveStatus === 'reconnecting' && (
          <span
            className="muted"
            style={{ marginLeft: 8, fontSize: 12, color: 'var(--warn, #b08400)' }}
            title="The live alert stream dropped (network, backend restart, or token rotation) and is retrying."
          >
            ● live disconnected — reconnecting…
          </span>
        )}
      </h1>
      <ErrorBanner error={error} />
      {notice && (
        <div
          className="muted"
          role="status"
          style={{ marginBottom: 12, fontSize: 13 }}
        >
          {notice}
        </div>
      )}
      {views.length > 0 && (
        <div className="filters" style={{ marginTop: 0, marginBottom: 8 }}>
          <span className="muted" style={{ fontSize: 12 }}>Saved views:</span>
          {views.map((v) => (
            <span key={v.id} className="pill" style={{ display: 'inline-flex', gap: 6 }}>
              <button
                type="button"
                className="secondary"
                style={{ padding: '2px 8px', fontSize: 12 }}
                onClick={() => applyView(v)}
                title={v.query || '(no filters)'}
              >
                {v.name}
              </button>
              <button
                type="button"
                className="secondary"
                style={{ padding: '2px 6px', fontSize: 12 }}
                onClick={() => deleteView(v)}
                title="Delete this view"
              >
                ×
              </button>
            </span>
          ))}
        </div>
      )}
      <form className="filters" onSubmit={applyFilters}>
        <label className="inline">
          <span>Search</span>
          <input
            value={draft.q}
            onChange={(e) => setDraft({ ...draft, q: e.target.value })}
            placeholder="payload, kind, note"
            style={{ minWidth: 220 }}
          />
        </label>
        <label className="inline">
          <span>Kind</span>
          <input
            value={draft.kind}
            onChange={(e) => setDraft({ ...draft, kind: e.target.value })}
          />
        </label>
        <label className="inline">
          <span>Severity</span>
          <select
            value={draft.severity}
            onChange={(e) => setDraft({ ...draft, severity: e.target.value })}
          >
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{s || 'any'}</option>
            ))}
          </select>
        </label>
        <label className="inline">
          <span>State</span>
          <select
            value={draft.state}
            onChange={(e) => setDraft({ ...draft, state: e.target.value })}
          >
            {STATES.map((s) => (
              <option key={s} value={s}>{s || 'any'}</option>
            ))}
          </select>
        </label>
        <label className="inline">
          <span>Agent</span>
          <input
            value={draft.agent_id}
            onChange={(e) => setDraft({ ...draft, agent_id: e.target.value })}
          />
        </label>
        <label className="inline">
          <span>Assignee</span>
          <input
            value={draft.assignee}
            onChange={(e) => setDraft({ ...draft, assignee: e.target.value })}
            placeholder="email, slug…"
            disabled={draft.unassigned}
          />
        </label>
        <label className="inline" style={{ flexDirection: 'row' }}>
          <input
            type="checkbox"
            checked={draft.unassigned}
            onChange={(e) => setDraft({ ...draft, unassigned: e.target.checked })}
          />
          <span style={{ marginLeft: 6 }}>Unassigned only</span>
        </label>
        <label className="inline">
          <span>Limit</span>
          <input
            type="number"
            min={1}
            max={500}
            value={draft.limit}
            onChange={(e) =>
              setDraft({ ...draft, limit: Number(e.target.value) || 50 })
            }
            style={{ width: 80 }}
          />
        </label>
        <button type="submit">Filter</button>
        <button
          type="button"
          className="secondary"
          onClick={() => setSearchParams(new URLSearchParams(), { replace: true })}
        >
          Reset
        </button>
        <label className="inline">
          <span>Save as</span>
          <input
            value={saveViewName}
            onChange={(e) => setSaveViewName(e.target.value)}
            placeholder="view name"
            style={{ width: 160 }}
          />
        </label>
        <button
          type="button"
          className="secondary"
          onClick={saveCurrentAsView}
          disabled={!saveViewName.trim()}
          title="Save the current filters as a named quick-pick"
        >
          Save view
        </button>
      </form>

      {items && items.length > 0 && (
        <div className="filters" style={{ marginTop: 0 }}>
          <label className="inline">
            <span>Triage selected</span>
            <select
              value={bulkState}
              onChange={(e) => setBulkState(e.target.value as AlertState)}
            >
              {APPLY_STATES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </label>
          <button onClick={applyBulk} disabled={selected.size === 0 || bulkBusy}>
            {bulkBusy ? 'Applying…' : `Apply to ${selected.size}`}
          </button>
          <span className="muted" style={{ fontSize: 12 }}>
            Tick the boxes on the left, pick a state, hit Apply.
            {total > items.length && (
              <> Bulk actions only touch the {items.length} rows on this page, not all {total} matches.</>
            )}
          </span>
        </div>
      )}

      {items === null ? (
        <div className="empty">Loading…</div>
      ) : items.length === 0 ? (
        <div className="empty">No alerts match these filters.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th style={{ width: 24 }}>
                <input
                  type="checkbox"
                  title={
                    total > items.length
                      ? `Select all ${items.length} rows on this page (of ${total} total matches)`
                      : 'Select all rows'
                  }
                  checked={selected.size > 0 && selected.size === items.length}
                  onChange={(e) => toggleAll(e.target.checked)}
                />
              </th>
              <th>Received</th>
              <th>Kind</th>
              <th>Severity</th>
              <th>State</th>
              <th title="Occurrence count: incoming events that collapsed onto this row.">Count</th>
              <th>Proba</th>
              <th>Agent</th>
              <th>Assignee</th>
              <th>Note</th>
              <th>ID</th>
            </tr>
          </thead>
          <tbody>
            {items.map((a) => (
              <tr key={a.id}>
                <td>
                  <input
                    type="checkbox"
                    checked={selected.has(a.id)}
                    onChange={() => toggle(a.id)}
                  />
                </td>
                <td>{formatDateTime(a.received_at)}</td>
                <td><code>{a.kind}</code></td>
                <td><SeverityBadge severity={a.severity} /></td>
                <td><code>{a.state}</code></td>
                <td>
                  {a.occurrence_count > 1 ? (
                    <span className="pill" title={`Fired ${a.occurrence_count} times`}>
                      ×{a.occurrence_count}
                    </span>
                  ) : (
                    <span className="muted">1</span>
                  )}
                </td>
                <td>{a.proba !== null ? a.proba.toFixed(3) : '—'}</td>
                <td><Link to={`/agents/${a.agent_id}`}><code>{shortId(a.agent_id)}</code></Link></td>
                <td>{a.assignee ? <span title={a.assignee}>{a.assignee}</span> : <span className="muted">—</span>}</td>
                <td>{a.note ? <span title={a.note}>{a.note.slice(0, 40)}</span> : '—'}</td>
                <td><Link to={`/alerts/${a.id}`}><code>{shortId(a.id)}</code></Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {items && items.length > 0 && (
        <div className="totals">Showing {items.length} of {total}.</div>
      )}
    </>
  );
}
