// Live-inspection surface on the agent dossier.
//
// Each button enqueues a probe on the backend; we then poll the probe
// detail endpoint until it lands in a terminal state (or hits a
// soft timeout). Mutating actions live in their own form sub-panels
// so a misclick on a read-only probe button can never ship a kill
// order — every action requires explicit param entry + confirm.

import { useCallback, useEffect, useRef, useState } from 'react';

import { ApiError, api } from '../api/client';
import type { Probe, ProbeKind } from '../api/types';
import { ErrorBanner } from './ErrorBanner';
import { formatDateTime, shortId } from '../format';

const POLL_INTERVAL_MS = 1500;
const POLL_TIMEOUT_MS = 60_000;

type ActiveProbe = {
  id: string;
  kind: string;
  status: string;
  startedAt: number;
};

interface Props {
  agentId: string;
}

export function InspectPanel({ agentId }: Props) {
  const [activeProbe, setActiveProbe] = useState<ActiveProbe | null>(null);
  const [latestResult, setLatestResult] = useState<Probe | null>(null);
  const [history, setHistory] = useState<Probe[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busyKind, setBusyKind] = useState<string | null>(null);
  // Ticks once a second while a probe is in flight so the "elapsed Ns" readout
  // counts up live instead of freezing at its mount value.
  const [now, setNow] = useState(() => Date.now());
  const pollTimer = useRef<number | null>(null);
  // The currently-mounted agent. Captured by in-flight pollers so a probe
  // result for a previous agent can't be written into the new agent's panel
  // when the dossier route param changes under a running poll chain.
  const currentAgentId = useRef(agentId);

  const refreshHistory = useCallback(async () => {
    try {
      const list = await api.listAgentProbes(agentId, { limit: 25 });
      if (currentAgentId.current !== agentId) return;
      setHistory(list.items);
    } catch (e) {
      if (currentAgentId.current === agentId) setError(e);
    }
  }, [agentId]);

  // History rows come from the LIST endpoint, which may omit the full
  // result/error payload — fetch the single probe so ProbeResultView renders
  // the real card instead of an empty one (mirrors the poll path). The list
  // row is shown immediately as a fallback, then upgraded on success; a fetch
  // failure leaves the fallback in place rather than surfacing an error.
  const showHistoryProbe = useCallback(
    async (p: Probe) => {
      const forAgent = agentId;
      setError(null);
      setLatestResult(p);
      try {
        const full = await api.getProbe(p.id);
        if (currentAgentId.current !== forAgent) return;
        setLatestResult(full);
      } catch {
        // Keep the list-row fallback; nothing actionable to surface.
      }
    },
    [agentId],
  );

  // When the agent changes, stop any in-flight poll and reset the panel so we
  // never show a previous agent's probe/result against the new one.
  useEffect(() => {
    currentAgentId.current = agentId;
    stopPolling();
    setActiveProbe(null);
    setLatestResult(null);
    setBusyKind(null);
    setError(null);
    setHistory(null);
    refreshHistory();
    return () => {
      stopPolling();
    };
    // stopPolling is stable (no deps); refreshHistory changes with agentId.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agentId]);

  // Drive the live elapsed counter only while a probe is active; the interval
  // is torn down when it clears or the component unmounts.
  useEffect(() => {
    if (!activeProbe) return;
    setNow(Date.now());
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [activeProbe]);

  function stopPolling() {
    if (pollTimer.current !== null) {
      window.clearTimeout(pollTimer.current);
      pollTimer.current = null;
    }
  }

  function pollProbe(probeId: string, startedAt: number, forAgent: string) {
    stopPolling();
    pollTimer.current = window.setTimeout(async () => {
      try {
        const probe = await api.getProbe(probeId);
        // The dossier may have switched to a different agent mid-poll — drop
        // this result rather than writing it into the new agent's panel.
        if (currentAgentId.current !== forAgent) return;
        if (probe.status === 'completed' || probe.status === 'failed' || probe.status === 'expired') {
          setActiveProbe(null);
          setLatestResult(probe);
          setBusyKind(null);
          refreshHistory();
          return;
        }
        if (Date.now() - startedAt > POLL_TIMEOUT_MS) {
          setActiveProbe(null);
          setBusyKind(null);
          setError(new Error(`Probe ${probeId} did not complete within ${POLL_TIMEOUT_MS / 1000}s.`));
          refreshHistory();
          return;
        }
        setActiveProbe({ id: probeId, kind: probe.kind, status: probe.status, startedAt });
        pollProbe(probeId, startedAt, forAgent);
      } catch (e) {
        if (currentAgentId.current !== forAgent) return;
        setActiveProbe(null);
        setBusyKind(null);
        setError(e);
      }
    }, POLL_INTERVAL_MS);
  }

  async function trigger(kind: ProbeKind, params: Record<string, unknown> = {}, opts: { confirm?: boolean } = {}) {
    setBusyKind(kind);
    setError(null);
    setLatestResult(null);
    try {
      const enqueued = await api.enqueueProbe(agentId, {
        kind,
        params,
        confirm: opts.confirm,
      });
      const startedAt = Date.now();
      setActiveProbe({ id: enqueued.id, kind: enqueued.kind, status: enqueued.status, startedAt });
      refreshHistory();
      pollProbe(enqueued.id, startedAt, agentId);
    } catch (e) {
      setBusyKind(null);
      if (e instanceof ApiError && e.status === 409) {
        setError(new Error('This agent is decommissioned and cannot be probed.'));
      } else {
        setError(e);
      }
    }
  }

  return (
    <section style={{ marginTop: 28 }}>
      <h2 style={{ marginTop: 0 }}>Inspect</h2>
      <p className="muted" style={{ fontSize: 13 }}>
        Read-only probes show what the host is doing right now. Actions are
        mutating — they require an explicit confirm step and are recorded in the
        audit log. The agent picks up probes on its next tick (default 30s).
      </p>
      <ErrorBanner error={error} />

      <div className="filters" style={{ marginTop: 8 }}>
        <button onClick={() => trigger('probe.processes')} disabled={!!busyKind}>
          Processes
        </button>
        <button onClick={() => trigger('probe.connections')} disabled={!!busyKind}>
          Connections
        </button>
        <button onClick={() => trigger('probe.listening_ports')} disabled={!!busyKind}>
          Listening ports
        </button>
        <button onClick={() => trigger('probe.system')} disabled={!!busyKind} className="secondary">
          System summary
        </button>
        <button onClick={() => trigger('probe.self_check')} disabled={!!busyKind} className="secondary">
          Agent self-check
        </button>
      </div>

      {activeProbe && (
        <div className="card" style={{ marginTop: 16 }}>
          <div className="muted" style={{ fontSize: 13 }}>
            Probe <code>{activeProbe.kind}</code> in flight (id{' '}
            <code>{shortId(activeProbe.id)}</code>) · status <code>{activeProbe.status}</code> ·
            elapsed {Math.max(0, Math.round((now - activeProbe.startedAt) / 1000))}s
          </div>
        </div>
      )}

      {latestResult && (
        <div className="card" style={{ marginTop: 16 }}>
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <div>
              <strong>{latestResult.kind}</strong>{' '}
              <span className={`pill ${latestResult.status === 'completed' ? '' : ''}`}>
                {latestResult.status}
              </span>{' '}
              <span className="muted" style={{ fontSize: 12 }}>
                completed {formatDateTime(latestResult.completed_at)}
              </span>
            </div>
            <button className="secondary" onClick={() => setLatestResult(null)}>
              Dismiss
            </button>
          </div>
          {latestResult.error && (
            <div className="error" style={{ marginTop: 12 }}>{latestResult.error}</div>
          )}
          {latestResult.result && <ProbeResultView probe={latestResult} />}
        </div>
      )}

      <ActionsPanel agentId={agentId} disabled={!!busyKind} onEnqueued={(id, kind) => {
        const startedAt = Date.now();
        setActiveProbe({ id, kind, status: 'pending', startedAt });
        setBusyKind(kind);
        refreshHistory();
        pollProbe(id, startedAt, agentId);
      }} onError={setError} />

      <h2>Probe history <span className="pill">{history?.length ?? 0}</span></h2>
      {history === null ? (
        <div className="empty">Loading…</div>
      ) : history.length === 0 ? (
        <div className="empty">No probes have run on this agent yet.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Requested</th>
              <th>Kind</th>
              <th>Status</th>
              <th>Completed</th>
              <th>By</th>
              <th>ID</th>
            </tr>
          </thead>
          <tbody>
            {history.map((p) => (
              <tr
                key={p.id}
                style={{ cursor: 'pointer' }}
                onClick={() => {
                  showHistoryProbe(p);
                }}
              >
                <td>{formatDateTime(p.requested_at)}</td>
                <td><code>{p.kind}</code></td>
                <td><code>{p.status}</code></td>
                <td>{p.completed_at ? formatDateTime(p.completed_at) : '—'}</td>
                <td>{p.requested_by}</td>
                <td><code>{shortId(p.id)}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

// The probe `result` is untrusted JSON from the agent/backend. Coerce the
// shapes we render defensively so a malformed payload (missing/renamed keys,
// wrong types) falls back to a readable view instead of white-screening the
// dossier.
function asRows(value: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (r): r is Record<string, unknown> => typeof r === 'object' && r !== null,
  );
}

function asCount(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function asLimit(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function ProbeResultView({ probe }: { probe: Probe }) {
  const result = probe.result;
  if (!result || typeof result !== 'object') return null;
  const r = result as Record<string, unknown>;
  switch (probe.kind) {
    case 'probe.processes': {
      const rows = asRows(r.processes);
      return <ProcessTable rows={rows} count={asCount(r.count, rows.length)} limit={asLimit(r.limit)} />;
    }
    case 'probe.connections': {
      const rows = asRows(r.connections);
      return <ConnectionTable rows={rows} count={asCount(r.count, rows.length)} limit={asLimit(r.limit)} />;
    }
    case 'probe.listening_ports': {
      const rows = asRows(r.listening);
      return <ConnectionTable rows={rows} count={asCount(r.count, rows.length)} listeningOnly />;
    }
    case 'probe.system':
      return <RawJson value={result} />;
    case 'probe.self_check':
      return <RawJson value={result} />;
    default:
      return <RawJson value={result} />;
  }
}

function ProcessTable({ rows, count, limit }: { rows: Array<Record<string, unknown>>; count: number; limit?: number }) {
  if (!rows || rows.length === 0) return <div className="empty">No processes returned.</div>;
  return (
    <>
      <p className="muted" style={{ fontSize: 12 }}>
        {count} processes{limit ? ` (capped at ${limit})` : ''}. Sorted by RSS descending.
      </p>
      <div style={{ maxHeight: 480, overflow: 'auto' }}>
        <table>
          <thead>
            <tr>
              <th>PID</th>
              <th>PPID</th>
              <th>Name</th>
              <th>User</th>
              <th>RSS (MB)</th>
              <th>CPU%</th>
              <th>Cmd</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i}>
                <td>{String(r.pid ?? '—')}</td>
                <td>{String(r.ppid ?? '—')}</td>
                <td><code>{String(r.name ?? '—')}</code></td>
                <td>{String(r.username ?? '—')}</td>
                <td>{String(r.rss_mb ?? '—')}</td>
                <td>{String(r.cpu_percent ?? '—')}</td>
                <td style={{ maxWidth: 360, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={String(r.cmdline ?? '')}>
                  <code>{String(r.cmdline ?? '—')}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function ConnectionTable({
  rows,
  count,
  limit,
  listeningOnly,
}: {
  rows: Array<Record<string, unknown>>;
  count: number;
  limit?: number;
  listeningOnly?: boolean;
}) {
  if (!rows || rows.length === 0) return <div className="empty">No {listeningOnly ? 'listening sockets' : 'connections'}.</div>;
  return (
    <>
      <p className="muted" style={{ fontSize: 12 }}>
        {count}{limit ? ` (capped at ${limit})` : ''}.
      </p>
      <div style={{ maxHeight: 480, overflow: 'auto' }}>
        <table>
          <thead>
            <tr>
              <th>Local</th>
              <th>Remote</th>
              <th>Status</th>
              <th>PID</th>
              <th>Family</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i}>
                <td><code>{String(r.laddr ?? '—')}</code></td>
                <td><code>{String(r.raddr ?? '—')}</code></td>
                <td>{String(r.status ?? '—')}</td>
                <td>{String(r.pid ?? '—')}</td>
                <td><code>{String(r.family ?? '—')}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function RawJson({ value }: { value: unknown }) {
  return (
    <pre
      style={{
        background: 'var(--panel-2)',
        border: '1px solid var(--border)',
        borderRadius: 4,
        padding: 12,
        marginTop: 8,
        maxHeight: 480,
        overflow: 'auto',
        fontSize: 12,
      }}
    >
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}

function ActionsPanel({
  agentId,
  disabled,
  onEnqueued,
  onError,
}: {
  agentId: string;
  disabled: boolean;
  onEnqueued: (probeId: string, kind: ProbeKind) => void;
  onError: (e: unknown) => void;
}) {
  const [killPid, setKillPid] = useState('');
  const [killBusy, setKillBusy] = useState(false);
  const [killDryRun, setKillDryRun] = useState(true);
  const [quarantinePath, setQuarantinePath] = useState('');
  const [quarantineHash, setQuarantineHash] = useState('');
  const [quarantineBusy, setQuarantineBusy] = useState(false);
  const [quarantineDryRun, setQuarantineDryRun] = useState(true);

  async function onKill() {
    const pid = Number(killPid);
    if (!Number.isFinite(pid) || pid <= 1) {
      onError(new Error('PID must be an integer greater than 1.'));
      return;
    }
    if (!killDryRun && !window.confirm(`Send SIGTERM to PID ${pid} on this host?`)) return;
    setKillBusy(true);
    onError(null);
    try {
      const probe = await api.enqueueProbe(agentId, {
        kind: 'action.kill_pid',
        params: { pid, ...(killDryRun ? { dry_run: true } : {}) },
        confirm: true,
      });
      onEnqueued(probe.id, 'action.kill_pid');
    } catch (e) {
      onError(e);
    } finally {
      setKillBusy(false);
    }
  }

  async function onQuarantine() {
    const path = quarantinePath.trim();
    if (!path) {
      onError(new Error('Path is required.'));
      return;
    }
    if (!quarantineDryRun && !window.confirm(`Quarantine ${path} on this host?`)) return;
    setQuarantineBusy(true);
    onError(null);
    try {
      const probe = await api.enqueueProbe(agentId, {
        kind: 'action.quarantine_file',
        params: {
          path,
          ...(quarantineHash.trim() ? { expected_sha256: quarantineHash.trim() } : {}),
          ...(quarantineDryRun ? { dry_run: true } : {}),
        },
        confirm: true,
      });
      onEnqueued(probe.id, 'action.quarantine_file');
    } catch (e) {
      onError(e);
    } finally {
      setQuarantineBusy(false);
    }
  }

  return (
    <section style={{ marginTop: 24 }}>
      <h2 style={{ marginTop: 0, fontSize: 14, color: 'var(--muted)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
        Actions (mutating · audited)
      </h2>
      <div className="filters">
        <label className="inline">
          <span>Kill PID</span>
          <input
            type="number"
            min={2}
            value={killPid}
            onChange={(e) => setKillPid(e.target.value)}
            placeholder="e.g. 12345"
            style={{ width: 140 }}
          />
        </label>
        <label className="inline" style={{ flexDirection: 'row' }}>
          <input
            type="checkbox"
            checked={killDryRun}
            onChange={(e) => setKillDryRun(e.target.checked)}
          />
          <span style={{ marginLeft: 6 }}>Dry run</span>
        </label>
        <button
          onClick={onKill}
          disabled={disabled || killBusy || !killPid.trim()}
          className="secondary"
        >
          {killBusy ? 'Sending…' : killDryRun ? 'Preview kill' : 'SIGTERM'}
        </button>
      </div>
      <div className="filters">
        <label className="inline" style={{ minWidth: 280 }}>
          <span>Quarantine file path</span>
          <input
            value={quarantinePath}
            onChange={(e) => setQuarantinePath(e.target.value)}
            placeholder="/tmp/suspicious.bin"
          />
        </label>
        <label className="inline" style={{ minWidth: 280 }}>
          <span>Expected SHA-256 (optional)</span>
          <input
            value={quarantineHash}
            onChange={(e) => setQuarantineHash(e.target.value)}
            placeholder="hex digest — verifies before move"
          />
        </label>
        <label className="inline" style={{ flexDirection: 'row' }}>
          <input
            type="checkbox"
            checked={quarantineDryRun}
            onChange={(e) => setQuarantineDryRun(e.target.checked)}
          />
          <span style={{ marginLeft: 6 }}>Dry run</span>
        </label>
        <button
          onClick={onQuarantine}
          disabled={disabled || quarantineBusy || !quarantinePath.trim()}
          className="secondary"
        >
          {quarantineBusy ? 'Sending…' : quarantineDryRun ? 'Preview quarantine' : 'Quarantine'}
        </button>
      </div>
    </section>
  );
}
