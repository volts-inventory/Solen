import { FormEvent, useEffect, useState } from 'react';

import { api, isAbortError } from '../api/client';
import type {
  AlertState,
  CoalesceWindow,
  QuietHours,
  RetentionSettings,
  SuppressionRule,
  SuppressionRuleInput,
  SuppressionRulePreview,
  WebhookTestResult,
  Whoami,
} from '../api/types';
import { ErrorBanner } from '../components/ErrorBanner';
import { formatDate, formatDateTime } from '../format';

const SEVERITIES = ['', 'info', 'low', 'medium', 'high', 'critical'];
const STATES: AlertState[] = ['suppressed', 'acked', 'resolved', 'new'];

export function SettingsPage() {
  return (
    <>
      <h1>Settings</h1>
      <WhoamiPanel />
      <RetentionPanel />
      <QuietHoursPanel />
      <CoalesceWindowPanel />
      <WebhookTestPanel />
      <SuppressionRulesPanel />
    </>
  );
}

function WhoamiPanel() {
  const [data, setData] = useState<Whoami | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    const controller = new AbortController();
    api
      .whoami(controller.signal)
      .then(setData)
      .catch((e) => {
        if (!isAbortError(e)) setError(e);
      });
    return () => controller.abort();
  }, []);

  if (!data) {
    return (
      <section style={{ marginTop: 8 }}>
        <ErrorBanner error={error} />
        {!error && <p className="muted" style={{ fontSize: 13 }}>Loading org info…</p>}
      </section>
    );
  }

  return (
    <section style={{ marginTop: 8 }}>
      <h2 style={{ marginTop: 0 }}>Signed in as</h2>
      <p style={{ marginTop: 0 }}>
        <strong>{data.org_name}</strong>{' '}
        <span className="muted" style={{ fontSize: 12 }}>(id {data.org_id})</span>
      </p>
      <p className="muted" style={{ fontSize: 13 }}>
        {data.agent_count} agents
        {data.decommissioned_agent_count > 0 ? ` · ${data.decommissioned_agent_count} decommissioned` : ''}
        {data.has_grace_token && data.grace_expires_at
          ? ` · previous token valid until ${formatDateTime(data.grace_expires_at)}`
          : ''}
      </p>
    </section>
  );
}

function WebhookTestPanel() {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<WebhookTestResult | null>(null);
  const [error, setError] = useState<unknown>(null);

  async function onClick() {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.testWebhook('high'));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section style={{ marginTop: 28 }}>
      <h2 style={{ marginTop: 0 }}>Webhook test</h2>
      <p className="muted" style={{ fontSize: 13 }}>
        Send a synthetic alert (<code>kind=solen.webhook_test</code>) through the real
        webhook dispatcher. Useful for verifying Slack / HMAC integrations end-to-end.
      </p>
      <ErrorBanner error={error} />
      <div className="filters">
        <button onClick={onClick} disabled={busy} className="secondary">
          {busy ? 'Sending…' : 'Send test alert'}
        </button>
        {result && (
          <span className="muted" style={{ fontSize: 12 }}>
            {result.delivered
              ? 'Receiver returned 2xx.'
              : result.skipped_reason === 'no_webhook_url'
              ? 'No SOLEN_WEBHOOK_URL configured on the backend.'
              : 'Delivery failed — check backend logs.'}
          </span>
        )}
      </div>
    </section>
  );
}

function CoalesceWindowPanel() {
  const [data, setData] = useState<CoalesceWindow | null>(null);
  const [draft, setDraft] = useState<string>('');
  const [error, setError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    api
      .getCoalesceWindow(controller.signal)
      .then((res) => {
        setData(res);
        setDraft(res.coalesce_window_secs?.toString() ?? '');
      })
      .catch((e) => {
        if (!isAbortError(e)) setError(e);
      });
    return () => controller.abort();
  }, []);

  async function onSubmit(ev: FormEvent<HTMLFormElement>) {
    ev.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const value = draft.trim() === '' ? null : Number(draft);
      const next = await api.setCoalesceWindow({ coalesce_window_secs: value });
      setData(next);
      setDraft(next.coalesce_window_secs?.toString() ?? '');
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  }

  async function onClear() {
    setSaving(true);
    setError(null);
    try {
      const next = await api.setCoalesceWindow({ coalesce_window_secs: null });
      setData(next);
      setDraft('');
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  }

  return (
    <section style={{ marginTop: 28 }}>
      <h2 style={{ marginTop: 0 }}>Alert coalesce window</h2>
      <p className="muted" style={{ fontSize: 13 }}>
        How long an open alert keeps accepting repeat occurrences before a
        fresh row is created. Empty = global default (24h). Range 60s..30d.
      </p>
      <ErrorBanner error={error} />
      <form className="filters" onSubmit={onSubmit}>
        <label className="inline">
          <span>Window (seconds)</span>
          <input
            type="number"
            min={60}
            max={60 * 60 * 24 * 30}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="e.g. 3600"
            style={{ width: 160 }}
          />
        </label>
        <button type="submit" disabled={saving}>
          {saving ? 'Saving…' : 'Save'}
        </button>
        <button type="button" className="secondary" onClick={onClear} disabled={saving}>
          Use default
        </button>
        {data && data.coalesce_window_secs === null && (
          <span className="muted" style={{ fontSize: 12 }}>Currently using default (24h).</span>
        )}
      </form>
    </section>
  );
}

function RetentionPanel() {
  const [data, setData] = useState<RetentionSettings | null>(null);
  const [draft, setDraft] = useState<string>('');
  const [error, setError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);
  const [running, setRunning] = useState(false);
  const [runResult, setRunResult] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    api
      .getRetention(controller.signal)
      .then((res) => {
        setData(res);
        setDraft(res.alert_retention_days?.toString() ?? '');
      })
      .catch((e) => {
        if (!isAbortError(e)) setError(e);
      });
    return () => controller.abort();
  }, []);

  async function onSave(ev: FormEvent<HTMLFormElement>) {
    ev.preventDefault();
    setError(null);
    // The min/max attrs don't constrain typed/pasted input, so validate and
    // clamp here before sending. Empty = disabled (null).
    let value: number | null = null;
    if (draft.trim() !== '') {
      const parsed = Number(draft);
      if (!Number.isFinite(parsed) || !Number.isInteger(parsed) || parsed < 1) {
        setError(new Error('Retention must be a whole number of days greater than 0, or empty to keep forever.'));
        return;
      }
      value = Math.min(parsed, 3650);
    }
    setSaving(true);
    try {
      const next = await api.setRetention({ alert_retention_days: value });
      setData(next);
      setDraft(next.alert_retention_days?.toString() ?? '');
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  }

  async function onRun() {
    setRunning(true);
    setError(null);
    setRunResult(null);
    try {
      const result = await api.runRetention();
      setRunResult(`Swept ${result.count} org${result.count === 1 ? '' : 's'}.`);
    } catch (e) {
      setError(e);
    } finally {
      setRunning(false);
    }
  }

  return (
    <section style={{ marginTop: 28 }}>
      <h2 style={{ marginTop: 0 }}>Retention</h2>
      <p className="muted" style={{ fontSize: 13 }}>
        How many days of alert history this org keeps. Empty = keep forever.
        The background scheduler prunes anything older on a configurable
        interval; the manual sweep below runs the same code immediately.
      </p>
      <ErrorBanner error={error} />
      <form className="filters" onSubmit={onSave}>
        <label className="inline">
          <span>Retention (days)</span>
          <input
            type="number"
            min={1}
            max={3650}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="e.g. 90"
            style={{ width: 120 }}
          />
        </label>
        <button type="submit" disabled={saving}>
          {saving ? 'Saving…' : 'Save'}
        </button>
        <button type="button" className="secondary" onClick={onRun} disabled={running}>
          {running ? 'Sweeping…' : 'Run sweep now'}
        </button>
        {data && data.alert_retention_days === null && (
          <span className="muted" style={{ fontSize: 12 }}>Currently disabled.</span>
        )}
        {runResult && <span className="muted" style={{ fontSize: 12 }}>{runResult}</span>}
      </form>
    </section>
  );
}

function QuietHoursPanel() {
  const [data, setData] = useState<QuietHours | null>(null);
  const [draftStart, setDraftStart] = useState<string>('');
  const [draftEnd, setDraftEnd] = useState<string>('');
  const [error, setError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    api
      .getQuietHours(controller.signal)
      .then((res) => {
        setData(res);
        setDraftStart(res.start?.toString() ?? '');
        setDraftEnd(res.end?.toString() ?? '');
      })
      .catch((e) => {
        if (!isAbortError(e)) setError(e);
      });
    return () => controller.abort();
  }, []);

  // Parse an hour field: empty -> null; otherwise must be an integer 0..23.
  // Returns `undefined` to signal an invalid value the caller should reject.
  function parseHour(raw: string): number | null | undefined {
    if (raw.trim() === '') return null;
    const n = Number(raw);
    if (!Number.isFinite(n) || !Number.isInteger(n) || n < 0 || n > 23) {
      return undefined;
    }
    return n;
  }

  async function onSubmit(ev: FormEvent<HTMLFormElement>) {
    ev.preventDefault();
    setError(null);
    const start = parseHour(draftStart);
    const end = parseHour(draftEnd);
    if (start === undefined || end === undefined) {
      setError(new Error('Quiet hours must be whole numbers between 0 and 23 (or empty to disable).'));
      return;
    }
    if ((start === null) !== (end === null)) {
      setError(new Error('Set both start and end hours, or leave both empty to disable.'));
      return;
    }
    setSaving(true);
    try {
      const next = await api.setQuietHours({ start, end });
      setData(next);
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  }

  async function onClear() {
    setSaving(true);
    setError(null);
    try {
      const next = await api.setQuietHours({ start: null, end: null });
      setData(next);
      setDraftStart('');
      setDraftEnd('');
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  }

  return (
    <section style={{ marginTop: 28 }}>
      <h2 style={{ marginTop: 0 }}>Webhook quiet hours</h2>
      <p className="muted" style={{ fontSize: 13 }}>
        UTC hours (0..23). While inside the window, only <code>critical</code>{' '}
        severity webhooks fire. <code>start &gt; end</code> wraps midnight
        (e.g. <code>22</code> → <code>7</code>).
      </p>
      <ErrorBanner error={error} />
      <form className="filters" onSubmit={onSubmit}>
        <label className="inline">
          <span>Start hour</span>
          <input
            type="number"
            min={0}
            max={23}
            value={draftStart}
            onChange={(e) => setDraftStart(e.target.value)}
            style={{ width: 80 }}
          />
        </label>
        <label className="inline">
          <span>End hour</span>
          <input
            type="number"
            min={0}
            max={23}
            value={draftEnd}
            onChange={(e) => setDraftEnd(e.target.value)}
            style={{ width: 80 }}
          />
        </label>
        <button type="submit" disabled={saving}>
          {saving ? 'Saving…' : 'Save'}
        </button>
        <button type="button" className="secondary" onClick={onClear} disabled={saving}>
          Disable
        </button>
        {data?.start === null && data?.end === null && (
          <span className="muted" style={{ fontSize: 12 }}>Currently disabled.</span>
        )}
      </form>
    </section>
  );
}

function SuppressionRulesPanel() {
  const [items, setItems] = useState<SuppressionRule[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [creating, setCreating] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [preview, setPreview] = useState<SuppressionRulePreview | null>(null);

  // Create form state.
  const [name, setName] = useState('');
  const [matchKind, setMatchKind] = useState('');
  const [matchSeverity, setMatchSeverity] = useState('');
  const [matchAgent, setMatchAgent] = useState('');
  const [matchPayload, setMatchPayload] = useState('');
  const [targetState, setTargetState] = useState<AlertState>('suppressed');
  const [reason, setReason] = useState('');

  function refresh(signal?: AbortSignal) {
    setItems(null);
    api
      .listSuppressionRules(signal)
      .then((res) => setItems(res.items))
      .catch((e) => {
        if (!isAbortError(e)) setError(e);
      });
  }

  useEffect(() => {
    const controller = new AbortController();
    refresh(controller.signal);
    return () => controller.abort();
  }, []);

  function ruleDraft(): SuppressionRuleInput {
    return {
      name: name.trim() || 'preview',
      match_kind: matchKind.trim() || null,
      match_severity: matchSeverity.trim() || null,
      match_agent_id: matchAgent.trim() || null,
      match_payload_substring: matchPayload.trim() || null,
      target_state: targetState,
      reason: reason.trim() || null,
      active: true,
    };
  }

  async function onPreview() {
    setPreviewing(true);
    setError(null);
    setPreview(null);
    try {
      const draft = ruleDraft();
      if (
        !draft.match_kind &&
        !draft.match_severity &&
        !draft.match_agent_id &&
        !draft.match_payload_substring
      ) {
        throw new Error('Add at least one match criterion before previewing.');
      }
      setPreview(await api.previewSuppressionRule(draft, 24));
    } catch (e) {
      setError(e);
    } finally {
      setPreviewing(false);
    }
  }

  async function onCreate(ev: FormEvent<HTMLFormElement>) {
    ev.preventDefault();
    setCreating(true);
    setError(null);
    try {
      await api.createSuppressionRule({
        name: name.trim(),
        match_kind: matchKind.trim() || null,
        match_severity: matchSeverity.trim() || null,
        match_agent_id: matchAgent.trim() || null,
        match_payload_substring: matchPayload.trim() || null,
        target_state: targetState,
        reason: reason.trim() || null,
        active: true,
      });
      setName('');
      setMatchKind('');
      setMatchSeverity('');
      setMatchAgent('');
      setMatchPayload('');
      setReason('');
      setPreview(null);
      refresh();
    } catch (e) {
      setError(e);
    } finally {
      setCreating(false);
    }
  }

  async function onDelete(rule: SuppressionRule) {
    if (!window.confirm(`Delete rule "${rule.name}"?`)) return;
    setError(null);
    try {
      await api.deleteSuppressionRule(rule.id);
      refresh();
    } catch (e) {
      setError(e);
    }
  }

  return (
    <section style={{ marginTop: 28 }}>
      <h2 style={{ marginTop: 0 }}>Suppression rules</h2>
      <p className="muted" style={{ fontSize: 13 }}>
        Auto-triage matching alerts at ingest time. At least one match
        criterion is required — empty matchers would swallow every alert.
      </p>
      <ErrorBanner error={error} />
      <form onSubmit={onCreate} style={{ marginBottom: 16 }}>
        <div className="filters">
          <label className="inline">
            <span>Name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} required />
          </label>
          <label className="inline">
            <span>Match kind</span>
            <input value={matchKind} onChange={(e) => setMatchKind(e.target.value)} />
          </label>
          <label className="inline">
            <span>Match severity</span>
            <select
              value={matchSeverity}
              onChange={(e) => setMatchSeverity(e.target.value)}
            >
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{s || 'any'}</option>
              ))}
            </select>
          </label>
          <label className="inline">
            <span>Match agent ID</span>
            <input value={matchAgent} onChange={(e) => setMatchAgent(e.target.value)} />
          </label>
          <label className="inline">
            <span>Payload contains</span>
            <input value={matchPayload} onChange={(e) => setMatchPayload(e.target.value)} />
          </label>
          <label className="inline">
            <span>Target state</span>
            <select
              value={targetState}
              onChange={(e) => setTargetState(e.target.value as AlertState)}
            >
              {STATES.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </label>
          <label className="inline" style={{ flex: 1, minWidth: 240 }}>
            <span>Reason (optional)</span>
            <input value={reason} onChange={(e) => setReason(e.target.value)} />
          </label>
          <button type="submit" disabled={creating || !name.trim()}>
            {creating ? 'Creating…' : 'Create rule'}
          </button>
          <button
            type="button"
            className="secondary"
            disabled={previewing}
            onClick={onPreview}
          >
            {previewing ? 'Previewing…' : 'Preview match (24h)'}
          </button>
        </div>
      </form>

      {preview && (
        <div className="card" style={{ marginBottom: 16 }}>
          <p style={{ marginTop: 0 }}>
            <strong>{preview.would_match}</strong> of {preview.scanned} alerts in the
            last 24h would have matched. Showing up to 25 samples.
          </p>
          {preview.sample.length === 0 ? (
            <p className="muted" style={{ fontSize: 13 }}>
              No matches — the rule won't transition anything yet.
            </p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Received</th>
                  <th>Kind</th>
                  <th>Severity</th>
                  <th>State</th>
                  <th>Agent</th>
                </tr>
              </thead>
              <tbody>
                {preview.sample.map((s) => (
                  <tr key={s.id}>
                    <td>{formatDateTime(s.received_at)}</td>
                    <td><code>{s.kind}</code></td>
                    <td><code>{s.severity}</code></td>
                    <td><code>{s.state}</code></td>
                    <td><code>{s.agent_id.slice(0, 8)}…</code></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {items === null ? (
        <div className="empty">Loading…</div>
      ) : items.length === 0 ? (
        <div className="empty">No suppression rules yet.</div>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Match</th>
              <th>Target state</th>
              <th>Reason</th>
              <th>Created</th>
              <th>Active</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map((rule) => {
              const matchers: string[] = [];
              if (rule.match_kind) matchers.push(`kind=${rule.match_kind}`);
              if (rule.match_severity) matchers.push(`severity=${rule.match_severity}`);
              if (rule.match_agent_id) matchers.push(`agent=${rule.match_agent_id.slice(0, 8)}…`);
              if (rule.match_payload_substring) matchers.push(`payload~"${rule.match_payload_substring}"`);
              return (
                <tr key={rule.id}>
                  <td>{rule.name}</td>
                  <td><code>{matchers.join(' & ') || '—'}</code></td>
                  <td><code>{rule.target_state}</code></td>
                  <td>{rule.reason || '—'}</td>
                  <td>{formatDate(rule.created_at)}</td>
                  <td>{rule.active ? 'yes' : 'no'}</td>
                  <td>
                    <button className="secondary" onClick={() => onDelete(rule)}>Delete</button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}
