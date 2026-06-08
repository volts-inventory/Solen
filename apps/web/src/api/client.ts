// Minimal typed fetch wrapper for the Solen backend API.
//
// Auth: every operator call carries `X-Org-Token`. The token lives in
// localStorage (the SPA is single-tenant in any given browser tab) and is
// injected here so call sites never deal with headers directly.
//
// Errors: any non-2xx response throws `ApiError` so callers can `try`/
// `catch` instead of inspecting `Response` themselves. The body is parsed
// best-effort — a Pydantic 422 has a structured `detail`, a 401 has a
// short string, and a network failure has no body at all.

import type {
  Agent,
  AgentDossier,
  AgentList,
  AlertDetail,
  AlertList,
  AlertSavedView,
  AlertSavedViewList,
  CoalesceWindow,
  Probe,
  ProbeList,
  QuietHours,
  RetentionSettings,
  Stats,
  StatsTimeseries,
  SuppressionRule,
  SuppressionRuleInput,
  SuppressionRuleList,
  SuppressionRulePreview,
  WebhookTestResult,
  Whoami,
} from './types';

// SECURITY TRADEOFF: the org token authorises destructive actions (kill,
// quarantine, decommission) and lives in localStorage so a refresh keeps the
// session. localStorage is readable by any script on this origin, so a single
// XSS injection = token exfiltration. We mitigate at the edges (strict CSP in
// index.html locking script/connect sources; see the meta tags there) but the
// real hardening is httpOnly-cookie auth, where the token is never visible to
// JS. That requires backend changes (CSRF protection, cookie issuance) and is
// intentionally out of scope here; this is an accepted tradeoff for the
// self-hosted operator console. Keep the CSP tight and avoid injecting
// untrusted HTML anywhere in the app.
const TOKEN_STORAGE_KEY = 'solen.org_token';

export class ApiError extends Error {
  status: number;
  body: unknown;
  constructor(status: number, message: string, body: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

// True when an error is the DOMException thrown by fetch when its AbortSignal
// fires. Callers abort in-flight requests on unmount / filter changes and use
// this to swallow the resulting rejection instead of surfacing it as an error.
export function isAbortError(e: unknown): boolean {
  return e instanceof DOMException && e.name === 'AbortError';
}

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) localStorage.setItem(TOKEN_STORAGE_KEY, token);
  else localStorage.removeItem(TOKEN_STORAGE_KEY);
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  query?: Record<string, string | number | boolean | undefined | null>;
  signal?: AbortSignal;
}

// FastAPI/Pydantic 422 responses carry `detail` as an array of validation
// error objects (`[{loc, msg, type}, …]`); 401/permission errors carry a
// plain string. `String(detail)` on the array form renders "[object Object]",
// so normalise both shapes into something an operator can read.
function formatDetail(detail: unknown): string {
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    const parts = detail
      .map((item) => {
        if (item && typeof item === 'object') {
          const obj = item as { loc?: unknown; msg?: unknown };
          const loc = Array.isArray(obj.loc) ? obj.loc.join('.') : undefined;
          const msg = typeof obj.msg === 'string' ? obj.msg : undefined;
          if (loc && msg) return `${loc}: ${msg}`;
          if (msg) return msg;
        }
        return typeof item === 'string' ? item : JSON.stringify(item);
      })
      .filter(Boolean);
    if (parts.length > 0) return parts.join('; ');
  }
  if (detail && typeof detail === 'object') {
    const msg = (detail as { msg?: unknown }).msg;
    if (typeof msg === 'string') return msg;
    return JSON.stringify(detail);
  }
  return String(detail);
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const token = getStoredToken();
  const url = new URL(path, window.location.origin);
  if (opts.query) {
    for (const [k, v] of Object.entries(opts.query)) {
      if (v === undefined || v === null || v === '') continue;
      url.searchParams.set(k, String(v));
    }
  }
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (token) headers['X-Org-Token'] = token;
  let body: string | undefined;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  const res = await fetch(url.toString(), {
    method: opts.method ?? 'GET',
    headers,
    body,
    signal: opts.signal,
  });
  if (res.status === 204) return undefined as T;
  let parsed: unknown = null;
  const text = await res.text();
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }
  if (!res.ok) {
    const rawDetail =
      parsed && typeof parsed === 'object' && 'detail' in parsed
        ? (parsed as { detail: unknown }).detail
        : undefined;
    const detail =
      (rawDetail !== undefined ? formatDetail(rawDetail) : res.statusText) ||
      `HTTP ${res.status}`;
    throw new ApiError(res.status, detail, parsed);
  }
  return parsed as T;
}

// Probe the org token by hitting a cheap, org-scoped endpoint. Returns
// true on 2xx, false on 401/403 — any other failure (network, 500)
// re-throws so the caller can surface "backend down" distinctly.
export async function probeToken(token: string): Promise<boolean> {
  const res = await fetch('/v1/admin/stats', {
    headers: { 'X-Org-Token': token, Accept: 'application/json' },
  });
  if (res.status === 401 || res.status === 403) return false;
  if (!res.ok) throw new ApiError(res.status, `probe failed: ${res.status}`, null);
  return true;
}

export const api = {
  stats: (signal?: AbortSignal) => request<Stats>('/v1/admin/stats', { signal }),
  statsTimeseries: (hours: number, signal?: AbortSignal) =>
    request<StatsTimeseries>('/v1/admin/stats/timeseries', { query: { hours }, signal }),

  listAgents: (params: { limit?: number; offset?: number; tag?: string } = {}) =>
    request<AgentList>('/v1/agents', { query: params }),
  agentDossier: (id: string, signal?: AbortSignal) =>
    request<AgentDossier>(`/v1/admin/agents/${encodeURIComponent(id)}/dossier`, { signal }),
  decommissionAgent: (id: string) =>
    request<Agent>(`/v1/admin/agents/${encodeURIComponent(id)}/decommission`, {
      method: 'POST',
    }),

  listAlerts: (
    params: {
      limit?: number;
      offset?: number;
      kind?: string;
      severity?: string;
      state?: string;
      agent_id?: string;
      q?: string;
      assignee?: string;
    } = {},
    signal?: AbortSignal,
  ) => {
    // Empty string is a meaningful "unassigned" filter; the generic
    // `request` helper drops empty values, so we pass it through a side channel.
    const { assignee, ...rest } = params;
    const path =
      assignee === '' ? '/v1/admin/alerts?assignee=' : '/v1/admin/alerts';
    return request<AlertList>(path, {
      query: { ...rest, ...(assignee ? { assignee } : {}) },
      signal,
    });
  },
  alertDetail: (id: string, signal?: AbortSignal) =>
    request<AlertDetail>(`/v1/admin/alerts/${encodeURIComponent(id)}`, { signal }),
  setAlertState: (id: string, state: string) =>
    request<unknown>(`/v1/admin/alerts/${encodeURIComponent(id)}/state`, {
      method: 'PATCH',
      body: { state },
    }),
  setAlertNote: (id: string, note: string | null) =>
    request<unknown>(`/v1/admin/alerts/${encodeURIComponent(id)}/note`, {
      method: 'PATCH',
      body: { note },
    }),
  setAlertAssignee: (id: string, assignee: string | null) =>
    request<unknown>(`/v1/admin/alerts/${encodeURIComponent(id)}/assignee`, {
      method: 'PATCH',
      body: { assignee },
    }),

  bulkAgentTags: (agentIds: string[], tag: string, op: 'add' | 'remove') =>
    request<{ updated: number; missing: string[] }>('/v1/admin/agents/tags/bulk', {
      method: 'PATCH',
      body: { agent_ids: agentIds, tag, op },
    }),
  bulkAlertState: (ids: string[], state: string) =>
    request<{ updated: number; missing: string[] }>('/v1/admin/alerts/state', {
      method: 'PATCH',
      body: { ids, state },
    }),

  listSuppressionRules: (signal?: AbortSignal) =>
    request<SuppressionRuleList>('/v1/admin/suppression_rules', { signal }),
  createSuppressionRule: (body: SuppressionRuleInput) =>
    request<SuppressionRule>('/v1/admin/suppression_rules', {
      method: 'POST',
      body,
    }),
  previewSuppressionRule: (rule: SuppressionRuleInput, hours = 24) =>
    request<SuppressionRulePreview>('/v1/admin/suppression_rules/preview', {
      method: 'POST',
      body: { rule, hours },
    }),
  deleteSuppressionRule: (id: number) =>
    request<void>(`/v1/admin/suppression_rules/${id}`, { method: 'DELETE' }),

  whoami: (signal?: AbortSignal) => request<Whoami>('/v1/admin/whoami', { signal }),

  listAlertViews: (signal?: AbortSignal) =>
    request<AlertSavedViewList>('/v1/admin/alert_views', { signal }),
  createAlertView: (body: { name: string; query: string }) =>
    request<AlertSavedView>('/v1/admin/alert_views', { method: 'POST', body }),
  deleteAlertView: (id: number) =>
    request<void>(`/v1/admin/alert_views/${id}`, { method: 'DELETE' }),
  testWebhook: (severity: string = 'high') =>
    request<WebhookTestResult>('/v1/admin/webhook/test', {
      method: 'POST',
      body: { severity },
    }),

  getQuietHours: (signal?: AbortSignal) =>
    request<QuietHours>('/v1/admin/quiet_hours', { signal }),
  setQuietHours: (body: QuietHours) =>
    request<QuietHours>('/v1/admin/quiet_hours', { method: 'PUT', body }),

  getCoalesceWindow: (signal?: AbortSignal) =>
    request<CoalesceWindow>('/v1/admin/coalesce_window', { signal }),
  setCoalesceWindow: (body: CoalesceWindow) =>
    request<CoalesceWindow>('/v1/admin/coalesce_window', { method: 'PUT', body }),

  getRetention: (signal?: AbortSignal) =>
    request<RetentionSettings>('/v1/admin/retention', { signal }),
  setRetention: (body: RetentionSettings) =>
    request<RetentionSettings>('/v1/admin/retention', { method: 'PUT', body }),
  runRetention: () =>
    request<{ count: number; results: unknown[] }>('/v1/admin/retention/run', {
      method: 'POST',
    }),

  enqueueProbe: (
    agentId: string,
    body: {
      kind: string;
      params?: Record<string, unknown>;
      ttl_secs?: number;
      confirm?: boolean;
    },
  ) =>
    request<Probe>(`/v1/admin/agents/${encodeURIComponent(agentId)}/probes`, {
      method: 'POST',
      body,
    }),
  listAgentProbes: (
    agentId: string,
    params: { limit?: number; status?: string } = {},
  ) =>
    request<ProbeList>(`/v1/admin/agents/${encodeURIComponent(agentId)}/probes`, {
      query: params,
    }),
  getProbe: (probeId: string) =>
    request<Probe>(`/v1/admin/probes/${encodeURIComponent(probeId)}`),
};
