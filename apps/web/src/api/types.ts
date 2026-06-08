// Types mirror the backend Pydantic schemas. Kept hand-written rather than
// generated so the SPA only knows the fields it actually renders — the API
// can grow new fields without breaking the build.

export interface Stats {
  alerts_24h_total: number;
  alerts_24h_by_severity: Record<string, number>;
  alerts_24h_by_state: Record<string, number>;
  agents_total: number;
  agents_online: number;
  agents_stale: number;
}

export interface StatsTimeseriesBucket {
  bucket_start: string;
  counts: Record<string, number>;
}

export interface StatsTimeseries {
  hours: number;
  buckets: StatsTimeseriesBucket[];
}

export interface Agent {
  id: string;
  org_id: number;
  hostname: string;
  os: string | null;
  policy_version: string | null;
  created_at: string;
  last_seen_at: string | null;
  tags: string[];
  decommissioned_at: string | null;
  risk_score: number | null;
  risk_band: 'cold' | 'warm' | 'hot' | null;
}

export interface AgentList {
  items: Agent[];
  total: number;
}

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type AlertState = 'new' | 'acked' | 'resolved' | 'suppressed';

export interface Alert {
  id: string;
  agent_id: string;
  idempotency_key: string;
  kind: string;
  severity: Severity;
  label: number | null;
  proba: number | null;
  ts: number | null;
  received_at: string;
  payload: Record<string, unknown>;
  state: AlertState;
  note: string | null;
  fingerprint: string | null;
  occurrence_count: number;
  last_seen_at: string | null;
  assignee: string | null;
}

export interface AlertList {
  items: Alert[];
  total: number;
  limit: number;
  offset: number;
}

export interface AlertDetail {
  alert: Alert;
  fingerprint_history: Alert[];
  recent_neighbours: Alert[];
}

export interface AuditEvent {
  id: string;
  org_id: number;
  ts: string;
  actor: string;
  action: string;
  target_type: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
}

export interface AgentDossier {
  agent: Agent;
  risk_score: number;
  risk_band: 'cold' | 'warm' | 'hot';
  recent_alerts: Alert[];
  recent_audit: AuditEvent[];
}

export interface SuppressionRule {
  id: number;
  org_id: number;
  name: string;
  match_kind: string | null;
  match_severity: string | null;
  match_agent_id: string | null;
  match_payload_substring: string | null;
  target_state: AlertState;
  reason: string | null;
  active: boolean;
  created_at: string;
  expires_at: string | null;
}

// Writable fields for create/preview. Excludes server-owned columns
// (`id`, `org_id`, `created_at`, `expires_at`) so call sites can't smuggle
// them into the request body.
export interface SuppressionRuleInput {
  name: string;
  match_kind: string | null;
  match_severity: string | null;
  match_agent_id: string | null;
  match_payload_substring: string | null;
  target_state: AlertState;
  reason: string | null;
  active: boolean;
}

export interface SuppressionRuleList {
  items: SuppressionRule[];
  total: number;
}

export interface SuppressionRulePreviewSample {
  id: string;
  received_at: string;
  kind: string;
  severity: Severity;
  state: AlertState;
  agent_id: string;
}

export interface SuppressionRulePreview {
  scanned: number;
  would_match: number;
  sample: SuppressionRulePreviewSample[];
}

export interface AlertSavedView {
  id: number;
  org_id: number;
  name: string;
  query: string;
  created_at: string;
}

export interface AlertSavedViewList {
  items: AlertSavedView[];
  total: number;
}

export interface Whoami {
  org_id: number;
  org_name: string;
  agent_count: number;
  decommissioned_agent_count: number;
  has_grace_token: boolean;
  grace_expires_at: string | null;
  retention_days: number | null;
  quiet_hours_start: number | null;
  quiet_hours_end: number | null;
  coalesce_window_secs: number | null;
}

export interface WebhookTestResult {
  delivered: boolean;
  skipped_reason: string | null;
  severity: Severity;
}

export interface QuietHours {
  start: number | null;
  end: number | null;
}

export interface RetentionSettings {
  alert_retention_days: number | null;
}

export interface CoalesceWindow {
  coalesce_window_secs: number | null;
}

export type ProbeStatus = 'pending' | 'dispatched' | 'completed' | 'failed' | 'expired';

export type ProbeKind =
  | 'probe.processes'
  | 'probe.connections'
  | 'probe.listening_ports'
  | 'probe.self_check'
  | 'probe.system'
  | 'action.kill_pid'
  | 'action.quarantine_file';

export interface Probe {
  id: string;
  org_id: number;
  agent_id: string;
  kind: ProbeKind | string;
  params: Record<string, unknown>;
  status: ProbeStatus;
  requested_by: string;
  requested_at: string;
  expires_at: string;
  dispatched_at: string | null;
  completed_at: string | null;
  result: Record<string, unknown> | null;
  error: string | null;
}

export interface ProbeList {
  items: Probe[];
  total: number;
}
