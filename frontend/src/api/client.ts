/**
 * API client — base URL defaults to `/api` (Vite proxy in dev, nginx in prod).
 * Override with `VITE_API_BASE_URL` (e.g. `http://localhost:8000`).
 */

import type { TimelineBucket } from '@/lib/mapBackendEvent';

export function getApiBase(): string {
  const raw = import.meta.env.VITE_API_BASE_URL as string | undefined;
  if (raw && raw.trim()) return raw.replace(/\/$/, '');
  return '/api';
}

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${getApiBase()}${path}`, {
    ...init,
    headers: {
      Accept: 'application/json',
      ...init?.headers,
    },
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `${res.status} ${res.statusText}`);
  }
  return res.json() as Promise<T>;
}

export type HealthResponse = {
  api: string;
  elasticsearch: string;
  detection: string;
  playbook_generator: string;
};

export type CriticalIncidentsResponse = {
  count: number;
  incidents: Record<string, unknown>[];
};

export type DetectionStatsResponse = {
  total_events: number;
  by_verdict: { verdict: string; count: number }[];
  average_scores: { fidelity: number | null; anomaly: number | null; ueba: number | null };
};

export type StatsResponse = {
  total_events: number;
  by_severity: { key: string; doc_count: number }[];
  by_action: { key: string; doc_count: number }[];
  by_user: { key: string; doc_count: number }[];
  by_source_type: { key: string; doc_count: number }[];
};

export type TimelineResponse = {
  hours: number;
  interval: string;
  buckets: TimelineBucket[];
};

export async function getEvents(limit = 100, filters: Record<string, string> = {}): Promise<{ count: number; events: Record<string, unknown>[] }> {
  const params = new URLSearchParams({ limit: String(limit), ...filters });
  return fetchJson(`/events?${params}`);
}

export type SearchParams = {
  query?: string;
  user?: string;
  action?: string;
  severity?: string;
  source_ip?: string;
  start_time?: string;
  end_time?: string;
  limit?: number;
};

export async function searchEvents(params: SearchParams): Promise<{ count: number; events: Record<string, unknown>[] }> {
  const p = new URLSearchParams();
  if (params.query)      p.set('query', params.query);
  if (params.user)       p.set('user', params.user);
  if (params.action)     p.set('action', params.action);
  if (params.severity)   p.set('severity', params.severity);
  if (params.source_ip)  p.set('source_ip', params.source_ip);
  if (params.start_time) p.set('start_time', params.start_time);
  if (params.end_time)   p.set('end_time', params.end_time);
  p.set('limit', String(params.limit ?? 1000));
  return fetchJson(`/search?${p}`);
}

export async function getHealth(): Promise<HealthResponse> {
  return fetchJson<HealthResponse>('/health');
}

export async function getCriticalIncidents(limit = 100): Promise<CriticalIncidentsResponse> {
  return fetchJson<CriticalIncidentsResponse>(`/detect/critical?limit=${limit}`);
}

export async function getEventById(eventId: string): Promise<Record<string, unknown>> {
  return fetchJson<Record<string, unknown>>(`/events/${encodeURIComponent(eventId)}`);
}

export async function updateEventStatus(eventId: string, status: string): Promise<{ updated: boolean }> {
  return fetchJson(`/events/${encodeURIComponent(eventId)}/status?status=${encodeURIComponent(status)}`, { method: 'PATCH' });
}

export async function runDetection(limit = 1000) {
  return fetchJson(`/detect/run?limit=${limit}`, { method: 'POST' });
}

export async function getDetectionStats(): Promise<DetectionStatsResponse> {
  return fetchJson<DetectionStatsResponse>('/detect/stats');
}

export async function getStats(): Promise<StatsResponse> {
  return fetchJson<StatsResponse>('/stats');
}

export async function getDataDateRange(): Promise<{ min: string | null; max: string | null; total: number }> {
  return fetchJson('/stats/date-range');
}

export async function getTimeline(hours = 24, interval = '1h'): Promise<TimelineResponse> {
  return fetchJson<TimelineResponse>(`/events/timeline?hours=${hours}&interval=${encodeURIComponent(interval)}`);
}

export async function ingestLogFile(file: File) {
  const body = new FormData();
  body.append('file', file);
  const res = await fetch(`${getApiBase()}/ingest`, { method: 'POST', body });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `${res.status}`);
  }
  return res.json() as Promise<{
    status: string;
    filename: string;
    events_parsed: number;
    events_indexed: number;
    sample_event_id?: string | null;
  }>;
}

export type PlaybookGenerateResponse = {
  incident_id: string;
  generated_at: string;
  generation_time_seconds: number;
  fidelity_score: number;
  mitre_techniques: string[];
  playbook: {
    title: string;
    summary: string;
    phases: { phase: string; actions: string[] }[];
    raw_text: string;
  };
};

export async function generatePlaybook(incidentId: string, limit = 25): Promise<PlaybookGenerateResponse> {
  // Playbook generation can take 60-120s with local LLM — use a long timeout
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 180_000); // 3 min
  try {
    const res = await fetch(
      `${getApiBase()}/playbook/generate?incident_id=${encodeURIComponent(incidentId)}&limit=${limit}`,
      { method: 'POST', signal: controller.signal, headers: { Accept: 'application/json' } }
    );
    if (!res.ok) {
      const text = await res.text();
      throw new Error(text || `${res.status} ${res.statusText}`);
    }
    return res.json() as Promise<PlaybookGenerateResponse>;
  } finally {
    clearTimeout(timer);
  }
}

export type UserActivityResponse = {
  user: string;
  hours: number;
  total_events: number;
  action_breakdown: Record<string, number>;
  severity_breakdown: Record<string, number>;
  events: Record<string, unknown>[];
};

export async function getUserActivity(username: string, hours = 168, limit = 500): Promise<UserActivityResponse> {
  return fetchJson<UserActivityResponse>(
    `/events/by-user/${encodeURIComponent(username)}?hours=${hours}&limit=${limit}`
  );
}

export type UebaBaselineResponse = {
  user: string;
  days: number;
  total_events: number;
  overall_deviation_score: number;
  typical_hours: string;
  weekend_activity: string;
  hourly_activity: number[];
  top_actions: { action: string; count: number; percentage: number }[];
  source_ips: { ip: string; count: number; percentage: number; label: string }[];
  deviation_history: { date: string; score: number; events: number }[];
  risk_profile: {
    high_critical_events: number;
    high_critical_pct: number;
    external_ip_events: number;
    external_ip_pct: number;
    after_hours_events: number;
    after_hours_pct: number;
    unique_source_ips: number;
    avg_events_per_day: number;
    total_events: number;
    days_active: number;
  };
  anomalies: string[];
};

export async function getUebaBaseline(username: string, days = 30): Promise<UebaBaselineResponse> {
  return fetchJson<UebaBaselineResponse>(
    `/ueba/baseline/${encodeURIComponent(username)}?days=${days}`
  );
}

export async function getStoredUebaBaseline(username: string): Promise<Record<string, unknown>> {
  return fetchJson(`/ueba/stored/${encodeURIComponent(username)}`);
}

export async function rebuildUebaBaselines(): Promise<{ status: string; events_processed: number; baselines_created: number; users: string[] }> {
  return fetchJson('/ueba/rebuild', { method: 'POST' });
}

// ── Correlation ──────────────────────────────────────────────────────────────

export type CorrelatedIncident = {
  incident_id: string;
  title: string;
  severity: string;
  kill_chain_stage: string;
  kill_chain_path: string[];
  affected_users: string[];
  source_ips: string[];
  event_ids: string[];
  event_count: number;
  start_time: string;
  end_time: string;
  duration_minutes: number;
  fidelity_score: number;
  mitre_techniques: string[];
  created_at: string;
  status: string;
  correlation_source: string;
};

export async function runCorrelation(limit = 1000, timeWindowMinutes = 60) {
  return fetchJson<{ incidents_found: number; incidents_saved: number; by_severity: Record<string, number>; incidents: CorrelatedIncident[] }>(
    `/correlate/run?limit=${limit}&time_window_minutes=${timeWindowMinutes}`,
    { method: 'POST' }
  );
}

export async function getCorrelatedIncidents(params: { limit?: number; severity?: string; status?: string; kill_chain_stage?: string } = {}) {
  const p = new URLSearchParams();
  if (params.limit)            p.set('limit', String(params.limit));
  if (params.severity)         p.set('severity', params.severity);
  if (params.status)           p.set('status', params.status);
  if (params.kill_chain_stage) p.set('kill_chain_stage', params.kill_chain_stage);
  return fetchJson<{ count: number; incidents: CorrelatedIncident[] }>(`/correlate/incidents?${p}`);
}

export async function getCorrelatedIncident(incidentId: string) {
  return fetchJson<CorrelatedIncident & { child_events: Record<string, unknown>[] }>(
    `/correlate/incidents/${encodeURIComponent(incidentId)}`
  );
}

export async function updateCorrelatedIncidentStatus(incidentId: string, status: string) {
  return fetchJson(`/correlate/incidents/${encodeURIComponent(incidentId)}/status?status=${encodeURIComponent(status)}`, { method: 'PATCH' });
}

export async function getCorrelationStats() {
  return fetchJson<{ total: number; by_severity: Record<string, number>; by_stage: Record<string, number>; by_status: Record<string, number>; avg_fidelity: number; avg_duration_minutes: number }>(
    '/correlate/stats'
  );
}

/** @deprecated use getCriticalIncidents */
export async function fetchIncidents() {
  return getCriticalIncidents();
}

export type SystemInfoResponse = {
  elasticsearch: { status: string; index: string; doc_count: number; store_size: string };
  detection: string;
  playbook_generator: string;
};

export async function getSystemInfo(): Promise<SystemInfoResponse> {
  return fetchJson<SystemInfoResponse>('/system/info');
}

export type AppSettings = {
  detection: { contamination: number; use_iforest: boolean; use_copod: boolean; auto_retrain: string };
  fidelity_weights: { anomaly: number; mitre: number; ueba: number; source: number };
  thresholds: { critical: number; high: number; medium: number; low: number };
  llm: { model: string; temperature: number; max_tokens: number; ollama_url: string };
  notifications: {
    email_enabled: boolean; email_address: string; email_severities: string[];
    slack_enabled: boolean; slack_channel: string;
    sms_enabled: boolean; sms_number: string;
  };
};

export async function getAppSettings(): Promise<AppSettings> {
  return fetchJson<AppSettings>('/settings');
}

export async function saveAppSettings(settings: Partial<AppSettings>): Promise<{ saved: boolean; settings: AppSettings }> {
  return fetchJson('/settings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(settings) });
}

export async function testNotification(channel: 'email' | 'slack' | 'sms'): Promise<{ sent: boolean; note: string }> {
  return fetchJson(`/settings/test-notification?channel=${channel}`, { method: 'POST' });
}

export async function getCorrelation(params: { user?: string; source_ip?: string; time_window_minutes?: number }) {
  const p = new URLSearchParams();
  if (params.user) p.set('user', params.user);
  if (params.source_ip) p.set('source_ip', params.source_ip);
  if (params.time_window_minutes) p.set('time_window_minutes', String(params.time_window_minutes));
  return fetchJson<{ total_events: number; correlated_incidents: number; incidents: Record<string, unknown>[] }>(
    `/events/correlation?${p}`
  );
}

export async function exportEvents(format: 'csv' | 'json', filters: { severity?: string; action?: string; user?: string } = {}) {
  const p = new URLSearchParams({ limit: '5000', ...filters });
  const url = `${getApiBase()}/events/export/${format}?${p}`;
  const a = document.createElement('a');
  a.href = url;
  a.download = `riskfusion_events.${format}`;
  a.click();
}
