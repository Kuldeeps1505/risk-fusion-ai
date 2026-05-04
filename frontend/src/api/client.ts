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

export type ExplanationResponse = {
  event_id: string;
  anomaly_score: number;
  fidelity_score: number;
  verdict: string;
  explanation: string;
  top_reasons: { feature: string; label: string; value: number; contribution: number; direction: string }[];
  all_contributions: { feature: string; label: string; value: number; contribution: number; direction: string }[];
  counterfactual: {
    description: string;
    changed_features: { feature: string; from: number; to: number; pts_saved: number }[];
    counterfactual_score: number | null;
    counterfactual_verdict: string | null;
    pts_saved?: number;
  };
  method: 'shap' | 'rule_based';
};

export async function explainEvent(eventId: string): Promise<ExplanationResponse> {
  return fetchJson<ExplanationResponse>(`/detect/explain/${encodeURIComponent(eventId)}`);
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

export async function clusterUsers(): Promise<{ status: string; clusters: number; groups: { id: number; label: string; members: string[] }[] }> {
  return fetchJson('/ueba/cluster', { method: 'POST' });
}

export async function getPeerDeviation(username: string): Promise<{
  user: string; peer_deviation_score: number; cluster_label: string; peer_count: number;
  deviations: { signal: string; user_value: number; peer_avg: number; ratio: number; description: string; score_contribution: number }[];
}> {
  return fetchJson(`/ueba/peer-deviation/${encodeURIComponent(username)}`);
}

export async function getPeerOutliers(topN = 20) {
  return fetchJson<{ count: number; outliers: { user: string; peer_deviation_score: number; cluster_label: string; deviations: unknown[] }[] }>(
    `/ueba/peer-outliers?top_n=${topN}`
  );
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

export type AttackGraphData = {
  incident_id: string;
  title: string;
  severity: string;
  nodes: { id: string; type: string; label: string; data: Record<string, unknown> }[];
  edges: { id: string; source: string; target: string; label: string; data: Record<string, unknown> }[];
  event_count: number;
  start_time: string;
  end_time: string;
  kill_chain_path: string[];
};

export async function getIncidentGraph(incidentId: string): Promise<AttackGraphData> {
  return fetchJson<AttackGraphData>(`/correlate/incidents/${encodeURIComponent(incidentId)}/graph`);
}

export async function updateCorrelatedIncidentStatus(incidentId: string, status: string) {
  return fetchJson(`/correlate/incidents/${encodeURIComponent(incidentId)}/status?status=${encodeURIComponent(status)}`, { method: 'PATCH' });
}

export async function getCorrelationStats() {
  return fetchJson<{ total: number; by_severity: Record<string, number>; by_stage: Record<string, number>; by_status: Record<string, number>; avg_fidelity: number; avg_duration_minutes: number }>(
    '/correlate/stats'
  );
}

// ── Triage ────────────────────────────────────────────────────────────────────

export type TriageStats = {
  total: number;
  by_queue: Record<string, number>;
  by_analyst: Record<string, number>;
  sla_breached: number;
  unassigned: number;
  avg_mttr_minutes: number;
  by_status: Record<string, number>;
};

export async function getTriageStats(): Promise<TriageStats> {
  return fetchJson<TriageStats>('/triage/stats');
}

export async function getTriageQueue(queue: string, params: { status?: string; assigned_to?: string; limit?: number } = {}) {
  const p = new URLSearchParams();
  if (params.status)      p.set('status', params.status);
  if (params.assigned_to) p.set('assigned_to', params.assigned_to);
  if (params.limit)       p.set('limit', String(params.limit));
  return fetchJson<{ queue: string; count: number; incidents: CorrelatedIncident[] }>(`/triage/queue/${queue}?${p}`);
}

export async function assignIncident(incidentId: string, analyst: string) {
  return fetchJson(`/triage/assign/${encodeURIComponent(incidentId)}?analyst=${encodeURIComponent(analyst)}`, { method: 'POST' });
}

export async function resolveIncident(incidentId: string, analyst: string) {
  return fetchJson(`/triage/resolve/${encodeURIComponent(incidentId)}?analyst=${encodeURIComponent(analyst)}`, { method: 'POST' });
}

export async function getAnalystWorkload() {
  return fetchJson<{ analysts: { analyst: string; open: number; resolved: number; sla_breached: number; avg_mttr: number }[] }>('/triage/workload');
}

export async function checkSlaBreaches() {
  return fetchJson<{ sla_breaches_marked: number }>('/triage/check-sla', { method: 'POST' });
}

// ── Entity Resolution ─────────────────────────────────────────────────────────

export async function getEntityStats() {
  return fetchJson<{ canonical_users: number; canonical_assets: number; cached_user_variants: number; cached_asset_variants: number }>('/entities/stats');
}

export async function registerUserAlias(canonical: string, variants: string, department = '', role = '') {
  return fetchJson(`/entities/user/alias?canonical=${encodeURIComponent(canonical)}&variants=${encodeURIComponent(variants)}&department=${encodeURIComponent(department)}&role=${encodeURIComponent(role)}`, { method: 'POST' });
}

export async function registerAsset(canonical: string, ips: string, hostnames: string, serviceName = '', dataClass = 'UNKNOWN', criticality = 'MEDIUM') {
  return fetchJson(`/entities/asset?canonical=${encodeURIComponent(canonical)}&ips=${encodeURIComponent(ips)}&hostnames=${encodeURIComponent(hostnames)}&service_name=${encodeURIComponent(serviceName)}&data_class=${encodeURIComponent(dataClass)}&criticality=${encodeURIComponent(criticality)}`, { method: 'POST' });
}

// ── Causal AI ─────────────────────────────────────────────────────────────────

export type CausalAnalysis = {
  incident_id?: string;
  root_cause: { event_id: string; action: string; user: string; source_ip: string; timestamp: string; fidelity: number } | null;
  causal_chain: { action: string; event_id?: string; user?: string; causal_role: string }[];
  causal_path: string[];
  false_positive_risk: number;
  explanation: string;
  causal_score: number;
  method: string;
};

export async function analyzeCausality(incidentId: string): Promise<CausalAnalysis> {
  return fetchJson<CausalAnalysis>(`/causal/analyze/${encodeURIComponent(incidentId)}`);
}

export async function getCausalDag() {
  return fetchJson<{ available: boolean; nodes: number; edges: number; edge_list: { from: string; to: string; weight: number; reason: string }[] }>('/causal/dag');
}

// ── MITRE Heatmap ─────────────────────────────────────────────────────────────

export type MitreHeatmapData = {
  total_events_with_mitre: number;
  unique_techniques: number;
  techniques: Record<string, {
    technique_id: string;
    tactic: string;
    count: number;
    critical_count: number;
    high_count: number;
    medium_count: number;
    avg_fidelity: number;
    max_fidelity: number;
  }>;
};

export async function getMitreHeatmap(): Promise<MitreHeatmapData> {
  return fetchJson<MitreHeatmapData>('/mitre/heatmap');
}

export async function getTechniqueEvents(techniqueId: string, limit = 50) {
  return fetchJson<{ technique_id: string; count: number; events: Record<string, unknown>[] }>(
    `/mitre/technique/${encodeURIComponent(techniqueId)}/events?limit=${limit}`
  );
}

// ── Deception ─────────────────────────────────────────────────────────────────

export async function getDeceptionStats() {
  return fetchJson<{ total_honeypots: number; active_honeypots: number; by_type: Record<string, number>; total_triggers: number }>('/deception/stats');
}

export async function listHoneypots(activeOnly = true) {
  return fetchJson<{ honeypots: { asset_id: string; asset_type: string; asset_value: string; description: string; trigger_count: number; last_triggered?: string }[] }>(
    `/deception/honeypots?active_only=${activeOnly}`
  );
}

export async function addHoneypot(assetType: string, assetValue: string, description = '') {
  return fetchJson(`/deception/honeypot?asset_type=${encodeURIComponent(assetType)}&asset_value=${encodeURIComponent(assetValue)}&description=${encodeURIComponent(description)}`, { method: 'POST' });
}

export async function getHoneypotEvents(limit = 100) {
  return fetchJson<{ count: number; events: Record<string, unknown>[] }>(`/deception/events?limit=${limit}`);
}

// ── NL Query ──────────────────────────────────────────────────────────────────

export async function naturalLanguageQuery(question: string, limit = 100) {
  return fetchJson<{ question: string; explanation: string; method: string; query: Record<string, unknown>; count: number; events: Record<string, unknown>[] }>(
    `/nl/query?question=${encodeURIComponent(question)}&limit=${limit}`,
    { method: 'POST' }
  );
}

// ── PDF Report ────────────────────────────────────────────────────────────────

export function downloadIncidentReport(eventId: string) {
  const url = `${getApiBase()}/report/${encodeURIComponent(eventId)}`;
  const a = document.createElement('a');
  a.href = url;
  a.download = `incident-report-${eventId.slice(0, 16)}.pdf`;
  a.click();
}

// ── Feedback Loop ─────────────────────────────────────────────────────────────

export async function submitFeedback(eventId: string, feedbackType: 'true_positive' | 'false_positive' | 'false_negative' | 'uncertain', analyst: string, notes = '') {
  return fetchJson<{ stored: boolean; total_labels: number }>(
    `/feedback/${encodeURIComponent(eventId)}?feedback_type=${feedbackType}&analyst=${encodeURIComponent(analyst)}&notes=${encodeURIComponent(notes)}`,
    { method: 'POST' }
  );
}

export async function getFeedbackStats() {
  return fetchJson<{ total: number; true_positive: number; false_positive: number; fp_rate_pct: number; model_trained: boolean }>('/feedback/stats');
}

// ── Simulation ────────────────────────────────────────────────────────────────

export async function simulateThreshold(fidelity: number, days = 30) {
  return fetchJson<{ total_matched: number; precision_pct: number; recommendation: string; reasoning: string; sample_events: Record<string, unknown>[] }>(
    `/simulate/threshold?fidelity=${fidelity}&days=${days}`
  );
}

export async function compareThresholds(thresholds: number[], days = 30) {
  return fetchJson<{ comparisons: { threshold: number; matched: number; precision: number; recommendation: string }[] }>(
    `/simulate/compare-thresholds?thresholds=${thresholds.join(',')}&days=${days}`
  );
}

// ── Attribution ───────────────────────────────────────────────────────────────

export type ThreatActorMatch = {
  actor_id: string; actor_name: string; origin: string; confidence: number;
  technique_overlap: string; matched_techniques: string[]; explanation: string;
};

export async function attributeEvent(eventId: string): Promise<{ event_id: string; matches: ThreatActorMatch[] }> {
  return fetchJson(`/attribution/${encodeURIComponent(eventId)}`);
}

export async function attributeIncident(incidentId: string): Promise<{ incident_id: string; matches: ThreatActorMatch[] }> {
  return fetchJson(`/attribution/incident/${encodeURIComponent(incidentId)}`, { method: 'POST' });
}

// ── SLA Prediction ────────────────────────────────────────────────────────────

export async function getSlaAtRisk() {
  return fetchJson<{ total_open: number; critical_risk: number; high_risk: number; need_escalation: number; top_at_risk: { incident_id: string; breach_probability_pct: number; recommended_action: string; time_to_sla_minutes: number | null }[] }>('/sla/at-risk');
}

export async function predictSlaBreach(incidentId: string) {
  return fetchJson<{ breach_probability_pct: number; recommended_action: string; action_description: string; predicted_mttr_minutes: number; time_to_sla_minutes: number | null; complexity_factors: string[] }>(
    `/sla/predict/${encodeURIComponent(incidentId)}`
  );
}

// ── SOC Assistant ─────────────────────────────────────────────────────────────

export type ChatMessage = {
  role: 'user' | 'assistant';
  content: string;
  context?: { intent: string; data: Record<string, unknown> };
  timestamp: Date;
};

export async function* streamChat(question: string): AsyncGenerator<string> {
  const res = await fetch(
    `${getApiBase()}/chat?question=${encodeURIComponent(question)}`,
    { method: 'POST', headers: { Accept: 'text/plain' } }
  );
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  if (!res.body) throw new Error('No response body');

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    yield decoder.decode(value, { stream: true });
  }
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


// ══════════════════════════════════════════════════════════════════════════════
// RESPONSE AGENT — Autonomous Response with Human-in-the-Loop
// ══════════════════════════════════════════════════════════════════════════════

export type AgentAction = {
  action_type: string;
  target: string;
  reasoning: string;
  risk_level?: string;
  reversible?: boolean;
  blast_radius?: string;
  confidence?: number;
};

export type AgentDecision = {
  incident_id: string;
  tier: 'autonomous' | 'approval' | 'inform';
  autonomous_actions: AgentAction[];
  proposed_actions: AgentAction[];
  inform_only_actions: AgentAction[];
  reasoning: string;
  confidence: number;
  next_steps: string[];
};

export type ActionResult = {
  action_id: string;
  action_type: string;
  target: string;
  success: boolean;
  result_message: string;
  undo_command: string | null;
  executed_at: string;
  error: string | null;
};

export type AgentProposal = {
  proposal_id: string;
  incident_id: string;
  action_type: string;
  target: string;
  reasoning: string;
  confidence: number;
  risk_level: string;
  reversible: boolean;
  blast_radius: string;
  status: 'pending' | 'approved' | 'rejected' | 'expired' | 'executed' | 'failed';
  expires_at: string;
  created_at: string;
  approved_by?: string | null;
  rejected_by?: string | null;
  rejection_reason?: string | null;
  executed_at?: string | null;
  result?: ActionResult | null;
};

export type AgentActionLog = {
  action_id: string;
  incident_id: string;
  action_type: string;
  target: string;
  success: boolean;
  executed_at: string;
  result_message: string;
  undo_command: string | null;
  reasoning: string;
  error: string | null;
  dry_run: boolean;
};

export type AgentStatus = {
  agent_enabled: boolean;
  dry_run_mode: boolean;
  autonomous_enabled: boolean;
  total_actions_executed: number;
  total_proposals_created: number;
  pending_proposals: number;
  incident_filter: string | null;
};

/**
 * Assess an incident and determine response tier
 */
export async function assessIncident(incidentId: string): Promise<AgentDecision> {
  return fetchJson<AgentDecision>(`/agent/assess?incident_id=${encodeURIComponent(incidentId)}`, { method: 'POST' });
}

/**
 * Execute autonomous actions for an incident (requires autonomous_enabled=true)
 */
export async function executeAutonomousResponse(incidentId: string): Promise<{ incident_id: string; actions_executed: number; results: ActionResult[] }> {
  return fetchJson(`/agent/execute-autonomous?incident_id=${encodeURIComponent(incidentId)}`, { method: 'POST' });
}

/**
 * Create a proposal for human approval
 */
export async function createProposal(
  incidentId: string,
  actionType: string,
  target: string,
  reasoning: string
): Promise<AgentProposal> {
  const params = new URLSearchParams({
    incident_id: incidentId,
    action_type: actionType,
    target,
    reasoning
  });
  return fetchJson<AgentProposal>(`/agent/propose?${params}`, { method: 'POST' });
}

/**
 * Get proposals (optionally filtered by incident or status)
 */
export async function getProposals(params: { incident_id?: string; status?: string } = {}): Promise<{ proposals: AgentProposal[]; count: number; status_filter: string }> {
  const p = new URLSearchParams();
  if (params.incident_id) p.set('incident_id', params.incident_id);
  if (params.status) p.set('status', params.status);
  return fetchJson<{ proposals: AgentProposal[]; count: number; status_filter: string }>(`/agent/proposals?${p}`);
}

/**
 * Approve and execute a proposal
 */
export async function approveProposal(proposalId: string, approvedBy: string): Promise<{
  proposal_id: string;
  approved_by: string;
  action_id: string;
  action_type: string;
  target: string;
  success: boolean;
  result_message: string;
  undo_command: string | null;
  executed_at: string;
  error: string | null;
}> {
  return fetchJson(`/agent/proposals/${encodeURIComponent(proposalId)}/approve?approved_by=${encodeURIComponent(approvedBy)}`, { method: 'POST' });
}

/**
 * Reject a proposal
 */
export async function rejectProposal(proposalId: string, rejectedBy: string, reason: string): Promise<{
  proposal_id: string;
  rejected_by: string;
  reason: string;
  status: string;
}> {
  const params = new URLSearchParams({
    rejected_by: rejectedBy,
    reason
  });
  return fetchJson(`/agent/proposals/${encodeURIComponent(proposalId)}/reject?${params}`, { method: 'POST' });
}

/**
 * Get full audit log of all agent actions
 */
export async function getAgentActions(params: { incident_id?: string; limit?: number } = {}): Promise<{ actions: AgentActionLog[]; count: number }> {
  const p = new URLSearchParams();
  if (params.incident_id) p.set('incident_id', params.incident_id);
  if (params.limit) p.set('limit', String(params.limit));
  return fetchJson<{ actions: AgentActionLog[]; count: number }>(`/agent/actions?${p}`);
}

/**
 * Undo a previous action (if reversible)
 */
export async function undoAction(actionId: string): Promise<{ action_id: string; undone: boolean; message: string }> {
  return fetchJson(`/agent/actions/${encodeURIComponent(actionId)}/undo`, { method: 'POST' });
}

/**
 * Get current agent status
 */
export async function getAgentStatus(incidentId?: string): Promise<AgentStatus> {
  const params = incidentId ? `?incident_id=${encodeURIComponent(incidentId)}` : '';
  return fetchJson<AgentStatus>(`/agent/status${params}`);
}

/**
 * Update agent configuration (kill switch)
 */
export async function updateAgentConfig(params: { dry_run?: boolean; autonomous_enabled?: boolean }): Promise<{
  dry_run: boolean;
  autonomous_enabled: boolean;
  message: string;
}> {
  const p = new URLSearchParams();
  if (params.dry_run !== undefined) p.set('dry_run', String(params.dry_run));
  if (params.autonomous_enabled !== undefined) p.set('autonomous_enabled', String(params.autonomous_enabled));
  return fetchJson(`/agent/config?${p}`, { method: 'PATCH' });
}


// ══════════════════════════════════════════════════════════════════════════════
// LATERAL MOVEMENT GRAPH
// ══════════════════════════════════════════════════════════════════════════════

export type LateralGraphNode = {
  id: string;
  label: string;
  type: 'user' | 'host' | 'ip' | 'data' | 'service';
  color: string;
  size: number;
  risk: number;
  is_pivot: boolean;
  on_path: boolean;
  data: Record<string, unknown>;
};

export type LateralGraphEdge = {
  id: string;
  source: string;
  target: string;
  type: string;
  weight: number;
  color: string;
  width: number;
  on_path: boolean;
  actions: string[];
  count: number;
};

export type LateralMovementResult = {
  incident_id: string;
  graph_stats: {
    total_nodes: number;
    total_edges: number;
    nodes_by_type: Record<string, number>;
    edges_by_type: Record<string, number>;
    density: number;
  };
  suspicious_paths: {
    path: string[];
    path_length: number;
    suspicion: number;
    entry_point: string;
    target: string;
    description: string;
    steps: { from: string; to: string; edge_type: string; weight: number; actions: string[]; count: number }[];
  }[];
  pivot_nodes: {
    node: string;
    type: string;
    centrality: number;
    pivot_score: number;
    in_connections: number;
    out_connections: number;
    risk_score: number;
    description: string;
  }[];
  attack_surface: { entry: string; data_asset: string; path_length: number; path: string[]; sensitivity: string }[];
  suspicion_score: number;
  visualization: { nodes: LateralGraphNode[]; edges: LateralGraphEdge[] };
  method: string;
  node_count: number;
  edge_count: number;
};

export async function analyzeLateralMovement(params: {
  incident_id?: string;
  hours?: number;
  limit?: number;
}): Promise<LateralMovementResult> {
  const p = new URLSearchParams();
  if (params.incident_id) p.set('incident_id', params.incident_id);
  if (params.hours)       p.set('hours', String(params.hours));
  if (params.limit)       p.set('limit', String(params.limit));
  return fetchJson<LateralMovementResult>(`/lateral/analyze?${p}`, { method: 'POST' });
}

export async function analyzeIncidentLateral(incidentId: string): Promise<LateralMovementResult> {
  return fetchJson<LateralMovementResult>(`/lateral/analyze-incident/${encodeURIComponent(incidentId)}`, { method: 'POST' });
}

// ══════════════════════════════════════════════════════════════════════════════
// EXPLAINABLE AI
// ══════════════════════════════════════════════════════════════════════════════

export type ShapContribution = {
  feature: string;
  label: string;
  value: number;
  shap_raw?: number;
  contribution: number;
  direction: 'increases_risk' | 'decreases_risk';
};

export type ShapExplanation = {
  event_id: string;
  anomaly_score: number;
  fidelity_score: number;
  verdict: string;
  explanation: string;
  top_reasons: ShapContribution[];
  all_contributions?: ShapContribution[];
  counterfactual: {
    description: string;
    changed_features: { feature: string; from: number; to: number; pts_saved: number }[];
    counterfactual_score: number | null;
    counterfactual_verdict: string | null;
  };
  method: 'shap' | 'rule_based';
};

export async function explainEventShap(eventId: string): Promise<ShapExplanation> {
  return fetchJson<ShapExplanation>(`/explain/event/${encodeURIComponent(eventId)}`);
}

export async function explainIncident(incidentId: string, limit = 10): Promise<{
  incident_id: string;
  explanations: { event_id: string; fidelity: number; action: string; user: string; explanation: ShapExplanation }[];
  count: number;
}> {
  return fetchJson(`/explain/incident/${encodeURIComponent(incidentId)}?limit=${limit}`);
}

export async function getFeatureInfo(): Promise<{
  features: { name: string; label: string; description: string; range: number[] }[];
  shap_available: boolean;
  model_type: string;
}> {
  return fetchJson('/explain/features');
}

// ══════════════════════════════════════════════════════════════════════════════
// THREAT HUNTING WORKBENCH
// ══════════════════════════════════════════════════════════════════════════════

export type HuntTemplate = {
  hunt_id: string;
  name: string;
  description: string;
  category: string;
  mitre: string[];
  tags: string[];
  query_nl: string;
  query_es: Record<string, unknown>;
  builtin: boolean;
  created_by: string;
  created_at: string;
  run_count: number;
  last_hits: number;
  last_run: string | null;
};

export type HuntResult = {
  result_id: string;
  hunt_id: string;
  hunt_name: string;
  category: string;
  mitre: string[];
  query_used: Record<string, unknown>;
  hit_count: number;
  total_hits: number;
  events: Record<string, unknown>[];
  summary: {
    total: number;
    by_severity: Record<string, number>;
    by_action: Record<string, number>;
    by_user: Record<string, number>;
    top_ips: string[];
    verdict: string;
  };
  run_at: string;
  analyst: string;
  question?: string;
  explanation?: string;
  method?: string;
};

export async function listHunts(category?: string, limit = 50): Promise<{ hunts: HuntTemplate[]; count: number }> {
  const p = new URLSearchParams({ limit: String(limit) });
  if (category) p.set('category', category);
  return fetchJson(`/hunt/hunts?${p}`);
}

export async function getHunt(huntId: string): Promise<HuntTemplate> {
  return fetchJson(`/hunt/hunts/${encodeURIComponent(huntId)}`);
}

export async function createHuntTemplate(params: {
  name: string;
  description: string;
  query_nl: string;
  category: string;
  mitre?: string;
  tags?: string;
  created_by?: string;
}): Promise<HuntTemplate> {
  const p = new URLSearchParams({
    name: params.name,
    description: params.description,
    query_nl: params.query_nl,
    category: params.category,
    mitre: params.mitre || '',
    tags: params.tags || '',
    created_by: params.created_by || 'analyst',
  });
  return fetchJson<HuntTemplate>(`/hunt/hunts?${p}`, { method: 'POST' });
}

export async function deleteHuntTemplate(huntId: string): Promise<{ deleted: boolean }> {
  return fetchJson(`/hunt/hunts/${encodeURIComponent(huntId)}`, { method: 'DELETE' });
}

export async function runHunt(huntId: string, analyst = 'analyst', limit = 200): Promise<HuntResult> {
  return fetchJson<HuntResult>(
    `/hunt/run/${encodeURIComponent(huntId)}?analyst=${encodeURIComponent(analyst)}&limit=${limit}`,
    { method: 'POST' }
  );
}

export async function runNlHunt(question: string, analyst = 'analyst', limit = 200): Promise<HuntResult> {
  return fetchJson<HuntResult>(
    `/hunt/run-nl?question=${encodeURIComponent(question)}&analyst=${encodeURIComponent(analyst)}&limit=${limit}`,
    { method: 'POST' }
  );
}

export async function getHuntResults(huntId?: string, limit = 20): Promise<{ results: HuntResult[]; count: number }> {
  const p = new URLSearchParams({ limit: String(limit) });
  if (huntId) p.set('hunt_id', huntId);
  return fetchJson(`/hunt/results?${p}`);
}

export async function getHuntStats(): Promise<{
  total_hunts: number;
  total_runs: number;
  total_iocs: number;
  categories: string[];
  builtin_count: number;
}> {
  return fetchJson('/hunt/stats');
}

export async function getHuntCategories(): Promise<{ categories: string[] }> {
  return fetchJson('/hunt/categories');
}

export async function addIoc(params: {
  ioc_type: string;
  value: string;
  description?: string;
  severity?: string;
}): Promise<{ ioc_id: string; ioc_type: string; value: string }> {
  const p = new URLSearchParams({
    ioc_type: params.ioc_type,
    value: params.value,
    description: params.description || '',
    severity: params.severity || 'HIGH',
  });
  return fetchJson(`/hunt/iocs?${p}`, { method: 'POST' });
}

export async function listIocs(iocType?: string): Promise<{ iocs: Record<string, unknown>[]; count: number }> {
  const p = new URLSearchParams();
  if (iocType) p.set('ioc_type', iocType);
  return fetchJson(`/hunt/iocs?${p}`);
}

// ══════════════════════════════════════════════════════════════════════════════
// RAAD — Retrieval-Augmented Anomaly Detection
// ══════════════════════════════════════════════════════════════════════════════

export type AttackPattern = {
  pattern_id: string;
  title: string;
  actor: string;
  severity: string;
  mitre_ids: string[];
  tags: string[];
  source: string;
};

export type RaadMatchResult = {
  event_id: string;
  base_fidelity: number;
  signature_boost: number;
  raad_enhanced_fidelity: number;
  matched_pattern_id: string | null;
  matched_pattern_title: string | null;
  matched_actor: string | null;
  matched_similarity: number;
  top_matches: { pattern_id: string; title: string; similarity: number; actor: string; severity: string }[];
};

export async function getRaadStatus(): Promise<{
  ready: boolean;
  total_patterns: number;
  max_boost: number;
  boost_threshold: number;
}> {
  return fetchJson('/raad/status');
}

export async function listAttackPatterns(limit = 50): Promise<{ count: number; patterns: AttackPattern[] }> {
  return fetchJson(`/raad/patterns?limit=${limit}`);
}

export async function matchEventToPatterns(eventId: string): Promise<RaadMatchResult> {
  return fetchJson(`/raad/match?event_id=${encodeURIComponent(eventId)}`, { method: 'POST' });
}

export async function seedKnowledgeBase(force = false): Promise<{ seeded: number }> {
  return fetchJson(`/raad/seed?force=${force}`, { method: 'POST' });
}

// ══════════════════════════════════════════════════════════════════════════════
// ACTIVE LEARNING — Step 4
// ══════════════════════════════════════════════════════════════════════════════

export type LabelCandidate = {
  event_id: string;
  timestamp: string;
  action: string;
  user: string;
  source_ip: string;
  verdict: string;
  fidelity_score: number;
  anomaly_score: number;
  ueba_score: number;
  mitre_technique: string;
  mitre_tactic: string;
  uncertainty: {
    prediction_std: number;
    vote_entropy: number;
    combined: number;
    committee_preds: number[];
  };
  ci_width: number;
  uncertainty_level: string;
  matched_pattern: string;
  signature_boost: number;
  labeling_priority: number;
  reason: string;
};

export type NextToLabelResponse = {
  committee_ready: boolean;
  committee_size: number;
  labeled_count: number;
  candidates_found: number;
  candidates: LabelCandidate[];
  labeling_progress: {
    labeled_so_far: number;
    next_milestone: { at: number; description: string; remaining: number } | null;
    committee_ready: boolean;
    retrain_ready: boolean;
  };
  min_fidelity_filter: number;
};

export async function getNextToLabel(params: {
  top_n?: number;
  min_fidelity?: number;
  exclude_labeled?: boolean;
} = {}): Promise<NextToLabelResponse> {
  const p = new URLSearchParams();
  if (params.top_n)         p.set('top_n', String(params.top_n));
  if (params.min_fidelity)  p.set('min_fidelity', String(params.min_fidelity));
  if (params.exclude_labeled !== undefined) p.set('exclude_labeled', String(params.exclude_labeled));
  return fetchJson<NextToLabelResponse>(`/feedback/next-to-label?${p}`);
}

export async function getCommitteeStatus(): Promise<{
  committee_size: number;
  committee_ready: boolean;
  trained_on_labels: number;
  current_labels: number;
  labels_since_retrain: number;
  min_labels_needed: number;
  algorithm: string;
}> {
  return fetchJson('/feedback/committee-status');
}

export async function buildCommittee(): Promise<{ built: boolean; status: Record<string, unknown> }> {
  return fetchJson('/feedback/build-committee', { method: 'POST' });
}

// ══════════════════════════════════════════════════════════════════════════════
// CONCEPT DRIFT DETECTION — Step 5
// ══════════════════════════════════════════════════════════════════════════════

export type DriftDetectorState = {
  window_size: number;
  current_mean: number;
  n_detections: number;
  drift_detected: boolean;
  delta: number;
};

export type DriftStatus = {
  available: boolean;
  events_processed: number;
  total_drifts: number;
  last_drift_at: string | null;
  delta: number;
  detector_states: Record<string, DriftDetectorState>;
  recent_drift_events: { detected_at: string; signal: string; window_mean: number; window_size: number }[];
  algorithm: string;
  signals_monitored: string[];
};

export async function getDriftStatus(): Promise<DriftStatus> {
  return fetchJson<DriftStatus>('/drift/status');
}

export async function getDriftHistory(limit = 50): Promise<{
  in_memory_events: Record<string, unknown>[];
  es_events: Record<string, unknown>[];
  total_drifts: number;
}> {
  return fetchJson(`/drift/history?limit=${limit}`);
}

export async function simulateDrift(params: {
  n_normal?: number;
  n_drifted?: number;
  normal_mean?: number;
  drifted_mean?: number;
}): Promise<{
  drift_detected: boolean;
  detection_at_event: number | null;
  events_until_detection: number | null;
  note: string;
}> {
  const p = new URLSearchParams();
  if (params.n_normal)     p.set('n_normal', String(params.n_normal));
  if (params.n_drifted)    p.set('n_drifted', String(params.n_drifted));
  if (params.normal_mean)  p.set('normal_mean', String(params.normal_mean));
  if (params.drifted_mean) p.set('drifted_mean', String(params.drifted_mean));
  return fetchJson(`/drift/simulate?${p}`, { method: 'POST' });
}

export async function resetDriftDetector(): Promise<{ reset: boolean }> {
  return fetchJson('/drift/reset', { method: 'POST' });
}

// ══════════════════════════════════════════════════════════════════════════════
// PLAYBOOK JUDGE — Stage 4 (LLM-as-Judge)
// ══════════════════════════════════════════════════════════════════════════════

export type JudgeEvaluation = {
  quality_score: number;
  recommendation: 'approve' | 'revise' | 'reject';
  critical_gaps: string[];
  dangerous_steps: string[];
  regulatory_missing: string[];
  sequencing_issues: string[];
  irreversible_actions: string[];
  judge_reasoning: string;
  raw_judge_response: string;
  parse_method: 'json' | 'rule_based';
};

export type JudgeResult = {
  incident_id?: string;
  judge_evaluation: JudgeEvaluation;
  playbook_judged?: string;
  revised_playbook: string | null;
  auto_revised: boolean;
};

export async function judgePlaybook(incidentId: string, autoRevise = false): Promise<JudgeResult> {
  return fetchJson<JudgeResult>(
    `/playbook/judge?incident_id=${encodeURIComponent(incidentId)}&auto_revise=${autoRevise}`,
    { method: 'POST' }
  );
}

export async function judgePlaybookText(params: {
  playbook_text: string;
  severity?: string;
  mitre_ids?: string;
  auto_revise?: boolean;
}): Promise<JudgeResult> {
  const p = new URLSearchParams({
    playbook_text: params.playbook_text,
    severity:      params.severity || 'HIGH',
    mitre_ids:     params.mitre_ids || 'T1078,T1041',
    auto_revise:   String(params.auto_revise || false),
  });
  return fetchJson<JudgeResult>(`/playbook/judge-text?${p}`, { method: 'POST' });
}
