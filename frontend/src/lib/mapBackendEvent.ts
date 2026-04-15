import type { Incident, Severity, UserBaseline } from '@/types';

const WEIGHTS = { anomaly: 0.3, mitre: 0.25, ueba: 0.25, source: 0.2 };

function normalizeSeverity(raw: unknown, verdict: unknown): Severity {
  const s = String(raw ?? '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH' || s === 'MEDIUM' || s === 'LOW') return s;
  const v = String(verdict ?? '').toUpperCase();
  if (v === 'CRITICAL' || v === 'HIGH' || v === 'MEDIUM' || v === 'LOW') return v as Severity;
  return 'MEDIUM';
}

function titleFromEvent(e: Record<string, unknown>): string {
  const action = String(e.action ?? 'event').replace(/_/g, ' ');
  const mt = e.mitre_technique ? String(e.mitre_technique) : '';
  return mt ? `${action} · ${mt}` : action;
}

/** Map a single Elasticsearch event document to the UI Incident model. */
export function mapBackendEventToIncident(e: Record<string, unknown>): Incident {
  const eventId = String(e.event_id ?? '');
  const ts = e.timestamp ? new Date(String(e.timestamp)) : new Date();
  const severity = normalizeSeverity(e.severity, e.verdict);
  const fidelity = Number(e.fidelity_score ?? 0);
  const anomaly = Number(e.anomaly_score ?? fidelity * 0.85);
  const ueba = Number(e.ueba_score ?? e.ueba_deviation ?? fidelity * 0.8);
  const mitreId = String(e.mitre_technique ?? '—');
  const mitreName = String(e.mitre_tactic ?? 'MITRE');
  const user = String(e.user ?? 'unknown');
  const sourceIp = String(e.source_ip ?? '—');
  const hostname = String(e.hostname ?? 'host');
  const dest = e.destination_ip ? String(e.destination_ip) : null;

  const wSum =
    WEIGHTS.anomaly * anomaly +
    WEIGHTS.mitre * Math.min(100, fidelity + 5) +
    WEIGHTS.ueba * ueba +
    WEIGHTS.source * 82;
  const scale = fidelity > 0 && wSum > 0 ? fidelity / wSum : 1;
  const mitreScore = Math.min(100, Math.round((Math.min(100, fidelity + 5) * scale) * 10) / 10);
  const sourceScore = Math.min(100, Math.round(82 * scale * 10) / 10);

  return {
    id: eventId,
    severity,
    fidelityScore: Math.round(fidelity * 10) / 10,
    title: titleFromEvent(e),
    user,
    sourceIp,
    sourceLocation: '—',
    timespan: '—',
    eventCount: 1,
    timestamp: ts,
    status: 'open',
    attackChain: [
      {
        mitreId,
        mitreName,
        description: String(e.raw_log ?? e.action ?? '').slice(0, 140) || mitreName,
        timestamp: ts,
        eventCount: 1,
      },
    ],
    affectedSystems: [
      { type: 'network', name: hostname, ip: sourceIp },
      ...(dest ? [{ type: 'network' as const, name: 'destination', ip: dest }] : []),
    ],
    iocs: [
      { type: 'ip', value: sourceIp, description: 'Source IP' },
      ...(user !== 'unknown' ? [{ type: 'account' as const, value: user, description: 'User' }] : []),
    ],
    fidelityBreakdown: {
      anomalyScore: Math.round(anomaly * 10) / 10,
      mitreScore,
      uebaScore: Math.round(ueba * 10) / 10,
      sourceScore,
      weights: { ...WEIGHTS },
    },
  };
}

export function aggregateMitreFromIncidents(
  incidents: Record<string, unknown>[],
  topN = 6
): { technique: string; percentage: number; count: number }[] {
  const counts = new Map<string, number>();
  for (const ev of incidents) {
    const t = ev.mitre_technique ? String(ev.mitre_technique) : 'unknown';
    counts.set(t, (counts.get(t) ?? 0) + 1);
  }
  const total = incidents.length || 1;
  return [...counts.entries()]
    .map(([technique, count]) => ({
      technique,
      count,
      percentage: Math.round((count / total) * 100),
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, topN);
}

export type TimelineBucket = {
  key_as_string?: string;
  key?: number;
  doc_count?: number;
  by_severity?: { buckets: { key: string; doc_count: number }[] };
};

export function timelineBucketsToChartData(buckets: TimelineBucket[]) {
  return buckets.map((bucket) => {
    const key = bucket.key_as_string ?? new Date(bucket.key ?? 0).toISOString();
    const hour = key.slice(11, 16);
    const sev = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const b of bucket.by_severity?.buckets ?? []) {
      const k = (b.key || '').toUpperCase();
      if (k === 'CRITICAL') sev.critical += b.doc_count;
      else if (k === 'HIGH') sev.high += b.doc_count;
      else if (k === 'MEDIUM') sev.medium += b.doc_count;
      else sev.low += b.doc_count;
    }
    return { hour, ...sev };
  });
}

export function mapUserActivityToBaseline(data: {
  user: string;
  total_events: number;
  action_breakdown: Record<string, number>;
  severity_breakdown?: Record<string, number>;
  events: Record<string, unknown>[];
}): UserBaseline {
  const total = Math.max(1, data.total_events);
  const actions = Object.entries(data.action_breakdown || {})
    .map(([action, count]) => ({
      action,
      percentage: Math.round((Number(count) / total) * 100),
    }))
    .sort((a, b) => b.percentage - a.percentage)
    .slice(0, 8);

  const hourly = Array.from({ length: 24 }, () => 0);
  for (const ev of data.events) {
    const ts = ev.timestamp ? new Date(String(ev.timestamp)) : null;
    if (ts && !Number.isNaN(ts.getTime())) hourly[ts.getHours()] += 1;
  }
  const maxH = Math.max(1, ...hourly);

  const ipCounts = new Map<string, number>();
  for (const ev of data.events) {
    const ip = ev.source_ip ? String(ev.source_ip) : null;
    if (ip) ipCounts.set(ip, (ipCounts.get(ip) ?? 0) + 1);
  }
  const sourceIps = [...ipCounts.entries()]
    .map(([ip, count]) => ({
      ip,
      label: 'source',
      percentage: Math.round((count / total) * 100),
    }))
    .sort((a, b) => b.percentage - a.percentage)
    .slice(0, 6);

  let deviationSum = 0;
  let devN = 0;
  for (const ev of data.events) {
    const u = ev.ueba_score ?? ev.ueba_deviation;
    if (typeof u === 'number') {
      deviationSum += u;
      devN += 1;
    }
  }
  const deviationScore = devN ? Math.round(deviationSum / devN) : 0;

  const highSev = data.severity_breakdown
    ? Object.entries(data.severity_breakdown)
        .filter(([k]) => ['HIGH', 'CRITICAL'].includes(k.toUpperCase()))
        .reduce((s, [, n]) => s + Number(n), 0)
    : 0;

  const anomalies: string[] = [];
  if (highSev > 0) anomalies.push(`${highSev} high/critical severity events in window`);
  if (deviationScore >= 60) anomalies.push(`Elevated UEBA deviation (~${deviationScore})`);

  return {
    user: data.user,
    deviationScore: Math.min(100, deviationScore || Math.min(99, Math.round((highSev / total) * 100))),
    typicalHours: 'from observed events (24h window)',
    weekendActivity: '—',
    avgEventsPerDay: String(total),
    topActions: actions.length ? actions : [{ action: '—', percentage: 0 }],
    sourceIps: sourceIps.length ? sourceIps : [{ ip: '—', label: 'n/a', percentage: 0 }],
    hourlyActivity: hourly.map((n) => Math.round((n / maxH) * 100)),
    deviationHistory: [{ date: 'now', score: deviationScore || 0 }],
    anomalies: anomalies.length ? anomalies : ['No strong anomalies flagged from aggregates'],
  };
}
