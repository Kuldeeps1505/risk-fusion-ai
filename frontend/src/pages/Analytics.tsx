import { useEffect, useState, useMemo, useCallback } from 'react';
import { TrendingUp, RefreshCw, Download, ChevronRight, X, BarChart2 } from 'lucide-react';
import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  ResponsiveContainer, Cell, AreaChart, Area, Legend,
  LineChart, Line,
} from 'recharts';
import { toast } from 'sonner';
import { getDetectionStats, getStats, getTimeline, exportEvents, getDataDateRange, searchEvents } from '@/api/client';
import { timelineBucketsToChartData } from '@/lib/mapBackendEvent';

// ─── Constants ────────────────────────────────────────────────────────────────

const chartStyle = {
  background: 'hsl(222, 25%, 8%)',
  border: '1px solid hsl(222, 18%, 15%)',
  borderRadius: 6,
  color: '#c8d0d8',
  fontSize: 12,
};

const VERDICT_COLORS: Record<string, string> = {
  CRITICAL: 'hsl(0, 80%, 55%)',
  HIGH:     'hsl(22, 100%, 55%)',
  MEDIUM:   'hsl(45, 95%, 50%)',
  LOW:      'hsl(152, 72%, 44%)',
  SUPPRESS: 'hsl(210, 12%, 35%)',
};

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: 'hsl(0, 80%, 55%)',
  HIGH:     'hsl(22, 100%, 55%)',
  MEDIUM:   'hsl(45, 95%, 50%)',
  LOW:      'hsl(152, 72%, 44%)',
};

// ─── Score Gauge ──────────────────────────────────────────────────────────────

function ScoreGauge({ label, value, max = 100, color }: { label: string; value: number | null; max?: number; color: string }) {
  const pct = value != null ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div className="cyber-card p-4 flex flex-col gap-2">
      <div className="flex items-center justify-between">
        <span className="text-xs text-muted-foreground uppercase tracking-widest">{label}</span>
        <TrendingUp className="h-3.5 w-3.5 text-muted-foreground" />
      </div>
      <div className="text-3xl font-bold font-mono" style={{ color }}>
        {value != null ? value.toFixed(1) : <span className="text-muted-foreground text-xl">—</span>}
      </div>
      <div className="h-1.5 bg-border rounded-full overflow-hidden">
        <div className="h-full rounded-full transition-all duration-700" style={{ width: `${pct}%`, background: color }} />
      </div>
      <div className="text-xs text-muted-foreground font-mono">{pct.toFixed(0)}% of max</div>
    </div>
  );
}

// ─── Custom Tooltip for drill-down ───────────────────────────────────────────

function VerdictTooltip({ active, payload, label, onDrillDown }: {
  active?: boolean; payload?: { value: number }[]; label?: string; onDrillDown: (verdict: string) => void;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="cyber-card p-3 text-sm shadow-lg">
      <p className="font-mono font-bold mb-1" style={{ color: VERDICT_COLORS[label ?? ''] ?? '#c8d0d8' }}>{label}</p>
      <p className="text-foreground">{payload[0].value.toLocaleString()} events</p>
      <button onClick={() => onDrillDown(label ?? '')}
        className="mt-2 flex items-center gap-1 text-xs text-primary hover:underline">
        Drill down <ChevronRight className="h-3 w-3" />
      </button>
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────

export default function Analytics() {
  const [loading, setLoading] = useState(true);
  const [det, setDet] = useState<Awaited<ReturnType<typeof getDetectionStats>> | null>(null);
  const [st, setSt] = useState<Awaited<ReturnType<typeof getStats>> | null>(null);
  const [timelineData, setTimelineData] = useState<{ hour: string; critical: number; high: number; medium: number; low: number }[]>([]);
  const [timelineLabel, setTimelineLabel] = useState('auto');
  const [manualHours, setManualHours] = useState<number | null>(null); // null = auto

  // Drill-down state
  const [drillVerdict, setDrillVerdict] = useState<string | null>(null);
  const [drillEvents, setDrillEvents] = useState<Record<string, unknown>[]>([]);
  const [drillLoading, setDrillLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      // Auto-detect data date range
      const dateRange = await getDataDateRange().catch(() => null);

      let tlHours = manualHours ?? 24;
      let tlInterval = '1h';
      let tlLabel = `${tlHours}h`;

      if (manualHours === null && dateRange?.max) {
        const maxDate = new Date(dateRange.max);
        const diffHours = (Date.now() - maxDate.getTime()) / 3_600_000;
        if (diffHours > 48) {
          tlHours = 24 * 30; tlInterval = '1d'; tlLabel = '30d (data range)';
        } else if (diffHours > 2) {
          tlHours = 72; tlInterval = '3h'; tlLabel = '72h';
        } else {
          tlLabel = '24h';
        }
      } else if (manualHours !== null) {
        if (manualHours <= 24)  { tlInterval = '1h';  tlLabel = `${manualHours}h`; }
        else if (manualHours <= 72)  { tlInterval = '3h';  tlLabel = `${manualHours}h`; }
        else if (manualHours <= 168) { tlInterval = '6h';  tlLabel = `${manualHours}h`; }
        else                         { tlInterval = '1d';  tlLabel = `${manualHours / 24}d`; }
      }

      const [d, s, tl] = await Promise.all([
        getDetectionStats(),
        getStats(),
        getTimeline(tlHours, tlInterval).catch(() => ({ buckets: [] })),
      ]);

      setDet(d);
      setSt(s);
      setTimelineLabel(tlLabel);
      setTimelineData(timelineBucketsToChartData(tl.buckets ?? []));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Failed to load analytics');
    } finally {
      setLoading(false);
    }
  }, [manualHours]);

  useEffect(() => { load(); }, [load]);

  // Drill-down: fetch events for a specific verdict
  const handleDrillDown = async (verdict: string) => {
    setDrillVerdict(verdict);
    setDrillLoading(true);
    try {
      const res = await searchEvents({ severity: verdict, limit: 20 });
      setDrillEvents(res.events);
    } catch {
      toast.error('Failed to load drill-down events');
    } finally {
      setDrillLoading(false);
    }
  };

  // ── Derived data ────────────────────────────────────────────────────────────

  const verdictDist = useMemo(() => {
    if (!det?.by_verdict?.length) return [];
    return det.by_verdict
      .map(v => ({ verdict: v.verdict, count: v.count, color: VERDICT_COLORS[v.verdict] ?? 'hsl(210,12%,35%)' }))
      .sort((a, b) => {
        const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'SUPPRESS'];
        return order.indexOf(a.verdict) - order.indexOf(b.verdict);
      });
  }, [det]);

  const severityDist = useMemo(() => {
    if (!st?.by_severity?.length) return [];
    return st.by_severity.map(b => ({
      severity: b.key.toUpperCase(),
      count: b.doc_count,
      color: SEVERITY_COLORS[b.key.toUpperCase()] ?? 'hsl(210,12%,35%)',
    })).sort((a, b) => {
      const order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
      return order.indexOf(a.severity) - order.indexOf(b.severity);
    });
  }, [st]);

  const topActions = useMemo(() => {
    const actions = st?.by_action ?? [];
    const max = Math.max(1, ...actions.map(a => a.doc_count));
    return actions.slice(0, 10).map(a => ({
      action: a.key,
      count: a.doc_count,
      pct: Math.round((a.doc_count / max) * 100),
    }));
  }, [st]);

  const topUsers = useMemo(() => {
    const users = st?.by_user ?? [];
    const max = Math.max(1, ...users.map(u => u.doc_count));
    return users.slice(0, 8).map(u => ({
      user: u.key,
      count: u.doc_count,
      pct: Math.round((u.doc_count / max) * 100),
    }));
  }, [st]);

  const hasTimeline = timelineData.some(d => d.critical + d.high + d.medium + d.low > 0);

  const inputCls = "bg-muted border border-border rounded-lg px-3 py-2 text-sm text-foreground focus:outline-none focus:ring-1 focus:ring-primary";

  return (
    <div className="p-6 space-y-6">

      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">Detection Analytics</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">
            {loading ? 'Loading…' : `${(det?.total_events ?? 0).toLocaleString()} total events · ${verdictDist.length} verdict classes`}
          </p>
        </div>
        <div className="flex items-center gap-3">
          {/* Manual time range override */}
          <select value={manualHours ?? 'auto'}
            onChange={e => setManualHours(e.target.value === 'auto' ? null : Number(e.target.value))}
            className={inputCls}>
            <option value="auto">Auto range</option>
            <option value={6}>6h</option>
            <option value={24}>24h</option>
            <option value={72}>72h</option>
            <option value={168}>7d</option>
            <option value={720}>30d</option>
          </select>
          <button onClick={load} disabled={loading}
            className="p-2 rounded hover:bg-muted transition-colors disabled:opacity-40" title="Refresh">
            <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
          </button>
          <button onClick={() => { exportEvents('csv'); toast.success('Exporting CSV…'); }}
            className="flex items-center gap-2 px-3 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
            <Download className="h-3.5 w-3.5" /> CSV
          </button>
          <button onClick={() => { exportEvents('json'); toast.success('Exporting JSON…'); }}
            className="flex items-center gap-2 px-3 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
            <Download className="h-3.5 w-3.5" /> JSON
          </button>
        </div>
      </div>

      {/* Score gauges — live from /detect/stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <ScoreGauge label="Avg Fidelity"  value={det?.average_scores?.fidelity ?? null}  color="hsl(195, 100%, 50%)" />
        <ScoreGauge label="Avg Anomaly"   value={det?.average_scores?.anomaly ?? null}   color="hsl(22, 100%, 55%)" />
        <ScoreGauge label="Avg UEBA"      value={det?.average_scores?.ueba ?? null}      color="hsl(45, 95%, 50%)" />
        <div className="cyber-card p-4 flex flex-col gap-2">
          <span className="text-xs text-muted-foreground uppercase tracking-widest">Total Events</span>
          <span className="text-3xl font-bold font-mono text-foreground">
            {loading ? <span className="text-xl animate-pulse">…</span> : (det?.total_events ?? st?.total_events ?? 0).toLocaleString()}
          </span>
          <div className="flex gap-2 flex-wrap mt-1">
            {verdictDist.slice(0, 3).map(v => (
              <span key={v.verdict} className="text-xs font-mono px-1.5 py-0.5 rounded"
                style={{ background: `${v.color}20`, color: v.color, border: `1px solid ${v.color}40` }}>
                {v.verdict}: {v.count}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* Threat Timeline — auto date range */}
      <div className="cyber-card p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="section-label mb-0">Threat Timeline</h2>
            <p className="text-xs text-muted-foreground font-mono mt-1">Window: {timelineLabel}</p>
          </div>
          {!hasTimeline && !loading && (
            <span className="text-xs text-muted-foreground font-mono px-3 py-1.5 rounded bg-muted border border-border">
              No events in window — try "Auto range"
            </span>
          )}
        </div>
        {loading ? (
          <div className="h-48 flex items-center justify-center">
            <p className="text-sm text-muted-foreground animate-pulse">Loading timeline…</p>
          </div>
        ) : hasTimeline ? (
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={timelineData} margin={{ top: 4, right: 4, bottom: 0, left: 0 }}>
              <defs>
                {['critical', 'high', 'medium', 'low'].map((k, i) => (
                  <linearGradient key={k} id={`grad-${k}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor={Object.values(SEVERITY_COLORS)[i]} stopOpacity={0.4} />
                    <stop offset="95%" stopColor={Object.values(SEVERITY_COLORS)[i]} stopOpacity={0.05} />
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="hsl(222, 18%, 13%)" />
              <XAxis dataKey="hour" stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 11 }} />
              <YAxis stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 11 }} />
              <Tooltip contentStyle={chartStyle} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="critical" stackId="1" name="Critical"
                stroke={SEVERITY_COLORS.CRITICAL} fill={`url(#grad-critical)`} strokeWidth={2} />
              <Area type="monotone" dataKey="high"     stackId="1" name="High"
                stroke={SEVERITY_COLORS.HIGH}     fill={`url(#grad-high)`}     strokeWidth={2} />
              <Area type="monotone" dataKey="medium"   stackId="1" name="Medium"
                stroke={SEVERITY_COLORS.MEDIUM}   fill={`url(#grad-medium)`}   strokeWidth={2} />
              <Area type="monotone" dataKey="low"      stackId="1" name="Low"
                stroke={SEVERITY_COLORS.LOW}      fill={`url(#grad-low)`}      strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        ) : (
          <div className="h-48 flex flex-col items-center justify-center gap-3">
            <BarChart2 className="h-8 w-8 text-muted-foreground/30" />
            <p className="text-sm text-muted-foreground">No events in the selected time window</p>
            <button onClick={() => setManualHours(null)} className="text-xs text-primary hover:underline">
              Switch to Auto range
            </button>
          </div>
        )}
      </div>

      {/* Verdict Distribution — with drill-down */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="cyber-card p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="section-label mb-0">Verdict Distribution</h2>
            <span className="text-xs text-muted-foreground font-mono">Click bar to drill down</span>
          </div>
          {verdictDist.length === 0 ? (
            <div className="h-48 flex items-center justify-center">
              <p className="text-sm text-muted-foreground">Run detection to see verdicts</p>
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={verdictDist} onClick={d => d?.activeLabel && handleDrillDown(d.activeLabel)}>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(222, 18%, 13%)" />
                <XAxis dataKey="verdict" stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 11 }} />
                <YAxis stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 11 }} />
                <Tooltip content={<VerdictTooltip onDrillDown={handleDrillDown} />} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} cursor="pointer">
                  {verdictDist.map((d, i) => (
                    <Cell key={i} fill={d.color}
                      opacity={drillVerdict && drillVerdict !== d.verdict ? 0.4 : 1} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>

        {/* Severity Distribution */}
        <div className="cyber-card p-5">
          <h2 className="section-label">Severity Distribution (raw)</h2>
          {severityDist.length === 0 ? (
            <div className="h-48 flex items-center justify-center">
              <p className="text-sm text-muted-foreground animate-pulse">Loading…</p>
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={severityDist}>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(222, 18%, 13%)" />
                <XAxis dataKey="severity" stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 11 }} />
                <YAxis stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 11 }} />
                <Tooltip contentStyle={chartStyle} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {severityDist.map((d, i) => <Cell key={i} fill={d.color} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Drill-down panel */}
      {drillVerdict && (
        <div className="cyber-card p-5 border-primary/30">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <h2 className="section-label mb-0">Drill-down:</h2>
              <span className="px-3 py-1 rounded font-mono font-bold text-sm"
                style={{ background: `${VERDICT_COLORS[drillVerdict]}20`, color: VERDICT_COLORS[drillVerdict], border: `1px solid ${VERDICT_COLORS[drillVerdict]}40` }}>
                {drillVerdict}
              </span>
              <span className="text-xs text-muted-foreground">{drillEvents.length} events (top 20)</span>
            </div>
            <button onClick={() => { setDrillVerdict(null); setDrillEvents([]); }}
              className="p-1.5 rounded hover:bg-muted transition-colors">
              <X className="h-4 w-4 text-muted-foreground" />
            </button>
          </div>
          {drillLoading ? (
            <p className="text-sm text-muted-foreground animate-pulse">Loading events…</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="text-muted-foreground border-b border-border">
                    {['Timestamp', 'User', 'Action', 'Source IP', 'MITRE', 'Fidelity', 'Anomaly', 'UEBA'].map(h => (
                      <th key={h} className="text-left py-2 pr-4 font-medium">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {drillEvents.map((ev, i) => (
                    <tr key={i} className="border-b border-border/50 hover:bg-navy-hover transition-colors">
                      <td className="py-2 pr-4 font-mono text-muted-foreground">
                        {ev.timestamp ? new Date(String(ev.timestamp)).toLocaleString() : '—'}
                      </td>
                      <td className="py-2 pr-4 font-mono">{String(ev.user ?? '—')}</td>
                      <td className="py-2 pr-4 font-mono">{String(ev.action ?? '—')}</td>
                      <td className="py-2 pr-4 font-mono">{String(ev.source_ip ?? '—')}</td>
                      <td className="py-2 pr-4 font-mono text-primary">{String(ev.mitre_technique ?? '—')}</td>
                      <td className="py-2 pr-4 font-mono font-bold text-primary">{ev.fidelity_score != null ? Number(ev.fidelity_score).toFixed(1) : '—'}</td>
                      <td className="py-2 pr-4 font-mono">{ev.anomaly_score != null ? Number(ev.anomaly_score).toFixed(1) : '—'}</td>
                      <td className="py-2 pr-4 font-mono">{ev.ueba_score != null ? Number(ev.ueba_score).toFixed(1) : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Score averages — live */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="cyber-card p-5">
          <h2 className="section-label">Score Averages</h2>
          {[
            { label: 'Fidelity (avg)',  value: det?.average_scores?.fidelity,  color: 'hsl(195, 100%, 50%)' },
            { label: 'Anomaly (avg)',   value: det?.average_scores?.anomaly,   color: 'hsl(22, 100%, 55%)' },
            { label: 'UEBA (avg)',      value: det?.average_scores?.ueba,      color: 'hsl(45, 95%, 50%)' },
          ].map(m => (
            <div key={m.label} className="flex items-center justify-between py-2.5 border-b border-border last:border-0">
              <span className="text-sm text-muted-foreground">{m.label}</span>
              <div className="flex items-center gap-3">
                <div className="w-24 h-1.5 bg-border rounded-full overflow-hidden">
                  <div className="h-full rounded-full transition-all duration-700"
                    style={{ width: `${m.value != null ? Math.min(100, m.value) : 0}%`, background: m.color }} />
                </div>
                <span className="font-mono font-bold text-sm w-12 text-right" style={{ color: m.color }}>
                  {m.value != null ? m.value.toFixed(2) : loading ? '…' : '—'}
                </span>
              </div>
            </div>
          ))}
          <p className="text-xs text-muted-foreground mt-3 font-mono">
            {det?.total_events ? `Across ${det.total_events.toLocaleString()} scored events` : 'Run detection to populate'}
          </p>
        </div>

        {/* Top Actions */}
        <div className="cyber-card p-5">
          <h2 className="section-label">Top Actions</h2>
          <div className="space-y-2.5">
            {topActions.length ? topActions.map(a => (
              <div key={a.action} className="flex items-center gap-3 text-sm">
                <span className="font-mono text-muted-foreground w-32 flex-shrink-0 truncate">{a.action}</span>
                <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                  <div className="h-full bg-primary/60 rounded-full transition-all duration-500"
                    style={{ width: `${a.pct}%` }} />
                </div>
                <span className="font-mono text-foreground w-10 text-right">{a.count}</span>
              </div>
            )) : <p className="text-sm text-muted-foreground animate-pulse">Loading…</p>}
          </div>
        </div>

        {/* Top Users */}
        <div className="cyber-card p-5">
          <h2 className="section-label">Top Users</h2>
          <div className="space-y-2.5">
            {topUsers.length ? topUsers.map(u => (
              <div key={u.user} className="flex items-center gap-3 text-sm">
                <span className="font-mono text-muted-foreground w-32 flex-shrink-0 truncate">{u.user}</span>
                <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                  <div className="h-full bg-severity-high/60 rounded-full transition-all duration-500"
                    style={{ width: `${u.pct}%` }} />
                </div>
                <span className="font-mono text-foreground w-10 text-right">{u.count}</span>
              </div>
            )) : <p className="text-sm text-muted-foreground animate-pulse">Loading…</p>}
          </div>
        </div>
      </div>

      {/* Source types */}
      <div className="cyber-card p-5">
        <h2 className="section-label">Source Types</h2>
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {(st?.by_source_type ?? []).map(b => {
            const total = st?.total_events ?? 1;
            const pct = Math.round((b.doc_count / total) * 100);
            return (
              <div key={b.key} className="bg-navy-hover rounded-lg p-4 border border-border">
                <div className="text-sm font-mono font-bold text-foreground mb-1">{b.key}</div>
                <div className="text-2xl font-bold font-mono text-primary">{b.doc_count.toLocaleString()}</div>
                <div className="text-xs text-muted-foreground mt-1">{pct}% of total</div>
                <div className="h-1 bg-border rounded-full mt-2 overflow-hidden">
                  <div className="h-full bg-primary/50 rounded-full" style={{ width: `${pct}%` }} />
                </div>
              </div>
            );
          })}
          {!st?.by_source_type?.length && (
            <p className="text-sm text-muted-foreground col-span-4 animate-pulse">Loading…</p>
          )}
        </div>
      </div>
    </div>
  );
}
