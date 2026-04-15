import { useEffect, useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, BarChart, Bar } from 'recharts';
import { toast } from 'sonner';
import { StatCard } from '@/components/shared/StatCard';
import { IncidentCard } from '@/components/shared/IncidentCard';
import { EventLog } from '@/components/dashboard/EventLog';
import { LogUploader } from '@/components/dashboard/LogUploader';
import { AgentsPipeline } from '@/components/dashboard/AgentsPipeline';
import {
  getHealth,
  getCriticalIncidents,
  getTimeline,
  getStats,
  getDetectionStats,
  runDetection,
  getEvents,
  getDataDateRange,
} from '@/api/client';
import {
  mapBackendEventToIncident,
  aggregateMitreFromIncidents,
  timelineBucketsToChartData,
} from '@/lib/mapBackendEvent';
import type { Incident } from '@/types';
import { Activity, Database, Cpu, Wifi, ChevronLeft, ChevronRight, RefreshCw } from 'lucide-react';

const chartTooltipStyle = {
  background: 'hsl(222, 25%, 8%)',
  border: '1px solid hsl(222, 18%, 15%)',
  borderRadius: 6,
  color: '#c8d0d8',
  fontSize: 12,
};

const PAGE_SIZE = 5;

function severityCounts(rows: { key: string; doc_count: number }[]) {
  const m: Record<string, number> = {};
  for (const b of rows) m[b.key.toUpperCase()] = b.doc_count;
  return { CRITICAL: m.CRITICAL ?? 0, HIGH: m.HIGH ?? 0, MEDIUM: m.MEDIUM ?? 0, NORMAL: m.LOW ?? 0 };
}

export default function Dashboard() {
  const navigate = useNavigate();
  const [allIncidents, setAllIncidents] = useState<Incident[]>([]);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [health, setHealth] = useState<Awaited<ReturnType<typeof getHealth>> | null>(null);
  const [timelineData, setTimelineData] = useState<{ hour: string; critical: number; high: number; medium: number; low: number }[]>([]);
  const [timelineLabel, setTimelineLabel] = useState('24h');
  const [stats, setStats] = useState<{ CRITICAL: number; HIGH: number; MEDIUM: number; NORMAL: number } | null>(null);
  const [rawStats, setRawStats] = useState<Awaited<ReturnType<typeof getStats>> | null>(null);
  const [detectionExtras, setDetectionExtras] = useState<{ verdicts: { verdict: string; count: number }[]; avgFidelity: string } | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);

  // paginated slice
  const totalPages = Math.ceil(allIncidents.length / PAGE_SIZE);
  const incidents = allIncidents.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  const attackVectors = useMemo(() => {
    const raw = allIncidents.map(i => ({
      mitre_technique: i.attackChain[0]?.mitreId && i.attackChain[0].mitreId !== '—' ? i.attackChain[0].mitreId : undefined,
    }));
    return aggregateMitreFromIncidents(raw).map(v => ({ technique: v.technique, percentage: Math.min(100, v.percentage), count: v.count }));
  }, [allIncidents]);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    (async () => {
      setLoading(true);
      try {
        // 1. Get data date range to fix timeline mismatch
        const dateRange = await getDataDateRange().catch(() => null);

        // Determine timeline window: use data's actual date range
        let timelineHours = 24;
        let tlInterval = '1h';
        let tlLabel = '24h';
        if (dateRange?.max) {
          const maxDate = new Date(dateRange.max);
          const now = new Date();
          const diffHours = (now.getTime() - maxDate.getTime()) / 3_600_000;
          if (diffHours > 48) {
            // Data is old — show 30-day window around the data
            timelineHours = 24 * 30;
            tlInterval = '1d';
            tlLabel = '30d (data range)';
          } else if (diffHours > 2) {
            timelineHours = 72;
            tlInterval = '3h';
            tlLabel = '72h';
          }
        }

        const [h, crit, tl, st, det] = await Promise.all([
          getHealth().catch(() => null),
          getCriticalIncidents(200).catch(() => ({ count: 0, incidents: [] })),
          getTimeline(timelineHours, tlInterval).catch(() => ({ buckets: [] as Parameters<typeof timelineBucketsToChartData>[0] })),
          getStats().catch(() => null),
          getDetectionStats().catch(() => null),
        ]);

        if (cancelled) return;

        setHealth(h);
        setTimelineLabel(tlLabel);

        // Feed: scored incidents first, fallback to all events
        let feedEvents = crit.incidents;
        if (feedEvents.length === 0) {
          const fallback = await getEvents(200).catch(() => ({ events: [] }));
          feedEvents = fallback.events;
        }
        setAllIncidents(feedEvents.map(e => mapBackendEventToIncident(e)));
        setPage(0); // reset to first page on refresh

        setTimelineData(timelineBucketsToChartData(tl.buckets ?? []));
        if (st?.by_severity) setStats(severityCounts(st.by_severity));
        setRawStats(st);
        if (det) {
          setDetectionExtras({
            verdicts: det.by_verdict.map(x => ({ verdict: x.verdict, count: x.count })),
            avgFidelity: det.average_scores.fidelity != null ? det.average_scores.fidelity.toFixed(1) : '—',
          });
        }
        setLastUpdated(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }));
      } catch (e) {
        const msg = e instanceof Error ? e.message : 'Failed to load dashboard';
        setError(msg);
        toast.error(msg);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, [refreshKey]);

  const statCards = stats
    ? [
        { severity: 'CRITICAL' as const, count: stats.CRITICAL, trend: { direction: 'stable' as const, percentage: 0, period: 'live index' } },
        { severity: 'HIGH' as const,     count: stats.HIGH,     trend: { direction: 'stable' as const, percentage: 0, period: 'live index' } },
        { severity: 'MEDIUM' as const,   count: stats.MEDIUM,   trend: { direction: 'stable' as const, percentage: 0, period: 'live index' } },
        { severity: 'NORMAL' as const,   count: stats.NORMAL,   trend: { direction: 'stable' as const, percentage: 0, period: 'severity LOW' } },
      ]
    : ['CRITICAL', 'HIGH', 'MEDIUM', 'NORMAL'].map(s => ({
        severity: s as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'NORMAL',
        count: 0,
        trend: { direction: 'stable' as const, percentage: 0, period: '—' },
      }));

  const chartTimeline = timelineData.filter(d => d.critical + d.high + d.medium + d.low > 0).length > 0
    ? timelineData
    : [{ hour: 'no data', critical: 0, high: 0, medium: 0, low: 0 }];

  const barVectors = attackVectors.length ? attackVectors : [{ technique: '—', percentage: 0, count: 0 }];

  const statusColor = error ? 'text-severity-high' : loading ? 'text-muted-foreground' : 'text-severity-low';
  const statusText = error ? `Error: ${error}` : loading ? 'Synchronizing…' : `Updated ${lastUpdated}`;

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">Security Dashboard</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">Elasticsearch · Live index</p>
        </div>
        <div className="flex items-center gap-3">
          <span className={`flex items-center gap-2 text-xs font-mono ${statusColor}`}>
            <span className={`h-2 w-2 rounded-full ${error ? 'bg-severity-high' : loading ? 'bg-muted-foreground animate-pulse' : 'status-live'}`} />
            {statusText}
          </span>
          <button onClick={() => setRefreshKey(k => k + 1)} disabled={loading}
            className="p-1.5 rounded hover:bg-muted transition-colors disabled:opacity-40" title="Refresh">
            <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Stat cards */}
      <div className="grid grid-cols-4 gap-4">
        {statCards.map(s => <StatCard key={s.severity} {...s} />)}
      </div>

      {/* Pipeline */}
      <AgentsPipeline />

      {/* Main grid */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">

        {/* Live Feed with pagination */}
        <div className="xl:col-span-2">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h2 className="text-base font-bold text-foreground uppercase tracking-wider">Live Feed</h2>
              <p className="text-xs text-muted-foreground font-mono mt-0.5">
                {allIncidents.length} events · page {page + 1}/{Math.max(1, totalPages)}
              </p>
            </div>
            {/* Pagination controls */}
            {totalPages > 1 && (
              <div className="flex items-center gap-2">
                <button onClick={() => setPage(p => Math.max(0, p - 1))} disabled={page === 0}
                  className="p-1.5 rounded border border-border hover:bg-navy-hover disabled:opacity-30 transition-colors">
                  <ChevronLeft className="h-4 w-4 text-muted-foreground" />
                </button>
                <div className="flex gap-1">
                  {Array.from({ length: Math.min(totalPages, 7) }, (_, i) => {
                    const pg = totalPages <= 7 ? i : i === 0 ? 0 : i === 6 ? totalPages - 1 : page - 2 + i;
                    const clamped = Math.max(0, Math.min(totalPages - 1, pg));
                    return (
                      <button key={i} onClick={() => setPage(clamped)}
                        className={`w-7 h-7 rounded text-xs font-mono transition-colors ${clamped === page ? 'bg-primary/20 text-primary border border-primary/30' : 'text-muted-foreground hover:bg-navy-hover border border-transparent'}`}>
                        {clamped + 1}
                      </button>
                    );
                  })}
                </div>
                <button onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))} disabled={page >= totalPages - 1}
                  className="p-1.5 rounded border border-border hover:bg-navy-hover disabled:opacity-30 transition-colors">
                  <ChevronRight className="h-4 w-4 text-muted-foreground" />
                </button>
              </div>
            )}
          </div>

          {loading && (
            <div className="cyber-card p-8 text-center">
              <p className="text-sm text-muted-foreground animate-pulse">Loading events…</p>
            </div>
          )}
          {!loading && allIncidents.length === 0 && (
            <div className="cyber-card p-8 text-center border-dashed">
              <p className="text-sm text-muted-foreground">No events yet. Ingest logs then run detection.</p>
            </div>
          )}
          <div className="space-y-2">
            {incidents.map(inc => (
              <IncidentCard key={inc.id} incident={inc}
                onViewDetails={() => navigate(`/incidents/${inc.id}`)}
                onGeneratePlaybook={() => navigate(`/playbooks/${inc.id}`)} />
            ))}
          </div>

          {/* Page size info */}
          {allIncidents.length > 0 && (
            <div className="flex items-center justify-between mt-3 text-xs text-muted-foreground font-mono">
              <span>Showing {page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, allIncidents.length)} of {allIncidents.length}</span>
              <span>{PAGE_SIZE} per page</span>
            </div>
          )}
        </div>

        {/* Right sidebar */}
        <div className="space-y-5">
          <LogUploader onIngested={async () => {
            try {
              await runDetection(1000);
              toast.success('Detection complete — refreshing dashboard');
            } catch {
              toast.message('Detection skipped — refreshing anyway');
            }
            setRefreshKey(k => k + 1);
          }} />

          {/* System Status — dynamic */}
          <div className="cyber-card p-5">
            <h2 className="section-label">System Status</h2>
            <div className="space-y-3">
              {[
                { label: 'API', status: health?.api, icon: Wifi },
                { label: 'Elasticsearch', status: health?.elasticsearch, icon: Database },
                { label: 'Detection', status: health?.detection, icon: Cpu },
                { label: 'Playbook AI', status: health?.playbook_generator, icon: Activity },
              ].map(h => {
                const ok = h.status === 'healthy' || h.status === 'connected' || h.status === 'enabled';
                const color = h.status == null ? 'text-muted-foreground' : ok ? 'text-severity-low' : 'text-severity-high';
                const dot = h.status == null ? 'bg-muted-foreground' : ok ? 'bg-severity-low' : 'bg-severity-high animate-pulse';
                return (
                  <div key={h.label} className="flex items-center gap-3 text-sm">
                    <span className={`h-2 w-2 rounded-full flex-shrink-0 ${dot}`} />
                    <h.icon className="h-3.5 w-3.5 text-muted-foreground" />
                    <span className="text-muted-foreground">{h.label}</span>
                    <span className={`font-mono ml-auto text-xs ${color}`}>{h.status ?? '—'}</span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Detection stats */}
          <div className="cyber-card p-5">
            <h2 className="section-label">Detection Index</h2>
            {detectionExtras && detectionExtras.verdicts.length > 0 ? (
              <>
                <div className="flex justify-between py-2 text-sm border-b border-border">
                  <span className="text-muted-foreground">Avg fidelity</span>
                  <span className="font-mono font-bold text-primary">{detectionExtras.avgFidelity}</span>
                </div>
                {detectionExtras.verdicts.slice(0, 6).map(v => (
                  <div key={v.verdict} className="flex justify-between py-2 text-sm border-b border-border last:border-0">
                    <span className="text-muted-foreground">{v.verdict}</span>
                    <span className="font-mono text-foreground">{v.count}</span>
                  </div>
                ))}
              </>
            ) : stats ? (
              // Fallback: show raw severity counts before detection is run
              <>
                <p className="text-xs text-muted-foreground mb-2 font-mono">Raw severity (pre-detection)</p>
                {(['CRITICAL', 'HIGH', 'MEDIUM', 'NORMAL'] as const).map(s => (
                  <div key={s} className="flex justify-between py-2 text-sm border-b border-border last:border-0">
                    <span className="text-muted-foreground">{s}</span>
                    <span className="font-mono text-foreground">{stats[s]}</span>
                  </div>
                ))}
                <p className="text-xs text-muted-foreground mt-2 font-mono">Run detection to score events →</p>
              </>
            ) : (
              <p className="text-xs text-muted-foreground animate-pulse">Loading…</p>
            )}
          </div>

          {/* MITRE */}
          <div className="cyber-card p-5">
            <h2 className="section-label">Top MITRE Techniques</h2>
            {barVectors[0].technique !== '—' ? (
              barVectors.map(v => (
                <div key={v.technique} className="flex items-center gap-3 py-1.5 text-xs">
                  <span className="font-mono text-muted-foreground w-28 flex-shrink-0 truncate">{v.technique}</span>
                  <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                    <div className="h-full bg-primary/70 rounded-full transition-all duration-500"
                      style={{ width: `${Math.min(100, v.percentage * 2)}%` }} />
                  </div>
                  <span className="font-mono text-foreground w-6 text-right">{v.count}</span>
                </div>
              ))
            ) : rawStats?.by_action?.length ? (
              // Fallback: show action breakdown before MITRE enrichment
              <>
                <p className="text-xs text-muted-foreground mb-2 font-mono">Action types (pre-detection)</p>
                {(() => {
                  const actions = rawStats.by_action.slice(0, 6);
                  const max = Math.max(1, ...actions.map(a => a.doc_count));
                  return actions.map(a => (
                    <div key={a.key} className="flex items-center gap-3 py-1.5 text-xs">
                      <span className="font-mono text-muted-foreground w-28 flex-shrink-0 truncate">{a.key}</span>
                      <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                        <div className="h-full bg-primary/40 rounded-full transition-all duration-500"
                          style={{ width: `${Math.round((a.doc_count / max) * 100)}%` }} />
                      </div>
                      <span className="font-mono text-foreground w-8 text-right">{a.doc_count}</span>
                    </div>
                  ));
                })()}
              </>
            ) : (
              <p className="text-xs text-muted-foreground animate-pulse">Loading…</p>
            )}
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="cyber-card p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="section-label mb-0">Threat Timeline</h2>
            <span className="text-xs font-mono text-muted-foreground">{timelineLabel}</span>
          </div>
          {chartTimeline[0].hour === 'no data' ? (
            <div className="flex items-center justify-center h-40 text-sm text-muted-foreground">
              No events in selected time window
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={180}>
              <AreaChart data={chartTimeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(222, 18%, 13%)" />
                <XAxis dataKey="hour" stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 10 }} />
                <YAxis stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 10 }} />
                <Tooltip contentStyle={chartTooltipStyle} />
                <Area type="monotone" dataKey="critical" stackId="1" fill="hsl(0, 80%, 55%)"   stroke="hsl(0, 80%, 55%)"   fillOpacity={0.7} />
                <Area type="monotone" dataKey="high"     stackId="1" fill="hsl(22, 100%, 55%)" stroke="hsl(22, 100%, 55%)" fillOpacity={0.6} />
                <Area type="monotone" dataKey="medium"   stackId="1" fill="hsl(45, 95%, 50%)"  stroke="hsl(45, 95%, 50%)"  fillOpacity={0.5} />
                <Area type="monotone" dataKey="low"      stackId="1" fill="hsl(152, 72%, 44%)" stroke="hsl(152, 72%, 44%)" fillOpacity={0.4} />
              </AreaChart>
            </ResponsiveContainer>
          )}
        </div>

        <div className="cyber-card p-5">
          <h2 className="section-label">MITRE ATT&CK Distribution</h2>
          <ResponsiveContainer width="100%" height={180}>
            <BarChart data={barVectors} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" stroke="hsl(222, 18%, 13%)" />
              <XAxis type="number" stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 10 }} />
              <YAxis dataKey="technique" type="category" width={130} stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 10 }} />
              <Tooltip contentStyle={chartTooltipStyle} />
              <Bar dataKey="percentage" radius={[0, 3, 3, 0]} fill="hsl(195, 100%, 50%)" fillOpacity={0.75} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <EventLog />
    </div>
  );
}
