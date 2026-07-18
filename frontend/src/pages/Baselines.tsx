import { useEffect, useState, useCallback } from 'react';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer,
  LineChart, Line, CartesianGrid, ReferenceLine, AreaChart, Area,
} from 'recharts';
import { toast } from 'sonner';
import { getStats, getUebaBaseline, exportEvents, getStoredUebaBaseline, rebuildUebaBaselines, getPeerDeviation, clusterUsers } from '@/api/client';
import type { UebaBaselineResponse } from '@/api/client';
import { Search, RefreshCw, Download, AlertTriangle, Shield, Clock, Globe, Activity, Database, Zap, Users } from 'lucide-react';

const chartStyle = {
  background: 'hsl(222, 25%, 8%)',
  border: '1px solid hsl(222, 18%, 15%)',
  borderRadius: 6,
  color: '#c8d0d8',
  fontSize: 12,
};

function RiskBadge({ score }: { score: number }) {
  const { label, cls } = score >= 70 ? { label: 'CRITICAL', cls: 'text-severity-critical bg-severity-critical/10 border-severity-critical/30' }
    : score >= 50 ? { label: 'HIGH',     cls: 'text-severity-high bg-severity-high/10 border-severity-high/30' }
    : score >= 30 ? { label: 'MEDIUM',   cls: 'text-severity-medium bg-severity-medium/10 border-severity-medium/30' }
    :               { label: 'LOW',      cls: 'text-severity-low bg-severity-low/10 border-severity-low/30' };
  return (
    <span className={`px-2.5 py-1 rounded border font-mono font-bold text-xs uppercase tracking-widest ${cls}`}>
      {label}
    </span>
  );
}

function StatTile({ icon: Icon, label, value, sub, color }: {
  icon: React.ElementType; label: string; value: string | number; sub?: string; color: string;
}) {
  return (
    <div className="cyber-card p-4 flex items-start gap-3">
      <div className="p-2 rounded-lg" style={{ background: `${color}15` }}>
        <Icon className="h-4 w-4" style={{ color }} />
      </div>
      <div>
        <p className="text-xs text-muted-foreground">{label}</p>
        <p className="text-xl font-bold font-mono text-foreground">{value}</p>
        {sub && <p className="text-xs text-muted-foreground mt-0.5">{sub}</p>}
      </div>
    </div>
  );
}

export default function Baselines() {
  const [query, setQuery] = useState('');
  const [days, setDays] = useState(30);
  const [baseline, setBaseline] = useState<UebaBaselineResponse | null>(null);
  const [storedBaseline, setStoredBaseline] = useState<Record<string, unknown> | null>(null);
  const [peerDeviation, setPeerDeviation] = useState<{ peer_deviation_score: number; cluster_label: string; peer_count: number; deviations: { signal: string; user_value: number; peer_avg: number; ratio: number; description: string; score_contribution: number }[] } | null>(null);
  const [clustering, setClustering] = useState(false);
  const [loading, setLoading] = useState(false);
  const [rebuilding, setRebuilding] = useState(false);
  const [topUsers, setTopUsers] = useState<{ key: string; doc_count: number }[]>([]);

  // Load top users for quick-select
  useEffect(() => {
    getStats().then(st => setTopUsers(st.by_user?.filter(u => u.key) ?? [])).catch(() => {});
  }, []);

  const loadBaseline = useCallback(async (username: string, d: number) => {
    if (!username.trim()) return;
    setLoading(true);
    try {
      const [data, stored] = await Promise.all([
        getUebaBaseline(username.trim(), d),
        getStoredUebaBaseline(username.trim()).catch(() => null),
      ]);
      setBaseline(data);
      setStoredBaseline(stored);
      // Fetch peer deviation in background
      getPeerDeviation(username.trim())
        .then(p => setPeerDeviation(p))
        .catch(() => setPeerDeviation(null));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'User not found or no events');
      setBaseline(null);
      setStoredBaseline(null);
    } finally {
      setLoading(false);
    }
  }, []);

  const handleRebuild = async () => {
    setRebuilding(true);
    try {
      const r = await rebuildUebaBaselines();
      toast.success(`Rebuilt ${r.baselines_created} baselines from ${r.events_processed} events`);
      if (query.trim()) loadBaseline(query, days);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Rebuild failed');
    } finally {
      setRebuilding(false);
    }
  };

  // Debounced search
  useEffect(() => {
    if (!query.trim()) { setBaseline(null); return; }
    const t = setTimeout(() => loadBaseline(query, days), 500);
    return () => clearTimeout(t);
  }, [query, days, loadBaseline]);

  const hourlyData = (baseline?.hourly_activity ?? []).map((v, i) => ({
    hour: `${String(i).padStart(2, '0')}`,
    activity: v,
  }));

  const deviationData = baseline?.deviation_history ?? [];
  const maxDeviation = Math.max(...deviationData.map(d => d.score), 1);

  const inputCls = "bg-muted border border-border rounded-lg px-3 py-2 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-primary";

  return (
    <div className="p-6 space-y-6">

      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">User Baselines</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">UEBA · Behavioral deviation analysis</p>
        </div>
        <div className="flex items-center gap-3">
          {baseline && (
            <button onClick={() => loadBaseline(query, days)} disabled={loading}
              className="p-2 rounded hover:bg-muted transition-colors disabled:opacity-40" title="Refresh">
              <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
            </button>
          )}
          <button onClick={handleRebuild} disabled={rebuilding}
            className="flex items-center gap-2 px-3 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors disabled:opacity-50"
            title="Rebuild all persistent UEBA baselines from ES history">
            <Zap className="h-3.5 w-3.5" />
            {rebuilding ? 'Rebuilding…' : 'Rebuild Baselines'}
          </button>
          <button onClick={async () => { setClustering(true); try { await clusterUsers(); toast.success('Peer groups clustered'); if (query.trim()) getPeerDeviation(query.trim()).then(setPeerDeviation).catch(() => {}); } catch (e) { toast.error(e instanceof Error ? e.message : 'Clustering failed'); } finally { setClustering(false); } }} disabled={clustering}
            className="flex items-center gap-2 px-3 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors disabled:opacity-50"
            title="Cluster users into peer groups for comparative UEBA">
            <Users className="h-3.5 w-3.5" />
            {clustering ? 'Clustering…' : 'Cluster Peers'}
          </button>
          {baseline && (
            <button onClick={() => { exportEvents('csv', { user: query.trim() }); toast.success('Exporting…'); }}
              className="flex items-center gap-2 px-3 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
              <Download className="h-3.5 w-3.5" /> Export
            </button>
          )}
        </div>
      </div>

      {/* Search bar */}
      <div className="cyber-card p-4">
        <div className="flex items-center gap-3 flex-wrap">
          <div className="relative flex-1 min-w-48">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <input value={query} onChange={e => setQuery(e.target.value)}
              placeholder="Enter username to analyse…"
              className={`${inputCls} pl-9 w-full`} />
          </div>
          <select value={days} onChange={e => setDays(Number(e.target.value))} className={inputCls}>
            <option value={7}>7 days</option>
            <option value={14}>14 days</option>
            <option value={30}>30 days</option>
            <option value={60}>60 days</option>
            <option value={90}>90 days</option>
          </select>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs text-muted-foreground">Quick:</span>
            {topUsers.slice(0, 5).map(u => (
              <button key={u.key} type="button" onClick={() => setQuery(u.key)}
                className={`text-xs px-3 py-1.5 rounded-lg border transition-colors ${
                  query === u.key
                    ? 'bg-primary/15 text-primary border-primary/30'
                    : 'text-muted-foreground border-border hover:bg-muted'
                }`}>
                {u.key}
                <span className="ml-1.5 text-muted-foreground font-mono">{u.doc_count}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Loading */}
      {loading && (
        <div className="cyber-card p-12 text-center">
          <div className="h-6 w-6 rounded-full border-2 border-primary border-t-transparent animate-spin mx-auto mb-3" />
          <p className="text-sm text-muted-foreground">Computing UEBA baseline for <span className="font-mono text-foreground">{query}</span>…</p>
        </div>
      )}

      {/* Empty state */}
      {!loading && !baseline && (
        <div className="cyber-card p-12 text-center border-dashed">
          <Activity className="h-10 w-10 text-muted-foreground/30 mx-auto mb-3" />
          <p className="text-sm text-muted-foreground">Select a user above to compute their behavioral baseline</p>
          <p className="text-xs text-muted-foreground mt-1">Analyses up to 5000 events across the selected time window</p>
        </div>
      )}

      {/* Results */}
      {!loading && baseline && (
        <>
          {/* User header */}
          <div className="cyber-card p-5">
            <div className="flex items-center gap-4 mb-4">
              <div className="h-12 w-12 rounded-full bg-primary/10 border border-primary/20 flex items-center justify-center">
                <span className="text-lg font-bold text-primary font-mono">
                  {baseline.user.charAt(0).toUpperCase()}
                </span>
              </div>
              <div>
                <div className="flex items-center gap-3">
                  <span className="text-lg font-bold font-mono text-foreground">{baseline.user}</span>
                  <RiskBadge score={baseline.overall_deviation_score} />
                </div>
                <p className="text-xs text-muted-foreground mt-0.5">
                  {baseline.total_events.toLocaleString()} events · {baseline.days}d window · {baseline.risk_profile.days_active} active days
                </p>
              </div>
              <div className="ml-auto text-right">
                <div className="text-3xl font-bold font-mono text-primary">{baseline.overall_deviation_score.toFixed(1)}</div>
                <div className="text-xs text-muted-foreground">deviation score</div>
              </div>
            </div>

            {/* Persistent baseline confidence */}
          {storedBaseline ? (
            <div className="cyber-card p-4 border-primary/20">
              <div className="flex items-center gap-3 mb-3">
                <Database className="h-4 w-4 text-primary" />
                <h2 className="text-sm font-bold text-foreground">Persistent UEBA Baseline</h2>
                <span className="text-xs font-mono text-severity-low ml-auto">● ACTIVE</span>
              </div>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-sm">
                <div>
                  <p className="text-xs text-muted-foreground">Total events seen</p>
                  <p className="font-mono font-bold text-foreground">{Number(storedBaseline.event_count ?? 0).toLocaleString()}</p>
                </div>
                <div>
                  <p className="text-xs text-muted-foreground">Baseline days</p>
                  <p className="font-mono font-bold text-foreground">{String(storedBaseline.baseline_days ?? 0)}</p>
                </div>
                <div>
                  <p className="text-xs text-muted-foreground">Last updated</p>
                  <p className="font-mono text-foreground text-xs">
                    {storedBaseline.last_updated ? new Date(String(storedBaseline.last_updated)).toLocaleString() : '—'}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-muted-foreground">Confidence</p>
                  <div className="flex items-center gap-2">
                    <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                      <div className="h-full bg-primary rounded-full"
                        style={{ width: `${Math.min(100, (Number(storedBaseline.event_count ?? 0) / 500) * 100)}%` }} />
                    </div>
                    <span className="font-mono text-primary text-xs">
                      {Math.min(100, Math.round((Number(storedBaseline.event_count ?? 0) / 500) * 100))}%
                    </span>
                  </div>
                  <p className="text-xs text-muted-foreground mt-0.5">saturates at 500 events</p>
                </div>
              </div>
              <p className="text-xs text-muted-foreground mt-3 font-mono">
                EMA α=0.15 · scores improve with each /detect/run · drift detected across weeks
              </p>
            </div>
          ) : (
            <div className="cyber-card p-4 border-dashed border-muted-foreground/20">
              <div className="flex items-center gap-3">
                <Database className="h-4 w-4 text-muted-foreground" />
                <div>
                  <p className="text-sm text-muted-foreground">No persistent baseline stored yet</p>
                  <p className="text-xs text-muted-foreground">Run detection or click "Rebuild Baselines" to create one</p>
                </div>
              </div>
            </div>
          )}

          {/* Quick stats */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <StatTile icon={Clock}  label="Typical hours"    value={baseline.typical_hours}    color="hsl(195, 100%, 50%)" />
              <StatTile icon={Activity} label="Weekend activity" value={baseline.weekend_activity} color="hsl(45, 95%, 50%)" />
              <StatTile icon={Globe}  label="External IPs"     value={`${baseline.risk_profile.external_ip_pct}%`}
                sub={`${baseline.risk_profile.external_ip_events} events`} color="hsl(22, 100%, 55%)" />
              <StatTile icon={AlertTriangle} label="After-hours"  value={`${baseline.risk_profile.after_hours_pct}%`}
                sub={`${baseline.risk_profile.after_hours_events} events`} color="hsl(0, 80%, 55%)" />
            </div>
          </div>

          {/* Deviation history — real day-by-day trend */}
          <div className="cyber-card p-5">
            <div className="flex items-center justify-between mb-4">
              <h2 className="section-label mb-0">Deviation History</h2>
              <span className="text-xs font-mono text-muted-foreground">{deviationData.length} days of data</span>
            </div>
            {deviationData.length > 1 ? (
              <ResponsiveContainer width="100%" height={180}>
                <AreaChart data={deviationData}>
                  <defs>
                    <linearGradient id="devGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%"  stopColor="hsl(195, 100%, 50%)" stopOpacity={0.3} />
                      <stop offset="95%" stopColor="hsl(195, 100%, 50%)" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="hsl(222, 18%, 13%)" />
                  <XAxis dataKey="date" stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 10 }}
                    tickFormatter={d => d.slice(5)} />
                  <YAxis domain={[0, 100]} stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 10 }} />
                  <Tooltip contentStyle={chartStyle}
                    formatter={(v: number, _: string, p) => [`${v} (${p.payload.events} events)`, 'Deviation']} />
                  <ReferenceLine y={60} stroke="hsl(22, 100%, 55%)" strokeDasharray="4 4"
                    label={{ value: 'HIGH', fill: 'hsl(22, 100%, 55%)', fontSize: 10 }} />
                  <ReferenceLine y={80} stroke="hsl(0, 80%, 55%)" strokeDasharray="4 4"
                    label={{ value: 'CRITICAL', fill: 'hsl(0, 80%, 55%)', fontSize: 10 }} />
                  <Area type="monotone" dataKey="score" stroke="hsl(195, 100%, 50%)"
                    fill="url(#devGrad)" strokeWidth={2}
                    dot={{ r: 3, fill: 'hsl(195, 100%, 50%)', strokeWidth: 0 }} />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <p className="text-sm text-muted-foreground py-8 text-center">
                Only {deviationData.length} day(s) of data — increase the time window for a trend
              </p>
            )}
          </div>

          {/* Temporal + Actions */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="cyber-card p-5">
              <h2 className="section-label">Hourly Activity Pattern</h2>
              <p className="text-xs text-muted-foreground mb-3">
                Peak hours: <span className="font-mono text-foreground">{baseline.typical_hours}</span>
              </p>
              <ResponsiveContainer width="100%" height={120}>
                <BarChart data={hourlyData}>
                  <XAxis dataKey="hour" stroke="hsl(210, 10%, 35%)" tick={{ fontSize: 10 }} interval={2} />
                  <Tooltip contentStyle={chartStyle} formatter={(v: number) => [`${v}%`, 'Activity']} />
                  <Bar dataKey="activity" fill="hsl(195, 100%, 50%)" fillOpacity={0.65} radius={[2, 2, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="cyber-card p-5">
              <h2 className="section-label">Top Actions</h2>
              <div className="space-y-2.5">
                {baseline.top_actions.map((a, i) => (
                  <div key={a.action} className="flex items-center gap-3 text-sm">
                    <span className="text-muted-foreground w-4 font-mono">{i + 1}.</span>
                    <span className="text-foreground w-32 truncate font-mono">{a.action}</span>
                    <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                      <div className="h-full bg-primary/60 rounded-full transition-all duration-500"
                        style={{ width: `${a.percentage * 3}%` }} />
                    </div>
                    <span className="font-mono text-muted-foreground w-10 text-right">{a.percentage}%</span>
                    <span className="font-mono text-foreground w-10 text-right text-xs">{a.count}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Source IPs + Risk Profile */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="cyber-card p-5">
              <h2 className="section-label">Source IPs</h2>
              <div className="space-y-2">
                {baseline.source_ips.map(ip => (
                  <div key={ip.ip} className="flex items-center gap-3 py-2 border-b border-border last:border-0 text-sm">
                    <span className={`px-2 py-0.5 rounded text-xs font-mono font-bold ${
                      ip.label === 'external'
                        ? 'bg-severity-high/10 text-severity-high border border-severity-high/20'
                        : 'bg-severity-low/10 text-severity-low border border-severity-low/20'
                    }`}>{ip.label}</span>
                    <span className="font-mono text-foreground flex-1">{ip.ip}</span>
                    <div className="w-16 h-1.5 bg-border rounded-full overflow-hidden">
                      <div className="h-full bg-primary/50 rounded-full" style={{ width: `${ip.percentage}%` }} />
                    </div>
                    <span className="font-mono text-muted-foreground w-10 text-right">{ip.percentage}%</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Risk Profile — fully live */}
            <div className="cyber-card p-5">
              <h2 className="section-label">Risk Profile</h2>
              <div className="space-y-2">
                {[
                  { label: 'HIGH/CRITICAL events', value: `${baseline.risk_profile.high_critical_events} (${baseline.risk_profile.high_critical_pct}%)`, warn: baseline.risk_profile.high_critical_pct > 20 },
                  { label: 'External IP events',   value: `${baseline.risk_profile.external_ip_events} (${baseline.risk_profile.external_ip_pct}%)`, warn: baseline.risk_profile.external_ip_pct > 30 },
                  { label: 'After-hours events',   value: `${baseline.risk_profile.after_hours_events} (${baseline.risk_profile.after_hours_pct}%)`, warn: baseline.risk_profile.after_hours_pct > 10 },
                  { label: 'Unique source IPs',    value: String(baseline.risk_profile.unique_source_ips), warn: baseline.risk_profile.unique_source_ips > 5 },
                  { label: 'Avg events/day',       value: String(baseline.risk_profile.avg_events_per_day), warn: false },
                  { label: 'Active days',          value: `${baseline.risk_profile.days_active} / ${baseline.days}`, warn: false },
                ].map(({ label, value, warn }) => (
                  <div key={label} className="flex justify-between py-2 border-b border-border last:border-0 text-sm">
                    <span className="text-muted-foreground">{label}</span>
                    <span className={`font-mono font-semibold ${warn ? 'text-severity-high' : 'text-foreground'}`}>{value}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Anomaly flags */}
          <div className="cyber-card p-5 border-severity-high/20">
            <h2 className="section-label text-severity-high">⚠ Deviation Analysis</h2>
            <div className="space-y-2">
              {baseline.anomalies.map((a, i) => (
                <div key={i} className={`flex items-start gap-3 px-3 py-2.5 rounded-lg text-sm ${
                  a.includes('No significant') ? 'bg-severity-low/5 border border-severity-low/15' : 'bg-severity-high/5 border border-severity-high/15'
                }`}>
                  <span className={`mt-0.5 flex-shrink-0 ${a.includes('No significant') ? 'text-severity-low' : 'text-severity-high'}`}>
                    {a.includes('No significant') ? '✓' : '●'}
                  </span>
                  <span className="text-foreground">{a}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Peer Group UEBA — Upgrade 6 */}
          <div className="cyber-card p-5">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h2 className="section-label mb-0">Peer Group Comparison</h2>
                <p className="text-xs text-muted-foreground mt-1">
                  {peerDeviation
                    ? `Cluster: ${peerDeviation.cluster_label} · ${peerDeviation.peer_count} peers`
                    : 'Click "Cluster Peers" to enable peer comparison'}
                </p>
              </div>
              {peerDeviation && (
                <div className="text-right">
                  <div className={`text-2xl font-bold font-mono ${
                    peerDeviation.peer_deviation_score >= 60 ? 'text-severity-critical' :
                    peerDeviation.peer_deviation_score >= 40 ? 'text-severity-high' :
                    peerDeviation.peer_deviation_score >= 20 ? 'text-severity-medium' : 'text-severity-low'
                  }`}>{peerDeviation.peer_deviation_score.toFixed(1)}</div>
                  <div className="text-xs text-muted-foreground">peer deviation</div>
                </div>
              )}
            </div>

            {peerDeviation && peerDeviation.deviations.length > 0 ? (
              <div className="space-y-3">
                {peerDeviation.deviations.map((d, i) => (
                  <div key={i} className="flex items-start gap-3 px-3 py-2.5 rounded-lg bg-severity-high/5 border border-severity-high/15 text-sm">
                    <span className="text-severity-high mt-0.5 flex-shrink-0">▲</span>
                    <div className="flex-1">
                      <p className="text-foreground font-medium">{d.description}</p>
                      <div className="flex items-center gap-4 mt-1 text-xs text-muted-foreground">
                        <span>You: <span className="font-mono text-foreground">{d.user_value}%</span></span>
                        <span>Peers avg: <span className="font-mono text-foreground">{d.peer_avg}%</span></span>
                        <span className="text-severity-high font-mono font-bold">{d.ratio}x</span>
                        <span className="ml-auto text-severity-high">+{d.score_contribution.toFixed(0)}pts</span>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            ) : peerDeviation ? (
              <p className="text-sm text-severity-low">✓ Behaviour is consistent with peer group</p>
            ) : (
              <p className="text-sm text-muted-foreground">
                Run "Cluster Peers" to compare this user against similar users in your environment.
                Catches slow-burn insiders whose own baseline adapts but who still deviate from peers.
              </p>
            )}
          </div>
        </>
      )}
    </div>
  );
}
