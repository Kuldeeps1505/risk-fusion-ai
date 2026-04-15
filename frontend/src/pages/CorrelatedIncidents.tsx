import { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { toast } from 'sonner';
import {
  getCorrelatedIncidents, runCorrelation, getCorrelationStats,
  updateCorrelatedIncidentStatus, getCorrelatedIncident,
  type CorrelatedIncident,
} from '@/api/client';
import { SeverityBadge } from '@/components/shared/SeverityBadge';
import type { Severity } from '@/types';
import {
  Zap, RefreshCw, ChevronRight, ChevronDown, X,
  Users, Globe, Shield, Clock, BarChart2, Link,
} from 'lucide-react';

// ── Kill-chain stage colors ───────────────────────────────────────────────────

const STAGE_COLORS: Record<string, string> = {
  RECON:   'text-severity-medium bg-severity-medium/10 border-severity-medium/30',
  EXPLOIT: 'text-severity-high   bg-severity-high/10   border-severity-high/30',
  LATERAL: 'text-severity-high   bg-severity-high/10   border-severity-high/30',
  EXFIL:   'text-severity-critical bg-severity-critical/10 border-severity-critical/30',
};

const STAGE_ORDER = ['RECON', 'EXPLOIT', 'LATERAL', 'EXFIL'];

function KillChainPath({ path }: { path: string[] }) {
  return (
    <div className="flex items-center gap-1 flex-wrap">
      {STAGE_ORDER.map((stage, i) => {
        const active = path.includes(stage);
        return (
          <div key={stage} className="flex items-center gap-1">
            <span className={`px-2 py-0.5 rounded border text-xs font-mono font-bold transition-all ${
              active ? STAGE_COLORS[stage] : 'text-muted-foreground border-border opacity-30'
            }`}>
              {stage}
            </span>
            {i < STAGE_ORDER.length - 1 && (
              <ChevronRight className={`h-3 w-3 ${active && path.includes(STAGE_ORDER[i + 1]) ? 'text-primary' : 'text-border'}`} />
            )}
          </div>
        );
      })}
    </div>
  );
}

function IncidentRow({ inc, onSelect, selected }: {
  inc: CorrelatedIncident;
  onSelect: () => void;
  selected: boolean;
}) {
  const sev = (inc.severity === 'CRITICAL' || inc.severity === 'HIGH' || inc.severity === 'MEDIUM' || inc.severity === 'LOW')
    ? inc.severity as Severity : 'MEDIUM';

  return (
    <div onClick={onSelect}
      className={`cyber-card p-4 cursor-pointer transition-all hover:border-primary/30 ${selected ? 'border-primary/40 bg-primary/5' : ''}`}>
      <div className="flex items-start gap-3 mb-3">
        <SeverityBadge severity={sev} size="sm" />
        <div className="flex-1 min-w-0">
          <p className="text-sm font-semibold text-foreground truncate">{inc.title}</p>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">{inc.incident_id.slice(0, 16)}…</p>
        </div>
        <div className="text-right flex-shrink-0">
          <div className="text-sm font-bold font-mono text-primary">{inc.fidelity_score.toFixed(1)}</div>
          <div className="text-xs text-muted-foreground">fidelity</div>
        </div>
      </div>

      <KillChainPath path={inc.kill_chain_path} />

      <div className="flex items-center gap-4 mt-3 text-xs text-muted-foreground flex-wrap">
        <span className="flex items-center gap-1.5">
          <Users className="h-3 w-3" />
          {inc.affected_users.slice(0, 2).join(', ')}{inc.affected_users.length > 2 ? ` +${inc.affected_users.length - 2}` : ''}
        </span>
        <span className="flex items-center gap-1.5">
          <Globe className="h-3 w-3" />
          {inc.source_ips.slice(0, 2).join(', ')}{inc.source_ips.length > 2 ? ` +${inc.source_ips.length - 2}` : ''}
        </span>
        <span className="flex items-center gap-1.5">
          <Link className="h-3 w-3" />
          {inc.event_count} events
        </span>
        <span className="flex items-center gap-1.5">
          <Clock className="h-3 w-3" />
          {inc.duration_minutes.toFixed(0)}m span
        </span>
        <span className={`ml-auto px-2 py-0.5 rounded border text-xs font-mono ${
          inc.status === 'open'          ? 'text-severity-high border-severity-high/30 bg-severity-high/10' :
          inc.status === 'investigating' ? 'text-severity-medium border-severity-medium/30 bg-severity-medium/10' :
          inc.status === 'contained'     ? 'text-primary border-primary/30 bg-primary/10' :
          'text-severity-low border-severity-low/30 bg-severity-low/10'
        }`}>{inc.status.toUpperCase()}</span>
      </div>
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function CorrelatedIncidents() {
  const navigate = useNavigate();
  const [incidents, setIncidents] = useState<CorrelatedIncident[]>([]);
  const [stats, setStats] = useState<{ total: number; by_severity: Record<string, number>; by_stage: Record<string, number>; avg_fidelity: number } | null>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [selected, setSelected] = useState<(CorrelatedIncident & { child_events?: Record<string, unknown>[] }) | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);

  // Filters
  const [severityFilter, setSeverityFilter] = useState('');
  const [stageFilter, setStageFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [incs, st] = await Promise.all([
        getCorrelatedIncidents({ limit: 200, severity: severityFilter || undefined, kill_chain_stage: stageFilter || undefined, status: statusFilter || undefined }),
        getCorrelationStats().catch(() => null),
      ]);
      setIncidents(incs.incidents);
      if (st) setStats(st);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Failed to load');
    } finally {
      setLoading(false);
    }
  }, [severityFilter, stageFilter, statusFilter]);

  useEffect(() => { load(); }, [load]);

  const handleRun = async () => {
    setRunning(true);
    try {
      const r = await runCorrelation(1000, 60);
      toast.success(`Correlation complete — ${r.incidents_found} incidents found, ${r.incidents_saved} saved`);
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Correlation failed');
    } finally {
      setRunning(false);
    }
  };

  const handleSelect = async (inc: CorrelatedIncident) => {
    if (selected?.incident_id === inc.incident_id) { setSelected(null); return; }
    setDetailLoading(true);
    try {
      const detail = await getCorrelatedIncident(inc.incident_id);
      setSelected(detail);
    } catch {
      setSelected(inc);
    } finally {
      setDetailLoading(false);
    }
  };

  const handleStatusChange = async (incidentId: string, status: string) => {
    try {
      await updateCorrelatedIncidentStatus(incidentId, status);
      toast.success(`Status → ${status.toUpperCase()}`);
      setSelected(prev => prev ? { ...prev, status } : null);
      setIncidents(prev => prev.map(i => i.incident_id === incidentId ? { ...i, status } : i));
    } catch {
      toast.error('Failed to update status');
    }
  };

  const inputCls = "bg-muted border border-border rounded-lg px-3 py-2 text-sm text-foreground focus:outline-none focus:ring-1 focus:ring-primary";

  return (
    <div className="p-6 space-y-5">

      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">Correlated Incidents</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">
            Kill-chain detection · Cross-user correlation · {stats?.total ?? 0} incidents
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={load} disabled={loading}
            className="p-2 rounded hover:bg-muted transition-colors disabled:opacity-40">
            <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
          </button>
          <button onClick={handleRun} disabled={running}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors disabled:opacity-50">
            <Zap className="h-3.5 w-3.5" />
            {running ? 'Correlating…' : 'Run Correlation'}
          </button>
        </div>
      </div>

      {/* Stats bar */}
      {stats && (
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          {[
            { label: 'Total',    value: stats.total,                          color: 'text-foreground' },
            { label: 'Critical', value: stats.by_severity?.CRITICAL ?? 0,    color: 'text-severity-critical' },
            { label: 'High',     value: stats.by_severity?.HIGH ?? 0,         color: 'text-severity-high' },
            { label: 'Avg Fidelity', value: `${stats.avg_fidelity?.toFixed(1) ?? '—'}`, color: 'text-primary' },
            { label: 'EXFIL reached', value: stats.by_stage?.EXFIL ?? 0,     color: 'text-severity-critical' },
          ].map(s => (
            <div key={s.label} className="cyber-card p-3 text-center">
              <div className={`text-2xl font-bold font-mono ${s.color}`}>{s.value}</div>
              <div className="text-xs text-muted-foreground mt-1">{s.label}</div>
            </div>
          ))}
        </div>
      )}

      {/* Filters */}
      <div className="flex items-center gap-3 flex-wrap">
        <select value={severityFilter} onChange={e => setSeverityFilter(e.target.value)} className={inputCls}>
          <option value="">All severities</option>
          {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={stageFilter} onChange={e => setStageFilter(e.target.value)} className={inputCls}>
          <option value="">All stages</option>
          {['RECON', 'EXPLOIT', 'LATERAL', 'EXFIL'].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <select value={statusFilter} onChange={e => setStatusFilter(e.target.value)} className={inputCls}>
          <option value="">All statuses</option>
          {['open', 'investigating', 'contained', 'resolved'].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <span className="text-xs text-muted-foreground font-mono ml-auto">{incidents.length} results</span>
      </div>

      {/* Main grid */}
      <div className={`grid gap-5 ${selected ? 'grid-cols-1 lg:grid-cols-2' : 'grid-cols-1'}`}>

        {/* Incident list */}
        <div className="space-y-3">
          {loading && (
            <div className="cyber-card p-12 text-center">
              <p className="text-sm text-muted-foreground animate-pulse">Loading incidents…</p>
            </div>
          )}
          {!loading && incidents.length === 0 && (
            <div className="cyber-card p-12 text-center border-dashed">
              <BarChart2 className="h-10 w-10 text-muted-foreground/30 mx-auto mb-3" />
              <p className="text-sm text-muted-foreground">No correlated incidents yet</p>
              <p className="text-xs text-muted-foreground mt-1">Run detection first, then click "Run Correlation"</p>
            </div>
          )}
          {incidents.map(inc => (
            <IncidentRow key={inc.incident_id} inc={inc}
              selected={selected?.incident_id === inc.incident_id}
              onSelect={() => handleSelect(inc)} />
          ))}
        </div>

        {/* Detail panel */}
        {selected && (
          <div className="space-y-4">
            <div className="cyber-card p-5">
              <div className="flex items-start justify-between mb-4">
                <div>
                  <h2 className="text-base font-bold text-foreground">{selected.title}</h2>
                  <p className="text-xs font-mono text-muted-foreground mt-1">{selected.incident_id}</p>
                </div>
                <button onClick={() => setSelected(null)} className="p-1.5 rounded hover:bg-muted">
                  <X className="h-4 w-4 text-muted-foreground" />
                </button>
              </div>

              {/* Kill chain */}
              <div className="mb-4">
                <p className="text-xs text-muted-foreground mb-2">Kill-chain progression</p>
                <KillChainPath path={selected.kill_chain_path} />
              </div>

              {/* Meta */}
              <div className="grid grid-cols-2 gap-3 text-sm mb-4">
                {[
                  { label: 'Severity',   value: selected.severity },
                  { label: 'Fidelity',   value: `${selected.fidelity_score.toFixed(1)}/100` },
                  { label: 'Events',     value: String(selected.event_count) },
                  { label: 'Duration',   value: `${selected.duration_minutes.toFixed(0)}m` },
                  { label: 'Start',      value: new Date(selected.start_time).toLocaleString() },
                  { label: 'End',        value: new Date(selected.end_time).toLocaleString() },
                  { label: 'Source',     value: selected.correlation_source },
                  { label: 'MITRE',      value: selected.mitre_techniques.join(', ') || '—' },
                ].map(({ label, value }) => (
                  <div key={label}>
                    <span className="text-xs text-muted-foreground">{label}: </span>
                    <span className="font-mono text-foreground">{value}</span>
                  </div>
                ))}
              </div>

              {/* Affected users + IPs */}
              <div className="grid grid-cols-2 gap-3 mb-4">
                <div>
                  <p className="text-xs text-muted-foreground mb-1">Affected users</p>
                  {selected.affected_users.map(u => (
                    <div key={u} className="text-sm font-mono text-foreground py-0.5">{u}</div>
                  ))}
                </div>
                <div>
                  <p className="text-xs text-muted-foreground mb-1">Source IPs</p>
                  {selected.source_ips.map(ip => (
                    <div key={ip} className="text-sm font-mono text-foreground py-0.5">{ip}</div>
                  ))}
                </div>
              </div>

              {/* Status control */}
              <div className="flex items-center gap-2 pt-3 border-t border-border flex-wrap">
                <span className="text-xs text-muted-foreground">Status:</span>
                {['open', 'investigating', 'contained', 'resolved'].map(s => (
                  <button key={s} onClick={() => handleStatusChange(selected.incident_id, s)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-mono font-bold uppercase border transition-all ${
                      selected.status === s
                        ? s === 'open'          ? 'bg-severity-high/10 text-severity-high border-severity-high/30'
                        : s === 'investigating' ? 'bg-severity-medium/10 text-severity-medium border-severity-medium/30'
                        : s === 'contained'     ? 'bg-primary/10 text-primary border-primary/30'
                        : 'bg-severity-low/10 text-severity-low border-severity-low/30'
                        : 'text-muted-foreground border-border hover:bg-muted'
                    }`}>
                    {s}
                  </button>
                ))}
              </div>

              {/* Actions */}
              <div className="flex gap-2 mt-3">
                <button onClick={() => navigate(`/playbooks/${selected.event_ids[0]}`)}
                  className="flex items-center gap-2 px-3 py-2 rounded-lg bg-primary/15 text-primary text-sm hover:bg-primary/25 border border-primary/20 transition-colors">
                  Generate Playbook
                </button>
                {selected.event_ids[0] && (
                  <button onClick={() => navigate(`/incidents/${selected.event_ids[0]}`)}
                    className="flex items-center gap-2 px-3 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
                    View Primary Event
                  </button>
                )}
              </div>
            </div>

            {/* Child events */}
            {selected.child_events && selected.child_events.length > 0 && (
              <div className="cyber-card p-5">
                <h3 className="section-label">Child Events ({selected.child_events.length})</h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="text-muted-foreground border-b border-border">
                        {['Timestamp', 'User', 'Action', 'IP', 'MITRE', 'Fidelity'].map(h => (
                          <th key={h} className="text-left py-2 pr-3 font-medium">{h}</th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {selected.child_events.map((ev, i) => (
                        <tr key={i} className="border-b border-border/50 hover:bg-navy-hover transition-colors">
                          <td className="py-2 pr-3 font-mono text-muted-foreground">
                            {ev.timestamp ? new Date(String(ev.timestamp)).toLocaleTimeString() : '—'}
                          </td>
                          <td className="py-2 pr-3 font-mono">{String(ev.user ?? '—')}</td>
                          <td className="py-2 pr-3 font-mono">{String(ev.action ?? '—')}</td>
                          <td className="py-2 pr-3 font-mono">{String(ev.source_ip ?? '—')}</td>
                          <td className="py-2 pr-3 font-mono text-primary">{String(ev.mitre_technique ?? '—')}</td>
                          <td className="py-2 pr-3 font-mono font-bold text-primary">
                            {ev.fidelity_score != null ? Number(ev.fidelity_score).toFixed(1) : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
