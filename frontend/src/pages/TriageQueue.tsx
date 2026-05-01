import { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { toast } from 'sonner';
import {
  getTriageStats, getTriageQueue, assignIncident, resolveIncident,
  getAnalystWorkload, checkSlaBreaches, type CorrelatedIncident, type TriageStats,
} from '@/api/client';
import { Shield, Clock, AlertTriangle, CheckCircle, User, RefreshCw, Zap, BarChart2, X } from 'lucide-react';

// ── Queue config ──────────────────────────────────────────────────────────────

const QUEUES = [
  { id: 'senior',     label: 'Senior Queue',   color: 'text-severity-critical', bg: 'bg-severity-critical/10', border: 'border-severity-critical/30', sla: '1h',  desc: 'CRITICAL · EXFIL · Fidelity ≥75' },
  { id: 'mid',        label: 'Mid-Level Queue', color: 'text-severity-high',     bg: 'bg-severity-high/10',     border: 'border-severity-high/30',     sla: '4h',  desc: 'HIGH · Kill-chain ≥2 stages' },
  { id: 'junior',     label: 'Junior Queue',    color: 'text-severity-medium',   bg: 'bg-severity-medium/10',   border: 'border-severity-medium/30',   sla: '24h', desc: 'MEDIUM · Known patterns' },
  { id: 'suppressed', label: 'Suppressed',      color: 'text-muted-foreground',  bg: 'bg-muted',                border: 'border-border',               sla: '7d',  desc: 'LOW · Auto-suppressed' },
];

const ANALYSTS = ['alice.chen', 'bob.kumar', 'carol.smith', 'david.jones', 'eve.martinez'];

// ── SLA timer ─────────────────────────────────────────────────────────────────

function SlaTimer({ deadline, breached }: { deadline: string; breached: boolean }) {
  const [remaining, setRemaining] = useState('');

  useEffect(() => {
    const update = () => {
      const diff = new Date(deadline).getTime() - Date.now();
      if (diff <= 0) { setRemaining('BREACHED'); return; }
      const h = Math.floor(diff / 3_600_000);
      const m = Math.floor((diff % 3_600_000) / 60_000);
      setRemaining(h > 0 ? `${h}h ${m}m` : `${m}m`);
    };
    update();
    const iv = setInterval(update, 30_000);
    return () => clearInterval(iv);
  }, [deadline]);

  const isBreached = breached || remaining === 'BREACHED';
  const isWarning  = !isBreached && remaining.includes('m') && !remaining.includes('h');

  return (
    <span className={`flex items-center gap-1 text-xs font-mono font-bold px-2 py-0.5 rounded border ${
      isBreached ? 'text-severity-critical bg-severity-critical/10 border-severity-critical/30 animate-pulse' :
      isWarning  ? 'text-severity-high bg-severity-high/10 border-severity-high/30' :
      'text-severity-low bg-severity-low/10 border-severity-low/30'
    }`}>
      <Clock className="h-3 w-3" />
      {remaining}
    </span>
  );
}

// ── Incident row ──────────────────────────────────────────────────────────────

function IncidentRow({ inc, onAssign, onResolve, onView }: {
  inc: CorrelatedIncident & { triage_queue?: string; priority_score?: number; sla_deadline?: string; sla_breached?: boolean; assigned_to?: string; triage_reason?: string };
  onAssign: (id: string, analyst: string) => void;
  onResolve: (id: string) => void;
  onView: (id: string) => void;
}) {
  const [showAssign, setShowAssign] = useState(false);

  const severityColor = {
    CRITICAL: 'text-severity-critical', HIGH: 'text-severity-high',
    MEDIUM: 'text-severity-medium', LOW: 'text-severity-low',
  }[inc.severity] ?? 'text-muted-foreground';

  return (
    <div className={`cyber-card p-4 transition-all hover:border-primary/20 ${inc.sla_breached ? 'border-severity-critical/40' : ''}`}>
      <div className="flex items-start gap-3">
        {/* Priority score */}
        <div className="text-center flex-shrink-0 w-10">
          <div className={`text-lg font-bold font-mono ${severityColor}`}>{Math.round(inc.priority_score ?? 0)}</div>
          <div className="text-[9px] text-muted-foreground">priority</div>
        </div>

        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 mb-1 flex-wrap">
            <span className={`text-xs font-mono font-bold ${severityColor}`}>{inc.severity}</span>
            <span className="text-xs text-muted-foreground font-mono">{inc.incident_id.slice(0, 12)}…</span>
            {inc.sla_deadline && <SlaTimer deadline={inc.sla_deadline} breached={!!inc.sla_breached} />}
            {inc.assigned_to && (
              <span className="flex items-center gap-1 text-xs text-primary font-mono">
                <User className="h-3 w-3" />{inc.assigned_to}
              </span>
            )}
          </div>
          <p className="text-sm font-semibold text-foreground truncate mb-1">{inc.title}</p>
          {inc.triage_reason && (
            <p className="text-xs text-muted-foreground">{inc.triage_reason}</p>
          )}
          <div className="flex items-center gap-3 mt-2 text-xs text-muted-foreground">
            <span>{inc.event_count} events</span>
            <span>{inc.affected_users?.slice(0, 2).join(', ')}</span>
            <span className="font-mono">F:{inc.fidelity_score?.toFixed(0)}</span>
            <span>{inc.kill_chain_path?.join(' → ')}</span>
          </div>
        </div>

        {/* Actions */}
        <div className="flex flex-col gap-1.5 flex-shrink-0">
          <button onClick={() => onView(inc.incident_id)}
            className="px-2.5 py-1 rounded text-xs bg-primary/10 text-primary border border-primary/20 hover:bg-primary/20 transition-colors">
            View
          </button>
          {!inc.assigned_to && (
            <button onClick={() => setShowAssign(s => !s)}
              className="px-2.5 py-1 rounded text-xs bg-secondary text-secondary-foreground border border-border hover:bg-navy-elevated transition-colors">
              Assign
            </button>
          )}
          {inc.status !== 'resolved' && (
            <button onClick={() => onResolve(inc.incident_id)}
              className="px-2.5 py-1 rounded text-xs bg-severity-low/10 text-severity-low border border-severity-low/20 hover:bg-severity-low/20 transition-colors">
              Resolve
            </button>
          )}
        </div>
      </div>

      {/* Assign dropdown */}
      {showAssign && (
        <div className="mt-3 pt-3 border-t border-border flex items-center gap-2 flex-wrap">
          <span className="text-xs text-muted-foreground">Assign to:</span>
          {ANALYSTS.map(a => (
            <button key={a} onClick={() => { onAssign(inc.incident_id, a); setShowAssign(false); }}
              className="px-2.5 py-1 rounded text-xs bg-muted text-foreground border border-border hover:bg-navy-elevated hover:border-primary/30 transition-colors font-mono">
              {a}
            </button>
          ))}
          <button onClick={() => setShowAssign(false)} className="ml-auto p-1 rounded hover:bg-muted">
            <X className="h-3.5 w-3.5 text-muted-foreground" />
          </button>
        </div>
      )}
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function TriageQueue() {
  const navigate = useNavigate();
  const [stats, setStats] = useState<TriageStats | null>(null);
  const [activeQueue, setActiveQueue] = useState('senior');
  const [incidents, setIncidents] = useState<(CorrelatedIncident & Record<string, unknown>)[]>([]);
  const [workload, setWorkload] = useState<{ analyst: string; open: number; resolved: number; sla_breached: number; avg_mttr: number }[]>([]);
  const [loading, setLoading] = useState(true);
  const [checkingSlA, setCheckingSla] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [s, q, w] = await Promise.all([
        getTriageStats().catch(() => null),
        getTriageQueue(activeQueue, { limit: 100 }),
        getAnalystWorkload().catch(() => ({ analysts: [] })),
      ]);
      if (s) setStats(s);
      setIncidents(q.incidents as (CorrelatedIncident & Record<string, unknown>)[]);
      setWorkload(w.analysts);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Failed to load triage');
    } finally {
      setLoading(false);
    }
  }, [activeQueue]);

  useEffect(() => { loadAll(); }, [loadAll]);

  // Auto-check SLA every 5 minutes
  useEffect(() => {
    const iv = setInterval(() => {
      checkSlaBreaches().then(r => {
        if (r.sla_breaches_marked > 0) {
          toast.error(`⚠ ${r.sla_breaches_marked} SLA breach(es) detected`);
          loadAll();
        }
      }).catch(() => {});
    }, 5 * 60_000);
    return () => clearInterval(iv);
  }, [loadAll]);

  const handleAssign = async (incidentId: string, analyst: string) => {
    try {
      await assignIncident(incidentId, analyst);
      toast.success(`Assigned to ${analyst}`);
      loadAll();
    } catch { toast.error('Assignment failed'); }
  };

  const handleResolve = async (incidentId: string) => {
    try {
      const r = await resolveIncident(incidentId, 'You') as { mttr_minutes?: number };
      toast.success(`Resolved · MTTR: ${r.mttr_minutes?.toFixed(0) ?? '—'}m`);
      loadAll();
    } catch { toast.error('Resolve failed'); }
  };

  const handleCheckSla = async () => {
    setCheckingSla(true);
    try {
      const r = await checkSlaBreaches();
      toast.success(`SLA check complete — ${r.sla_breaches_marked} breach(es) marked`);
      loadAll();
    } finally { setCheckingSla(false); }
  };

  return (
    <div className="p-6 space-y-5">

      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">Triage Queue</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">
            Smart routing · SLA tracking · MTTR analytics
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={handleCheckSla} disabled={checkingSlA}
            className="flex items-center gap-2 px-3 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors disabled:opacity-50">
            <Clock className="h-3.5 w-3.5" />
            {checkingSlA ? 'Checking…' : 'Check SLA'}
          </button>
          <button onClick={loadAll} disabled={loading}
            className="p-2 rounded hover:bg-muted transition-colors disabled:opacity-40">
            <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Stats bar */}
      {stats && (
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          {[
            { label: 'Total',       value: stats.total,                       icon: BarChart2,    color: 'text-foreground' },
            { label: 'SLA Breached',value: stats.sla_breached,                icon: AlertTriangle,color: stats.sla_breached > 0 ? 'text-severity-critical' : 'text-severity-low' },
            { label: 'Unassigned',  value: stats.unassigned,                  icon: User,         color: stats.unassigned > 0 ? 'text-severity-high' : 'text-severity-low' },
            { label: 'Avg MTTR',    value: `${stats.avg_mttr_minutes?.toFixed(0) ?? '—'}m`, icon: Clock, color: 'text-primary' },
            { label: 'Senior Queue',value: stats.by_queue?.senior ?? 0,       icon: Shield,       color: 'text-severity-critical' },
          ].map(s => (
            <div key={s.label} className="cyber-card p-4 flex items-center gap-3">
              <s.icon className={`h-5 w-5 flex-shrink-0 ${s.color}`} />
              <div>
                <div className={`text-2xl font-bold font-mono ${s.color}`}>{s.value}</div>
                <div className="text-xs text-muted-foreground">{s.label}</div>
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-5">

        {/* Queue tabs + incidents */}
        <div className="lg:col-span-3 space-y-4">
          {/* Queue selector */}
          <div className="flex gap-2 flex-wrap">
            {QUEUES.map(q => {
              const count = stats?.by_queue?.[q.id] ?? 0;
              return (
                <button key={q.id} onClick={() => setActiveQueue(q.id)}
                  className={`flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-medium border transition-all ${
                    activeQueue === q.id
                      ? `${q.bg} ${q.color} ${q.border}`
                      : 'text-muted-foreground border-border hover:bg-muted'
                  }`}>
                  <span>{q.label}</span>
                  <span className={`px-1.5 py-0.5 rounded text-xs font-mono font-bold ${
                    activeQueue === q.id ? q.color : 'text-muted-foreground'
                  }`}>{count}</span>
                </button>
              );
            })}
          </div>

          {/* Queue description */}
          <p className="text-xs text-muted-foreground font-mono">
            {QUEUES.find(q => q.id === activeQueue)?.desc} · SLA: {QUEUES.find(q => q.id === activeQueue)?.sla}
          </p>

          {/* Incidents */}
          {loading ? (
            <div className="cyber-card p-12 text-center">
              <p className="text-sm text-muted-foreground animate-pulse">Loading queue…</p>
            </div>
          ) : incidents.length === 0 ? (
            <div className="cyber-card p-12 text-center border-dashed">
              <CheckCircle className="h-10 w-10 text-severity-low mx-auto mb-3" />
              <p className="text-sm text-muted-foreground">Queue is empty</p>
              <p className="text-xs text-muted-foreground mt-1">Run correlation to populate queues</p>
            </div>
          ) : (
            <div className="space-y-3">
              {incidents.map(inc => (
                <IncidentRow
                  key={inc.incident_id}
                  inc={inc as CorrelatedIncident & { triage_queue?: string; priority_score?: number; sla_deadline?: string; sla_breached?: boolean; assigned_to?: string; triage_reason?: string }}
                  onAssign={handleAssign}
                  onResolve={handleResolve}
                  onView={id => navigate(`/correlated`)}
                />
              ))}
            </div>
          )}
        </div>

        {/* Analyst workload sidebar */}
        <div className="space-y-4">
          <div className="cyber-card p-4">
            <h2 className="section-label">Analyst Workload</h2>
            {workload.length === 0 ? (
              <p className="text-xs text-muted-foreground">No assignments yet</p>
            ) : (
              <div className="space-y-3">
                {workload.map(a => (
                  <div key={a.analyst} className="text-sm">
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-mono text-foreground text-xs">{a.analyst}</span>
                      {a.sla_breached > 0 && (
                        <span className="text-xs text-severity-critical font-mono">⚠{a.sla_breached}</span>
                      )}
                    </div>
                    <div className="flex items-center gap-2 text-xs text-muted-foreground">
                      <span className="text-severity-high">{a.open} open</span>
                      <span>·</span>
                      <span className="text-severity-low">{a.resolved} resolved</span>
                      <span>·</span>
                      <span className="text-primary">{a.avg_mttr?.toFixed(0)}m MTTR</span>
                    </div>
                    <div className="h-1.5 bg-border rounded-full mt-1.5 overflow-hidden">
                      <div className="h-full bg-primary/50 rounded-full"
                        style={{ width: `${Math.min(100, (a.open / Math.max(1, workload[0]?.open ?? 1)) * 100)}%` }} />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Queue distribution */}
          {stats && (
            <div className="cyber-card p-4">
              <h2 className="section-label">Queue Distribution</h2>
              {QUEUES.map(q => {
                const count = stats.by_queue?.[q.id] ?? 0;
                const total = stats.total || 1;
                return (
                  <div key={q.id} className="flex items-center gap-2 mb-2 text-sm">
                    <span className={`text-xs w-20 ${q.color}`}>{q.label.split(' ')[0]}</span>
                    <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                      <div className={`h-full rounded-full ${q.bg.replace('bg-', 'bg-').replace('/10', '/60')}`}
                        style={{ width: `${(count / total) * 100}%` }} />
                    </div>
                    <span className="font-mono text-xs text-foreground w-6 text-right">{count}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
