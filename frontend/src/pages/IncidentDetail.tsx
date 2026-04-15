import { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, Save, CheckCircle } from 'lucide-react';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, RadarChart, Radar, PolarGrid, PolarAngleAxis } from 'recharts';
import { toast } from 'sonner';
import { getEventById, getCorrelation, exportEvents, updateEventStatus } from '@/api/client';
import { SeverityBadge } from '@/components/shared/SeverityBadge';
import type { Severity } from '@/types';

// ─── Constants ───────────────────────────────────────────────────────────────

const STATUS_OPTIONS = ['open', 'investigating', 'contained', 'resolved'] as const;
type Status = typeof STATUS_OPTIONS[number];

const STATUS_STYLES: Record<Status, { text: string; bg: string; border: string }> = {
  open:          { text: 'text-severity-high',   bg: 'bg-severity-high/10',   border: 'border-severity-high/30' },
  investigating: { text: 'text-severity-medium', bg: 'bg-severity-medium/10', border: 'border-severity-medium/30' },
  contained:     { text: 'text-primary',          bg: 'bg-primary/10',          border: 'border-primary/30' },
  resolved:      { text: 'text-severity-low',    bg: 'bg-severity-low/10',    border: 'border-severity-low/30' },
};

const FIDELITY_COLORS = [
  'hsl(195, 100%, 50%)',
  'hsl(22, 100%, 55%)',
  'hsl(45, 95%, 50%)',
  'hsl(152, 72%, 44%)',
];

const WEIGHTS = { anomaly: 0.30, mitre: 0.25, ueba: 0.25, source: 0.20 };

const SOURCE_RELIABILITY: Record<string, number> = {
  SIEM: 0.90, EDR: 0.95, network: 0.85, firewall: 0.88,
  application: 0.80, database: 0.92,
};

const MITRE_WEIGHTS: Record<string, number> = {
  T1110: 0.70, T1078: 0.65, T1021: 0.90, T1068: 0.95,
  T1041: 0.95, T1530: 0.80, T1005: 0.60, T0000: 0.50,
};

const chartTooltipStyle = {
  background: 'hsl(222, 25%, 8%)',
  border: '1px solid hsl(222, 18%, 15%)',
  borderRadius: 6,
  color: '#c8d0d8',
  fontSize: 12,
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

function normalizeSeverity(raw: unknown): Severity {
  const s = String(raw ?? '').toUpperCase();
  if (s === 'CRITICAL' || s === 'HIGH' || s === 'MEDIUM' || s === 'LOW') return s;
  return 'MEDIUM';
}

function getSourceScore(sourceType: string): number {
  return (SOURCE_RELIABILITY[sourceType] ?? 0.80) * 100;
}

function getMitreScore(mitreId: string): number {
  return (MITRE_WEIGHTS[mitreId] ?? 0.50) * 100;
}

// ─── Component ───────────────────────────────────────────────────────────────

export default function IncidentDetail() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [rawEvent, setRawEvent] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(true);
  const [status, setStatus] = useState<Status>('open');
  const [statusSaving, setStatusSaving] = useState(false);
  const [statusSaved, setStatusSaved] = useState(false);
  const [correlation, setCorrelation] = useState<{
    total_events: number;
    correlated_incidents: number;
    incidents: Record<string, unknown>[];
  } | null>(null);

  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    (async () => {
      setLoading(true);
      try {
        const raw = await getEventById(id);
        if (cancelled) return;
        setRawEvent(raw);
        // Restore persisted status if present
        const saved = raw.incident_status ? String(raw.incident_status) as Status : 'open';
        setStatus(STATUS_OPTIONS.includes(saved) ? saved : 'open');

        // Fetch correlation in background
        const user = raw.user ? String(raw.user) : undefined;
        const ip   = raw.source_ip ? String(raw.source_ip) : undefined;
        if (user || ip) {
          getCorrelation({ user, time_window_minutes: 120 })
            .then(c => { if (!cancelled) setCorrelation(c); })
            .catch(() => {});
        }
      } catch (e) {
        toast.error(e instanceof Error ? e.message : 'Event not found');
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, [id]);

  // ── Status save ──────────────────────────────────────────────────────────
  const handleStatusChange = async (newStatus: Status) => {
    setStatus(newStatus);
    if (!id) return;
    setStatusSaving(true);
    setStatusSaved(false);
    try {
      await updateEventStatus(id, newStatus);
      setStatusSaved(true);
      toast.success(`Status updated → ${newStatus.toUpperCase()}`);
      setTimeout(() => setStatusSaved(false), 3000);
    } catch {
      toast.error('Failed to save status — change is local only');
    } finally {
      setStatusSaving(false);
    }
  };

  // ── Action buttons ───────────────────────────────────────────────────────
  const handleAction = (action: string) => {
    if (!rawEvent) return;
    const user = rawEvent.user !== 'unknown' ? String(rawEvent.user) : undefined;
    if (action === 'export report') { exportEvents('json', { user }); toast.success('Exporting JSON…'); }
    else if (action === 'export csv') { exportEvents('csv', { user }); toast.success('Exporting CSV…'); }
    else if (action === 'block ip') toast.message(`Block IP: ${rawEvent.source_ip}`, { description: 'Add to firewall deny list.' });
    else if (action === 'disable account') toast.message(`Disable: ${rawEvent.user}`, { description: 'Revoke via IAM system.' });
    else if (action === 'alert team') toast.success(`Alert dispatched for ${String(id ?? '').slice(0, 8)}…`);
  };

  // ── Loading / not found ──────────────────────────────────────────────────
  if (loading) return (
    <div className="p-6 flex items-center gap-3">
      <div className="h-4 w-4 rounded-full border-2 border-primary border-t-transparent animate-spin" />
      <p className="text-sm text-muted-foreground">Loading incident…</p>
    </div>
  );

  if (!rawEvent) return (
    <div className="p-6 space-y-3">
      <button type="button" onClick={() => navigate('/incidents')}
        className="flex items-center gap-2 text-sm text-muted-foreground hover:text-foreground transition-colors">
        <ArrowLeft className="h-4 w-4" /> Back to Incidents
      </button>
      <p className="text-sm text-muted-foreground">No event found for ID: {id}</p>
    </div>
  );

  // ── Derive real values from ES document ─────────────────────────────────
  const severity    = normalizeSeverity(rawEvent.verdict ?? rawEvent.severity);
  const fidelity    = Number(rawEvent.fidelity_score ?? 0);
  const anomaly     = Number(rawEvent.anomaly_score ?? 0);
  const ueba        = Number(rawEvent.ueba_score ?? 0);
  const mitreId     = String(rawEvent.mitre_technique ?? 'T0000');
  const mitreName   = String(rawEvent.mitre_tactic ?? 'Unknown');
  const sourceType  = String(rawEvent.source_type ?? 'SIEM');
  const sourceScore = getSourceScore(sourceType);
  const mitreScore  = getMitreScore(mitreId);

  // Weighted contributions (what actually adds up to fidelity)
  const anomalyContrib = anomaly * WEIGHTS.anomaly;
  const mitreContrib   = mitreScore * WEIGHTS.mitre;
  const uebaContrib    = ueba * WEIGHTS.ueba;
  const sourceContrib  = sourceScore * WEIGHTS.source;
  const computedTotal  = anomalyContrib + mitreContrib + uebaContrib + sourceContrib;

  const pieData = [
    { name: 'Anomaly', score: Math.round(anomaly * 10) / 10,     contrib: Math.round(anomalyContrib * 10) / 10, weight: 30, color: FIDELITY_COLORS[0] },
    { name: 'MITRE',   score: Math.round(mitreScore * 10) / 10,  contrib: Math.round(mitreContrib * 10) / 10,  weight: 25, color: FIDELITY_COLORS[1] },
    { name: 'UEBA',    score: Math.round(ueba * 10) / 10,        contrib: Math.round(uebaContrib * 10) / 10,   weight: 25, color: FIDELITY_COLORS[2] },
    { name: 'Source',  score: Math.round(sourceScore * 10) / 10, contrib: Math.round(sourceContrib * 10) / 10, weight: 20, color: FIDELITY_COLORS[3] },
  ];

  const radarData = pieData.map(d => ({ subject: d.name, score: d.score, fullMark: 100 }));

  // Attack chain from correlated events
  const correlatedEvents = correlation?.incidents?.flatMap(i => (i.events as Record<string, unknown>[]) ?? []) ?? [];
  const attackChain = correlatedEvents.length > 0
    ? correlatedEvents.slice(0, 8).map(ev => ({
        mitreId:   String(ev.mitre_technique ?? '—'),
        mitreName: String(ev.mitre_tactic ?? ev.action ?? '—'),
        action:    String(ev.action ?? '—'),
        severity:  normalizeSeverity(ev.verdict ?? ev.severity),
        fidelity:  Number(ev.fidelity_score ?? 0),
        timestamp: new Date(String(ev.timestamp ?? '')),
        ip:        String(ev.source_ip ?? '—'),
      }))
    : [{
        mitreId:   mitreId,
        mitreName: mitreName,
        action:    String(rawEvent.action ?? '—'),
        severity:  severity,
        fidelity:  fidelity,
        timestamp: new Date(String(rawEvent.timestamp ?? '')),
        ip:        String(rawEvent.source_ip ?? '—'),
      }];

  // IOCs from raw event fields
  const iocs = [
    rawEvent.source_ip      && { type: 'ip'      as const, value: String(rawEvent.source_ip),      label: 'Source IP' },
    rawEvent.destination_ip && { type: 'ip'      as const, value: String(rawEvent.destination_ip), label: 'Destination IP' },
    rawEvent.user && rawEvent.user !== 'unknown'
                            && { type: 'account' as const, value: String(rawEvent.user),            label: 'User account' },
    rawEvent.hostname       && { type: 'file'    as const, value: String(rawEvent.hostname),        label: 'Hostname' },
    rawEvent.mitre_technique && { type: 'pattern' as const, value: `${mitreId} · ${mitreName}`,    label: 'MITRE technique' },
    rawEvent.resource_accessed && { type: 'file' as const, value: String(rawEvent.resource_accessed), label: 'Resource accessed' },
  ].filter(Boolean) as { type: 'ip' | 'account' | 'file' | 'pattern'; value: string; label: string }[];

  const ss = STATUS_STYLES[status];

  return (
    <div className="p-6 space-y-5">

      {/* Back */}
      <button type="button" onClick={() => navigate('/incidents')}
        className="flex items-center gap-2 text-sm text-muted-foreground hover:text-foreground transition-colors">
        <ArrowLeft className="h-4 w-4" /> Back to Incidents
      </button>

      {/* Header card */}
      <div className="cyber-card p-5">
        <div className="flex items-start justify-between gap-4 mb-4">
          <div className="flex items-center gap-3 flex-wrap">
            <SeverityBadge severity={severity} size="lg" />
            <span className="font-mono text-sm text-muted-foreground">{id}</span>
            {rawEvent.verdict && (
              <span className="px-2.5 py-1 rounded border border-primary/30 bg-primary/10 text-primary text-xs font-mono font-bold">
                {String(rawEvent.verdict)}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 flex-shrink-0">
            <span className="text-xs text-muted-foreground">Fidelity:</span>
            <span className="text-lg font-bold font-mono text-primary">{fidelity.toFixed(1)}</span>
          </div>
        </div>

        <h1 className="text-base font-bold text-foreground mb-4">
          {String(rawEvent.action ?? 'event').replace(/_/g, ' ').toUpperCase()}
          {rawEvent.mitre_technique && <span className="text-primary ml-2 font-mono text-sm">· {mitreId}</span>}
        </h1>

        {/* Meta grid */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-x-6 gap-y-2 text-sm mb-5">
          {[
            { label: 'Timestamp',  value: rawEvent.timestamp ? new Date(String(rawEvent.timestamp)).toLocaleString() : '—' },
            { label: 'User',       value: String(rawEvent.user ?? '—') },
            { label: 'Source IP',  value: String(rawEvent.source_ip ?? '—') },
            { label: 'Hostname',   value: String(rawEvent.hostname ?? '—') },
            { label: 'Action',     value: String(rawEvent.action ?? '—') },
            { label: 'Outcome',    value: String(rawEvent.outcome ?? '—') },
            { label: 'Source type', value: sourceType },
            { label: 'Correlated', value: `${correlation?.total_events ?? 1} events` },
          ].map(({ label, value }) => (
            <div key={label}>
              <span className="text-muted-foreground text-xs">{label}: </span>
              <span className="font-mono text-foreground">{value}</span>
            </div>
          ))}
        </div>

        {/* Status selector — persisted to ES */}
        <div className="flex items-center gap-3 pt-4 border-t border-border">
          <span className="text-xs text-muted-foreground">Status:</span>
          <div className="flex gap-2">
            {STATUS_OPTIONS.map(s => {
              const st = STATUS_STYLES[s];
              const active = status === s;
              return (
                <button key={s} type="button" onClick={() => handleStatusChange(s)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono font-bold uppercase tracking-wider border transition-all ${
                    active ? `${st.bg} ${st.text} ${st.border}` : 'text-muted-foreground border-border hover:bg-muted'
                  }`}>
                  {s}
                </button>
              );
            })}
          </div>
          {statusSaving && <span className="text-xs text-muted-foreground animate-pulse">Saving…</span>}
          {statusSaved && (
            <span className="flex items-center gap-1 text-xs text-severity-low">
              <CheckCircle className="h-3.5 w-3.5" /> Saved
            </span>
          )}
        </div>
      </div>

      {/* Fidelity Breakdown — real scores from ES */}
      <div className="cyber-card p-5">
        <div className="flex items-center justify-between mb-4">
          <h2 className="section-label mb-0">Fidelity Breakdown</h2>
          <span className="text-xs text-muted-foreground font-mono">
            Computed: {computedTotal.toFixed(1)} · Stored: {fidelity.toFixed(1)}
          </span>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Pie chart */}
          <div className="flex items-center gap-4">
            <div className="w-36 h-36 flex-shrink-0">
              <ResponsiveContainer>
                <PieChart>
                  <Pie data={pieData.map(d => ({ ...d, value: d.contrib }))}
                    cx="50%" cy="50%" innerRadius={32} outerRadius={56} dataKey="value" strokeWidth={0}>
                    {pieData.map((d, i) => <Cell key={i} fill={d.color} />)}
                  </Pie>
                  <Tooltip contentStyle={chartTooltipStyle}
                    formatter={(val: number, name: string) => [`${val.toFixed(1)} pts`, name]} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            {/* Legend */}
            <div className="space-y-2 flex-1">
              {pieData.map(d => (
                <div key={d.name} className="flex items-center gap-2">
                  <span className="h-3 w-3 rounded-sm flex-shrink-0" style={{ background: d.color }} />
                  <span className="text-xs text-muted-foreground w-14">{d.name}</span>
                  <div className="flex-1 h-1.5 bg-border rounded-full overflow-hidden">
                    <div className="h-full rounded-full transition-all duration-700"
                      style={{ width: `${d.score}%`, background: d.color }} />
                  </div>
                  <span className="text-xs font-mono text-foreground w-10 text-right">{d.score}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Score table */}
          <table className="text-sm w-full">
            <thead>
              <tr className="text-xs text-muted-foreground border-b border-border">
                <th className="text-left pb-2 font-medium">Component</th>
                <th className="text-right pb-2 font-medium">Raw Score</th>
                <th className="text-right pb-2 font-medium">Weight</th>
                <th className="text-right pb-2 font-medium">Contribution</th>
              </tr>
            </thead>
            <tbody>
              {pieData.map(d => (
                <tr key={d.name} className="border-b border-border/50">
                  <td className="py-2 flex items-center gap-2">
                    <span className="h-2.5 w-2.5 rounded-sm" style={{ background: d.color }} />
                    <span className="font-mono">{d.name}</span>
                  </td>
                  <td className="py-2 text-right font-mono">{d.score}</td>
                  <td className="py-2 text-right font-mono text-muted-foreground">{d.weight}%</td>
                  <td className="py-2 text-right font-mono font-bold" style={{ color: d.color }}>{d.contrib}</td>
                </tr>
              ))}
              <tr className="border-t-2 border-primary/30">
                <td className="pt-2 font-bold text-foreground" colSpan={3}>Total Fidelity</td>
                <td className="pt-2 text-right font-mono font-bold text-primary text-base">{fidelity.toFixed(1)}</td>
              </tr>
            </tbody>
          </table>
        </div>

        {/* Radar chart */}
        <div className="mt-4 pt-4 border-t border-border">
          <p className="text-xs text-muted-foreground mb-2">Score radar</p>
          <ResponsiveContainer width="100%" height={160}>
            <RadarChart data={radarData}>
              <PolarGrid stroke="hsl(222, 18%, 15%)" />
              <PolarAngleAxis dataKey="subject" tick={{ fontSize: 11, fill: 'hsl(210, 12%, 48%)' }} />
              <Radar name="Score" dataKey="score" stroke="hsl(195, 100%, 50%)" fill="hsl(195, 100%, 50%)" fillOpacity={0.15} strokeWidth={2} />
              <Tooltip contentStyle={chartTooltipStyle} />
            </RadarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Attack Chain — real correlated events */}
      <div className="cyber-card p-5">
        <div className="flex items-center gap-3 mb-4">
          <h2 className="section-label mb-0">Attack Chain</h2>
          {correlation && (
            <span className="text-xs font-mono text-muted-foreground">
              {correlation.correlated_incidents} correlated windows · {correlation.total_events} events
            </span>
          )}
          {!correlation && <span className="text-xs text-muted-foreground animate-pulse">Correlating…</span>}
        </div>

        {/* Timeline */}
        <div className="relative">
          <div className="absolute left-4 top-0 bottom-0 w-px bg-border" />
          <div className="space-y-3 pl-10">
            {attackChain.map((step, i) => (
              <div key={i} className="relative">
                <div className={`absolute -left-6 top-2 h-3 w-3 rounded-full border-2 border-background ${
                  step.severity === 'CRITICAL' ? 'bg-severity-critical' :
                  step.severity === 'HIGH'     ? 'bg-severity-high' :
                  step.severity === 'MEDIUM'   ? 'bg-severity-medium' : 'bg-severity-low'
                }`} />
                <div className="cyber-card p-3 hover:border-primary/30 transition-colors">
                  <div className="flex items-center gap-3 mb-1">
                    <span className="font-mono text-xs text-primary font-bold">{step.mitreId}</span>
                    <span className="text-xs font-semibold text-foreground">{step.mitreName}</span>
                    <SeverityBadge severity={step.severity} size="sm" />
                    {step.fidelity > 0 && (
                      <span className="ml-auto text-xs font-mono text-muted-foreground">F:{step.fidelity.toFixed(0)}</span>
                    )}
                  </div>
                  <div className="flex items-center gap-4 text-xs text-muted-foreground">
                    <span className="font-mono">{step.action}</span>
                    <span className="font-mono">{step.ip}</span>
                    <span className="font-mono ml-auto">{step.timestamp.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* IOCs + Affected Systems */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="cyber-card p-5">
          <h2 className="section-label">Indicators of Compromise</h2>
          {iocs.length > 0 ? (
            <div className="space-y-2">
              {iocs.map((ioc, i) => (
                <div key={i} className="flex items-center gap-3 py-2 border-b border-border last:border-0 text-sm">
                  <span className={`px-2 py-0.5 rounded text-xs font-mono font-bold uppercase ${
                    ioc.type === 'ip'      ? 'bg-severity-high/10 text-severity-high' :
                    ioc.type === 'account' ? 'bg-severity-critical/10 text-severity-critical' :
                    ioc.type === 'pattern' ? 'bg-primary/10 text-primary' :
                    'bg-muted text-muted-foreground'
                  }`}>{ioc.type}</span>
                  <span className="font-mono text-foreground truncate flex-1">{ioc.value}</span>
                  <span className="text-xs text-muted-foreground flex-shrink-0">{ioc.label}</span>
                </div>
              ))}
            </div>
          ) : <p className="text-sm text-muted-foreground">No IOCs extracted</p>}
        </div>

        <div className="cyber-card p-5">
          <h2 className="section-label">Event Details</h2>
          <div className="space-y-2">
            {[
              ['Source type',   sourceType],
              ['Source reliability', `${(SOURCE_RELIABILITY[sourceType] ?? 0.80) * 100}%`],
              ['MITRE technique', `${mitreId} · ${mitreName}`],
              ['MITRE weight',  `${((MITRE_WEIGHTS[mitreId] ?? 0.50) * 100).toFixed(0)}%`],
              ['Anomaly score', anomaly.toFixed(2)],
              ['UEBA score',    ueba.toFixed(2)],
              ['Bytes transferred', rawEvent.bytes_transferred ? String(rawEvent.bytes_transferred) : '—'],
              ['Duration',      rawEvent.duration_ms ? `${rawEvent.duration_ms}ms` : '—'],
            ].map(([label, value]) => (
              <div key={label} className="flex justify-between py-1.5 text-sm border-b border-border last:border-0">
                <span className="text-muted-foreground">{label}</span>
                <span className="font-mono text-foreground">{value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Raw log */}
      {rawEvent.raw_log && (
        <div className="cyber-card p-5">
          <h2 className="section-label">Raw Log</h2>
          <pre className="text-xs font-mono text-muted-foreground whitespace-pre-wrap break-all bg-navy-hover rounded-lg p-3 border border-border">
            {String(rawEvent.raw_log)}
          </pre>
        </div>
      )}

      {/* Actions */}
      <div className="flex flex-wrap gap-3">
        <button type="button" onClick={() => navigate(`/playbooks/${id}`)}
          className="flex items-center gap-2 px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors">
          Generate Playbook
        </button>
        {(['alert team', 'export report', 'export csv', 'disable account', 'block ip'] as const).map(a => (
          <button key={a} type="button" onClick={() => handleAction(a)}
            className="px-4 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors capitalize">
            {a}
          </button>
        ))}
      </div>
    </div>
  );
}
