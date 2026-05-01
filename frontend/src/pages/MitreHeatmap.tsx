import { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { toast } from 'sonner';
import { getMitreHeatmap, getTechniqueEvents, type MitreHeatmapData } from '@/api/client';
import { RefreshCw, X, Shield, ChevronRight } from 'lucide-react';

// ── MITRE ATT&CK Enterprise Matrix (v14, simplified) ─────────────────────────
// Tactic → [{ id, name }]

const MITRE_MATRIX: { tactic: string; tacticId: string; techniques: { id: string; name: string }[] }[] = [
  {
    tactic: 'Reconnaissance', tacticId: 'TA0043',
    techniques: [
      { id: 'T1595', name: 'Active Scanning' },
      { id: 'T1592', name: 'Gather Victim Host Info' },
      { id: 'T1589', name: 'Gather Victim Identity' },
      { id: 'T1590', name: 'Gather Victim Network Info' },
      { id: 'T1591', name: 'Gather Victim Org Info' },
      { id: 'T1598', name: 'Phishing for Info' },
      { id: 'T1597', name: 'Search Closed Sources' },
      { id: 'T1596', name: 'Search Open Tech Databases' },
      { id: 'T1593', name: 'Search Open Websites' },
      { id: 'T1594', name: 'Search Victim-Owned Websites' },
    ]
  },
  {
    tactic: 'Initial Access', tacticId: 'TA0001',
    techniques: [
      { id: 'T1189', name: 'Drive-by Compromise' },
      { id: 'T1190', name: 'Exploit Public-Facing App' },
      { id: 'T1133', name: 'External Remote Services' },
      { id: 'T1200', name: 'Hardware Additions' },
      { id: 'T1566', name: 'Phishing' },
      { id: 'T1091', name: 'Replication via Removable Media' },
      { id: 'T1195', name: 'Supply Chain Compromise' },
      { id: 'T1199', name: 'Trusted Relationship' },
      { id: 'T1078', name: 'Valid Accounts' },
    ]
  },
  {
    tactic: 'Execution', tacticId: 'TA0002',
    techniques: [
      { id: 'T1059', name: 'Command & Scripting' },
      { id: 'T1609', name: 'Container Admin Command' },
      { id: 'T1203', name: 'Exploitation for Execution' },
      { id: 'T1559', name: 'Inter-Process Communication' },
      { id: 'T1106', name: 'Native API' },
      { id: 'T1053', name: 'Scheduled Task/Job' },
      { id: 'T1129', name: 'Shared Modules' },
      { id: 'T1072', name: 'Software Deployment Tools' },
      { id: 'T1569', name: 'System Services' },
      { id: 'T1204', name: 'User Execution' },
    ]
  },
  {
    tactic: 'Persistence', tacticId: 'TA0003',
    techniques: [
      { id: 'T1098', name: 'Account Manipulation' },
      { id: 'T1197', name: 'BITS Jobs' },
      { id: 'T1547', name: 'Boot/Logon Autostart' },
      { id: 'T1037', name: 'Boot/Logon Init Scripts' },
      { id: 'T1176', name: 'Browser Extensions' },
      { id: 'T1554', name: 'Compromise Client Software' },
      { id: 'T1136', name: 'Create Account' },
      { id: 'T1543', name: 'Create/Modify System Process' },
      { id: 'T1546', name: 'Event Triggered Execution' },
      { id: 'T1133', name: 'External Remote Services' },
    ]
  },
  {
    tactic: 'Privilege Escalation', tacticId: 'TA0004',
    techniques: [
      { id: 'T1548', name: 'Abuse Elevation Control' },
      { id: 'T1134', name: 'Access Token Manipulation' },
      { id: 'T1547', name: 'Boot/Logon Autostart' },
      { id: 'T1037', name: 'Boot/Logon Init Scripts' },
      { id: 'T1543', name: 'Create/Modify System Process' },
      { id: 'T1068', name: 'Exploitation for Priv Esc' },
      { id: 'T1574', name: 'Hijack Execution Flow' },
      { id: 'T1055', name: 'Process Injection' },
      { id: 'T1053', name: 'Scheduled Task/Job' },
      { id: 'T1078', name: 'Valid Accounts' },
    ]
  },
  {
    tactic: 'Defense Evasion', tacticId: 'TA0005',
    techniques: [
      { id: 'T1548', name: 'Abuse Elevation Control' },
      { id: 'T1134', name: 'Access Token Manipulation' },
      { id: 'T1197', name: 'BITS Jobs' },
      { id: 'T1140', name: 'Deobfuscate/Decode Files' },
      { id: 'T1006', name: 'Direct Volume Access' },
      { id: 'T1484', name: 'Domain Policy Modification' },
      { id: 'T1480', name: 'Execution Guardrails' },
      { id: 'T1211', name: 'Exploitation for Defense Evasion' },
      { id: 'T1222', name: 'File/Directory Permissions' },
      { id: 'T1564', name: 'Hide Artifacts' },
    ]
  },
  {
    tactic: 'Credential Access', tacticId: 'TA0006',
    techniques: [
      { id: 'T1110', name: 'Brute Force' },
      { id: 'T1555', name: 'Credentials from Password Stores' },
      { id: 'T1212', name: 'Exploitation for Credential Access' },
      { id: 'T1187', name: 'Forced Authentication' },
      { id: 'T1606', name: 'Forge Web Credentials' },
      { id: 'T1056', name: 'Input Capture' },
      { id: 'T1557', name: 'Adversary-in-the-Middle' },
      { id: 'T1556', name: 'Modify Auth Process' },
      { id: 'T1040', name: 'Network Sniffing' },
      { id: 'T1003', name: 'OS Credential Dumping' },
    ]
  },
  {
    tactic: 'Discovery', tacticId: 'TA0007',
    techniques: [
      { id: 'T1087', name: 'Account Discovery' },
      { id: 'T1010', name: 'App Window Discovery' },
      { id: 'T1217', name: 'Browser Bookmark Discovery' },
      { id: 'T1580', name: 'Cloud Infrastructure Discovery' },
      { id: 'T1526', name: 'Cloud Service Discovery' },
      { id: 'T1538', name: 'Cloud Service Dashboard' },
      { id: 'T1613', name: 'Container & Resource Discovery' },
      { id: 'T1622', name: 'Debugger Evasion' },
      { id: 'T1482', name: 'Domain Trust Discovery' },
      { id: 'T1083', name: 'File & Directory Discovery' },
    ]
  },
  {
    tactic: 'Lateral Movement', tacticId: 'TA0008',
    techniques: [
      { id: 'T1210', name: 'Exploitation of Remote Services' },
      { id: 'T1534', name: 'Internal Spearphishing' },
      { id: 'T1570', name: 'Lateral Tool Transfer' },
      { id: 'T1563', name: 'Remote Service Session Hijacking' },
      { id: 'T1021', name: 'Remote Services' },
      { id: 'T1091', name: 'Replication via Removable Media' },
      { id: 'T1072', name: 'Software Deployment Tools' },
      { id: 'T1080', name: 'Taint Shared Content' },
      { id: 'T1550', name: 'Use Alternate Auth Material' },
    ]
  },
  {
    tactic: 'Collection', tacticId: 'TA0009',
    techniques: [
      { id: 'T1560', name: 'Archive Collected Data' },
      { id: 'T1123', name: 'Audio Capture' },
      { id: 'T1119', name: 'Automated Collection' },
      { id: 'T1115', name: 'Clipboard Data' },
      { id: 'T1530', name: 'Data from Cloud Storage' },
      { id: 'T1602', name: 'Data from Config Repositories' },
      { id: 'T1213', name: 'Data from Info Repositories' },
      { id: 'T1005', name: 'Data from Local System' },
      { id: 'T1039', name: 'Data from Network Shared Drive' },
      { id: 'T1025', name: 'Data from Removable Media' },
    ]
  },
  {
    tactic: 'Command & Control', tacticId: 'TA0011',
    techniques: [
      { id: 'T1071', name: 'App Layer Protocol' },
      { id: 'T1092', name: 'Communication via Removable Media' },
      { id: 'T1132', name: 'Data Encoding' },
      { id: 'T1001', name: 'Data Obfuscation' },
      { id: 'T1568', name: 'Dynamic Resolution' },
      { id: 'T1573', name: 'Encrypted Channel' },
      { id: 'T1008', name: 'Fallback Channels' },
      { id: 'T1105', name: 'Ingress Tool Transfer' },
      { id: 'T1104', name: 'Multi-Stage Channels' },
      { id: 'T1095', name: 'Non-App Layer Protocol' },
    ]
  },
  {
    tactic: 'Exfiltration', tacticId: 'TA0010',
    techniques: [
      { id: 'T1020', name: 'Automated Exfiltration' },
      { id: 'T1030', name: 'Data Transfer Size Limits' },
      { id: 'T1048', name: 'Exfiltration Over Alt Protocol' },
      { id: 'T1041', name: 'Exfiltration Over C2 Channel' },
      { id: 'T1011', name: 'Exfiltration Over Other Network' },
      { id: 'T1052', name: 'Exfiltration Over Physical Medium' },
      { id: 'T1567', name: 'Exfiltration Over Web Service' },
      { id: 'T1029', name: 'Scheduled Transfer' },
      { id: 'T1537', name: 'Transfer Data to Cloud Account' },
    ]
  },
  {
    tactic: 'Impact', tacticId: 'TA0040',
    techniques: [
      { id: 'T1531', name: 'Account Access Removal' },
      { id: 'T1485', name: 'Data Destruction' },
      { id: 'T1486', name: 'Data Encrypted for Impact' },
      { id: 'T1565', name: 'Data Manipulation' },
      { id: 'T1491', name: 'Defacement' },
      { id: 'T1561', name: 'Disk Wipe' },
      { id: 'T1499', name: 'Endpoint Denial of Service' },
      { id: 'T1495', name: 'Firmware Corruption' },
      { id: 'T1490', name: 'Inhibit System Recovery' },
      { id: 'T1498', name: 'Network Denial of Service' },
    ]
  },
];

// ── Color scale ───────────────────────────────────────────────────────────────

function getColor(count: number, maxCount: number, criticalCount: number): string {
  if (count === 0) return 'hsl(222, 22%, 11%)';
  const intensity = count / Math.max(maxCount, 1);
  if (criticalCount > 0) {
    // Red tones for cells with critical events
    const l = Math.round(20 + intensity * 35);
    return `hsl(0, 80%, ${l}%)`;
  }
  // Cyan tones for non-critical
  const l = Math.round(15 + intensity * 30);
  return `hsl(195, 80%, ${l}%)`;
}

function getTextColor(count: number): string {
  return count > 0 ? 'hsl(210, 15%, 90%)' : 'hsl(210, 10%, 35%)';
}

// ── Drill-down panel ──────────────────────────────────────────────────────────

function DrillDown({ techniqueId, techniqueName, onClose }: {
  techniqueId: string;
  techniqueName: string;
  onClose: () => void;
}) {
  const navigate = useNavigate();
  const [events, setEvents] = useState<Record<string, unknown>[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getTechniqueEvents(techniqueId, 30)
      .then(r => setEvents(r.events))
      .catch(() => toast.error('Failed to load events'))
      .finally(() => setLoading(false));
  }, [techniqueId]);

  return (
    <div className="cyber-card p-5 flex flex-col gap-3" style={{ maxHeight: '60vh', overflow: 'hidden' }}>
      <div className="flex items-center justify-between flex-shrink-0">
        <div>
          <div className="flex items-center gap-2">
            <span className="font-mono text-sm font-bold text-primary">{techniqueId}</span>
            <span className="text-sm font-semibold text-foreground">{techniqueName}</span>
          </div>
          <p className="text-xs text-muted-foreground mt-0.5">{events.length} events in your environment</p>
        </div>
        <button onClick={onClose} className="p-1.5 rounded hover:bg-muted transition-colors">
          <X className="h-4 w-4 text-muted-foreground" />
        </button>
      </div>

      {loading ? (
        <p className="text-sm text-muted-foreground animate-pulse">Loading events…</p>
      ) : events.length === 0 ? (
        <p className="text-sm text-muted-foreground">No events found for this technique.</p>
      ) : (
        <div className="overflow-y-auto flex-1">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-navy-elevated">
              <tr className="text-muted-foreground border-b border-border">
                {['Timestamp', 'User', 'Action', 'Source IP', 'Verdict', 'Fidelity'].map(h => (
                  <th key={h} className="text-left py-2 pr-3 font-medium">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {events.map((ev, i) => (
                <tr key={i}
                  className="border-b border-border/50 hover:bg-navy-hover cursor-pointer transition-colors"
                  onClick={() => navigate(`/incidents/${ev.event_id}`)}>
                  <td className="py-2 pr-3 font-mono text-muted-foreground">
                    {ev.timestamp ? new Date(String(ev.timestamp)).toLocaleString() : '—'}
                  </td>
                  <td className="py-2 pr-3 font-mono">{String(ev.user ?? '—')}</td>
                  <td className="py-2 pr-3 font-mono">{String(ev.action ?? '—')}</td>
                  <td className="py-2 pr-3 font-mono">{String(ev.source_ip ?? '—')}</td>
                  <td className="py-2 pr-3">
                    <span className={`font-mono font-bold text-xs ${
                      ev.verdict === 'CRITICAL' ? 'text-severity-critical' :
                      ev.verdict === 'HIGH'     ? 'text-severity-high' :
                      ev.verdict === 'MEDIUM'   ? 'text-severity-medium' : 'text-severity-low'
                    }`}>{String(ev.verdict ?? '—')}</span>
                  </td>
                  <td className="py-2 pr-3 font-mono font-bold text-primary">
                    {ev.fidelity_score != null ? Number(ev.fidelity_score).toFixed(1) : '—'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function MitreHeatmap() {
  const [data, setData] = useState<MitreHeatmapData | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<{ id: string; name: string } | null>(null);
  const [hoveredTactic, setHoveredTactic] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const d = await getMitreHeatmap();
      setData(d);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Failed to load MITRE data');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const techniques = data?.techniques ?? {};
  const maxCount = Math.max(1, ...Object.values(techniques).map(t => t.count));

  // Stats
  const totalEvents   = data?.total_events_with_mitre ?? 0;
  const uniqueTech    = data?.unique_techniques ?? 0;
  const criticalTech  = Object.values(techniques).filter(t => t.critical_count > 0).length;
  const topTechnique  = Object.values(techniques).sort((a, b) => b.count - a.count)[0];

  return (
    <div className="p-6 space-y-5">

      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">MITRE ATT&CK Heatmap</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">
            {loading ? 'Loading…' : `${totalEvents.toLocaleString()} events · ${uniqueTech} techniques detected · ${criticalTech} with CRITICAL events`}
          </p>
        </div>
        <div className="flex items-center gap-3">
          {/* Legend */}
          <div className="flex items-center gap-3 text-xs">
            <div className="flex items-center gap-1.5">
              <div className="h-3 w-6 rounded" style={{ background: 'hsl(195, 80%, 30%)' }} />
              <span className="text-muted-foreground">Detected</span>
            </div>
            <div className="flex items-center gap-1.5">
              <div className="h-3 w-6 rounded" style={{ background: 'hsl(0, 80%, 35%)' }} />
              <span className="text-muted-foreground">Critical</span>
            </div>
            <div className="flex items-center gap-1.5">
              <div className="h-3 w-6 rounded" style={{ background: 'hsl(222, 22%, 11%)' }} />
              <span className="text-muted-foreground">Not seen</span>
            </div>
          </div>
          <button onClick={load} disabled={loading}
            className="p-2 rounded hover:bg-muted transition-colors disabled:opacity-40">
            <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Summary cards */}
      {topTechnique && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {[
            { label: 'Events with MITRE', value: totalEvents.toLocaleString(), color: 'text-primary' },
            { label: 'Techniques detected', value: uniqueTech, color: 'text-primary' },
            { label: 'With CRITICAL events', value: criticalTech, color: 'text-severity-critical' },
            { label: 'Top technique', value: `${topTechnique.technique_id} (${topTechnique.count})`, color: 'text-severity-high' },
          ].map(s => (
            <div key={s.label} className="cyber-card p-4">
              <div className={`text-xl font-bold font-mono ${s.color}`}>{s.value}</div>
              <div className="text-xs text-muted-foreground mt-1">{s.label}</div>
            </div>
          ))}
        </div>
      )}

      {/* Matrix */}
      <div className="cyber-card p-4 overflow-x-auto">
        {loading ? (
          <div className="h-64 flex items-center justify-center">
            <p className="text-sm text-muted-foreground animate-pulse">Loading MITRE matrix…</p>
          </div>
        ) : (
          <div style={{ minWidth: 1200 }}>
            {/* Tactic headers */}
            <div className="grid gap-1 mb-1" style={{ gridTemplateColumns: `repeat(${MITRE_MATRIX.length}, 1fr)` }}>
              {MITRE_MATRIX.map(tactic => {
                const tacticEvents = Object.values(techniques).filter(t => t.tactic === tactic.tactic);
                const tacticTotal  = tacticEvents.reduce((s, t) => s + t.count, 0);
                const hasCritical  = tacticEvents.some(t => t.critical_count > 0);
                return (
                  <div key={tactic.tacticId}
                    className={`text-center px-1 py-2 rounded-t text-xs font-bold uppercase tracking-wider cursor-pointer transition-colors ${
                      hoveredTactic === tactic.tactic ? 'bg-primary/20 text-primary' : 'bg-navy-elevated text-muted-foreground hover:bg-primary/10 hover:text-primary'
                    }`}
                    onMouseEnter={() => setHoveredTactic(tactic.tactic)}
                    onMouseLeave={() => setHoveredTactic(null)}>
                    <div className="truncate">{tactic.tactic}</div>
                    {tacticTotal > 0 && (
                      <div className={`text-[10px] font-mono mt-0.5 ${hasCritical ? 'text-severity-critical' : 'text-primary'}`}>
                        {tacticTotal} events
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Technique cells — render row by row up to max techniques per tactic */}
            {Array.from({ length: Math.max(...MITRE_MATRIX.map(t => t.techniques.length)) }, (_, rowIdx) => (
              <div key={rowIdx} className="grid gap-1 mb-1"
                style={{ gridTemplateColumns: `repeat(${MITRE_MATRIX.length}, 1fr)` }}>
                {MITRE_MATRIX.map(tactic => {
                  const tech = tactic.techniques[rowIdx];
                  if (!tech) return <div key={tactic.tacticId} />;

                  const techData = techniques[tech.id];
                  const count    = techData?.count ?? 0;
                  const critical = techData?.critical_count ?? 0;
                  const fidelity = techData?.avg_fidelity ?? 0;
                  const isActive = count > 0;
                  const isSelected = selected?.id === tech.id;
                  const isHoveredTactic = hoveredTactic === tactic.tactic;

                  return (
                    <div key={tech.id}
                      onClick={() => isActive ? setSelected(isSelected ? null : { id: tech.id, name: tech.name }) : undefined}
                      className={`relative rounded text-center transition-all duration-150 ${
                        isActive ? 'cursor-pointer hover:ring-1 hover:ring-white/30' : 'cursor-default'
                      } ${isSelected ? 'ring-2 ring-white/60' : ''} ${isHoveredTactic && isActive ? 'brightness-125' : ''}`}
                      style={{
                        background:  getColor(count, maxCount, critical),
                        padding:     '4px 2px',
                        minHeight:   44,
                      }}
                      title={isActive ? `${tech.id}: ${tech.name}\n${count} events, ${critical} critical, avg fidelity ${fidelity}` : tech.name}>
                      <div className="text-[9px] font-mono font-bold leading-tight"
                        style={{ color: getTextColor(count) }}>
                        {tech.id}
                      </div>
                      <div className="text-[8px] leading-tight mt-0.5 px-0.5 truncate"
                        style={{ color: getTextColor(count), opacity: 0.8 }}>
                        {tech.name}
                      </div>
                      {count > 0 && (
                        <div className="text-[9px] font-mono font-bold mt-0.5"
                          style={{ color: critical > 0 ? 'hsl(0, 100%, 80%)' : 'hsl(195, 100%, 80%)' }}>
                          {count}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Drill-down panel */}
      {selected && (
        <DrillDown
          techniqueId={selected.id}
          techniqueName={selected.name}
          onClose={() => setSelected(null)}
        />
      )}

      {/* Top techniques table */}
      {!loading && Object.keys(techniques).length > 0 && (
        <div className="cyber-card p-5">
          <h2 className="section-label">Top Detected Techniques</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-muted-foreground border-b border-border text-xs">
                  {['Technique', 'Tactic', 'Events', 'Critical', 'High', 'Avg Fidelity', ''].map(h => (
                    <th key={h} className="text-left py-2 pr-4 font-medium">{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {Object.values(techniques)
                  .sort((a, b) => b.count - a.count)
                  .slice(0, 15)
                  .map(t => (
                    <tr key={t.technique_id}
                      className="border-b border-border/50 hover:bg-navy-hover cursor-pointer transition-colors"
                      onClick={() => setSelected({ id: t.technique_id, name: MITRE_MATRIX.flatMap(m => m.techniques).find(tech => tech.id === t.technique_id)?.name ?? t.technique_id })}>
                      <td className="py-2 pr-4">
                        <span className="font-mono text-primary font-bold">{t.technique_id}</span>
                      </td>
                      <td className="py-2 pr-4 text-muted-foreground">{t.tactic}</td>
                      <td className="py-2 pr-4 font-mono font-bold text-foreground">{t.count}</td>
                      <td className="py-2 pr-4 font-mono font-bold text-severity-critical">{t.critical_count || '—'}</td>
                      <td className="py-2 pr-4 font-mono text-severity-high">{t.high_count || '—'}</td>
                      <td className="py-2 pr-4 font-mono text-primary">{t.avg_fidelity.toFixed(1)}</td>
                      <td className="py-2">
                        <ChevronRight className="h-4 w-4 text-muted-foreground" />
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
