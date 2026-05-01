import { useEffect, useState, useCallback } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
  ReactFlow, Background, Controls, MiniMap,
  useNodesState, useEdgesState, addEdge,
  type Node, type Edge, type Connection,
  MarkerType, Panel,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { toast } from 'sonner';
import { getIncidentGraph, getCorrelatedIncidents, type AttackGraphData } from '@/api/client';
import { ArrowLeft, RefreshCw, Users, Globe, Server, Zap } from 'lucide-react';

// ── Severity colors ───────────────────────────────────────────────────────────

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH:     '#f97316',
  MEDIUM:   '#eab308',
  LOW:      '#22c55e',
  '':       '#6b7280',
};

const STAGE_COLORS: Record<string, string> = {
  RECON:   '#eab308',
  EXPLOIT: '#f97316',
  LATERAL: '#ef4444',
  EXFIL:   '#dc2626',
};

// ── Custom node styles ────────────────────────────────────────────────────────

function nodeStyle(type: string, data: Record<string, unknown>) {
  const base = {
    padding: '8px 12px',
    borderRadius: '8px',
    fontSize: '11px',
    fontFamily: 'JetBrains Mono, monospace',
    fontWeight: 600,
    border: '1.5px solid',
    minWidth: '100px',
    textAlign: 'center' as const,
  };

  if (type === 'user') return { ...base, background: 'hsl(222, 22%, 12%)', borderColor: 'hsl(195, 100%, 50%)', color: 'hsl(195, 100%, 70%)' };
  if (type === 'ip') {
    const malicious = data.is_malicious as boolean;
    return { ...base, background: malicious ? 'hsl(0, 80%, 10%)' : 'hsl(222, 22%, 12%)', borderColor: malicious ? '#ef4444' : '#6b7280', color: malicious ? '#ef4444' : '#9ca3af' };
  }
  if (type === 'host') return { ...base, background: 'hsl(222, 22%, 12%)', borderColor: '#8b5cf6', color: '#a78bfa' };
  return base;
}

// ── Build React Flow nodes/edges from graph data ──────────────────────────────

function buildFlowGraph(graphData: AttackGraphData): { nodes: Node[]; edges: Edge[] } {
  const nodeCount = graphData.nodes.length;

  // Layout: users on left, IPs in middle, hosts on right
  // Spread vertically
  const userNodes   = graphData.nodes.filter(n => n.type === 'user');
  const ipNodes     = graphData.nodes.filter(n => n.type === 'ip');
  const hostNodes   = graphData.nodes.filter(n => n.type === 'host');

  const spacing = 120;

  const nodes: Node[] = [
    ...userNodes.map((n, i) => ({
      id:       n.id,
      position: { x: 50, y: i * spacing + 50 },
      data:     { label: `👤 ${n.label}`, ...n.data },
      style:    nodeStyle(n.type, n.data),
    })),
    ...ipNodes.map((n, i) => ({
      id:       n.id,
      position: { x: 300, y: i * spacing + 50 },
      data:     { label: `${n.data.is_malicious ? '⚠️' : '🌐'} ${n.label}`, ...n.data },
      style:    nodeStyle(n.type, n.data),
    })),
    ...hostNodes.map((n, i) => ({
      id:       n.id,
      position: { x: 550, y: i * spacing + 50 },
      data:     { label: `🖥️ ${n.label}`, ...n.data },
      style:    nodeStyle(n.type, n.data),
    })),
  ];

  // Build edges with severity-based colors
  const edges: Edge[] = graphData.edges.map(e => {
    const verdict  = String(e.data.verdict ?? '');
    const color    = SEVERITY_COLORS[verdict] ?? '#6b7280';
    const mitre    = String(e.data.mitre ?? '');
    const fidelity = Number(e.data.fidelity ?? 0);

    return {
      id:     e.id,
      source: e.source,
      target: e.target,
      label:  e.label ? `${e.label}${mitre ? ` [${mitre}]` : ''}` : undefined,
      style:  { stroke: color, strokeWidth: fidelity > 60 ? 2.5 : 1.5 },
      markerEnd: { type: MarkerType.ArrowClosed, color },
      labelStyle: { fontSize: 9, fill: color, fontFamily: 'JetBrains Mono, monospace' },
      labelBgStyle: { fill: 'hsl(222, 25%, 8%)', fillOpacity: 0.9 },
      data: e.data,
      animated: verdict === 'CRITICAL',
    };
  });

  return { nodes, edges };
}

// ── Main component ────────────────────────────────────────────────────────────

export default function AttackGraph() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [graphData, setGraphData] = useState<AttackGraphData | null>(null);
  const [loading, setLoading] = useState(false);
  const [incidents, setIncidents] = useState<{ incident_id: string; title: string; severity: string }[]>([]);
  const [selectedEdge, setSelectedEdge] = useState<Record<string, unknown> | null>(null);

  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);

  // Load incident list for selector
  useEffect(() => {
    getCorrelatedIncidents({ limit: 50 }).then(r => {
      setIncidents(r.incidents.map(i => ({ incident_id: i.incident_id, title: i.title, severity: i.severity })));
    }).catch(() => {});
  }, []);

  // Load graph when ID changes
  useEffect(() => {
    if (!id) return;
    setLoading(true);
    getIncidentGraph(id)
      .then(data => {
        setGraphData(data);
        const { nodes: n, edges: e } = buildFlowGraph(data);
        setNodes(n);
        setEdges(e);
      })
      .catch(e => toast.error(e instanceof Error ? e.message : 'Failed to load graph'))
      .finally(() => setLoading(false));
  }, [id]);

  const onConnect = useCallback((params: Connection) => setEdges(eds => addEdge(params, eds)), []);

  const onEdgeClick = useCallback((_: React.MouseEvent, edge: Edge) => {
    setSelectedEdge(edge.data as Record<string, unknown>);
  }, []);

  return (
    <div className="flex flex-col h-[calc(100vh-2rem)] p-6 gap-4">

      {/* Header */}
      <div className="page-header flex-shrink-0">
        <div className="flex items-center gap-3">
          <button onClick={() => navigate('/correlated')}
            className="flex items-center gap-2 text-sm text-muted-foreground hover:text-foreground transition-colors">
            <ArrowLeft className="h-4 w-4" />
          </button>
          <div>
            <h1 className="text-xl font-bold text-foreground">Temporal Attack Graph</h1>
            <p className="text-xs text-muted-foreground font-mono mt-0.5">
              {graphData ? `${graphData.event_count} events · ${graphData.nodes.length} entities · ${graphData.edges.length} connections` : 'Select an incident'}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-3">
          <select value={id ?? ''} onChange={e => navigate(`/graph/${e.target.value}`)}
            className="bg-muted border border-border rounded-lg px-3 py-2 text-sm text-foreground focus:outline-none focus:ring-1 focus:ring-primary max-w-xs">
            <option value="">Select incident…</option>
            {incidents.map(i => (
              <option key={i.incident_id} value={i.incident_id}>
                [{i.severity}] {i.title.slice(0, 50)}
              </option>
            ))}
          </select>
          {id && (
            <button onClick={() => { setLoading(true); getIncidentGraph(id).then(data => { setGraphData(data); const {nodes: n, edges: e} = buildFlowGraph(data); setNodes(n); setEdges(e); }).finally(() => setLoading(false)); }}
              disabled={loading}
              className="p-2 rounded hover:bg-muted transition-colors disabled:opacity-40">
              <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
            </button>
          )}
        </div>
      </div>

      {/* Graph canvas */}
      <div className="flex-1 cyber-card overflow-hidden relative">
        {!id ? (
          <div className="h-full flex flex-col items-center justify-center gap-4">
            <Zap className="h-12 w-12 text-muted-foreground/30" />
            <p className="text-sm text-muted-foreground">Select an incident above to visualise its attack graph</p>
            <p className="text-xs text-muted-foreground">Nodes = users, IPs, hosts · Edges = events · Red = CRITICAL</p>
          </div>
        ) : loading ? (
          <div className="h-full flex items-center justify-center">
            <div className="h-6 w-6 rounded-full border-2 border-primary border-t-transparent animate-spin" />
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onConnect={onConnect}
            onEdgeClick={onEdgeClick}
            fitView
            fitViewOptions={{ padding: 0.2 }}
            style={{ background: 'hsl(222, 25%, 6%)' }}
          >
            <Background color="hsl(195, 100%, 50%)" gap={32} size={0.5} style={{ opacity: 0.04 }} />
            <Controls style={{ background: 'hsl(222, 22%, 9%)', border: '1px solid hsl(222, 18%, 15%)' }} />
            <MiniMap
              style={{ background: 'hsl(222, 22%, 9%)', border: '1px solid hsl(222, 18%, 15%)' }}
              nodeColor={n => {
                if (n.type === 'user') return 'hsl(195, 100%, 50%)';
                if ((n.data as Record<string, unknown>)?.is_malicious) return '#ef4444';
                return '#6b7280';
              }}
            />

            {/* Legend */}
            <Panel position="top-left">
              <div className="cyber-card p-3 text-xs space-y-1.5" style={{ minWidth: 160 }}>
                <p className="font-bold text-foreground mb-2">Legend</p>
                <div className="flex items-center gap-2"><Users className="h-3 w-3 text-primary" /><span className="text-muted-foreground">User account</span></div>
                <div className="flex items-center gap-2"><Globe className="h-3 w-3 text-muted-foreground" /><span className="text-muted-foreground">Source IP</span></div>
                <div className="flex items-center gap-2"><Globe className="h-3 w-3 text-severity-critical" /><span className="text-muted-foreground">Malicious IP</span></div>
                <div className="flex items-center gap-2"><Server className="h-3 w-3" style={{ color: '#a78bfa' }} /><span className="text-muted-foreground">Host</span></div>
                <div className="border-t border-border pt-1.5 mt-1.5">
                  {Object.entries(SEVERITY_COLORS).filter(([k]) => k).map(([sev, color]) => (
                    <div key={sev} className="flex items-center gap-2">
                      <div className="h-2 w-6 rounded-full" style={{ background: color }} />
                      <span className="text-muted-foreground">{sev}</span>
                    </div>
                  ))}
                </div>
              </div>
            </Panel>

            {/* Kill-chain path */}
            {graphData?.kill_chain_path && graphData.kill_chain_path.length > 0 && (
              <Panel position="top-right">
                <div className="cyber-card p-3 text-xs">
                  <p className="font-bold text-foreground mb-2">Kill-chain</p>
                  <div className="flex items-center gap-1">
                    {graphData.kill_chain_path.map((stage, i) => (
                      <div key={stage} className="flex items-center gap-1">
                        <span className="px-2 py-0.5 rounded font-mono font-bold"
                          style={{ background: `${STAGE_COLORS[stage]}20`, color: STAGE_COLORS[stage], border: `1px solid ${STAGE_COLORS[stage]}40` }}>
                          {stage}
                        </span>
                        {i < graphData.kill_chain_path.length - 1 && <span className="text-muted-foreground">→</span>}
                      </div>
                    ))}
                  </div>
                  <p className="text-muted-foreground mt-1">
                    {new Date(graphData.start_time).toLocaleTimeString()} → {new Date(graphData.end_time).toLocaleTimeString()}
                  </p>
                </div>
              </Panel>
            )}
          </ReactFlow>
        )}
      </div>

      {/* Edge detail panel */}
      {selectedEdge && (
        <div className="flex-shrink-0 cyber-card p-4">
          <div className="flex items-center justify-between mb-2">
            <h3 className="text-sm font-bold text-foreground">Event Detail</h3>
            <button onClick={() => setSelectedEdge(null)} className="text-xs text-muted-foreground hover:text-foreground">✕</button>
          </div>
          <div className="grid grid-cols-4 gap-4 text-sm">
            {[
              ['Action',    selectedEdge.action],
              ['Timestamp', selectedEdge.timestamp ? new Date(String(selectedEdge.timestamp)).toLocaleString() : '—'],
              ['Verdict',   selectedEdge.verdict],
              ['Fidelity',  selectedEdge.fidelity ? `${Number(selectedEdge.fidelity).toFixed(1)}/100` : '—'],
              ['MITRE',     selectedEdge.mitre],
              ['Event ID',  String(selectedEdge.event_id ?? '').slice(0, 16) + '…'],
            ].map(([label, value]) => (
              <div key={String(label)}>
                <span className="text-xs text-muted-foreground">{label}: </span>
                <span className="font-mono text-foreground">{String(value ?? '—')}</span>
              </div>
            ))}
          </div>
          {selectedEdge.event_id && (
            <button onClick={() => navigate(`/incidents/${selectedEdge.event_id}`)}
              className="mt-2 text-xs text-primary hover:underline">
              View full incident →
            </button>
          )}
        </div>
      )}
    </div>
  );
}
