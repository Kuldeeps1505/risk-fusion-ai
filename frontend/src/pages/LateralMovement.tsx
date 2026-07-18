import { useState, useEffect, useRef, useCallback } from 'react';
import { analyzeLateralMovement, type LateralMovementResult, type LateralGraphNode, type LateralGraphEdge } from '@/api/client';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { AlertTriangle, Network, RefreshCw, ZoomIn, ZoomOut, Maximize2, Info } from 'lucide-react';

// ── Simple force-directed graph renderer using SVG ────────────────────────────

interface GraphState {
  nodes: (LateralGraphNode & { x: number; y: number; vx: number; vy: number })[];
  edges: LateralGraphEdge[];
}

function useForceGraph(nodes: LateralGraphNode[], edges: LateralGraphEdge[], width: number, height: number) {
  const [positions, setPositions] = useState<Record<string, { x: number; y: number }>>({});

  useEffect(() => {
    if (!nodes.length) return;

    // Initialize positions
    const pos: Record<string, { x: number; y: number; vx: number; vy: number }> = {};
    nodes.forEach((n, i) => {
      const angle = (i / nodes.length) * 2 * Math.PI;
      const r = Math.min(width, height) * 0.35;
      pos[n.id] = {
        x: width / 2 + r * Math.cos(angle),
        y: height / 2 + r * Math.sin(angle),
        vx: 0, vy: 0,
      };
    });

    // Run force simulation
    const ITERATIONS = 120;
    const REPULSION  = 3000;
    const ATTRACTION = 0.05;
    const DAMPING    = 0.85;
    const CENTER_PULL = 0.01;

    for (let iter = 0; iter < ITERATIONS; iter++) {
      // Repulsion between all nodes
      const nodeIds = Object.keys(pos);
      for (let i = 0; i < nodeIds.length; i++) {
        for (let j = i + 1; j < nodeIds.length; j++) {
          const a = pos[nodeIds[i]];
          const b = pos[nodeIds[j]];
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const dist = Math.sqrt(dx * dx + dy * dy) || 1;
          const force = REPULSION / (dist * dist);
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          a.vx -= fx; a.vy -= fy;
          b.vx += fx; b.vy += fy;
        }
      }

      // Attraction along edges
      edges.forEach(e => {
        const a = pos[e.source];
        const b = pos[e.target];
        if (!a || !b) return;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const idealDist = 120;
        const force = (dist - idealDist) * ATTRACTION;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        a.vx += fx; a.vy += fy;
        b.vx -= fx; b.vy -= fy;
      });

      // Center pull + damping + integrate
      nodeIds.forEach(id => {
        const n = pos[id];
        n.vx += (width / 2 - n.x) * CENTER_PULL;
        n.vy += (height / 2 - n.y) * CENTER_PULL;
        n.vx *= DAMPING;
        n.vy *= DAMPING;
        n.x = Math.max(40, Math.min(width - 40, n.x + n.vx));
        n.y = Math.max(40, Math.min(height - 40, n.y + n.vy));
      });
    }

    const result: Record<string, { x: number; y: number }> = {};
    Object.entries(pos).forEach(([id, p]) => { result[id] = { x: p.x, y: p.y }; });
    setPositions(result);
  }, [nodes, edges, width, height]);

  return positions;
}

// ── Main component ────────────────────────────────────────────────────────────

export default function LateralMovement() {
  const [result, setResult]         = useState<LateralMovementResult | null>(null);
  const [loading, setLoading]       = useState(false);
  const [hours, setHours]           = useState(24);
  const [selectedNode, setSelectedNode] = useState<LateralGraphNode | null>(null);
  const [zoom, setZoom]             = useState(1);
  const [error, setError]           = useState('');

  const W = 900, H = 560;
  const nodes = result?.visualization?.nodes || [];
  const edges = result?.visualization?.edges || [];
  const positions = useForceGraph(nodes, edges, W, H);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await analyzeLateralMovement({ hours, limit: 500 });
      setResult(data);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Analysis failed');
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => { load(); }, [load]);

  const suspicionColor = (score: number) => {
    if (score >= 75) return 'text-red-400';
    if (score >= 50) return 'text-orange-400';
    if (score >= 25) return 'text-yellow-400';
    return 'text-green-400';
  };

  const nodeTypeIcon = (type: string) => {
    const icons: Record<string, string> = {
      user: '👤', host: '🖥️', ip: '🌐', data: '🗄️', service: '⚙️',
    };
    return icons[type] || '●';
  };

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <Network className="h-6 w-6 text-primary" />
            Lateral Movement Graph
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            NetworkX entity graph — users, hosts, IPs, data assets and their relationships
          </p>
        </div>
        <div className="flex items-center gap-3">
          <select
            value={hours}
            onChange={e => setHours(Number(e.target.value))}
            className="bg-card border border-border rounded px-3 py-1.5 text-sm text-foreground"
          >
            <option value={6}>Last 6h</option>
            <option value={24}>Last 24h</option>
            <option value={72}>Last 3d</option>
            <option value={168}>Last 7d</option>
          </select>
          <Button onClick={load} disabled={loading} size="sm" variant="outline">
            <RefreshCw className={`h-4 w-4 mr-2 ${loading ? 'animate-spin' : ''}`} />
            {loading ? 'Analyzing...' : 'Refresh'}
          </Button>
        </div>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4 text-red-400 text-sm">
          {error}
        </div>
      )}

      {/* Stats row */}
      {result && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          {[
            { label: 'Suspicion Score', value: `${result.suspicion_score ?? 0}%`, color: suspicionColor(result.suspicion_score ?? 0) },
            { label: 'Nodes', value: result.node_count ?? 0 },
            { label: 'Edges', value: result.edge_count ?? 0 },
            { label: 'Suspicious Paths', value: (result.suspicious_paths ?? []).length },
            { label: 'Pivot Nodes', value: (result.pivot_nodes ?? []).length },
          ].map(s => (
            <Card key={s.label} className="bg-card border-border">
              <CardContent className="p-4">
                <div className={`text-2xl font-bold font-mono ${s.color || 'text-foreground'}`}>{s.value}</div>
                <div className="text-xs text-muted-foreground mt-1">{s.label}</div>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Graph canvas */}
        <div className="xl:col-span-2">
          <Card className="bg-card border-border">
            <CardHeader className="pb-2 flex flex-row items-center justify-between">
              <CardTitle className="text-sm font-medium">Entity Relationship Graph</CardTitle>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="ghost" onClick={() => setZoom(z => Math.min(z + 0.2, 2))}>
                  <ZoomIn className="h-3.5 w-3.5" />
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setZoom(z => Math.max(z - 0.2, 0.4))}>
                  <ZoomOut className="h-3.5 w-3.5" />
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setZoom(1)}>
                  <Maximize2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            </CardHeader>
            <CardContent className="p-0">
              <div className="relative overflow-hidden rounded-b-lg" style={{ height: H, background: 'hsl(var(--background))' }}>
                {loading && (
                  <div className="absolute inset-0 flex items-center justify-center bg-background/80 z-10">
                    <div className="text-primary font-mono text-sm animate-pulse">Building entity graph...</div>
                  </div>
                )}
                {!loading && nodes.length === 0 && (
                  <div className="absolute inset-0 flex items-center justify-center text-muted-foreground text-sm">
                    No entity relationships found in the selected time window
                  </div>
                )}
                <svg
                  width={W} height={H}
                  style={{ transform: `scale(${zoom})`, transformOrigin: 'center', transition: 'transform 0.2s' }}
                >
                  {/* Defs for arrowhead */}
                  <defs>
                    <marker id="arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                      <path d="M0,0 L0,6 L8,3 z" fill="#6b7280" />
                    </marker>
                    <marker id="arrow-red" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                      <path d="M0,0 L0,6 L8,3 z" fill="#ef4444" />
                    </marker>
                  </defs>

                  {/* Edges */}
                  {edges.map(edge => {
                    const src = positions[edge.source];
                    const tgt = positions[edge.target];
                    if (!src || !tgt) return null;
                    const dx = tgt.x - src.x;
                    const dy = tgt.y - src.y;
                    const len = Math.sqrt(dx * dx + dy * dy) || 1;
                    const nodeR = 14;
                    const ex = tgt.x - (dx / len) * (nodeR + 6);
                    const ey = tgt.y - (dy / len) * (nodeR + 6);
                    return (
                      <g key={edge.id}>
                        <line
                          x1={src.x} y1={src.y} x2={ex} y2={ey}
                          stroke={edge.on_path ? '#ef4444' : edge.color}
                          strokeWidth={edge.on_path ? edge.width + 1 : edge.width}
                          strokeOpacity={edge.on_path ? 0.9 : 0.5}
                          markerEnd={edge.on_path ? 'url(#arrow-red)' : 'url(#arrow)'}
                          strokeDasharray={edge.type === 'pivoted' ? '6,3' : undefined}
                        />
                        {/* Edge label */}
                        {edge.on_path && (
                          <text
                            x={(src.x + tgt.x) / 2} y={(src.y + tgt.y) / 2 - 6}
                            fill="#ef4444" fontSize="9" textAnchor="middle" opacity={0.8}
                          >
                            {edge.type}
                          </text>
                        )}
                      </g>
                    );
                  })}

                  {/* Nodes */}
                  {nodes.map(node => {
                    const pos = positions[node.id];
                    if (!pos) return null;
                    const isSelected = selectedNode?.id === node.id;
                    return (
                      <g
                        key={node.id}
                        transform={`translate(${pos.x},${pos.y})`}
                        style={{ cursor: 'pointer' }}
                        onClick={() => setSelectedNode(isSelected ? null : node)}
                      >
                        {/* Glow for pivot/high-risk */}
                        {(node.is_pivot || node.risk > 70) && (
                          <circle r={node.size + 6} fill={node.color} opacity={0.15} />
                        )}
                        <circle
                          r={node.size}
                          fill={node.color}
                          fillOpacity={0.85}
                          stroke={isSelected ? '#fff' : node.on_path ? '#ef4444' : 'transparent'}
                          strokeWidth={isSelected ? 2 : 1.5}
                        />
                        {/* Pivot badge */}
                        {node.is_pivot && (
                          <circle cx={node.size - 4} cy={-(node.size - 4)} r={5} fill="#f97316" />
                        )}
                        <text
                          y={node.size + 14}
                          textAnchor="middle"
                          fill="#e2e8f0"
                          fontSize="10"
                          fontFamily="monospace"
                        >
                          {node.label.length > 14 ? node.label.slice(0, 13) + '…' : node.label}
                        </text>
                        <text y={4} textAnchor="middle" fontSize="11">
                          {nodeTypeIcon(node.type)}
                        </text>
                      </g>
                    );
                  })}
                </svg>

                {/* Legend */}
                <div className="absolute bottom-3 left-3 flex flex-wrap gap-2">
                  {[
                    { color: '#3b82f6', label: 'User' },
                    { color: '#8b5cf6', label: 'Host' },
                    { color: '#ef4444', label: 'External IP' },
                    { color: '#f59e0b', label: 'Data' },
                    { color: '#f97316', label: 'Pivot' },
                  ].map(l => (
                    <div key={l.label} className="flex items-center gap-1 text-[10px] text-muted-foreground">
                      <div className="h-2.5 w-2.5 rounded-full" style={{ background: l.color }} />
                      {l.label}
                    </div>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Right panel */}
        <div className="space-y-4">
          {/* Selected node info */}
          {selectedNode && (
            <Card className="bg-card border-primary/30">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm flex items-center gap-2">
                  <Info className="h-4 w-4 text-primary" />
                  {nodeTypeIcon(selectedNode.type)} {selectedNode.label}
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Type</span>
                  <Badge variant="outline" className="text-[10px]">{selectedNode.type}</Badge>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Risk Score</span>
                  <span className={suspicionColor(selectedNode.risk)}>{selectedNode.risk.toFixed(1)}</span>
                </div>
                {selectedNode.is_pivot && (
                  <div className="bg-orange-500/10 border border-orange-500/30 rounded p-2 text-orange-400">
                    Pivot node — used as stepping stone
                  </div>
                )}
                {selectedNode.on_path && (
                  <div className="bg-red-500/10 border border-red-500/30 rounded p-2 text-red-400">
                    On suspicious path
                  </div>
                )}
              </CardContent>
            </Card>
          )}

          {/* Suspicious paths */}
          <Card className="bg-card border-border">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-orange-400" />
                Suspicious Paths
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 max-h-64 overflow-y-auto">
              {(result?.suspicious_paths ?? []).length === 0 && (
                <p className="text-xs text-muted-foreground">No suspicious paths detected</p>
              )}
              {(result?.suspicious_paths ?? []).slice(0, 6).map((path, i) => (
                <div key={i} className="border border-border rounded p-2 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-mono text-muted-foreground">Path {i + 1}</span>
                    <Badge
                      className="text-[10px]"
                      style={{
                        background: path.suspicion >= 75 ? 'rgba(239,68,68,0.15)' : 'rgba(245,158,11,0.15)',
                        color: path.suspicion >= 75 ? '#ef4444' : '#f59e0b',
                        border: `1px solid ${path.suspicion >= 75 ? 'rgba(239,68,68,0.3)' : 'rgba(245,158,11,0.3)'}`,
                      }}
                    >
                      {path.suspicion}%
                    </Badge>
                  </div>
                  <div className="text-[10px] text-muted-foreground font-mono">
                    {path.path.map(n => n.replace('ip:', '').replace('data:', '')).join(' → ')}
                  </div>
                  <div className="text-[10px] text-foreground/70">{path.description}</div>
                </div>
              ))}
            </CardContent>
          </Card>

          {/* Pivot nodes */}
          {result && (result.pivot_nodes ?? []).length > 0 && (
            <Card className="bg-card border-border">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Pivot Nodes</CardTitle>
              </CardHeader>
              <CardContent className="space-y-2">
                {(result.pivot_nodes ?? []).slice(0, 4).map((pivot, i) => (
                  <div key={i} className="flex items-center justify-between text-xs">
                    <div>
                      <div className="font-mono text-orange-400">{pivot.node}</div>
                      <div className="text-muted-foreground text-[10px]">
                        {pivot.in_connections} in · {pivot.out_connections} out
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="text-orange-400 font-mono">{pivot.pivot_score.toFixed(0)}</div>
                      <div className="text-muted-foreground text-[10px]">centrality</div>
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          )}

          {/* Graph stats */}
          {result && (
            <Card className="bg-card border-border">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Graph Stats</CardTitle>
              </CardHeader>
              <CardContent className="space-y-1 text-xs">
                {Object.entries((result.graph_stats?.nodes_by_type) || {}).map(([type, count]) => (
                  <div key={type} className="flex justify-between">
                    <span className="text-muted-foreground capitalize">{type} nodes</span>
                    <span className="font-mono">{count as number}</span>
                  </div>
                ))}
                <div className="flex justify-between pt-1 border-t border-border">
                  <span className="text-muted-foreground">Graph density</span>
                  <span className="font-mono">{result.graph_stats?.density?.toFixed(3) ?? '—'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Method</span>
                  <Badge variant="outline" className="text-[10px]">{result.method ?? '—'}</Badge>
                </div>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
