import { useState, useEffect, useCallback } from 'react';
import { Bot, Zap, ArrowRight, RefreshCw, Database, Cpu, Activity, Shield, Server } from 'lucide-react';
import { getHealth, getDetectionStats, getStats, getSystemInfo } from '@/api/client';

interface PipelineStage {
  name: string;
  icon: React.ElementType;
  status: 'healthy' | 'degraded' | 'down' | 'unknown';
  metric: string;
  detail: string;
}

const stageColors: Record<string, string> = {
  healthy: 'text-severity-low',
  degraded: 'text-severity-medium',
  down: 'text-severity-critical',
  unknown: 'text-muted-foreground',
};

const stageDot: Record<string, string> = {
  healthy: 'bg-severity-low',
  degraded: 'bg-severity-medium animate-pulse',
  down: 'bg-severity-critical animate-pulse',
  unknown: 'bg-muted-foreground',
};

export function AgentsPipeline() {
  const [stages, setStages] = useState<PipelineStage[]>([]);
  const [totalEvents, setTotalEvents] = useState<number>(0);
  const [avgFidelity, setAvgFidelity] = useState<string>('—');
  const [lastUpdated, setLastUpdated] = useState<string>('—');
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const [health, det, st, sys] = await Promise.all([
        getHealth().catch(() => null),
        getDetectionStats().catch(() => null),
        getStats().catch(() => null),
        getSystemInfo().catch(() => null),
      ]);

      const esOk = health?.elasticsearch === 'connected' || sys?.elasticsearch?.status === 'healthy';
      const detOk = health?.detection === 'enabled';
      const playbookOk = health?.playbook_generator === 'enabled';
      const docCount = sys?.elasticsearch?.doc_count ?? st?.total_events ?? 0;

      setTotalEvents(docCount);
      setAvgFidelity(det?.average_scores?.fidelity != null ? det.average_scores.fidelity.toFixed(1) : '—');
      setLastUpdated(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }));

      const verdictCount = det?.by_verdict?.reduce((s, v) => s + v.count, 0) ?? 0;
      const criticalCount = det?.by_verdict?.find(v => v.verdict === 'CRITICAL')?.count ?? 0;

      setStages([
        {
          name: 'Elasticsearch',
          icon: Database,
          status: esOk ? 'healthy' : 'down',
          metric: docCount.toLocaleString() + ' docs',
          detail: sys?.elasticsearch?.store_size ?? '—',
        },
        {
          name: 'Ingestion',
          icon: Server,
          status: health?.api === 'healthy' ? 'healthy' : 'down',
          metric: 'API ' + (health?.api ?? '—'),
          detail: 'FastAPI · port 8000',
        },
        {
          name: 'Detection',
          icon: Cpu,
          status: detOk ? (verdictCount > 0 ? 'healthy' : 'degraded') : 'down',
          metric: verdictCount.toLocaleString() + ' scored',
          detail: 'IForest + COPOD ensemble',
        },
        {
          name: 'UEBA',
          icon: Activity,
          status: detOk ? 'healthy' : 'unknown',
          metric: det?.average_scores?.ueba != null ? det.average_scores.ueba.toFixed(1) + ' avg' : '—',
          detail: 'Behavioral baseline',
        },
        {
          name: 'Playbook AI',
          icon: Bot,
          status: playbookOk ? 'healthy' : 'degraded',
          metric: playbookOk ? 'Ollama ready' : 'unavailable',
          detail: 'Mistral · NIST 800-61',
        },
        {
          name: 'Alerts',
          icon: Shield,
          status: criticalCount > 0 ? 'degraded' : 'healthy',
          metric: criticalCount + ' critical',
          detail: 'Active incidents',
        },
      ]);
    } catch {
      // silent
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refresh();
    const iv = setInterval(refresh, 30_000);
    return () => clearInterval(iv);
  }, [refresh]);

  return (
    <div className="cyber-card p-5">
      <div className="flex items-center gap-3 mb-4">
        <Bot className="h-4 w-4 text-primary" style={{ filter: 'drop-shadow(0 0 4px hsl(195,100%,50%))' }} />
        <span className="text-sm font-bold text-foreground uppercase tracking-widest">Pipeline Status</span>
        <RefreshCw
          className={`h-3 w-3 text-muted-foreground ml-auto cursor-pointer hover:text-primary transition-colors ${loading ? 'animate-spin' : ''}`}
          onClick={refresh}
          style={loading ? { animationDuration: '1s' } : {}}
        />
        <span className="text-xs font-mono text-muted-foreground">updated {lastUpdated}</span>
      </div>

      {/* Pipeline stages */}
      <div className="flex items-stretch gap-1 overflow-x-auto pb-2">
        {stages.map((s, i) => (
          <div key={s.name} className="flex items-center gap-1 flex-shrink-0">
            <div className="bg-navy-hover rounded-lg px-3 py-2.5 min-w-[130px] border border-border hover:border-primary/30 transition-colors">
              <div className="flex items-center gap-2 mb-1.5">
                <span className={`h-2 w-2 rounded-full flex-shrink-0 ${stageDot[s.status]}`} />
                <s.icon className="h-3.5 w-3.5 text-muted-foreground" />
                <span className="text-xs font-semibold text-foreground">{s.name}</span>
              </div>
              <div className={`text-xs font-mono font-bold ${stageColors[s.status]}`}>{s.metric}</div>
              <div className="text-[10px] text-muted-foreground mt-0.5 truncate">{s.detail}</div>
            </div>
            {i < stages.length - 1 && (
              <ArrowRight className="h-3.5 w-3.5 text-border flex-shrink-0" />
            )}
          </div>
        ))}
      </div>

      {/* Summary bar */}
      <div className="flex items-center gap-6 mt-3 pt-3 border-t border-border text-xs">
        <div className="flex items-center gap-2">
          <Zap className="h-3.5 w-3.5 text-primary" />
          <span className="text-muted-foreground">Total events indexed:</span>
          <span className="font-mono font-bold text-foreground">{totalEvents.toLocaleString()}</span>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-muted-foreground">Avg fidelity score:</span>
          <span className="font-mono font-bold text-primary">{avgFidelity}</span>
        </div>
        <div className="ml-auto flex items-center gap-2">
          {stages.some(s => s.status === 'down') && (
            <span className="text-severity-critical font-mono animate-pulse text-xs">
              ⚠ {stages.filter(s => s.status === 'down').length} service(s) down
            </span>
          )}
          {stages.every(s => s.status === 'healthy') && (
            <span className="text-severity-low font-mono text-xs">✓ All systems operational</span>
          )}
        </div>
      </div>
    </div>
  );
}
