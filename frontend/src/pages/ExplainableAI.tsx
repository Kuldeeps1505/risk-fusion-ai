import { useState, useEffect } from 'react';
import { explainEventShap, explainIncident, getFeatureInfo, getEvents, type ShapExplanation, type ShapContribution } from '@/api/client';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Brain, Search, TrendingUp, TrendingDown, Info, Zap } from 'lucide-react';

// ── Feature contribution bar ──────────────────────────────────────────────────

function ContributionBar({ item, maxAbs }: { item: ShapContribution; maxAbs: number }) {
  const pct = maxAbs > 0 ? Math.abs(item.contribution) / maxAbs * 100 : 0;
  const isRisk = item.direction === 'increases_risk';
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between text-xs">
        <div className="flex items-center gap-1.5">
          {isRisk
            ? <TrendingUp className="h-3 w-3 text-red-400 flex-shrink-0" />
            : <TrendingDown className="h-3 w-3 text-green-400 flex-shrink-0" />
          }
          <span className="text-foreground/80">{item.label}</span>
        </div>
        <span className={`font-mono text-[11px] ${isRisk ? 'text-red-400' : 'text-green-400'}`}>
          {isRisk ? '+' : ''}{item.contribution.toFixed(1)}
        </span>
      </div>
      <div className="h-1.5 bg-muted rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${isRisk ? 'bg-red-500' : 'bg-green-500'}`}
          style={{ width: `${pct}%`, marginLeft: isRisk ? 0 : undefined }}
        />
      </div>
    </div>
  );
}

// ── Verdict badge ─────────────────────────────────────────────────────────────

function VerdictBadge({ verdict }: { verdict: string }) {
  const styles: Record<string, string> = {
    CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/30',
    HIGH:     'bg-orange-500/15 text-orange-400 border-orange-500/30',
    MEDIUM:   'bg-yellow-500/15 text-yellow-400 border-yellow-500/30',
    LOW:      'bg-blue-500/15 text-blue-400 border-blue-500/30',
    SUPPRESS: 'bg-muted text-muted-foreground border-border',
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${styles[verdict] || styles.SUPPRESS}`}>
      {verdict}
    </span>
  );
}

// ── Score gauge ───────────────────────────────────────────────────────────────

function ScoreGauge({ score, label, color }: { score: number; label: string; color: string }) {
  const angle = (score / 100) * 180 - 90;
  const r = 36;
  const cx = 50, cy = 50;
  const startX = cx + r * Math.cos((-90) * Math.PI / 180);
  const startY = cy + r * Math.sin((-90) * Math.PI / 180);
  const endX   = cx + r * Math.cos((angle) * Math.PI / 180);
  const endY   = cy + r * Math.sin((angle) * Math.PI / 180);
  const large  = score > 50 ? 1 : 0;

  return (
    <div className="flex flex-col items-center">
      <svg width="80" height="50" viewBox="0 0 100 60">
        {/* Background arc */}
        <path
          d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
          fill="none" stroke="hsl(var(--muted))" strokeWidth="8" strokeLinecap="round"
        />
        {/* Score arc */}
        {score > 0 && (
          <path
            d={`M ${startX} ${startY} A ${r} ${r} 0 ${large} 1 ${endX} ${endY}`}
            fill="none" stroke={color} strokeWidth="8" strokeLinecap="round"
          />
        )}
        <text x={cx} y={cy + 2} textAnchor="middle" fill="white" fontSize="14" fontWeight="bold" fontFamily="monospace">
          {Math.round(score)}
        </text>
      </svg>
      <span className="text-[10px] text-muted-foreground">{label}</span>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

export default function ExplainableAI() {
  const [eventId, setEventId]         = useState('');
  const [explanation, setExplanation] = useState<ShapExplanation | null>(null);
  const [loading, setLoading]         = useState(false);
  const [error, setError]             = useState('');
  const [recentEvents, setRecentEvents] = useState<Record<string, unknown>[]>([]);
  const [featureInfo, setFeatureInfo] = useState<{ features: { name: string; label: string; description: string }[] } | null>(null);
  const [showAll, setShowAll]         = useState(false);

  useEffect(() => {
    // Load recent high-fidelity events for quick selection
    getEvents(20, { verdict: 'CRITICAL' })
      .then(r => setRecentEvents(r.events))
      .catch(() => {});
    getFeatureInfo()
      .then(setFeatureInfo)
      .catch(() => {});
  }, []);

  const explain = async (id: string) => {
    if (!id.trim()) return;
    setLoading(true);
    setError('');
    setExplanation(null);
    try {
      const data = await explainEventShap(id.trim());
      setExplanation(data);
      setEventId(id.trim());
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Explanation failed');
    } finally {
      setLoading(false);
    }
  };

  const contributions = explanation?.top_reasons || [];
  const maxAbs = contributions.length
    ? Math.max(...contributions.map(c => Math.abs(c.contribution)))
    : 1;

  const riskFactors    = contributions.filter(c => c.direction === 'increases_risk');
  const mitigatingFactors = contributions.filter(c => c.direction === 'decreases_risk');

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
          <Brain className="h-6 w-6 text-primary" />
          Explainable AI
        </h1>
        <p className="text-sm text-muted-foreground mt-1">
          SHAP-based explanations — understand exactly why each event was flagged
        </p>
      </div>

      {/* Search */}
      <Card className="bg-card border-border">
        <CardContent className="p-4">
          <div className="flex gap-3">
            <Input
              placeholder="Enter event ID..."
              value={eventId}
              onChange={e => setEventId(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && explain(eventId)}
              className="font-mono text-sm"
            />
            <Button onClick={() => explain(eventId)} disabled={loading || !eventId.trim()}>
              <Search className="h-4 w-4 mr-2" />
              {loading ? 'Explaining...' : 'Explain'}
            </Button>
          </div>

          {/* Quick select from recent critical events */}
          {recentEvents.length > 0 && (
            <div className="mt-3">
              <p className="text-xs text-muted-foreground mb-2">Recent critical events:</p>
              <div className="flex flex-wrap gap-2">
                {recentEvents.slice(0, 6).map((ev, i) => {
                  const id = ev.event_id as string || '';
                  return (
                    <button
                      key={i}
                      onClick={() => explain(id)}
                      className="text-[10px] font-mono px-2 py-1 rounded border border-border hover:border-primary/50 hover:text-primary text-muted-foreground transition-colors"
                    >
                      {id.slice(0, 16)}…
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4 text-red-400 text-sm">
          {error}
        </div>
      )}

      {/* Explanation result */}
      {explanation && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
          {/* Left: scores + explanation */}
          <div className="xl:col-span-1 space-y-4">
            {/* Score gauges */}
            <Card className="bg-card border-border">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm flex items-center gap-2">
                  <Zap className="h-4 w-4 text-primary" />
                  Detection Scores
                </CardTitle>
              </CardHeader>
              <CardContent>
                <div className="flex justify-around py-2">
                  <ScoreGauge score={explanation.fidelity_score}  label="Fidelity"  color="#ef4444" />
                  <ScoreGauge score={explanation.anomaly_score}   label="Anomaly"   color="#f59e0b" />
                </div>
                <div className="flex items-center justify-between mt-3 pt-3 border-t border-border">
                  <span className="text-xs text-muted-foreground">Verdict</span>
                  <VerdictBadge verdict={explanation.verdict} />
                </div>
                <div className="flex items-center justify-between mt-2">
                  <span className="text-xs text-muted-foreground">Method</span>
                  <Badge variant="outline" className="text-[10px]">{explanation.method}</Badge>
                </div>
              </CardContent>
            </Card>

            {/* Natural language explanation */}
            <Card className="bg-card border-border">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">Why was this flagged?</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-foreground/80 leading-relaxed">
                  {explanation.explanation}
                </p>
              </CardContent>
            </Card>

            {/* Counterfactual */}
            {explanation.counterfactual?.description && (
              <Card className="bg-card border-primary/20">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm flex items-center gap-2">
                    <Info className="h-4 w-4 text-primary" />
                    Counterfactual
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-2">
                  <p className="text-xs text-foreground/70 leading-relaxed">
                    {explanation.counterfactual.description}
                  </p>
                  {explanation.counterfactual.changed_features?.map((cf, i) => (
                    <div key={i} className="flex items-center justify-between text-[11px] bg-muted/30 rounded px-2 py-1">
                      <span className="text-muted-foreground font-mono">{cf.feature}</span>
                      <span className="text-green-400">−{cf.pts_saved?.toFixed(1)} pts</span>
                    </div>
                  ))}
                  {explanation.counterfactual.counterfactual_verdict && (
                    <div className="flex items-center justify-between text-xs pt-1">
                      <span className="text-muted-foreground">Would become</span>
                      <VerdictBadge verdict={explanation.counterfactual.counterfactual_verdict} />
                    </div>
                  )}
                </CardContent>
              </Card>
            )}
          </div>

          {/* Right: feature contributions */}
          <div className="xl:col-span-2 space-y-4">
            {/* Risk factors */}
            <Card className="bg-card border-border">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm flex items-center gap-2">
                  <TrendingUp className="h-4 w-4 text-red-400" />
                  Risk Factors
                  <span className="text-xs text-muted-foreground font-normal ml-1">
                    — features that increased the score
                  </span>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {riskFactors.length === 0 && (
                  <p className="text-xs text-muted-foreground">No significant risk factors</p>
                )}
                {riskFactors.map((item, i) => (
                  <ContributionBar key={i} item={item} maxAbs={maxAbs} />
                ))}
              </CardContent>
            </Card>

            {/* Mitigating factors */}
            <Card className="bg-card border-border">
              <CardHeader className="pb-2">
                <CardTitle className="text-sm flex items-center gap-2">
                  <TrendingDown className="h-4 w-4 text-green-400" />
                  Mitigating Factors
                  <span className="text-xs text-muted-foreground font-normal ml-1">
                    — features that reduced the score
                  </span>
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {mitigatingFactors.length === 0 && (
                  <p className="text-xs text-muted-foreground">No mitigating factors</p>
                )}
                {mitigatingFactors.map((item, i) => (
                  <ContributionBar key={i} item={item} maxAbs={maxAbs} />
                ))}
              </CardContent>
            </Card>

            {/* All features toggle */}
            {explanation.all_contributions && explanation.all_contributions.length > contributions.length && (
              <div>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setShowAll(s => !s)}
                  className="text-xs text-muted-foreground"
                >
                  {showAll ? 'Show less' : `Show all ${explanation.all_contributions.length} features`}
                </Button>
                {showAll && (
                  <Card className="bg-card border-border mt-2">
                    <CardContent className="p-4 space-y-3">
                      {explanation.all_contributions.map((item, i) => (
                        <ContributionBar key={i} item={item} maxAbs={maxAbs} />
                      ))}
                    </CardContent>
                  </Card>
                )}
              </div>
            )}

            {/* Feature reference */}
            {featureInfo && (
              <Card className="bg-card border-border">
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">Feature Reference</CardTitle>
                </CardHeader>
                <CardContent>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                    {featureInfo.features.map(f => (
                      <div key={f.name} className="text-[11px] space-y-0.5">
                        <div className="font-mono text-primary/80">{f.name}</div>
                        <div className="text-muted-foreground">{f.description}</div>
                      </div>
                    ))}
                  </div>
                  <div className="mt-3 pt-3 border-t border-border flex items-center gap-2 text-xs text-muted-foreground">
                    <Brain className="h-3.5 w-3.5" />
                    Model: {featureInfo.model_type}
                    {featureInfo.shap_available && (
                      <Badge variant="outline" className="text-[10px] ml-auto">SHAP enabled</Badge>
                    )}
                  </div>
                </CardContent>
              </Card>
            )}
          </div>
        </div>
      )}

      {/* Empty state */}
      {!explanation && !loading && !error && (
        <div className="flex flex-col items-center justify-center py-20 text-center space-y-3">
          <Brain className="h-12 w-12 text-muted-foreground/30" />
          <p className="text-muted-foreground">Enter an event ID above to see a SHAP explanation</p>
          <p className="text-xs text-muted-foreground/60">
            The model will show which features contributed most to the detection score
          </p>
        </div>
      )}
    </div>
  );
}
