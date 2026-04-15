import { TrendingUp, TrendingDown, Minus } from 'lucide-react';
import { Severity } from '@/types';

interface StatCardProps {
  severity: Severity;
  count: number;
  trend: { direction: 'up' | 'down' | 'stable'; percentage: number; period: string };
  onClick?: () => void;
}

const config: Record<string, { border: string; text: string; glow: string; bg: string }> = {
  CRITICAL: { border: 'border-severity-critical', text: 'text-severity-critical', glow: 'hsla(0,80%,55%,0.15)', bg: 'bg-severity-critical/5' },
  HIGH:     { border: 'border-severity-high',     text: 'text-severity-high',     glow: 'hsla(22,100%,55%,0.12)', bg: 'bg-severity-high/5' },
  MEDIUM:   { border: 'border-severity-medium',   text: 'text-severity-medium',   glow: 'hsla(45,95%,50%,0.10)', bg: 'bg-severity-medium/5' },
  NORMAL:   { border: 'border-severity-low',      text: 'text-severity-low',      glow: 'hsla(152,72%,44%,0.10)', bg: 'bg-severity-low/5' },
  LOW:      { border: 'border-severity-low',      text: 'text-severity-low',      glow: 'hsla(152,72%,44%,0.10)', bg: 'bg-severity-low/5' },
};

export function StatCard({ severity, count, trend, onClick }: StatCardProps) {
  const c = config[severity] ?? config.LOW;
  const TrendIcon = trend.direction === 'up' ? TrendingUp : trend.direction === 'down' ? TrendingDown : Minus;

  return (
    <div onClick={onClick}
      className={`cyber-card border-l-2 ${c.border} ${c.bg} px-4 py-4 cursor-pointer hover:bg-navy-hover transition-all duration-200`}
      style={{ boxShadow: `inset 0 1px 0 hsla(195,100%,50%,0.06), 0 0 16px ${c.glow}` }}>
      <div className="flex items-center justify-between mb-2">
        <span className={`text-xs font-bold uppercase tracking-widest ${c.text}`}>{severity}</span>
        <div className={`flex items-center gap-1 text-xs ${c.text}`}>
          <TrendIcon className="h-3 w-3" />
          <span className="font-mono">{trend.direction === 'stable' ? '—' : `${trend.percentage}%`}</span>
        </div>
      </div>
      <div className="text-3xl font-bold font-mono text-foreground mb-1">{count.toLocaleString()}</div>
      <div className="text-xs text-muted-foreground font-mono">{trend.period}</div>
    </div>
  );
}
