import { Severity } from '@/types';

interface SeverityBadgeProps {
  severity: Severity;
  size?: 'sm' | 'md' | 'lg';
}

const config: Record<Severity, { bg: string; text: string; border: string }> = {
  CRITICAL: { bg: 'bg-severity-critical/15', text: 'text-severity-critical', border: 'border-severity-critical/40' },
  HIGH:     { bg: 'bg-severity-high/15',     text: 'text-severity-high',     border: 'border-severity-high/40' },
  MEDIUM:   { bg: 'bg-severity-medium/15',   text: 'text-severity-medium',   border: 'border-severity-medium/40' },
  LOW:      { bg: 'bg-severity-low/15',      text: 'text-severity-low',      border: 'border-severity-low/40' },
  NORMAL:   { bg: 'bg-severity-low/15',      text: 'text-severity-low',      border: 'border-severity-low/40' },
};

const sizes = {
  sm: 'px-2 py-0.5 text-[10px]',
  md: 'px-2.5 py-1 text-xs',
  lg: 'px-3 py-1 text-sm',
};

export function SeverityBadge({ severity, size = 'md' }: SeverityBadgeProps) {
  const { bg, text, border } = config[severity];
  return (
    <span className={`inline-flex items-center rounded border font-mono font-bold uppercase tracking-widest ${bg} ${text} ${border} ${sizes[size]}`}>
      {severity}
    </span>
  );
}
