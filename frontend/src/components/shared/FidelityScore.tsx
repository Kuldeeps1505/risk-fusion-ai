interface FidelityScoreProps {
  score: number;
  size?: 'sm' | 'md' | 'lg';
}

export function FidelityScore({ score, size = 'md' }: FidelityScoreProps) {
  const dims = { sm: 32, md: 40, lg: 56 };
  const strokes = { sm: 3, md: 3, lg: 4 };
  const fonts = { sm: 'text-[10px]', md: 'text-xs', lg: 'text-sm' };
  const d = dims[size];
  const s = strokes[size];
  const r = (d - s) / 2;
  const circ = 2 * Math.PI * r;
  const offset = circ - (score / 100) * circ;
  const color = score >= 75 ? 'hsl(var(--severity-critical))' : score >= 60 ? 'hsl(var(--severity-high))' : score >= 40 ? 'hsl(var(--severity-medium))' : 'hsl(var(--severity-low))';

  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: d, height: d }}>
      <svg width={d} height={d} className="-rotate-90">
        <circle cx={d / 2} cy={d / 2} r={r} fill="none" stroke="hsl(var(--border))" strokeWidth={s} />
        <circle cx={d / 2} cy={d / 2} r={r} fill="none" stroke={color} strokeWidth={s}
          strokeDasharray={circ} strokeDashoffset={offset} strokeLinecap="round"
          className="transition-all duration-500" />
      </svg>
      <span className={`absolute font-mono font-semibold ${fonts[size]}`}>{score}</span>
    </div>
  );
}
