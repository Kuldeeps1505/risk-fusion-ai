import { User, MapPin, Clock, BarChart3, ChevronRight } from 'lucide-react';
import { SeverityBadge } from './SeverityBadge';
import { Incident } from '@/types';

interface IncidentCardProps {
  incident: Incident;
  onViewDetails: () => void;
  onGeneratePlaybook: () => void;
}

const borderColors: Record<string, string> = {
  CRITICAL: 'border-severity-critical',
  HIGH:     'border-severity-high',
  MEDIUM:   'border-severity-medium',
  LOW:      'border-severity-low',
};

const glowColors: Record<string, string> = {
  CRITICAL: 'hsla(0,80%,55%,0.08)',
  HIGH:     'hsla(22,100%,55%,0.06)',
  MEDIUM:   'hsla(45,95%,50%,0.05)',
  LOW:      'transparent',
};

export function IncidentCard({ incident, onViewDetails, onGeneratePlaybook }: IncidentCardProps) {
  const timeAgo = getTimeAgo(incident.timestamp);
  const glow = glowColors[incident.severity] ?? 'transparent';

  return (
    <div onClick={onViewDetails}
      className={`cyber-card border-l-2 ${borderColors[incident.severity]} px-4 py-3.5 cursor-pointer hover:bg-navy-hover transition-all duration-200 group`}
      style={{ boxShadow: `0 0 20px ${glow}` }}>
      <div className="flex items-center gap-3 mb-2">
        <SeverityBadge severity={incident.severity} size="sm" />
        <span className="font-mono text-xs text-muted-foreground">{incident.id.slice(0, 16)}…</span>
        <span className="text-xs text-muted-foreground">· {timeAgo}</span>
        <div className="ml-auto flex items-center gap-2">
          <span className="text-xs font-mono text-primary font-semibold">F:{incident.fidelityScore}</span>
          <ChevronRight className="h-4 w-4 text-muted-foreground group-hover:text-primary transition-colors" />
        </div>
      </div>
      <p className="text-sm font-semibold text-foreground mb-2.5">{incident.title}</p>
      <div className="flex items-center gap-4 text-xs text-muted-foreground">
        <span className="flex items-center gap-1.5"><User className="h-3 w-3" />{incident.user}</span>
        <span className="flex items-center gap-1.5"><MapPin className="h-3 w-3" />{incident.sourceIp}</span>
        <span className="flex items-center gap-1.5"><Clock className="h-3 w-3" />{incident.timespan}</span>
        <span className="flex items-center gap-1.5"><BarChart3 className="h-3 w-3" />{incident.eventCount} events</span>
        <div className="ml-auto flex gap-2" onClick={e => e.stopPropagation()}>
          <button onClick={onViewDetails}
            className="px-3 py-1 rounded bg-primary/10 text-primary text-xs font-medium hover:bg-primary/20 border border-primary/20 transition-colors">
            Details
          </button>
          <button onClick={onGeneratePlaybook}
            className="px-3 py-1 rounded bg-secondary text-secondary-foreground text-xs font-medium hover:bg-navy-elevated border border-border transition-colors">
            Playbook
          </button>
        </div>
      </div>
    </div>
  );
}

function getTimeAgo(date: Date): string {
  const diff = Date.now() - date.getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}
