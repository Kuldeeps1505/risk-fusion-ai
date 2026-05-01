export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NORMAL';
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved';
export type PlaybookPhaseStatus = 'not-started' | 'in-progress' | 'completed';

export interface Incident {
  id: string;
  severity: Severity;
  fidelityScore: number;
  title: string;
  user: string;
  sourceIp: string;
  sourceLocation: string;
  timespan: string;
  eventCount: number;
  timestamp: Date;
  status: IncidentStatus;
  attackChain: AttackChainStep[];
  affectedSystems: AffectedSystem[];
  iocs: IOC[];
  fidelityBreakdown: FidelityBreakdown;
}

export interface AttackChainStep {
  mitreId: string;
  mitreName: string;
  description: string;
  timestamp: Date;
  eventCount: number;
}

export interface AffectedSystem {
  type: 'workstation' | 'database' | 'network';
  name: string;
  ip: string;
}

export interface IOC {
  type: 'ip' | 'account' | 'file' | 'pattern';
  value: string;
  description: string;
}

export interface FidelityBreakdown {
  anomalyScore: number;
  mitreScore: number;
  uebaScore: number;
  sourceScore: number;
  weights: { anomaly: number; mitre: number; ueba: number; source: number };
}

export interface PlaybookStep {
  id: string;
  description: string;
  details?: string;
  completed: boolean;
  completedBy?: string;
  completedAt?: Date;
  // Enhanced fields from new playbook generator
  command?: string;
  expectedOutput?: string;
  redFlag?: string;
  escalationTrigger?: string;
  estimatedTimeMinutes?: number;
}

export interface PlaybookPhase {
  phaseNumber: number;
  title: string;
  icon: string;
  timeframe: string;
  steps: PlaybookStep[];
  status: PlaybookPhaseStatus;
}

export interface DetectionMetric {
  label: string;
  value: string;
  trend: { direction: 'up' | 'down' | 'stable'; value: string };
}

export interface UserBaseline {
  user: string;
  deviationScore: number;
  typicalHours: string;
  weekendActivity: string;
  avgEventsPerDay: string;
  topActions: { action: string; percentage: number }[];
  sourceIps: { ip: string; label: string; percentage: number }[];
  hourlyActivity: number[];
  deviationHistory: { date: string; score: number }[];
  anomalies: string[];
}

export interface AnalystNote {
  author: string;
  timestamp: Date;
  content: string;
}
