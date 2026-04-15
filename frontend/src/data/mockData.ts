import { Incident, PlaybookPhase, UserBaseline, AnalystNote } from '@/types';

export const mockIncidents: Incident[] = [
  {
    id: 'INC-2026-02-001',
    severity: 'CRITICAL',
    fidelityScore: 96.5,
    title: 'Credential Stuffing + Data Exfiltration',
    user: 'admin@barclays.in',
    sourceIp: '45.33.32.156',
    sourceLocation: 'Singapore 🇸🇬',
    timespan: '32 min',
    eventCount: 18,
    timestamp: new Date('2026-02-19T02:15:23'),
    status: 'investigating',
    attackChain: [
      { mitreId: 'T1110', mitreName: 'Brute Force', description: '12 failed login attempts', timestamp: new Date('2026-02-19T02:15:00'), eventCount: 12 },
      { mitreId: 'T1078', mitreName: 'Valid Accounts', description: 'Account breach', timestamp: new Date('2026-02-19T02:27:00'), eventCount: 1 },
      { mitreId: 'T1021', mitreName: 'Lateral Movement', description: 'Movement to DB server', timestamp: new Date('2026-02-19T02:35:00'), eventCount: 3 },
      { mitreId: 'T1041', mitreName: 'Exfiltration', description: '500MB data export', timestamp: new Date('2026-02-19T02:47:00'), eventCount: 2 },
    ],
    affectedSystems: [
      { type: 'workstation', name: 'ws-admin-01', ip: '192.168.1.10' },
      { type: 'database', name: 'db-prod-customer', ip: '10.0.1.50' },
      { type: 'network', name: 'External egress', ip: '45.33.32.156' },
    ],
    iocs: [
      { type: 'ip', value: '45.33.32.156', description: 'Singapore, known malicious' },
      { type: 'account', value: 'admin@barclays.in', description: 'Compromised admin account' },
      { type: 'file', value: '/database/customer_pii', description: '500MB accessed' },
      { type: 'pattern', value: 'After-hours (02:15 - 02:47 AM)', description: 'Unusual timing' },
    ],
    fidelityBreakdown: {
      anomalyScore: 97, mitreScore: 95, uebaScore: 98, sourceScore: 95,
      weights: { anomaly: 0.30, mitre: 0.25, ueba: 0.25, source: 0.20 },
    },
  },
  {
    id: 'INC-2026-02-002',
    severity: 'HIGH',
    fidelityScore: 82.3,
    title: 'Insider Threat - After Hours Access',
    user: 'eve.martinez',
    sourceIp: '103.21.45.89',
    sourceLocation: 'Mumbai 🇮🇳',
    timespan: '3h 22m',
    eventCount: 247,
    timestamp: new Date('2026-02-19T01:30:00'),
    status: 'open',
    attackChain: [
      { mitreId: 'T1078', mitreName: 'Valid Accounts', description: 'After-hours login', timestamp: new Date('2026-02-19T01:30:00'), eventCount: 1 },
      { mitreId: 'T1530', mitreName: 'Data Access', description: 'Bulk data queries', timestamp: new Date('2026-02-19T02:15:00'), eventCount: 200 },
      { mitreId: 'T1041', mitreName: 'Exfiltration', description: 'Data download attempts', timestamp: new Date('2026-02-19T04:52:00'), eventCount: 46 },
    ],
    affectedSystems: [
      { type: 'workstation', name: 'ws-eve-01', ip: '192.168.2.45' },
      { type: 'database', name: 'db-prod-transactions', ip: '10.0.1.51' },
    ],
    iocs: [
      { type: 'ip', value: '103.21.45.89', description: 'Unusual VPN endpoint' },
      { type: 'account', value: 'eve.martinez', description: 'After-hours access pattern' },
    ],
    fidelityBreakdown: {
      anomalyScore: 85, mitreScore: 78, uebaScore: 88, sourceScore: 75,
      weights: { anomaly: 0.30, mitre: 0.25, ueba: 0.25, source: 0.20 },
    },
  },
  {
    id: 'INC-2026-02-003',
    severity: 'MEDIUM',
    fidelityScore: 58.1,
    title: 'Suspicious API Key Usage Pattern',
    user: 'service-account-03',
    sourceIp: '10.0.5.22',
    sourceLocation: 'Internal 🏢',
    timespan: '1h 15m',
    eventCount: 89,
    timestamp: new Date('2026-02-19T00:45:00'),
    status: 'investigating',
    attackChain: [
      { mitreId: 'T1078', mitreName: 'Valid Accounts', description: 'Service account misuse', timestamp: new Date('2026-02-19T00:45:00'), eventCount: 5 },
      { mitreId: 'T1106', mitreName: 'Native API', description: 'Unusual API calls', timestamp: new Date('2026-02-19T01:30:00'), eventCount: 84 },
    ],
    affectedSystems: [
      { type: 'network', name: 'API Gateway', ip: '10.0.5.1' },
    ],
    iocs: [
      { type: 'account', value: 'service-account-03', description: 'Abnormal call volume' },
    ],
    fidelityBreakdown: {
      anomalyScore: 62, mitreScore: 55, uebaScore: 60, sourceScore: 52,
      weights: { anomaly: 0.30, mitre: 0.25, ueba: 0.25, source: 0.20 },
    },
  },
  {
    id: 'INC-2026-02-004',
    severity: 'LOW',
    fidelityScore: 34.7,
    title: 'Multiple Failed SSH Attempts',
    user: 'dev.ops.team',
    sourceIp: '192.168.10.5',
    sourceLocation: 'Internal 🏢',
    timespan: '45 min',
    eventCount: 23,
    timestamp: new Date('2026-02-18T23:20:00'),
    status: 'open',
    attackChain: [
      { mitreId: 'T1110', mitreName: 'Brute Force', description: 'SSH key rotation failures', timestamp: new Date('2026-02-18T23:20:00'), eventCount: 23 },
    ],
    affectedSystems: [
      { type: 'workstation', name: 'build-server-02', ip: '192.168.10.5' },
    ],
    iocs: [],
    fidelityBreakdown: {
      anomalyScore: 38, mitreScore: 40, uebaScore: 30, sourceScore: 28,
      weights: { anomaly: 0.30, mitre: 0.25, ueba: 0.25, source: 0.20 },
    },
  },
];

export const mockPlaybookPhases: PlaybookPhase[] = [
  {
    phaseNumber: 1, title: 'Immediate Containment', icon: '🛡️', timeframe: 'Execute within 15 minutes',
    status: 'in-progress',
    steps: [
      { id: 's1-1', description: 'Disable compromised account: admin@barclays.in', completed: true, completedBy: 'Sarah Chen', completedAt: new Date('2026-02-19T02:49:00') },
      { id: 's1-2', description: 'Block attacker IP at perimeter firewall', details: 'Rule: DENY 45.33.32.156 ANY', completed: true, completedBy: 'Security Team Bot', completedAt: new Date('2026-02-19T02:50:00') },
      { id: 's1-3', description: 'Isolate affected database server from network', details: 'Server: db-prod-customer (10.0.1.50)', completed: true, completedBy: 'John Martinez', completedAt: new Date('2026-02-19T02:51:00') },
      { id: 's1-4', description: 'Revoke all active admin sessions', details: 'Expected sessions: 3 active', completed: false },
      { id: 's1-5', description: 'Enable enhanced logging on authentication systems', details: 'Systems: AD, VPN, SSH', completed: false },
    ],
  },
  {
    phaseNumber: 2, title: 'Investigation', icon: '🔍', timeframe: 'Execute within 1 hour',
    status: 'not-started',
    steps: [
      { id: 's2-1', description: 'Pull complete authentication logs for admin account', details: 'Time range: Last 7 days. Sources: AD, SIEM, EDR', completed: false },
      { id: 's2-2', description: 'Forensic imaging of database server', details: 'Server: db-prod-customer. Tool: FTK Imager. Storage: /forensics/INC-2026-02-001/', completed: false },
      { id: 's2-3', description: 'Identify exfiltrated data scope', details: 'Query database access logs. Determine: Which customer records accessed? PII fields exposed?', completed: false },
      { id: 's2-4', description: 'Check for persistence mechanisms', details: 'Look for: Scheduled tasks, backdoors, registry keys. Systems: All admin-accessed hosts', completed: false },
      { id: 's2-5', description: 'Review admin account privilege history', details: 'Check: Privilege escalation attempts, Unauthorized role additions', completed: false },
    ],
  },
  {
    phaseNumber: 3, title: 'Eradication', icon: '🧹', timeframe: '0-4 hours',
    status: 'not-started',
    steps: [
      { id: 's3-1', description: 'Remove all attacker persistence mechanisms', completed: false },
      { id: 's3-2', description: 'Reset all compromised credentials', completed: false },
      { id: 's3-3', description: 'Patch exploited vulnerabilities', completed: false },
      { id: 's3-4', description: 'Update firewall rules and IDS signatures', completed: false },
    ],
  },
  {
    phaseNumber: 4, title: 'Recovery', icon: '🔄', timeframe: '0-24 hours',
    status: 'not-started',
    steps: [
      { id: 's4-1', description: 'Restore affected systems from clean backups', completed: false },
      { id: 's4-2', description: 'Re-enable services with enhanced monitoring', completed: false },
      { id: 's4-3', description: 'Verify system integrity before returning to production', completed: false },
    ],
  },
  {
    phaseNumber: 5, title: 'Post-Incident Review', icon: '📊', timeframe: '0-72 hours',
    status: 'not-started',
    steps: [
      { id: 's5-1', description: 'Conduct post-incident review meeting', completed: false },
      { id: 's5-2', description: 'Update detection rules based on findings', completed: false },
      { id: 's5-3', description: 'Document lessons learned and recommendations', completed: false },
    ],
  },
];

export const mockAnalystNotes: AnalystNote[] = [
  { author: 'Sarah Chen', timestamp: new Date('2026-02-19T02:49:00'), content: 'Admin account disabled in AD. Password reset pending.' },
  { author: 'John Martinez', timestamp: new Date('2026-02-19T02:51:00'), content: 'Database server isolated. No ongoing connections detected.' },
];

export const mockUserBaseline: UserBaseline = {
  user: 'admin@barclays.in',
  deviationScore: 98,
  typicalHours: 'Mon-Fri, 9 AM - 6 PM',
  weekendActivity: '0.2%',
  avgEventsPerDay: '45 ± 12',
  topActions: [
    { action: 'login', percentage: 32 },
    { action: 'query_db', percentage: 28 },
    { action: 'view_account', percentage: 18 },
    { action: 'report_generation', percentage: 12 },
    { action: 'logout', percentage: 10 },
  ],
  sourceIps: [
    { ip: '192.168.1.10', label: 'primary workstation', percentage: 89 },
    { ip: '192.168.1.11', label: 'backup workstation', percentage: 11 },
  ],
  hourlyActivity: [1, 0, 0, 0, 0, 0, 5, 15, 35, 80, 95, 90, 60, 55, 85, 95, 90, 70, 15, 5, 2, 1, 0, 0],
  deviationHistory: [
    { date: 'Feb 1', score: 18 }, { date: 'Feb 2', score: 22 }, { date: 'Feb 3', score: 42 },
    { date: 'Feb 4', score: 15 }, { date: 'Feb 5', score: 20 }, { date: 'Feb 6', score: 12 },
    { date: 'Feb 7', score: 25 }, { date: 'Feb 8', score: 18 }, { date: 'Feb 9', score: 28 },
    { date: 'Feb 10', score: 15 }, { date: 'Feb 11', score: 20 }, { date: 'Feb 12', score: 58 },
    { date: 'Feb 13', score: 22 }, { date: 'Feb 14', score: 18 }, { date: 'Feb 15', score: 15 },
    { date: 'Feb 16', score: 20 }, { date: 'Feb 17', score: 12 }, { date: 'Feb 18', score: 18 },
    { date: 'Feb 19', score: 98 },
  ],
  anomalies: [
    'Login at 02:15 AM (outside typical hours)',
    'Source IP: 45.33.32.156 (external, never seen before)',
    '12 failed login attempts (baseline: 0.8% failure rate)',
    'Accessed customer_pii database (never accessed before)',
    'Data export: 500MB (baseline: 12.4MB/day)',
    'Event volume: 18 events in 32 min (baseline: 45/day)',
  ],
};

export const mockTimelineData = Array.from({ length: 24 }, (_, i) => ({
  hour: `${String(i).padStart(2, '0')}:00`,
  critical: Math.floor(Math.random() * 3),
  high: Math.floor(Math.random() * 8) + 1,
  medium: Math.floor(Math.random() * 15) + 3,
  low: Math.floor(Math.random() * 25) + 10,
}));

export const mockAttackVectors = [
  { technique: 'T1110 Brute Force', percentage: 47, count: 387 },
  { technique: 'T1078 Valid Accounts', percentage: 23, count: 234 },
  { technique: 'T1041 Exfiltration', percentage: 18, count: 147 },
  { technique: 'T1021 Lateral Movement', percentage: 12, count: 98 },
];

export const mockFidelityDistribution = [
  { range: '0-20', count: 892, label: 'SUPPRESS' },
  { range: '20-40', count: 456, label: 'LOW' },
  { range: '40-60', count: 234, label: 'MEDIUM' },
  { range: '60-75', count: 147, label: 'HIGH' },
  { range: '75-90', count: 89, label: 'HIGH' },
  { range: '90-100', count: 42, label: 'CRITICAL' },
];
