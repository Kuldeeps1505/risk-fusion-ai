# RiskFusion AI — Frontend Specification

> Complete frontend architecture reference for backend integration.
> Stack: React 18 + TypeScript + Vite + Tailwind CSS + shadcn/ui

---

## 1. Tech Stack & Dependencies

| Category | Package | Version |
|---|---|---|
| Framework | `react`, `react-dom` | ^18.3.1 |
| Build | `vite`, `@vitejs/plugin-react-swc` | ^5.4.19 |
| Routing | `react-router-dom` | ^6.30.1 |
| Data fetching | `@tanstack/react-query` | ^5.83.0 |
| Forms | `react-hook-form`, `@hookform/resolvers`, `zod` | ^7.61.1, ^3.10.0, ^3.25.76 |
| Charts | `recharts` | ^2.15.4 |
| Animations | `framer-motion` | ^12.35.1 |
| UI Components | `shadcn/ui` (Radix primitives) | various |
| Icons | `lucide-react` | ^0.462.0 |
| Dates | `date-fns` | ^3.6.0 |

### Dev Server
```
Port: 8080
Path alias: @ → ./src/
```

---

## 2. Routing Map

| Route | Page Component | Description |
|---|---|---|
| `/` | `Dashboard` | Main overview: stats, feed, event stream, agents |
| `/incidents` | `Incidents` | Filterable incident list |
| `/incidents/:id` | `IncidentDetail` | Single incident: fidelity breakdown, attack chain, IOCs |
| `/playbooks` | `PlaybookViewer` | Default playbook view |
| `/playbooks/:id` | `PlaybookViewer` | Playbook for specific incident (`:id` = incident ID) |
| `/analytics` | `Analytics` | Detection metrics, distributions, MITRE stats |
| `/baselines` | `Baselines` | UEBA user behavioral profiles |
| `/settings` | `Settings` | Detection config, notifications, LLM, system |
| `*` | `NotFound` | 404 |

**Layout:** Fixed left sidebar (`w-48`, `ml-48` on main). No top nav bar.

---

## 3. TypeScript Data Models

All types are in `src/types/index.ts`. These are the exact shapes the backend API must return.

### Core Types

```typescript
type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NORMAL';
type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved';
type PlaybookPhaseStatus = 'not-started' | 'in-progress' | 'completed';
```

### Incident

```typescript
interface Incident {
  id: string;                    // e.g. "INC-2026-02-001"
  severity: Severity;
  fidelityScore: number;         // 0–100
  title: string;
  user: string;                  // affected user/account
  sourceIp: string;
  sourceLocation: string;        // e.g. "Singapore 🇸🇬"
  timespan: string;              // e.g. "32 min"
  eventCount: number;
  timestamp: Date;               // ISO string from API → parsed to Date
  status: IncidentStatus;
  attackChain: AttackChainStep[];
  affectedSystems: AffectedSystem[];
  iocs: IOC[];
  fidelityBreakdown: FidelityBreakdown;
}
```

### AttackChainStep

```typescript
interface AttackChainStep {
  mitreId: string;       // e.g. "T1110"
  mitreName: string;     // e.g. "Brute Force"
  description: string;
  timestamp: Date;
  eventCount: number;
}
```

### AffectedSystem

```typescript
interface AffectedSystem {
  type: 'workstation' | 'database' | 'network';
  name: string;
  ip: string;
}
```

### IOC (Indicator of Compromise)

```typescript
interface IOC {
  type: 'ip' | 'account' | 'file' | 'pattern';
  value: string;
  description: string;
}
```

### FidelityBreakdown

```typescript
interface FidelityBreakdown {
  anomalyScore: number;   // 0–100
  mitreScore: number;
  uebaScore: number;
  sourceScore: number;
  weights: {
    anomaly: number;      // e.g. 0.30
    mitre: number;        // e.g. 0.25
    ueba: number;
    source: number;
  };
}
```

### PlaybookPhase

```typescript
interface PlaybookPhase {
  phaseNumber: number;     // 1–5
  title: string;
  icon: string;            // emoji
  timeframe: string;
  steps: PlaybookStep[];
  status: PlaybookPhaseStatus;
}

interface PlaybookStep {
  id: string;
  description: string;
  details?: string;
  completed: boolean;
  completedBy?: string;
  completedAt?: Date;
}
```

### UserBaseline (UEBA)

```typescript
interface UserBaseline {
  user: string;
  deviationScore: number;         // 0–100
  typicalHours: string;
  weekendActivity: string;
  avgEventsPerDay: string;
  topActions: { action: string; percentage: number }[];
  sourceIps: { ip: string; label: string; percentage: number }[];
  hourlyActivity: number[];       // 24 values (index 0 = midnight)
  deviationHistory: { date: string; score: number }[];
  anomalies: string[];            // human-readable anomaly descriptions
}
```

### AnalystNote

```typescript
interface AnalystNote {
  author: string;
  timestamp: Date;
  content: string;
}
```

### Supporting Analytics Types

```typescript
interface DetectionMetric {
  label: string;
  value: string;
  trend: { direction: 'up' | 'down' | 'stable'; value: string };
}

// Timeline chart data point
interface TimelineDataPoint {
  hour: string;        // "00:00" format
  critical: number;
  high: number;
  medium: number;
  low: number;
}

// Attack vector entry
interface AttackVector {
  technique: string;   // "T1110 Brute Force"
  percentage: number;
  count: number;
}

// Fidelity distribution bucket
interface FidelityBucket {
  range: string;       // "0-20", "20-40", etc.
  count: number;
  label: string;       // "SUPPRESS", "LOW", "MEDIUM", "HIGH", "CRITICAL"
}
```

---

## 4. Required API Endpoints

The frontend currently uses mock data from `src/data/mockData.ts`. Below are the API contracts needed to replace mocks.

### 4.1 Incidents

```
GET /api/incidents
  Query: ?severity=CRITICAL&status=open&page=1&limit=20
  Response: { data: Incident[], total: number, page: number }

GET /api/incidents/:id
  Response: Incident

PATCH /api/incidents/:id
  Body: { status: IncidentStatus }
  Response: Incident

POST /api/incidents/:id/actions
  Body: { action: 'block_ip' | 'disable_account' | 'alert_team' | 'export_report' }
  Response: { success: boolean, message: string }
```

### 4.2 Dashboard Stats

```
GET /api/dashboard/stats
  Response: {
    critical: { count: number, trend: { direction: string, percentage: number, period: string } },
    high: { ... },
    medium: { ... },
    normal: { ... }
  }

GET /api/dashboard/timeline?hours=24
  Response: TimelineDataPoint[]

GET /api/dashboard/attack-vectors
  Response: AttackVector[]

GET /api/dashboard/system-health
  Response: { api: string, elasticsearch: string, detection: string, llm: string }
```

### 4.3 Playbooks

```
GET /api/playbooks/:incidentId
  Response: {
    incident: Incident,
    phases: PlaybookPhase[],
    notes: AnalystNote[],
    metadata: {
      framework: string,
      generatedAt: Date,
      source: string,
      regulatory: string[]
    }
  }

POST /api/playbooks/:incidentId/generate
  Response: { phases: PlaybookPhase[] }

PATCH /api/playbooks/:incidentId/steps/:stepId
  Body: { completed: boolean, completedBy?: string }
  Response: PlaybookStep

POST /api/playbooks/:incidentId/notes
  Body: { content: string, author: string }
  Response: AnalystNote
```

### 4.4 Analytics

```
GET /api/analytics/metrics
  Response: DetectionMetric[]

GET /api/analytics/fidelity-distribution
  Response: FidelityBucket[]

GET /api/analytics/mitre-techniques?limit=10
  Response: AttackVector[]

GET /api/analytics/anomaly-accuracy
  Response: { precision: number, recall: number, f1: number, rocAuc: number }

GET /api/analytics/ueba-coverage
  Response: { usersWithBaselines: number, ipsWithBaselines: number, coverage: number }

GET /api/analytics/latency
  Response: { avgDetection: string, ingestionToAlert: string, alertToEscalation: string }
```

### 4.5 User Baselines (UEBA)

```
GET /api/baselines/:userId
  Response: UserBaseline

GET /api/baselines/search?q=admin
  Response: { user: string, deviationScore: number }[]

POST /api/baselines/:userId/update
  Response: { success: boolean }
```

### 4.6 Log Ingestion

```
POST /api/logs/upload
  Content-Type: multipart/form-data
  Body: file (CSV, JSON, LOG, PDF, XML, PCAP, EVTX)
  Response: {
    id: string,
    status: 'parsing' | 'done' | 'error',
    events?: number,
    error?: string
  }

GET /api/logs/upload/:id/status
  Response: { status: 'uploading' | 'parsing' | 'done' | 'error', events?: number }
```

### 4.7 Agents & Pipeline

```
GET /api/agents
  Response: Agent[]
  // where Agent = {
  //   id: string, name: string,
  //   type: 'collector' | 'analyzer' | 'correlator' | 'responder',
  //   status: 'running' | 'idle' | 'error' | 'processing',
  //   lastPing: number, eventsPerSec: number, uptime: string, queue: number
  // }

GET /api/pipeline/stages
  Response: PipelineStage[]
  // where PipelineStage = {
  //   name: string, throughput: number, latency: number,
  //   status: 'healthy' | 'degraded' | 'down'
  // }
```

### 4.8 Event Stream (WebSocket)

```
WS /api/events/stream
  Server → Client messages:
  {
    id: number,
    timestamp: string,      // "HH:mm:ss.SSS"
    level: 'INFO' | 'WARN' | 'ERROR' | 'DEBUG' | 'CRITICAL',
    source: string,          // e.g. "siem", "edr", "firewall"
    message: string
  }
```

### 4.9 Settings

```
GET /api/settings
  Response: {
    detection: {
      contaminationRate: number,
      models: string[],
      autoRetrain: string,
      ueba: { baselineWindow: string, minEvents: number, devThreshold: number, updateFreq: string }
    },
    fidelityWeights: { anomaly: number, mitre: number, ueba: number, source: number },
    thresholds: { critical: number, high: number, medium: number, low: number },
    notifications: {
      email: { enabled: boolean, recipients: string, severities: string[] },
      slack: { enabled: boolean, channel: string },
      sms: { enabled: boolean, phone: string }
    },
    llm: { model: string, temperature: number, maxTokens: number, cacheEnabled: boolean, cacheThreshold: number }
  }

PUT /api/settings
  Body: (same shape as GET response)
  Response: { success: boolean }
```

---

## 5. Component Architecture

```
src/
├── components/
│   ├── layout/
│   │   └── Navigation.tsx          # Fixed left sidebar, NavLink items
│   ├── dashboard/
│   │   ├── EventLog.tsx            # Terminal-style real-time log viewer
│   │   ├── LogUploader.tsx         # Drag-drop file ingestion
│   │   └── AgentsPipeline.tsx      # Agent grid + pipeline stages
│   ├── shared/
│   │   ├── StatCard.tsx            # Severity stat card with trend
│   │   ├── IncidentCard.tsx        # Compact incident row (click → detail)
│   │   ├── SeverityBadge.tsx       # Colored pill badge
│   │   └── FidelityScore.tsx       # SVG circular progress
│   └── ui/                         # shadcn/ui primitives (do not modify)
├── pages/
│   ├── Dashboard.tsx
│   ├── Incidents.tsx
│   ├── IncidentDetail.tsx
│   ├── PlaybookViewer.tsx
│   ├── Analytics.tsx
│   ├── Baselines.tsx
│   ├── Settings.tsx
│   └── NotFound.tsx
├── data/
│   └── mockData.ts                 # ← REPLACE with API calls
├── types/
│   └── index.ts                    # All TypeScript interfaces
├── hooks/
│   ├── use-mobile.tsx
│   └── use-toast.ts
├── lib/
│   └── utils.ts                    # cn() helper
└── App.tsx                         # Router + providers
```

---

## 6. State Management

Currently **no global store**. State is component-local. For backend integration:

- Use `@tanstack/react-query` for all API calls (already installed)
- Query keys convention: `['incidents']`, `['incident', id]`, `['playbook', id]`, `['analytics']`, `['baselines', userId]`, `['settings']`, `['agents']`, `['pipeline']`
- Mutations for: step toggle, note creation, settings save, log upload, incident actions

### Example Integration Pattern

```typescript
// Replace mock import with react-query hook
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';

// Fetch incidents
const { data: incidents } = useQuery({
  queryKey: ['incidents'],
  queryFn: () => fetch('/api/incidents').then(r => r.json()),
});

// Toggle playbook step
const queryClient = useQueryClient();
const toggleStep = useMutation({
  mutationFn: ({ stepId, completed }: { stepId: string; completed: boolean }) =>
    fetch(`/api/playbooks/${incidentId}/steps/${stepId}`, {
      method: 'PATCH',
      body: JSON.stringify({ completed, completedBy: 'current-user' }),
    }),
  onSuccess: () => queryClient.invalidateQueries({ queryKey: ['playbook', incidentId] }),
});
```

---

## 7. Design System Tokens

### CSS Variables (HSL format, no `hsl()` wrapper)

| Token | HSL Value | Usage |
|---|---|---|
| `--background` | `220 20% 7%` | Page background |
| `--foreground` | `210 15% 85%` | Primary text |
| `--card` | `220 18% 10%` | Card backgrounds |
| `--primary` | `195 80% 50%` | Barclays Blue actions/accents |
| `--secondary` | `220 15% 18%` | Secondary buttons |
| `--muted` | `220 15% 15%` | Muted backgrounds |
| `--muted-foreground` | `210 10% 50%` | Secondary text |
| `--border` | `220 15% 16%` | All borders |
| `--severity-critical` | `0 72% 51%` | Red |
| `--severity-high` | `25 95% 53%` | Orange |
| `--severity-medium` | `45 93% 47%` | Yellow |
| `--severity-low` | `152 69% 41%` | Green |

### Tailwind Usage

```tsx
// Severity colors
className="text-severity-critical"   // Red text
className="bg-severity-low"          // Green background

// Navy scale
className="bg-navy-hover"            // Hover state
className="bg-navy-elevated"         // Elevated surface

// Semantic
className="text-foreground"          // Primary text
className="text-muted-foreground"    // Secondary text
className="bg-card"                  // Card background
className="border-border"            // Borders
```

### Typography

| Context | Classes |
|---|---|
| Page title | `text-sm font-semibold text-foreground` |
| Section header | `text-[10px] font-semibold text-foreground uppercase tracking-wider` |
| Body data | `text-[10px] font-mono text-foreground` |
| Labels | `text-[9px] text-muted-foreground` |
| Monospace data | `font-mono text-[11px]` |

---

## 8. Key Integration Points

### 8.1 Mock Data Replacement

All mock data lives in `src/data/mockData.ts`. Exported constants to replace:

| Export | Used By | API Endpoint |
|---|---|---|
| `mockIncidents` | Dashboard, Incidents, IncidentDetail, PlaybookViewer | `GET /api/incidents` |
| `mockPlaybookPhases` | PlaybookViewer | `GET /api/playbooks/:id` |
| `mockAnalystNotes` | PlaybookViewer | `GET /api/playbooks/:id` |
| `mockUserBaseline` | Baselines | `GET /api/baselines/:userId` |
| `mockTimelineData` | Dashboard | `GET /api/dashboard/timeline` |
| `mockAttackVectors` | Dashboard, Analytics | `GET /api/dashboard/attack-vectors` |
| `mockFidelityDistribution` | Analytics | `GET /api/analytics/fidelity-distribution` |

### 8.2 Real-Time Features

| Feature | Current Implementation | Backend Requirement |
|---|---|---|
| Event Log | `setInterval` generates fake logs every ~1s | WebSocket at `/api/events/stream` |
| Agent Status | `setInterval` randomizes stats every 3s | Polling `GET /api/agents` or WebSocket |
| Pipeline Stages | Same interval as agents | Polling `GET /api/pipeline/stages` |
| Dashboard Stats | Static mock values | Polling `GET /api/dashboard/stats` every 30s |

### 8.3 File Upload

`LogUploader.tsx` currently simulates upload with `setTimeout`. Replace with:

```typescript
const formData = new FormData();
formData.append('file', file);
const res = await fetch('/api/logs/upload', { method: 'POST', body: formData });
const { id } = await res.json();
// Then poll GET /api/logs/upload/:id/status until done
```

### 8.4 Playbook Step Mutations

`PlaybookViewer.tsx` toggles steps in local state. Wire to:

```
PATCH /api/playbooks/:incidentId/steps/:stepId
Body: { completed: true, completedBy: "username" }
```

### 8.5 Analyst Notes

Currently appended to local state array. Wire to:

```
POST /api/playbooks/:incidentId/notes
Body: { content: "...", author: "current-user" }
```

### 8.6 Settings Persistence

`Settings.tsx` uses `useState` for weights/thresholds. Wire to:

```
GET /api/settings → initialize state
PUT /api/settings → save on "save all" button click
```

---

## 9. Authentication Placeholder

No auth is implemented yet. The frontend expects:

- A current user context (for `completedBy` in playbook steps, `author` in notes)
- Protected routes if needed
- User role for settings access control

Recommended: add auth context provider at `App.tsx` level, wrap routes.

---

## 10. Environment Variables

```env
VITE_API_BASE_URL=http://localhost:8000/api
VITE_WS_URL=ws://localhost:8000/api/events/stream
```

Access in code: `import.meta.env.VITE_API_BASE_URL`

---

## 11. Date Handling

- Backend should send ISO 8601 strings: `"2026-02-19T02:15:23.000Z"`
- Frontend parses with `new Date()` or `date-fns`
- Display format: `toLocaleString()`, `toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })`

---

## 12. Error States to Handle

| Scenario | Expected Behavior |
|---|---|
| API timeout | Show toast via `sonner` |
| 404 incident | Redirect to `/incidents` or show "not found" |
| Upload failure | Show error status in LogUploader file list |
| WebSocket disconnect | Show "disconnected" in EventLog, auto-reconnect |
| Empty data | Show "no data" message (not blank screen) |

---

## 13. Build & Deploy

```bash
npm run build          # Production build → dist/
npm run dev            # Dev server on :8080
npm run test           # Vitest
```

Output: static SPA in `dist/`. Serve with any static host. API proxy needed for `/api/*` routes.
