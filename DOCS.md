# RiskFusion AI � Documentation
Here's the complete doc written directly in chat — copy it into DOCS.md yourself:

---

# RiskFusion AI — Complete Documentation

## What It Is
A full-stack autonomous cyber incident response platform. Ingests security logs, detects anomalies with ML, maps to MITRE ATT&CK, correlates events into incidents, and generates AI-powered NIST SP 800-61 response playbooks — all running locally.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Frontend | React 18 + TypeScript + Vite + Tailwind CSS |
| Backend | FastAPI (Python 3.11) + Uvicorn |
| Database | Elasticsearch 8.11 |
| ML / Detection | PyOD (IForest + COPOD), pandas, scikit-learn, numpy |
| AI / Playbooks | Ollama (Mistral 7B, local LLM) |
| Threat Intel | AbuseIPDB API |
| Real-time | WebSocket (FastAPI native) |
| UI Components | shadcn/ui, Recharts, Framer Motion, Lucide icons |
| Package Manager | Bun (frontend), pip (backend) |

---

## Project Structure

```
risk-fusion-ai-mvp/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI app, all endpoints
│   │   ├── detection.py         # IForest + COPOD anomaly detection
│   │   ├── ueba_engine.py       # Persistent UEBA baselines (ES-backed, EMA)
│   │   ├── correlation_engine.py# Kill-chain correlation, parent incidents
│   │   ├── threat_intel.py      # AbuseIPDB enrichment + ES cache
│   │   ├── playbook_generator.py# Ollama/Mistral NIST playbook generation
│   │   ├── elasticsearch_client.py
│   │   ├── parsers.py           # CSV, JSON, Syslog parsers
│   │   ├── models.py
│   │   └── config.py
│   ├── .env                     # Environment config
│   ├── settings.json            # Runtime settings (auto-created)
│   └── requirements.txt
└── frontend/
    └── src/
        ├── pages/               # Dashboard, Incidents, Analytics, etc.
        ├── components/          # Shared UI components
        ├── api/client.ts        # All API calls
        └── lib/                 # Data mappers
```

---

## Quick Start

**Prerequisites:** Python 3.11, Node.js 18+, Bun, Docker (for Elasticsearch), Ollama

```bash
# 1. Start Elasticsearch
docker run -d --name elasticsearch -p 9200:9200 \
  -e "discovery.type=single-node" \
  -e "xpack.security.enabled=false" \
  elasticsearch:8.11.0

# 2. Start Ollama + pull model
ollama pull mistral
ollama serve

# 3. Backend
cd risk-fusion-ai-mvp/backend
python -m venv venv && venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload

# 4. Frontend
cd risk-fusion-ai-mvp/frontend
bun install
bun run dev
```

App runs at `http://localhost:3000`, API at `http://localhost:8000`

---

## Environment Variables (`backend/.env`)

| Variable | Default | Description |
|---|---|---|
| `ELASTICSEARCH_HOST` | `http://localhost:9200` | ES connection URL |
| `API_HOST` | `0.0.0.0` | FastAPI bind host |
| `API_PORT` | `8000` | FastAPI port |
| `ANOMALY_CONTAMINATION` | `0.05` | Expected anomaly % for IForest/COPOD |
| `UEBA_BASELINE_DAYS` | `7` | Days of history for UEBA |
| `FIDELITY_WEIGHT_ANOMALY` | `0.30` | Anomaly component weight |
| `FIDELITY_WEIGHT_MITRE` | `0.25` | MITRE component weight |
| `FIDELITY_WEIGHT_UEBA` | `0.25` | UEBA component weight |
| `FIDELITY_WEIGHT_SOURCE` | `0.20` | Source reliability weight |
| `ABUSEIPDB_API_KEY` | _(empty)_ | Free key from abuseipdb.com |
| `THREAT_MALICIOUS_THRESHOLD` | `25` | AbuseIPDB score to flag as malicious |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama server URL |
| `OLLAMA_MODEL` | `mistral` | LLM model name |

---

## Elasticsearch Indices

| Index | Purpose |
|---|---|
| `risk-fusion-events` | All ingested + enriched security events |
| `ueba-baselines` | Per-user persistent UEBA baseline documents |
| `correlated-incidents` | Parent incident records from correlation engine |
| `threat-intel-cache` | AbuseIPDB lookup cache (24h TTL) |

---

## API Endpoints

### Ingestion
- `POST /ingest` — upload CSV/JSON/syslog file

### Events
- `GET /events` — list events (filters: user, severity, action)
- `GET /events/{id}` — single event
- `PATCH /events/{id}/status` — update incident status
- `GET /events/by-user/{username}` — user activity
- `GET /events/timeline` — time-bucketed chart data
- `GET /events/suspicious` — high-risk events
- `GET /events/correlation` — time-window correlation
- `GET /events/export/csv` — CSV download
- `GET /events/export/json` — JSON download

### Detection
- `POST /detect/run` — run IForest+COPOD+UEBA+MITRE on all events
- `GET /detect/critical` — CRITICAL/HIGH verdict events
- `GET /detect/stats` — verdict distribution + avg scores

### UEBA
- `GET /ueba/baseline/{username}` — computed baseline from ES history
- `GET /ueba/baselines` — list all stored baselines
- `GET /ueba/stored/{username}` — raw stored EMA baseline
- `DELETE /ueba/stored/{username}` — reset a user's baseline
- `POST /ueba/rebuild` — rebuild all baselines from ES history

### Correlation
- `POST /correlate/run` — run kill-chain correlation
- `GET /correlate/incidents` — list correlated incidents
- `GET /correlate/incidents/{id}` — detail + child events
- `PATCH /correlate/incidents/{id}/status` — update status
- `GET /correlate/stats` — aggregated stats

### Playbook
- `POST /playbook/generate?incident_id=X` — generate NIST playbook via Ollama

### Analytics
- `GET /stats` — severity/action/user/source aggregations
- `GET /stats/date-range` — min/max event timestamps
- `GET /search` — full-text + multi-field search

### Settings & System
- `GET /settings` — load settings.json
- `POST /settings` — save + apply settings live
- `POST /settings/test-notification?channel=email|slack|sms`
- `GET /system/info` — live ES stats + service status
- `GET /health` — API/ES/detection/playbook status
- `WebSocket /ws/events` — real-time event stream

---

## Detection Pipeline

When you call `POST /detect/run`:

1. **Anomaly Detection** — IForest + COPOD ensemble on 6 features (hour, business_hours, day_of_week, weekend, severity_num, is_external_ip). Scores averaged → `anomaly_score` 0–100.

2. **UEBA Scoring** — loads stored EMA baseline per user from `ueba-baselines` index. Scores deviation on: hour probability, external IP rate, action rarity, weekend activity, new IP. → `ueba_score` 0–100.

3. **MITRE Mapping** — maps `action` field to MITRE ATT&CK technique ID + tactic name + weight.

4. **Fidelity Score** — `anomaly*0.30 + mitre_weight*100*0.25 + ueba*0.25 + source_reliability*100*0.20` → `fidelity_score` 0–100.

5. **Verdict** — CRITICAL (≥75), HIGH (≥60), MEDIUM (≥40), LOW (≥25), SUPPRESS (<25).

6. **UEBA Baseline Update** — EMA-updates stored baselines with this batch (α=0.15, confidence-weighted).

7. **Auto-Correlation** — runs kill-chain correlation on enriched events, saves parent incidents.

---

## MITRE ATT&CK Mappings

| Action | Technique | Tactic | Weight |
|---|---|---|---|
| failed_login | T1110 | Brute Force | 0.70 |
| login | T1078 | Valid Accounts | 0.40 |
| lateral_movement | T1021 | Remote Services | 0.90 |
| privilege_escalation | T1068 | Exploitation | 0.95 |
| data_export | T1041 | Exfiltration | 0.95 |
| bulk_query | T1530 | Data from Cloud | 0.80 |
| after_hours_login | T1078 | Valid Accounts | 0.65 |
| unauthorized_access | T1078 | Valid Accounts | 0.75 |
| file_access | T1005 | Data from Local System | 0.60 |
| query_db | T1530 | Data from Cloud | 0.50 |

---

## Kill-Chain Correlation

Three passes on each `/detect/run`:

1. **Cross-user IP** — same source IP touching multiple users → HIGH/CRITICAL incident
2. **Kill-chain progression** — per-user time windows, detects RECON→EXPLOIT→LATERAL→EXFIL stage sequences
3. **High-fidelity singletons** — fidelity ≥75 or verdict=CRITICAL events not already grouped

Stages: `RECON` (failed_login, after_hours_login) → `EXPLOIT` (privilege_escalation, login) → `LATERAL` (lateral_movement) → `EXFIL` (data_export, bulk_query)

---

## Threat Intelligence (AbuseIPDB)

- On ingestion, each unique public source IP is checked against AbuseIPDB
- Results cached in `threat-intel-cache` ES index for 24 hours
- Private IPs (10.x, 192.168.x, 172.16.x) classified as `private` — no API call
- Fields added to each event: `threat_score`, `threat_country`, `threat_isp`, `threat_is_malicious`, `threat_reports`, `threat_source`
- Get free API key (1000 checks/day): https://www.abuseipdb.com/register

---

## Playbook Generation (Ollama)

- Model: Mistral 7B (local, offline, air-gapped)
- Prompt includes: action, user, source IP, severity, fidelity score, MITRE techniques
- Output: 5 NIST SP 800-61 phases × 4 steps each, with "Why:" reasoning for junior analysts
- Streaming mode — tokens arrive progressively, no timeout
- Fallback template returned if Ollama is unavailable
- Notes + step progress persisted to `localStorage` keyed by incident ID
- Playbook history stored in `localStorage` (last 20)

---

## WebSocket Real-time Stream

- Endpoint: `ws://localhost:8000/ws/events`
- Frontend connects via Vite proxy: `/api/ws/events`
- Backend polls ES every 3s, pushes only new events to all connected clients
- Sends `{ type: "events", events: [...] }` for new data
- Sends `{ type: "ping" }` every 30s keepalive
- Frontend responds with `"pong"` to keep connection alive
- Falls back to 10s HTTP polling if WebSocket fails, retries WS after 15s

---

## Pages

| Page | Route | Data Source |
|---|---|---|
| Dashboard | `/` | `/health`, `/detect/critical`, `/events/timeline`, `/stats`, `/detect/stats` |
| Incidents | `/incidents` | `/search` (server-side filtered), `/detect/critical` |
| Incident Detail | `/incidents/:id` | `/events/:id`, `/events/correlation` |
| Correlated Incidents | `/correlated` | `/correlate/incidents`, `/correlate/stats` |
| Analytics | `/analytics` | `/detect/stats`, `/stats`, `/events/timeline`, `/stats/date-range` |
| Baselines | `/baselines` | `/ueba/baseline/:user`, `/ueba/stored/:user` |
| Playbook Viewer | `/playbooks/:id` | `/playbook/generate`, `/events/:id` |
| Settings | `/settings` | `/settings`, `/system/info`, `/health` |

---

## Third-Party Services

| Service | Purpose | Free Tier | Required |
|---|---|---|---|
| AbuseIPDB | IP threat intelligence | 1,000 checks/day | No (degrades gracefully) |
| Ollama | Local LLM inference | Free (self-hosted) | No (fallback template) |
| Elasticsearch | Event storage + search | Free (self-hosted) | Yes |

---

## Log Formats Supported

- **JSON** — array of event objects or newline-delimited
- **CSV** — with headers: timestamp, user, action, severity, source_ip, etc.
- **Syslog** — standard syslog format

---

## Settings Persistence

Runtime settings saved to `backend/settings.json`:
- Detection: contamination rate, IForest/COPOD toggles, auto-retrain schedule
- Fidelity weights (must sum to 100)
- Severity thresholds (CRITICAL/HIGH/MEDIUM/LOW cutoffs)
- LLM: model name, Ollama URL, temperature, max tokens
- Notifications: email/Slack/SMS config (requires SMTP/webhook for actual sending)

Changes applied live to running backend — no restart needed for LLM model/URL or severity thresholds.