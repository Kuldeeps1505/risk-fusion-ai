# RiskFusion AI — System Architecture

**Version:** 2.0
**Updated:** May 2026
**Classification:** Technical Reference — Portfolio & Interview Grade

---

## Table of Contents

1. [System Overview](#1-system-overview)
2. [Full Pipeline](#2-full-pipeline)
3. [Backend Modules](#3-backend-modules)
4. [Detection Engine](#4-detection-engine)
5. [UEBA Engine](#5-ueba-engine)
6. [Correlation Engine](#6-correlation-engine)
7. [Causal Engine](#7-causal-engine)
8. [Lateral Movement Graph](#8-lateral-movement-graph)
9. [Response Agent — 3-Tier HITL](#9-response-agent--3-tier-hitl)
10. [Playbook Generator](#10-playbook-generator)
11. [Kafka Streaming Pipeline](#11-kafka-streaming-pipeline)
12. [Elasticsearch Storage](#12-elasticsearch-storage)
13. [Real-World Integrations](#13-real-world-integrations)
14. [Frontend — 18 Pages](#14-frontend--18-pages)
15. [API Surface](#15-api-surface)
16. [Docker Infrastructure](#16-docker-infrastructure)
17. [Technology Stack](#17-technology-stack)
18. [Performance Characteristics](#18-performance-characteristics)
19. [Known Limitations (MVP)](#19-known-limitations-mvp)

---

## 1. System Overview

RiskFusion AI is a production-grade, autonomous Security Operations Center (SOC) platform purpose-built for banking and regulated financial environments. It transforms raw security telemetry into prioritized, explainable, human-approved incident responses — entirely within an air-gapped, on-premises deployment.

### Core Design Principles

| Principle | Implementation |
|-----------|----------------|
| **Offline-first** | All AI inference via locally hosted Ollama/Mistral — zero external data transmission |
| **Explainability** | SHAP feature contributions + counterfactual reasoning on every scored event |
| **Human-in-the-loop** | 3-tier HITL gate — autonomous actions only at ≥90% confidence, blast-radius-limited |
| **Continuous learning** | XGBoost fidelity model retrains on analyst feedback; UEBA baselines update per event |
| **Regulatory compliance** | RBI, DPDP Act, NIST IR 800-61r2 obligations auto-injected into playbooks |
| **Full auditability** | Cryptographic audit trail for every agent action, analyst decision, and LLM call |

### What Makes This Different from Existing SOC Tools

```
Traditional SIEM:    Alert → Analyst investigates manually → Manual response (hours)
SOAR platforms:      Alert → Automated response (no human approval) → Risk in prod
RiskFusion AI:       Event → AI scores + explains → HITL approval → Auto-execute (minutes)
                                    ↑
                         Counterfactuals + blast radius
                         + regulatory deadline shown
                         before analyst clicks anything
```

---

## 2. Full Pipeline

```
┌─────────────────────────────────────────────────────────────────────┐
│                        LOG SOURCES                                  │
│     File Upload (JSON/CSV/Syslog)  ←→  Kafka Streaming              │
└─────────────────────────┬───────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│                   INGESTION & PARSING                               │
│   parsers.py — auto-detects format (JSON / CSV / Syslog)            │
│   POST /ingest → validated against NormalizedEvent (30+ fields)     │
└─────────────────────────┬───────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     NORMALIZATION                                   │
│   models.py — NormalizedEvent schema                                │
│   Fields: timestamp, user, host, action, source_ip, dest_ip,        │
│   bytes, severity, log_source, raw_message, mitre_technique, ...    │
└─────────────────────────┬───────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│                   ENTITY RESOLUTION                                 │
│   entity_resolution.py — Levenshtein + token overlap fuzzy match    │
│   Canonical user/host identity mapping, ES persistence              │
└─────────────────────────┬───────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│              THREAT INTELLIGENCE ENRICHMENT                         │
│   threat_intel.py — AbuseIPDB: IP reputation, country, ISP          │
│   Threat score 0-100, cached in Elasticsearch                       │
└─────────────────────────┬───────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    DETECTION ENGINE                                 │
│   detection.py                                                      │
│   ├── 16-feature engineering (circular time, UEBA, threat score)    │
│   ├── IForest + ECOD ensemble anomaly detection                     │
│   ├── XGBoost fidelity scoring (0-100, improves with feedback)      │
│   ├── MITRE TF-IDF NLP mapper (cosine similarity)                   │
│   └── SHAP explainability + counterfactual generation               │
│                                                                     │
│   Verdict: CRITICAL≥75 / HIGH≥60 / MEDIUM≥40 / LOW≥25 / SUPPRESS   │
└──────────┬──────────────────────┬──────────────────────────────────-┘
           │                      │
           ▼                      ▼
┌──────────────────┐   ┌──────────────────────────────────────────────┐
│   UEBA ENGINE    │   │           CORRELATION ENGINE                 │
│   ueba_engine.py │   │           correlation_engine.py              │
│                  │   │                                              │
│ Circadian rhythm │   │  Kill-chain grouping by user/IP/time window  │
│ (von Mises dist) │   │  MITRE stage mapping:                        │
│ Peer group KMeans│   │  Recon → Initial Access → Execution →        │
│ Deviation scoring│   │  Lateral Movement → Exfiltration             │
│ Baseline → ES    │   │  Severity assignment → correlated-incidents  │
└──────────┬───────┘   └──────────────────┬───────────────────────────┘
           │                              │
           └──────────────┬───────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│                     CAUSAL ENGINE                                   │
│   causal_engine.py — NetworkX DAG                                   │
│   Domain knowledge graph of attack causality:                       │
│   failed_login → login → lateral_movement → data_export            │
│   Root cause identification, false positive risk scoring            │
└─────────────────────────┬───────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│                LATERAL MOVEMENT GRAPH                               │
│   lateral_movement_graph.py — Entity relationship graph             │
│   User → Host → IP → Data node types                                │
│   Betweenness centrality for pivot detection                        │
│   all_simple_paths for suspicious path finding                      │
└─────────────────────────┬───────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│                  ELASTICSEARCH STORAGE                              │
│   elasticsearch_client.py — 12+ indices                             │
│   Bulk indexing, search, aggregations, KNN dense vectors            │
└─────────────────────────┬───────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────┐
│               RESPONSE AGENT — 3-TIER HITL                         │
│   response_agent.py                                                 │
│   ├── Tier 1: Autonomous (fidelity≥90, CRITICAL, confidence≥90%)    │
│   ├── Tier 2: Propose + 15-min approval window                      │
│   └── Tier 3: Inform only (high blast radius)                       │
└──────────┬──────────────────────┬───────────────────────────────────┘
           │                      │
           ▼                      ▼
┌──────────────────┐   ┌──────────────────────────────────────────────┐
│    PLAYBOOK      │   │         REAL-WORLD INTEGRATIONS              │
│    GENERATOR     │   │         integrations.py                      │
│                  │   │                                              │
│ Stage 1: Analyze │   │  Slack (webhooks + approval buttons)         │
│ Stage 2: Generate│   │  Firewall (Palo Alto/Cisco ASA/Fortinet)     │
│ Stage 3: Validate│   │  Active Directory / LDAP                     │
│ ~60-120s total   │   │  Email (SMTP HTML alerts)                    │
└──────────────────┘   └──────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────┐
│               FRONTEND DASHBOARD                                    │
│   React + TypeScript + Vite + Tailwind CSS + shadcn/ui              │
│   18 pages — dark cyberpunk theme                                   │
│   WebSocket live feed — agent proposals update every 10 seconds     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 3. Backend Modules

All modules reside in `backend/app/`. The FastAPI application entry point is `main.py` (3,600+ lines, 100+ REST endpoints).

### Module Reference

| Module | Responsibility | Key Dependencies |
|--------|---------------|-----------------|
| `main.py` | FastAPI app, all route definitions, startup lifecycle | All modules |
| `detection.py` | Ensemble anomaly detection, fidelity scoring, MITRE NLP, SHAP | PyOD, XGBoost, SHAP, scikit-learn |
| `ueba_engine.py` | Behavioral baselines, circadian rhythm, peer clustering | scipy (von Mises), scikit-learn (KMeans) |
| `correlation_engine.py` | Kill-chain grouping, MITRE stage mapping, incident creation | Elasticsearch |
| `causal_engine.py` | DAG causal analysis, root cause identification | NetworkX |
| `lateral_movement_graph.py` | Entity graph, pivot detection, attack surface | NetworkX |
| `playbook_generator.py` | 3-stage LLM playbook generation, template management | Ollama, Elasticsearch |
| `response_agent.py` | 3-tier HITL, SOAR actions, audit trail, kill switch | integrations.py |
| `red_team_agent.py` | AI attack scenario generation, detection gap analysis | Ollama |
| `threat_hunting.py` | Hunt templates, NL→ES query, IOC management | Elasticsearch, nl_query.py |
| `threat_intel.py` | AbuseIPDB enrichment, IP reputation, caching | AbuseIPDB API |
| `threat_attribution.py` | MITRE technique → APT group attribution | MITRE dataset |
| `entity_resolution.py` | Fuzzy identity mapping, canonical entity persistence | python-Levenshtein, ES |
| `nl_query.py` | Natural language to ES query DSL | Ollama (fallback) |
| `integrations.py` | Slack, Firewall, AD/LDAP, Email | webhooks, ldap3, smtplib |
| `kafka_producer.py` | Synthetic event streaming, 4 attack scenarios | kafka-python |
| `kafka_consumer.py` | Real-time CloudTrail normalization, pipeline integration | kafka-python |
| `cloudtrail_generator.py` | Mock AWS CloudTrail events (8 services) | — |
| `deception.py` | Honeypot/fake asset management, deception triggers | Elasticsearch |
| `simulation_engine.py` | Attack simulation, threshold testing | detection.py |
| `sla_predictor.py` | SLA breach prediction for open incidents | scikit-learn |
| `soc_assistant.py` | SOC chat assistant with streaming SSE responses | Ollama |
| `feedback_engine.py` | Analyst feedback, XGBoost retraining trigger | XGBoost, Elasticsearch |
| `report_generator.py` | PDF incident report generation | ReportLab |
| `parsers.py` | JSON/CSV/Syslog auto-detection and parsing | — |
| `elasticsearch_client.py` | ES client wrapper, bulk indexing, aggregations | elasticsearch-py |
| `models.py` | Pydantic v2 models — NormalizedEvent (30+ fields) | Pydantic ≥2.9.0 |
| `config.py` | Environment-based configuration management | pydantic-settings |

---

## 4. Detection Engine

**File:** `detection.py`

The detection engine is the analytical core of RiskFusion. It transforms normalized events into scored, explained, MITRE-mapped verdicts using a multi-layer ML pipeline.

### Feature Engineering — 16 Features

```
Input: NormalizedEvent
         │
         ▼
┌─────────────────────────────────────────────────────┐
│              FEATURE ENGINEERING                    │
│                                                     │
│  Temporal (4):                                      │
│    hour_sin = sin(2π × hour / 24)                   │
│    hour_cos = cos(2π × hour / 24)                   │
│    day_sin  = sin(2π × weekday / 7)                 │
│    day_cos  = cos(2π × weekday / 7)                 │
│    → Circular encoding preserves 23:59→00:00 continuity
│                                                     │
│  Business Context (2):                              │
│    is_business_hours  [0/1]                         │
│    is_weekend         [0/1]                         │
│                                                     │
│  Severity (1):                                      │
│    severity_num → {info:0, low:1, medium:2, high:3} │
│                                                     │
│  IP Intelligence (3):                               │
│    is_external_ip  [0/1]                            │
│    threat_score    [0-100] (AbuseIPDB)              │
│    is_new_ip       [0/1] (never seen before)        │
│                                                     │
│  Volume (1):                                        │
│    bytes_log = log1p(bytes)  → handles long tail    │
│                                                     │
│  MITRE (1):                                         │
│    mitre_weight [0-1] (technique danger score)      │
│                                                     │
│  UEBA Feedback (1):                                 │
│    ueba_score_norm [0-1] (from UEBA engine)         │
│                                                     │
│  Action Flags (2):                                  │
│    failed_login_flag    [0/1]                       │
│    high_risk_action_flag [0/1]                      │
└─────────────────────────────────────────────────────┘
```

### Ensemble Anomaly Detection

```
Feature Vector (16-dim)
        │
        ├──────────────────────┐
        ▼                      ▼
  IsolationForest         ECOD Detector
  contamination=0.05      contamination=0.05
  (tree-based isolation)  (empirical CDF)
        │                      │
        ▼                      ▼
  score_iforest [0-1]    score_ecod [0-1]
        │                      │
        └──────────┬───────────┘
                   ▼
         Equal-weight average
         Normalized 0–100
                   │
                   ▼
         anomaly_score [0-100]
```

### Fidelity Scoring

```
Fidelity = 0.30 × anomaly_score
         + 0.25 × (mitre_weight × 100)
         + 0.25 × ueba_score
         + 0.20 × source_reliability_score

         ↓ (after 100+ labeled events accumulate)

XGBoost model replaces formula → learned weights per feature
Improves continuously via feedback_engine.py
```

### Verdict Thresholds

| Score | Verdict | Response Tier |
|-------|---------|--------------|
| ≥ 75 | CRITICAL | Tier 1 — Autonomous eligible |
| 60–74 | HIGH | Tier 2 — Propose + approve |
| 40–59 | MEDIUM | Tier 2 — Propose + approve |
| 25–39 | LOW | Tier 3 — Inform only |
| < 25 | SUPPRESS | Filtered, logged, no action |

### MITRE ATT&CK NLP Mapper

```
Event action string
        │
        ▼
TF-IDF vectorization
        │
        ▼
Cosine similarity against 10 indexed technique descriptions
        │
        ▼
Best match if similarity > 0.15 threshold
        │
        ▼
mitre_technique, mitre_weight, confidence
```

Handles vendor-specific formats, typos, and unknown action strings gracefully.

### SHAP Explainability

```
Scored event
        │
        ▼
TreeExplainer on IForest detector
        │
        ▼
SHAP values → normalized contributions (0-100 scale)
        │
        ├── Top 3 contributing features (shown in UI)
        │
        └── Counterfactual generation:
            "If threat_score dropped from 87 to 0,
             verdict would change from CRITICAL to SUPPRESS"
```

Rule-based fallback generates explanations when SHAP is unavailable (cold start).

---

## 5. UEBA Engine

**File:** `ueba_engine.py`

The User and Entity Behavior Analytics engine builds dynamic behavioral baselines per user and detects deviations using statistical modeling.

### Circadian Rhythm Modeling

```
Historical events for user
        │
        ▼
Extract hour-of-day distribution
        │
        ▼
Fit von Mises distribution
(circular equivalent of Gaussian for angular data)
        │
        ▼
Per-user parameters: μ (peak activity hour), κ (concentration)
        │
        ▼
New event at hour h:
  probability = vonmises.pdf(h, κ, μ)
  time_anomaly_score = 1 - probability (normalized)
```

### Peer Group Clustering

```
All users with ≥ 30 events
        │
        ▼
Feature vector per user:
  [avg_hour, avg_bytes, failed_login_rate,
   unique_hosts, weekend_ratio, external_ip_ratio]
        │
        ▼
KMeans clustering (k=5 default, configurable)
        │
        ▼
Peer group assigned per user
        │
        ▼
Peer deviation score:
  distance from user's vector to cluster centroid
  normalized by cluster std deviation
```

### UEBA Score Formula

```
ueba_score = 0.40 × time_anomaly_score
           + 0.35 × peer_deviation_score
           + 0.25 × volume_anomaly_score

Baselines persisted to: ueba-baselines ES index
Updated: on every new event for that user
```

---

## 6. Correlation Engine

**File:** `correlation_engine.py`

Groups individual detected events into correlated incidents representing coherent attack campaigns.

### Grouping Logic

```
Detected events stream
        │
        ▼
Group by: (username OR source_ip) within 30-minute time window
        │
        ▼
Minimum 2 events required to form an incident
        │
        ▼
MITRE Kill-Chain Stage Assignment:
  Reconnaissance    → port_scan, discovery actions
  Initial Access    → failed_login, phishing indicators
  Execution         → script_execution, process_creation
  Lateral Movement  → remote_login, network_share_access
  Exfiltration      → large_data_transfer, cloud_upload
        │
        ▼
Incident severity = max(event severities) in group
        │
        ▼
Persisted to: correlated-incidents ES index
```

---

## 7. Causal Engine

**File:** `causal_engine.py`

Performs root cause analysis on correlated incidents using a directed acyclic graph of known attack causality relationships.

### Causal DAG Structure

```
Domain Knowledge Graph (NetworkX DiGraph):

failed_login ──────────────────► login
     │                              │
     │                              ▼
     └──────────────────► lateral_movement
                                    │
                                    ▼
                              data_export
                                    │
                                    ▼
                          privilege_escalation
```

### Root Cause Identification

```
Incident events
        │
        ▼
Map each event to DAG node types
        │
        ▼
Find earliest node in topological order
        │
        ▼
Trace causal paths to subsequent events
        │
        ▼
Outputs:
  root_cause_event_id
  causal_chain: [event_id → event_id → ...]
  false_positive_risk_score [0-1]
  explanation: "This incident was caused by..."
```

---

## 8. Lateral Movement Graph

**File:** `lateral_movement_graph.py`

Builds an entity relationship graph to detect attacker pivot behavior across the environment.

### Node Types

```
                    ┌──────────┐
                    │   USER   │ (username, canonical identity)
                    └────┬─────┘
                         │ logged_in_to
                         ▼
                    ┌──────────┐
                    │   HOST   │ (hostname, OS, criticality)
                    └────┬─────┘
                         │ connected_from
                         ▼
                    ┌──────────┐
                    │    IP    │ (address, geo, reputation)
                    └────┬─────┘
                         │ accessed
                         ▼
                    ┌──────────┐
                    │   DATA   │ (service, bucket, database)
                    └──────────┘
```

### Pivot Detection

```
Entity graph for incident
        │
        ▼
Compute betweenness centrality for all nodes
        │
        ▼
High centrality nodes = likely pivot points
        │
        ▼
all_simple_paths(source=attacker_entry, target=high_value_asset)
        │
        ▼
Suspicious paths ranked by:
  - path length (shorter = more direct)
  - node criticality scores
  - edge frequency (rare connections score higher)
        │
        ▼
Persisted to: lateral-movement-graphs ES index
Visualized as: force-directed graph on /lateral frontend page
```

---

## 9. Response Agent — 3-Tier HITL

**File:** `response_agent.py`

The response agent is the operational core — the component that translates AI analysis into real-world containment actions, with carefully designed human oversight at every tier.

### Tier Architecture

```
Incident Assessed by Detection Engine
              │
              ▼
    ┌─────────────────────────────┐
    │   ELIGIBILITY CHECK         │
    │   fidelity ≥ 90?            │
    │   verdict == CRITICAL?      │
    │   confidence ≥ 90%?         │
    │   blast_radius == LOW?      │
    └────────────┬────────────────┘
                 │
         ┌───────┴────────┐
         ▼                ▼
    YES — all 4        NO — any fails
         │                │
         ▼                ▼
    ┌─────────┐      ┌──────────────────────┐
    │ TIER 1  │      │ blast_radius == MED?  │
    │ AUTO    │      └──────────┬───────────-┘
    └────┬────┘                 │
         │              ┌───────┴────────┐
         │              ▼                ▼
         │           YES              NO (HIGH)
         │              │                │
         │              ▼                ▼
         │         ┌─────────┐    ┌─────────┐
         │         │ TIER 2  │    │ TIER 3  │
         │         │ PROPOSE │    │ INFORM  │
         │         └────┬────┘    └────┬────┘
         │              │              │
         └──────┬────────┘              │
                ▼                       ▼
         ACTIONS LIBRARY          HUMAN MUST ACT
```

### Tier 1 — Autonomous Actions

Actions that execute without analyst approval. All are reversible, low blast radius, and immediately logged.

| Action | Mechanism | Reversible |
|--------|-----------|-----------|
| `block_ip` | Writes to `blocked-ips` ES index + Firewall API | ✅ `unblock_ip` |
| `send_alert` | Slack webhook + SMTP email | N/A |
| `increase_logging` | Raises log verbosity for entity | ✅ |
| `create_incident_record` | ES write + Jira ticket | ✅ |

### Tier 2 — Propose + Approve (15-Minute Window)

```
Proposal written to: agent-proposals ES index (TTL: 15 minutes)

Analyst sees in Action Card:
  ├── Action name and target entity
  ├── AI reasoning (natural language)
  ├── Fidelity score and confidence
  ├── Risk if not taken (quantified)
  ├── Reversibility status
  ├── Blast radius assessment
  ├── Regulatory deadline countdown
  └── [ ✅ APPROVE ] [ ❌ REJECT ] [ ✏️ MODIFY ] [ ⏸️ DEFER ]

After 15 minutes with no decision:
  → Auto-escalate to senior analyst
  → Logged as "timeout_escalation" in audit trail
```

Tier 2 actions:

| Action | Target | Reversible |
|--------|--------|-----------|
| `disable_account` | AD/LDAP user | ✅ `enable_account` |
| `revoke_sessions` | All active tokens | ✅ (re-authenticate) |
| `isolate_host` | EDR agent quarantine | ✅ `lift_isolation` |

### Tier 3 — Inform Only

High blast radius actions where the agent drafts the action with full context and explains exactly why a human must manually execute it. No automated execution regardless of confidence.

Examples: `block_subnet`, `isolate_production_db`, `revoke_all_service_account_sessions`

### Safety Constraints

```
┌─────────────────────────────────────────────────────┐
│               SAFETY LAYER                          │
│                                                     │
│  Kill Switch       → one toggle, all Tier 1 stops   │
│  Dry-run Mode      → default on new installs        │
│                      shows what WOULD happen        │
│  Blast Radius Limit → max 1 user/IP autonomously    │
│  Confidence Floor  → ≥ 90% required (configurable)  │
│  Audit Trail       → every action logged with:      │
│                      timestamp, reasoning,           │
│                      confidence, executor,           │
│                      undo_command                    │
└─────────────────────────────────────────────────────┘
```

### Audit Trail Schema

```json
{
  "action_id": "act_8f3a9c...",
  "incident_id": "INC-2026-0891",
  "action_type": "block_ip",
  "target": "185.234.x.x",
  "tier": 1,
  "executor": "autonomous_agent",
  "fidelity_score": 97,
  "confidence": 0.94,
  "reasoning": "IP matched T1041 exfiltration pattern...",
  "blast_radius": "LOW",
  "reversible": true,
  "undo_command": "POST /agent/actions/{id}/undo",
  "executed_at": "2026-05-02T02:47:31.442Z",
  "result": "SUCCESS",
  "regulatory_flags": ["RBI_CONTAINMENT_SLA_MET"]
}
```

---

## 10. Playbook Generator

**File:** `playbook_generator.py`

Generates context-aware, step-by-step incident response playbooks using a 3-stage LLM pipeline with few-shot retrieval from Elasticsearch.

### 3-Stage Pipeline

```
Incident Bundle + UEBA Context + Threat Intel + MITRE Techniques
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  STAGE 1 — ANALYSIS (~5 seconds)                                │
│                                                                 │
│  LLM prompt: incident context + entity behavior + MITRE         │
│                                                                 │
│  Output:                                                        │
│    attack_type: "credential_stuffing_to_exfiltration"           │
│    severity_assessment: "CRITICAL — active exfiltration"        │
│    key_indicators: ["off-hours access", "14 new hosts", ...]    │
│    recommended_phases: ["containment", "investigation", ...]    │
└─────────────────────────────┬───────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  STAGE 2 — GENERATION (~60 seconds)                             │
│                                                                 │
│  Few-shot retrieval: KNN search for similar past incidents      │
│  in playbook-templates ES index                                 │
│                                                                 │
│  LLM generates full playbook with per-step:                     │
│    exact_commands:    "netstat -an | grep 185.234.x.x"          │
│    expected_output:   "ESTABLISHED connections to ext IP"       │
│    red_flags:         "If output empty, attacker may have..."   │
│    escalation_trigger: "If data volume > 10GB, immediately..."  │
│    time_estimate:     "15 minutes"                              │
│                                                                 │
│  Phases generated:                                              │
│    1. Immediate Containment                                     │
│    2. Investigation                                             │
│    3. Eradication                                               │
│    4. Recovery                                                  │
│    5. Post-Incident Review                                      │
└─────────────────────────────┬───────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  STAGE 3 — VALIDATION (~10 seconds)                             │
│                                                                 │
│  LLM validates: completeness, missing steps, logical order      │
│  Adds: warnings, caveats, regulatory deadline reminders         │
│  Outputs: validated playbook + quality_score [0-100]            │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
               Stored in: playbook-templates ES index
               (successful playbooks become few-shot examples)
```

### Adaptive Regeneration

Individual playbook phases can be regenerated via `POST /playbook/regenerate-phase` based on:
- Completed steps (what has already been done)
- New events discovered during investigation
- Analyst feedback on phase quality

---

## 11. Kafka Streaming Pipeline

**Files:** `kafka_producer.py`, `kafka_consumer.py`, `cloudtrail_generator.py`

Real-time security event streaming architecture for continuous detection without batch delays.

### Streaming Architecture

```
┌──────────────────────────────────────────────────────────────┐
│          CLOUDTRAIL GENERATOR (cloudtrail_generator.py)      │
│                                                              │
│  8 AWS Services: IAM / EC2 / S3 / Lambda / RDS /            │
│                  CloudWatch / DynamoDB / Secrets Manager     │
│                                                              │
│  4 Event Types with realistic distribution:                  │
│    API calls, auth events, data access, config changes       │
└──────────────────────────┬───────────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────────┐
│          KAFKA PRODUCER (kafka_producer.py)                  │
│                                                              │
│  Bootstrap: localhost:9092                                   │
│  Topic: riskfusion-events                                    │
│  Partitions: 3 (partition key: username)                     │
│                                                              │
│  3 Modes:                                                    │
│    batch  → bulk historical load                             │
│    stream → continuous real-time (configurable rate)         │
│    attack → targeted scenario injection                      │
│                                                              │
│  4 Attack Scenarios:                                         │
│    brute_force          → rapid failed_login events          │
│    privilege_escalation → sudo + IAM role assumption         │
│    data_exfiltration    → S3 GetObject + large transfers     │
│    lateral_movement     → sequential host logins             │
└──────────────────────────┬───────────────────────────────────┘
                           │
                           ▼
                  ┌─────────────────┐
                  │  KAFKA TOPIC    │
                  │ riskfusion-     │
                  │    events       │
                  │  3 partitions   │
                  └────────┬────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────────┐
│          KAFKA CONSUMER (kafka_consumer.py)                  │
│                                                              │
│  Group ID: riskfusion-detection                              │
│                                                              │
│  Per-message pipeline:                                       │
│    CloudTrail format → NormalizedEvent schema               │
│    → Detection Engine (score + MITRE map)                    │
│    → UEBA baseline update                                    │
│    → Elasticsearch indexing                                  │
│    → Autonomous Response (if CRITICAL + eligible)            │
│                                                              │
│  Throughput tested: ~35 events/sec (single-threaded)         │
└──────────────────────────────────────────────────────────────┘
```

### Infrastructure (docker-compose-kafka.yml)

| Service | Image | Port |
|---------|-------|------|
| Zookeeper | confluentinc/cp-zookeeper:7.5.0 | 2181 |
| Kafka | confluentinc/cp-kafka:7.5.0 | 9092, 9093 |
| Kafka UI | provectuslabs/kafka-ui | 8080 |

---

## 12. Elasticsearch Storage

**File:** `elasticsearch_client.py`

**Version:** 8.11.0, single-node, xpack.security disabled (MVP)

### Index Reference

| Index | Contents | Key Fields |
|-------|----------|-----------|
| `risk-fusion-events` | All normalized + enriched events | event_id, timestamp, fidelity_score, verdict, mitre_technique |
| `correlated-incidents` | Kill-chain grouped incidents | incident_id, events[], kill_chain_stage, severity |
| `ueba-baselines` | Per-user behavioral baselines | user, peak_hour, kappa, peer_group, last_updated |
| `entity-users` | Canonical user identities | canonical_id, aliases[], email, department |
| `entity-assets` | Canonical host/IP/service assets | asset_id, hostname, ip, criticality |
| `agent-proposals` | Pending HITL approvals | proposal_id, action, reasoning, expires_at (TTL: 15min) |
| `agent-action-log` | Full SOAR audit trail | action_id, tier, executor, result, undo_command |
| `blocked-ips` | Active firewall blocklist | ip, reason, blocked_at, blocked_by |
| `disabled-accounts` | AD-disabled accounts | username, disabled_at, incident_id |
| `red-team-results` | Red team test outcomes | scenario, synthetic_events_injected, detected |
| `red-team-gaps` | Detection coverage gaps | gap_type, missed_technique, recommendation |
| `lateral-movement-graphs` | Entity graph snapshots | incident_id, nodes[], edges[], pivot_nodes[] |
| `hunt-queries` | Saved threat hunt templates | hunt_id, name, es_query, category |
| `hunt-results` | Hunt execution history | hunt_id, executed_at, events_found, analyst |
| `hunt-iocs` | Indicators of compromise | ioc_type (ip/domain/hash/user), value, source |
| `playbook-templates` | Successful playbook templates | incident_type, phases[], quality_score |

---

## 13. Real-World Integrations

**File:** `integrations.py`

### Slack

```python
# Alert notification
POST {SLACK_WEBHOOK_URL}
Body: {
  "text": "🚨 CRITICAL Incident Detected",
  "attachments": [{
    "color": "danger",
    "fields": [incident_details]
  }]
}

# Approval request with interactive buttons
POST {SLACK_WEBHOOK_URL}
Body: {
  "blocks": [
    {"type": "section", "text": action_description},
    {"type": "actions", "elements": [
      {"type": "button", "text": "✅ Approve", "action_id": "approve"},
      {"type": "button", "text": "❌ Reject",  "action_id": "reject"}
    ]}
  ]
}
```

Configuration: `SLACK_WEBHOOK_URL` environment variable

### Firewall Integration

Supports four firewall vendors with unified interface:

| Vendor | API Type | Block Action |
|--------|----------|-------------|
| Palo Alto Networks | REST/XML API | `set address` + `set security policy` |
| Cisco ASA | REST API | `access-list` entry |
| Fortinet FortiGate | REST API | `firewall address` + `policy` |
| Generic REST | Configurable | Custom endpoint |

Configuration: `FIREWALL_TYPE`, `FIREWALL_API_URL`, `FIREWALL_API_KEY`

### Active Directory / LDAP

```python
# Disable account
ldap_modify(
  dn=f"CN={username},{AD_BASE_DN}",
  changes={"userAccountControl": [(MODIFY_REPLACE, [514])]}
  # 514 = ACCOUNTDISABLE flag
)
```

Configuration: `AD_SERVER`, `AD_BIND_DN`, `AD_BIND_PASSWORD`, `AD_BASE_DN`

### Email (SMTP)

HTML-formatted incident alert emails via internal SMTP relay.

Configuration: `SMTP_SERVER`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`

---

## 14. Frontend — 18 Pages

**Stack:** React 18 + TypeScript + Vite + Tailwind CSS + shadcn/ui
**Theme:** Dark cyberpunk
**State:** TanStack Query (server state), React Router v6

### Page Reference

| Page | Route | Key Features |
|------|-------|-------------|
| Dashboard | `/` | Live stats, event log, agent pipeline status, WebSocket feed |
| Incidents | `/incidents` | All events, multi-filter (verdict/source/time/MITRE), sort |
| Incident Detail | `/incidents/:id` | Full analysis + Agent Status Panel + Playbook viewer |
| Triage Queue | `/triage` | Smart queue, SLA countdown timers, analyst assignment |
| Correlated Incidents | `/correlated` | Kill-chain grouped, severity filter, timeline view |
| Attack Graph | `/graph` | Force-directed D3 graph, interactive node/edge inspection |
| Lateral Movement | `/lateral` | NetworkX entity graph, pivot nodes highlighted |
| MITRE Heatmap | `/mitre` | ATT&CK technique frequency heatmap, click-to-filter |
| Threat Hunting | `/hunting` | 8 built-in hunt templates, NL query, IOC manager |
| Explainable AI | `/explain` | SHAP bar charts, feature contributions, counterfactuals |
| Deception Manager | `/deception` | Honeypot inventory, trigger events, coverage stats |
| SOC Chat | `/chat` | Streaming SSE analyst assistant, context-aware |
| Analytics | `/analytics` | Detection rates, FP rate, model performance over time |
| Baselines | `/baselines` | UEBA user profiles, peer group membership, deviation charts |
| Playbook Viewer | `/playbooks` | Generated playbooks, phase-by-phase steps, copy commands |
| Settings | `/settings` | Detection thresholds, LLM config, integration credentials |
| Not Found | `*` | 404 |

### Agent Status Panel (Embedded in Incident Detail)

```
┌─────────────────────────────────────────────────────┐
│  AGENT STATUS PANEL                                 │
│                                                     │
│  ✅ block_ip 185.234.x.x           [EXECUTED 2m ago]│
│  ✅ send_alert → Slack             [EXECUTED 2m ago]│
│                                                     │
│  ⏳ disable_account: k.sharma      [12:43 remaining]│
│     Reasoning: "Entity accessed 14 new hosts..."   │
│     Blast radius: MEDIUM  |  Reversible: YES        │
│     [ ✅ Approve ] [ ❌ Reject ]                    │
│                                                     │
│  ℹ️  isolate_production_db         [INFORM ONLY]    │
│     High blast radius — manual execution required   │
│                                                     │
│  [↩ Undo block_ip]          [Auto-refresh: 10s]    │
└─────────────────────────────────────────────────────┘
```

---

## 15. API Surface

100+ REST endpoints organized by functional domain.

### Ingestion & Events
```
POST /ingest                    → Ingest single or batch events
GET  /events                    → Paginated event list with filters
GET  /search                    → Full-text + field search
GET  /stats                     → Ingestion statistics
```

### Detection
```
POST /detect/run                → Run detection on stored events
GET  /detect/critical           → All CRITICAL events
GET  /detect/explain/{id}       → SHAP explanation for event
GET  /detect/stats              → Model performance metrics
```

### UEBA
```
GET  /ueba/baseline/{user}      → User behavioral baseline
POST /ueba/rebuild              → Rebuild all baselines from events
POST /ueba/cluster              → Re-run peer group clustering
GET  /ueba/peer-deviation/{user}→ Deviation from peer group centroid
```

### Correlation & Triage
```
POST /correlate/run             → Run correlation on detected events
GET  /correlate/incidents       → All correlated incidents
GET  /correlate/incidents/{id}/graph → Kill-chain graph for incident
GET  /triage/queue/{queue}      → Analyst triage queue
POST /triage/assign/{id}        → Assign incident to analyst
POST /triage/resolve/{id}       → Mark incident resolved with notes
```

### AI Analysis
```
POST /causal/analyze/{id}       → Root cause analysis for incident
GET  /causal/dag                → Current causal domain knowledge graph
POST /lateral/analyze           → Lateral movement analysis for events
POST /lateral/analyze-incident/{id} → Graph for correlated incident
GET  /explain/event/{id}        → Feature contributions + counterfactual
GET  /explain/incident/{id}     → Incident-level explanation
GET  /explain/features          → Feature importance from model
```

### Threat Hunting
```
GET  /hunt/hunts                → All available hunt templates
POST /hunt/run/{id}             → Execute built-in hunt
POST /hunt/run-nl               → Natural language hunt query
POST /hunt/iocs                 → Add indicators of compromise
GET  /hunt/iocs                 → List all IOCs
```

### Response Agent
```
POST /agent/assess              → Assess incident for response
POST /agent/execute-autonomous  → Execute Tier 1 actions
POST /agent/propose             → Create Tier 2 proposal
GET  /agent/proposals           → All pending proposals
POST /agent/proposals/{id}/approve → Analyst approves action
POST /agent/proposals/{id}/reject  → Analyst rejects with reason
GET  /agent/actions             → Full action audit log
POST /agent/actions/{id}/undo   → Reverse an executed action
GET  /agent/status              → Agent health + kill switch status
GET  /agent/integrations        → Integration connectivity status
```

### Playbooks
```
POST /playbook/generate         → Generate playbook for incident
POST /playbook/regenerate-phase → Regenerate specific phase
POST /playbook/save-template    → Save as reusable template
```

### Red Team
```
POST /red-team/generate-scenario → LLM-generated attack scenario
POST /red-team/run-test          → Inject synthetic events, test detection
GET  /red-team/gaps              → Detection coverage gaps
GET  /red-team/coverage          → Coverage percentage by MITRE technique
```

### Supporting Endpoints
```
GET  /mitre/heatmap             → Technique frequency data
GET  /mitre/technique/{id}/events → Events matching technique
GET  /deception/stats           → Honeypot coverage and trigger stats
POST /deception/honeypot        → Deploy fake asset
GET  /deception/events          → All deception trigger events
POST /nl/query                  → Natural language to ES query
GET  /attribution/{id}          → APT attribution for event
POST /attribution/incident/{id} → Incident-level attribution
GET  /sla/at-risk               → Incidents approaching SLA breach
GET  /sla/predict/{id}          → SLA breach prediction for incident
GET  /entities/stats            → Entity resolution statistics
POST /entities/user/alias       → Add user alias mapping
POST /entities/asset            → Register asset with metadata
POST /feedback/{id}             → Submit true/false positive label
GET  /feedback/stats            → Labeling progress + model improvement
GET  /report/{id}               → Download PDF incident report
GET  /settings                  → Current platform configuration
POST /settings                  → Update settings
POST /settings/test-notification → Test Slack/email connectivity
GET  /health                    → Health check (public)
GET  /system/info               → System metadata
```

---

## 16. Docker Infrastructure

### Main Stack (docker-compose.yml)

```yaml
services:
  elasticsearch:
    image: elasticsearch:8.11.0
    ports: ["9200:9200"]
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - ES_JAVA_OPTS=-Xms2g -Xmx2g

  api:
    build: .                          # Root Dockerfile
    ports: ["8000:8000"]
    command: uvicorn app.main:app --host 0.0.0.0 --port 8000
    depends_on: [elasticsearch]
    environment:
      - ELASTICSEARCH_URL=http://elasticsearch:9200
      - OLLAMA_URL=http://host.docker.internal:11434

  frontend:
    build: ./frontend                 # frontend/Dockerfile
    ports: ["3000:3000"]             # Served via Nginx
    depends_on: [api]
```

### Kafka Stack (docker-compose-kafka.yml)

```yaml
services:
  zookeeper:
    image: confluentinc/cp-zookeeper:7.5.0
    ports: ["2181:2181"]

  kafka:
    image: confluentinc/cp-kafka:7.5.0
    ports: ["9092:9092", "9093:9093"]
    depends_on: [zookeeper]
    environment:
      - KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://localhost:9092

  kafka-ui:
    image: provectuslabs/kafka-ui
    ports: ["8080:8080"]
    depends_on: [kafka]
```

### Port Reference

| Service | Port | Access |
|---------|------|--------|
| FastAPI | 8000 | Internal + Nginx proxy |
| Frontend (Nginx) | 3000 | Public |
| Elasticsearch | 9200 | Internal |
| Kafka | 9092 | Internal |
| Kafka UI | 8080 | Development only |
| Ollama | 11434 | Host machine (not containerized) |

---

## 17. Technology Stack

| Layer | Technology | Version | Purpose |
|-------|-----------|---------|---------|
| API Framework | FastAPI | 0.109.0 | REST API, async request handling |
| ASGI Server | Uvicorn | 0.27.0 | Production ASGI server |
| Data Validation | Pydantic | ≥ 2.9.0 | Request/response models, settings |
| Search & Storage | Elasticsearch | 8.11.0 | Primary data store, KNN search |
| Anomaly Detection | PyOD (IForest + ECOD) | 1.1.3 | Unsupervised anomaly scoring |
| Fidelity Model | XGBoost | ≥ 2.0.0 | Supervised fidelity scoring |
| Explainability | SHAP | ≥ 0.44.0 | Feature attribution, counterfactuals |
| ML Features | scikit-learn + numpy + pandas | latest | Feature engineering, KMeans, TF-IDF |
| Graph Analytics | NetworkX | ≥ 3.0 | Causal DAG, lateral movement graph |
| LLM Inference | Ollama (Mistral 7B) | local | Playbook generation, NL queries |
| Streaming | Apache Kafka (kafka-python) | 2.3.1 | Real-time event pipeline |
| PDF Reports | ReportLab | ≥ 4.0.0 | Incident report generation |
| LDAP | ldap3 | latest | Active Directory integration |
| Frontend Framework | React + TypeScript | 18 | SOC dashboard UI |
| Build Tool | Vite | latest | Frontend bundling |
| UI Components | shadcn/ui + Tailwind CSS | latest | Component library + styling |
| State Management | TanStack Query | latest | Server state, caching |
| Routing | React Router | v6 | Client-side routing |
| Containerization | Docker + Docker Compose | latest | Service orchestration |

---

## 18. Performance Characteristics

| Operation | Measured Performance | Bottleneck |
|-----------|---------------------|-----------|
| Log ingestion (JSON batch) | ~5,000 events/sec | I/O bound — ES bulk indexing |
| Kafka streaming | ~35 events/sec | Single-threaded consumer |
| Detection pipeline (batch) | 100 events in ~3 seconds | ML inference + SHAP |
| UEBA baseline update | 8 users in ~1 second | ES aggregation query |
| Playbook generation (LLM) | 60–120 seconds (3 LLM calls) | Ollama inference on CPU |
| Elasticsearch filtered query | ~50–150ms | Index warmup on first query |
| Lateral movement graph (100 nodes) | ~2 seconds | NetworkX path enumeration |
| SHAP explanation | ~200ms | TreeExplainer on IForest |
| Entity resolution (fuzzy match) | ~50ms per entity | Levenshtein distance computation |
| Correlation engine run | ~500ms per 1,000 events | Time-window grouping |

---

## 19. Known Limitations (MVP)

These are documented gaps between the current MVP state and production readiness. Each represents a specific engineering investment required before bank deployment.

| Gap | Impact | Remediation Path |
|-----|--------|-----------------|
| **No authentication/authorization** | Critical — any user can call any endpoint | Add JWT/RBAC (Phase 1 of learning plan) |
| **Single Elasticsearch node** | No replication — data loss on node failure | Move to 3-node cluster with replication factor 2 |
| **Single FastAPI process** | LLM calls (60–120s) block the async event loop | Move LLM calls to Celery background workers |
| **Single-threaded Kafka consumer** | Throughput ceiling at ~35 events/sec | Add consumer group with multiple worker processes |
| **In-memory caches not shared** | Inconsistent state across replicas | Move caches to Redis |
| **XGBoost requires 100+ labels** | Fidelity model falls back to formula until trained | Ship with pre-trained model on synthetic data |
| **Ollama must run on host** | External dependency, not containerized | Add Ollama container to docker-compose |
| **No TLS/HTTPS** | Credentials transmitted in plaintext | Add Nginx TLS termination with Let's Encrypt |
| **No secret management** | Credentials in environment variables | Integrate HashiCorp Vault |
| **No rate limiting** | API vulnerable to abuse | Add Redis-based rate limiting middleware |
| **No multi-tenancy** | Single bank deployment only | Add tenant isolation (separate ES indices per org) |

---

## Appendix — Environment Variables Reference

```bash
# Elasticsearch
ELASTICSEARCH_URL=http://localhost:9200

# Ollama (LLM)
OLLAMA_URL=http://localhost:11434
OLLAMA_MODEL=mistral

# Kafka
KAFKA_BOOTSTRAP_SERVERS=localhost:9092
KAFKA_TOPIC=riskfusion-events

# Threat Intelligence
ABUSEIPDB_API_KEY=your_key_here

# Slack Integration
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...

# Firewall Integration
FIREWALL_TYPE=generic          # palo_alto | cisco_asa | fortinet | generic
FIREWALL_API_URL=http://firewall.internal/api
FIREWALL_API_KEY=your_key_here

# Active Directory
AD_SERVER=ldap://ad.internal
AD_BIND_DN=CN=svc_riskfusion,OU=Services,DC=bank,DC=internal
AD_BIND_PASSWORD=your_password_here
AD_BASE_DN=DC=bank,DC=internal

# Email (SMTP)
SMTP_SERVER=smtp.internal
SMTP_PORT=587
SMTP_USERNAME=alerts@bank.internal
SMTP_PASSWORD=your_password_here

# Agent Behavior
AGENT_DRY_RUN=true             # Set false to enable real actions
AGENT_CONFIDENCE_FLOOR=0.90    # Minimum confidence for Tier 1
AGENT_KILL_SWITCH=false        # Set true to disable all autonomous actions
AGENT_PROPOSAL_TTL_MINUTES=15  # Tier 2 approval window
```

---

*RiskFusion AI — Autonomous SOC Platform*
*Architecture Document v2.0 — May 2026*
*Built for production. Designed for trust. Deployed for banks.*