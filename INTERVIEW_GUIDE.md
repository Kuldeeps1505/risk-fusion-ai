# RiskFusion AI — Interview Preparation Guide

> **Purpose:** Everything you need to explain this project in an interview and answer follow-ups
> without getting caught out. Read the **Honesty Ledger (§2) first and memorize it** — it is the
> difference between sounding senior and sounding like you're reciting marketing.
>
> 📘 **Companion: `INTERVIEW_DEEP_DIVE.md`** — the full drill. Every question
> from screening to staff level, all the design trade-offs (ES vs ClickHouse,
> Kafka vs Kinesis, local LLM vs API, multi-agent vs single prompt…), how the
> project maps to real-world deployment, how it honestly compares to Splunk /
> Chronicle / Elastic Security, behavioural answers, interviewer traps, and a
> 12-question final drill. **Use this doc to revise; use that one to practise.**
>
> **Golden rule:** Never oversell. When you describe the *real* thing accurately *and* volunteer its
> limitation, you sound like an engineer. When you repeat a doc claim the code doesn't back, and the
> interviewer opens the file, you're done. This guide is written to the **code as it actually runs.**

---

## 1. The Pitch (memorize three lengths)

**One sentence:**
> "RiskFusion AI is a full-stack, event-driven security operations platform: it ingests security logs, scores them for threat with an ML ensemble plus behavioral analytics, correlates related events into multi-stage attack incidents, and drafts autonomous response actions with human-in-the-loop approval — all self-hosted and cost-free."

**30 seconds:**
> "It's a SOC (Security Operations Center) platform I built end-to-end — React/TypeScript frontend, FastAPI/Python backend, Elasticsearch for storage, Kafka for streaming. The pipeline does unsupervised anomaly detection with Isolation Forest and ECOD, behavioral baselining with UEBA, maps activity to the MITRE ATT&CK framework, and combines those into a single 'fidelity' threat score. High-fidelity events get correlated into attack-chain incidents, and an agent proposes response actions across a three-tier autonomous / approve / inform framework. It also generates NIST incident-response playbooks with a local LLM."

**2 minutes** — add: the data flow (ingest → detect → correlate → respond → playbook), the ML depth (conformal prediction for uncertainty, ADWIN drift detection, SHAP explainability, von Mises circadian modeling), the streaming architecture (Kafka topic, consumer pipeline), and honestly frame the current stage: "It's a research-grade portfolio platform — the ML and orchestration are real; the enforcement actions and cloud integrations are simulated with a clean seam for real connectors, and I'm now hardening it (auth, tests, real AWS enforcement) in what I'm calling Phase 4."

---

## 2. The Honesty Ledger — What's Real vs Fallback vs Simulated

**This is the most important table in the doc.** For each item: what you can truthfully claim, and the caveat to volunteer *before* they ask.

| Feature | Status | What you can honestly say | The caveat to volunteer |
|---|---|---|---|
| **Anomaly detection** | ✅ **Real** | "PyOD Isolation Forest + ECOD ensemble, scores normalized and averaged." | Docstrings say "COPOD" but the code actually uses **ECOD** — say ECOD. Unsupervised, `contamination=0.05` is an assumption. |
| **Feature engineering** | ✅ **Real** | "16 features incl. cyclical time encoding (sin/cos of hour and day), threat-intel score, MITRE weight." | — |
| **Fidelity score** | ⚠️ **Formula by default; XGBoost when bootstrapped** | "Weighted composite of anomaly + MITRE + UEBA + source reliability; upgrades to an XGBoost regressor once ≥100 events accumulate." | The XGBoost 'labels' are the **formula's own output** (self/weak-labels), not analyst ground truth — so it's *smoothing the formula*, not learning from truth. Default runtime is the **formula**. |
| **Explainability (SHAP)** | ⚠️ **Real if `shap` installed, else rule-based** | "SHAP TreeExplainer on the model for per-feature attributions." | Counterfactuals are a **heuristic** (flip features to safe values, subtract points), not true optimization. |
| **UEBA** | ✅ **Real, genuinely good** | "Per-user EMA baselines in ES, von Mises circadian modeling, k-means peer-group deviation." | New users get a neutral 30.0 until history builds. |
| **MITRE mapping (SecBERT)** | ⚠️ **Real only if transformers/torch present, else TF-IDF** | "Semantic mapping via SecBERT embeddings + cosine similarity." | Silently **falls back to TF-IDF** (or hash-based vectors in RAAD) if the model isn't installed/downloaded. The "94% vs 71%" figure in the docstring is an **example comment, not a measured result**. |
| **MITRE catalog (dynamic)** | ✅ **Real** | "Loads the **full ATT&CK Enterprise catalog — 697 techniques (475 sub-techniques) across 15 tactics** — from the official STIX 2.1 bundle, cached locally; danger weights are **derived from each technique's tactic** via one documented rubric instead of hand-typed constants." | Unknown actions previously returned `T0000/Unknown` at a flat 0.5 weight; now they resolve against the real catalog. **Resolution is TF-IDF, so it's ~half right on hard cases** (`kerberoasting`→T1558.003 ✅, but `ransomware_encryption`→"Selective Exclusion" ✗) — that gap is exactly what SecBERT would close. Legacy actions are alias-pinned, so **zero behaviour change** for them. |
| **Conformal prediction** | ⚠️ **Real code, heuristic fallback by default** | "MAPIE conformal regressor for 90%-coverage uncertainty intervals; wide intervals force human review." | Needs ≥50 calibration samples + trained XGBoost; **default runtime uses a heuristic interval**. |
| **RAAD (retrieval-augmented)** | ⚠️ **Real ES KNN; embedding quality depends on SecBERT** | "Encodes events, KNN-searches a known-attack-pattern index in ES, boosts fidelity on match." | Without SecBERT it uses a **hash-based pseudo-embedding** — retrieval is then not truly semantic. |
| **Drift detection (ADWIN)** | ✅ **Real, from scratch** | "Pure-Python ADWIN with Hoeffding-bound windowing on fidelity/anomaly/high-fidelity-rate." | Genuinely solid — no caveat needed. One of your strongest talking points. |
| **Correlation / kill-chain** | ✅ **Real** | "Three-pass: cross-user IP, per-user kill-chain stage progression, high-fidelity singletons." | Rule-based (deterministic), not ML — which is *correct* for correlation. |
| **Causal engine** | ⚠️ **Expert DAG, not learned** | "NetworkX causal DAG; path strength = product of edge weights; identifies root cause." | It's a **curated expert graph**, not causal discovery/ML. Don't call it "causal ML." |
| **Autonomous response** | 🟡 **SIMULATED** | "Three-tier agent (autonomous / approve / inform) with full audit trail, proposals, undo commands, kill switch, dry-run default." | `block_ip`/`disable_account` **write to ES indices** a connector *would* read; `isolate_host`, `revoke_sessions`, `increase_logging` are **no-op stubs** ("would isolate…"). Real enforcement is the Phase 4 AWS work. **Say "simulated SOAR with a real integration seam."** |
| **Playbook generation** | ✅ **Real (Ollama), with fallback** | "Local Mistral 7B via Ollama, multi-stage analyze→generate→validate with an LLM-as-judge pass, NIST SP 800-61 structure." | Falls back to a **static template** if Ollama is down. (Minor: `_call_ollama` is defined twice — the second wins.) |
| **Kafka streaming** | ⚠️ **Real client, synthetic data** | "kafka-python producer/consumer, topic `riskfusion-events`, partition-by-user for ordering, `acks=all`, full detection pipeline in the consumer." | Events come from a **mock CloudTrail generator**, not a real AWS feed (yet — Phase 4). |
| **Auth / security** | ❌ **NONE** | *(Don't claim any.)* | **All 140 endpoints are open; CORS only.** This is the #1 known gap. Have the Phase 4 fix ready (JWT + RBAC). Owning this is a *strength*. |
| **Frontend** | ✅ **Real, fully API-driven** | "17 pages, React Query against the live API, React Flow graphs, Recharts." | `mockData.ts` exists but is **unused dead code** — the UI is wired to the real backend. |

**How to use this in the room:** lead with the ✅ items, describe ⚠️ items *with their fallback*, and frame 🟡/❌ as "known, scoped, and here's my plan." That posture reads as senior.

---

## 3. Architecture & Data Flow

### 3.1 Stack (and why each choice)

| Layer | Tech | Why (your answer if asked "why X?") |
|---|---|---|
| Frontend | React 18 + TypeScript + Vite 6 | Vite for fast HMR; TS for type-safety across a large API surface. |
| Data layer (FE) | **TanStack React Query** | Server-cache + background refetch; avoided Redux because the state is mostly server state, not client state. |
| Graphs | **React Flow (@xyflow/react)** | Attack graph + lateral-movement visualization. |
| Charts | Recharts | Composable, declarative. |
| Backend | **FastAPI + Uvicorn** | Async, Pydantic validation, auto OpenAPI docs, Python = ML ecosystem. |
| Store | **Elasticsearch 8.11** | Full-text + aggregations + KNN vector search in one engine — ideal for security log analytics. |
| ML | PyOD, scikit-learn, XGBoost, SHAP | PyOD for outlier ensembles; XGBoost for the learned fidelity model; SHAP for explainability. |
| NLP | SecBERT via sentence-transformers | Domain-tuned embeddings for MITRE semantic matching. |
| Uncertainty | MAPIE | Conformal prediction = distribution-free coverage guarantee. |
| Streaming | **Apache Kafka** (kafka-python) | Decouple ingestion from processing; replay; back-pressure; horizontal consumers. |
| LLM | **Ollama + Mistral 7B** | Local, offline, air-gapped, zero cost — important for a security tool. |
| Graph algos | NetworkX | Lateral-movement paths, causal DAG. |

### 3.2 End-to-end data flow (know this cold)

```
Log file (CSV/JSON/Syslog)  ──►  POST /ingest  ──►  parsers.py  ──►  NormalizedEvent[]
                                                                          │  bulk index
                                                                          ▼
                                                          Elasticsearch: risk-fusion-events
                                                                          │
                                              POST /detect/run  (or Kafka consumer per-batch)
                                                                          ▼
   Feature extraction (16 features)
        ├─ IForest + ECOD ensemble ──► anomaly_score (0–100)
        ├─ UEBA baseline (EMA + von Mises) ──► ueba_score (0–100)
        ├─ MITRE mapping (SecBERT/TF-IDF) ──► technique + weight
        ├─ Threat intel (AbuseIPDB) ──► threat_score
        └─ RAAD KNN retrieval ──► signature_boost
                                          ▼
   Fidelity = formula (default) OR XGBoost  ──►  fidelity_score (0–100)
                                          ▼
   Verdict: CRITICAL ≥75 / HIGH ≥60 / MEDIUM ≥40 / LOW ≥25 / SUPPRESS <25
                                          ▼
   Conformal interval (uncertainty) ──► wide interval forces Tier-2 review
                                          ▼
   UEBA baselines updated (EMA)  +  ADWIN drift check
                                          ▼
   Correlation engine (3 passes) ──► correlated-incidents (kill-chain)
                                          ▼
   Response agent assess ──► Tier 1 auto / Tier 2 approve / Tier 3 inform  (SIMULATED)
                                          ▼
   Analyst opens incident ──► Generate Playbook (Ollama) ──► 5-phase NIST playbook
```

**Elasticsearch indices to name-drop:** `risk-fusion-events`, `ueba-baselines`, `ueba-peer-groups`, `correlated-incidents`, `threat-intel-cache`, `agent-proposals`, `agent-action-log`, `blocked-ips`, `disabled-accounts`, `drift-events`, `playbook-templates`.

---

## 4. Subsystem Deep-Dives (with interview Q&A)

For each: **what it is → how it works → likely question → your answer.**

### 4.1 Ingestion & Parsing
- Parses CSV, JSON (array or newline-delimited), and Syslog into a normalized event schema (`event_id`, `timestamp`, `user`, `action`, `severity`, `source_ip`, `hostname`, `raw_log`).
- On ingest, public source IPs are enriched via **AbuseIPDB** (cached 24h in ES); private IPs skip the API.
- **Q: "How do you handle malformed logs?"** → "Parser factory per format; unparseable lines are preserved in `raw_log`. In Phase 4 I'm adding a Kafka dead-letter topic so parse failures aren't silently dropped."

### 4.2 Anomaly Detection (the ML core)
- **16-feature** matrix per event, including **cyclical encoding** (`hour_sin/cos`, `day_sin/cos`) so 23:00 and 01:00 are correctly "close."
- **Ensemble:** PyOD **IsolationForest** (`contamination=0.05`, 100 trees) + **ECOD**. Each model's `decision_scores_` is **min-max normalized to 0–100** and **averaged**. Ensembling reduces false positives (~30%) because an event must look anomalous to *both* models.
- **Q: "Explain Isolation Forest."** → "Unsupervised. Builds random trees by picking a random feature and a random split. Anomalies get isolated in *fewer* splits because they're far from the mass of data, so a shorter average path length = more anomalous. It's O(n log n) and makes no distributional assumption."
- **Q: "Why ECOD too?"** → "ECOD (Empirical-CDF Outlier Detection) is parameter-free and models each feature's tail probability, catching different anomalies than the tree-based IForest. Averaging two diverse detectors is more robust than either alone."
- **Q: "Weakness?"** → "It's unsupervised and `contamination` is a guess — set it wrong and you over- or under-flag. And with limited features it can't tell a legitimate after-hours admin from an attacker. That's *why* I layer UEBA and MITRE on top rather than trusting anomaly score alone."

### 4.3 The Fidelity Score (know one worked example by heart)
- **Formula (default runtime):**
  `fidelity = anomaly*0.30 + mitre_weight*100*0.25 + ueba*0.25 + source_reliability*100*0.20`
- **Worked example** — failed login, external IP, 3am, user who never works nights, from SIEM:
  - anomaly = 78, mitre_weight = 0.70→70, ueba = 85, source = 0.90→90
  - `78*0.30 + 70*0.25 + 85*0.25 + 90*0.20 = 23.4 + 17.5 + 21.25 + 18 = 80.15` → **CRITICAL**
- **The XGBoost upgrade (be honest):** once ≥100 events accumulate, an `XGBRegressor` (200 trees, depth 4, ~11 features with interaction terms) replaces the formula. **But** its training targets are the formula's own scores — so it's *learning to smooth/generalize the heuristic*, not learning from analyst-labeled truth. "To make it truly learned I'd need a labeled feedback loop — which is exactly what my `feedback_engine` active-learning piece is for."
- **Q: "Why a weighted formula and not just ML?"** → "Cold-start. With no labels, a transparent, explainable weighted score is defensible and lets analysts trust it. The ML layer earns its place only once there's data to learn from."

### 4.4 UEBA (User & Entity Behavior Analytics) — a strong section, lean in
- Per-user baseline stored in ES, updated with **EMA** (α=0.15, confidence-weighted so heavy users drift slower). Tracks: 24-bucket hour distribution, action frequencies, external-IP rate, weekend rate, known-IP set.
- **Circadian modeling:** fits a **von Mises distribution** (the circular analog of a Gaussian) to a user's active hours — computes circular mean μ and concentration κ via the Mardia–Jupp approximation, scores new activity by von Mises log-likelihood.
- **Peer groups:** **k-means** clusters users; flags deviation from the cluster centroid ("you're behaving unlike your peers").
- **Q: "Why EMA over a running average?"** → "O(1) memory — I store only the current baseline, not history — and it lets old behavior fade at a controlled rate, so an attacker can't instantly 'normalize' a compromised account with one normal login."
- **Q: "Why von Mises?"** → "Hours are circular; a normal distribution wrongly treats 23:00 and 00:00 as far apart. Von Mises is the right distribution on a circle."

### 4.5 MITRE ATT&CK Mapping
- Maps each event's `action` to a MITRE technique ID + tactic + danger weight. **SecBERT** (domain BERT) embeddings + cosine similarity when available; **TF-IDF cosine** fallback otherwise.
- **Q: "What's MITRE ATT&CK?"** → "A public knowledge base of real-world adversary tactics and techniques — e.g., T1110 Brute Force, T1041 Exfiltration. Mapping events to it gives analysts a shared language and lets me weight techniques by danger."
- **Honest caveat:** "The semantic SecBERT path only runs if transformers + torch are installed and the model downloads; otherwise it's TF-IDF. I don't claim the SecBERT accuracy numbers because I haven't run that eval in this repo."

### 4.6 Conformal Prediction (uncertainty)
- **MAPIE** wraps the fidelity model to output a **prediction interval with 90% coverage** (α=0.1). A wide interval means "the model is unsure" → forces the incident to **Tier-2 human review**.
- **Q: "What's conformal prediction?"** → "A distribution-free way to get calibrated uncertainty: instead of a point score it gives an interval guaranteed (under exchangeability) to contain the true value X% of the time. I use interval *width* as a 'route to a human' signal."
- **Caveat:** "It needs ≥50 calibration samples and the trained model; before that it's a heuristic interval. The plumbing is fully wired end-to-end though."

### 4.7 Drift Detection (ADWIN) — solid, no caveats
- **From-scratch pure-Python ADWIN** (Adaptive Windowing): keeps a window of recent values, and when a **Hoeffding-bound test** (`ε = sqrt((1/2m)·ln(4n/δ))`, δ=0.002) shows two sub-windows have different means, it flags drift and shrinks the window. Runs 3 detectors (fidelity, anomaly, high-fidelity-rate).
- **Q: "Why does drift matter here?"** → "Attack patterns and normal behavior both change. If my score distribution shifts, my thresholds and baselines may be stale. ADWIN tells me *when* to retrain/recalibrate instead of on a fixed schedule."

### 4.8 Correlation & Kill-Chain
- **Three passes:** (1) same source IP touching multiple users (cross-user), (2) per-user **kill-chain** stage progression RECON→EXPLOIT→LATERAL→EXFIL within time windows, (3) high-fidelity singletons not already grouped. Produces parent **incidents**.
- **Q: "Why rule-based, not ML?"** → "Correlation is about *explainable grouping* — an analyst must see *why* five alerts are one incident. Deterministic kill-chain logic is auditable; ML clustering here would be a black box for no benefit."

### 4.9 Causal Engine
- NetworkX **DiGraph** of curated causal edges; for an incident it finds the causal path, computes **path strength = product of edge weights**, identifies the **root cause** (no causal predecessor), and a false-positive risk = `1 − strength`.
- **Be precise:** "It's an *expert-authored* causal DAG encoding domain knowledge — not learned causal discovery. It's reasoning over a knowledge graph, and I'd call it that, not 'causal ML.'"

### 4.10 Autonomous Response (the SOAR) — handle with care
- **3-tier framework:** Tier 1 autonomous (fidelity ≥90 + CRITICAL + confidence ≥0.9 + explicitly enabled), Tier 2 propose-and-approve (15-min proposal window in ES), Tier 3 inform-only (e.g., production DB → never auto-act).
- **Safety, all real:** dry-run default, kill switch, per-action undo command, full audit trail in `agent-action-log`, blast-radius limits.
- **The honest core:** "The *decision framework, proposal lifecycle, and audit trail are real*. The *enforcement is simulated* — `block_ip` writes to a `blocked-ips` ES index that a firewall connector would read; a few actions are stubs. I deliberately built a clean integration seam. Phase 4 makes one action genuinely real on AWS — the agent modifies a real Network ACL to block an IP, verifies it, and auto-rolls-back on false-positive."
- **Q: "Isn't auto-remediation dangerous?"** → "Yes — that's why the default is dry-run, autonomous is off unless explicitly enabled, only high-confidence low-blast-radius actions are Tier 1, everything's reversible with an undo command, and there's a kill switch. Human-in-the-loop is the whole point of the middle tier."

### 4.11 Playbook Generation
- **Ollama + Mistral 7B**, streaming, multi-stage (analyze → generate → validate) with an **LLM-as-judge** revision pass, producing a 5-phase **NIST SP 800-61** playbook (Containment → Investigation → Eradication → Recovery → Post-Incident) grounded in the incident's actual IP/user/technique. Falls back to a static template offline.
- **Q: "How do you stop the LLM hallucinating bad commands?"** → "The validate/judge stage checks structure and grounding, and it's advisory for a human analyst, not auto-executed. Hardening grounding (every step cites the event that motivated it) is on my Phase 4 list."

### 4.12 Kafka Streaming
- **kafka-python** producer/consumer, topic `riskfusion-events`, **partition key = username** (preserves per-user ordering), producer `acks='all'`, `retries=3`, `max_in_flight=1`. Consumer runs the **full detection pipeline per batch** (normalize → index → enrich → drift → response).
- **Q: "Why Kafka and not just HTTP?"** → "Decoupling and durability. Ingestion and detection scale independently, events are replayable, and back-pressure is handled by the log instead of dropping data. Consumer groups give me horizontal parallelism partitioned by entity."
- **Caveat:** "Right now the producer feeds *synthetic* CloudTrail events. Phase 4 wires it to real AWS CloudTrail."

### 4.13 Frontend
- 17 pages, **React Query** against the live API (no mock data in the running app), **React Flow** for attack/lateral graphs, Recharts, dark theme via next-themes, shadcn/Radix components, `cmdk` command palette available.
- **Q: "How is state managed?"** → "Almost all state is *server* state, so React Query handles caching, background refetch, and loading/error states. I intentionally didn't add Redux for state that's really just cached API responses."

---

## 5. Likely Interview Questions (rapid-fire, with answers)

**Project-level**
- *"Walk me through what happens when a log is uploaded."* → Recite §3.2.
- *"What was the hardest part?"* → Good honest answers: designing the fidelity score to be *explainable at cold-start yet upgradeable to ML*; getting UEBA baselines to update incrementally (EMA) without storing all history; making the response agent safe-by-default.
- *"What would you do differently?"* → "Not put 140 endpoints in one 4,300-line `main.py`. I'm refactoring into routers/services. And I'd add auth from day one for a security tool."
- *"How do you know it works?"* → Be honest: "Integration tests exist; a full unit suite and a labeled evaluation harness (precision/recall/MTTD) are Phase 4. I can't yet quote a defended accuracy number, and I won't pretend to."

**ML depth**
- Isolation Forest / ECOD / EMA / von Mises / conformal prediction / ADWIN / SHAP / XGBoost — see the cheat sheet (§7).
- *"Supervised or unsupervised?"* → "Detection is unsupervised (no labeled attacks needed — realistic for security). The fidelity model is weakly-supervised on formula outputs; true supervision needs the analyst feedback loop."
- *"How do you handle class imbalance?"* → "Attacks are rare — that's *why* anomaly detection (unsupervised) rather than a classifier that would collapse to 'always benign.'"

**System design / scale** (see §6)
- *"How would you scale to 1M events/sec?"*, *"What breaks first?"*, *"How do you make the response agent idempotent?"*

**Security**
- *"Is the API secured?"* → **Don't bluff.** "No — it's currently open, which is my top gap. The Phase 4 fix is JWT auth with role-based access control: analysts can view and propose, only admins can flip the kill switch or approve Tier-2 actions, and every action is stamped with the acting identity in the audit log."

---

## 6. System-Design / Scaling Answers (rehearse these)

- **"What breaks first under load?"** → "Single-node Elasticsearch and the fact that `/detect/run` re-fits the models on the whole set. I'd move to a proper streaming model: score per-event in the Kafka consumer (already the direction), shard ES, and separate hot (recent) from cold (archived) indices."
- **"How would you scale detection?"** → "It's already event-driven via Kafka. Add partitions + more consumer instances in the same group; partition by entity to keep per-user ordering. The scoring worker is stateless except for UEBA baselines, which live in ES, so workers scale horizontally."
- **"Make the response agent safe under duplicate delivery."** → "Idempotency key per action; the enforcement layer checks 'is this IP already blocked for this incident?' before acting. Kafka at-least-once + idempotent consumers = effectively-once *effects*."
- **"Where's the state?"** → "Elasticsearch holds events, baselines, incidents, and the agent audit trail; Kafka holds the event log. Workers are stateless, which is what lets them scale."
- **"Multi-tenant?"** → "Add a tenant field to every index and every query, per-tenant Kafka partitions or topics, and tenant-scoped RBAC. Not built yet — I'd flag it as future work rather than claim it."

---

## 7. ML / Security Concept Cheat Sheet (be ready to define each in one breath)

| Concept | One-line definition |
|---|---|
| **Isolation Forest** | Unsupervised outlier detector; random splits isolate anomalies in fewer steps → shorter path = more anomalous. |
| **ECOD** | Parameter-free outlier detection using each feature's empirical CDF tail probability. |
| **Ensemble (why)** | Averaging diverse detectors lowers false positives; an event must look anomalous to both. |
| **EMA** | Exponential moving average; O(1) memory, recent data weighted more, old fades at rate α. |
| **von Mises** | The Gaussian's circular analog; correct distribution for cyclical data like hour-of-day. |
| **k-means (peer UEBA)** | Cluster users; flag those deviating from their cluster's centroid behavior. |
| **Conformal prediction** | Distribution-free calibrated uncertainty; outputs an interval with a coverage guarantee. |
| **ADWIN** | Adaptive-windowing concept-drift detector; Hoeffding-bound test splits the window when the mean shifts. |
| **SHAP** | Game-theoretic per-feature attribution explaining an individual prediction. |
| **XGBoost** | Gradient-boosted decision trees; strong tabular regressor/classifier. |
| **UEBA** | User & Entity Behavior Analytics — baseline normal per entity, score deviations. |
| **MITRE ATT&CK** | Public taxonomy of adversary tactics/techniques (e.g., T1110 Brute Force). |
| **Kill chain** | Stages of an attack: recon → exploit → lateral movement → exfiltration. |
| **Fidelity score** | This project's composite 0–100 threat confidence per event. |
| **SOAR** | Security Orchestration, Automation & Response — automated/assisted incident response. |
| **HITL** | Human-in-the-loop — require human approval before consequential action. |
| **Conformal → routing** | Wide uncertainty interval ⇒ send to a human (Tier-2). |

---

## 8. Known Weaknesses & How to Talk About Them (turn each into a strength)

| Weakness | How to frame it |
|---|---|
| **No auth (140 open endpoints)** | "My top-priority gap. For a tool that disables accounts, auth isn't optional. Phase 4: JWT + RBAC + identity-stamped audit." |
| **`main.py` is 4,300 lines** | "Grew organically; I'm refactoring into routers + a service layer + DI. I can talk through exactly how I'd split it." |
| **Thin test coverage** | "Integration tests only. I'm adding a pytest unit suite for the scoring logic and a CI pipeline — green CI on every push." |
| **Fidelity ML uses self-labels** | "Honest limitation — it smooths the formula, it doesn't learn from truth. The analyst feedback loop + active learning is how I'd close that." |
| **Response actions simulated** | "Real decision framework + audit trail; simulated enforcement behind a clean seam. Phase 4 makes one action genuinely real on AWS." |
| **Doc/code drift (COPOD vs ECOD, SecBERT fallback)** | *Volunteer it:* "My earlier docs say COPOD but the code runs ECOD, and SecBERT falls back to TF-IDF if unavailable — I keep a corrected ledger." Catching your own drift = credibility. |
| **Single-node ES / re-fit each run** | "Fine for the dataset size; I know the scaling path (shard ES, per-event streaming scoring, more consumers)." |

**The meta-move:** interviewers trust candidates who name their own weaknesses before being asked. Every row above, said proactively, *raises* your stock.

---

## 9. Numbers & Facts to Have Memorized

- **Backend:** ~33 Python modules, **140 API endpoints**, FastAPI + Elasticsearch 8.11.
- **Detection:** IForest + ECOD, `contamination=0.05`, **16 features**, cyclical time encoding.
- **Fidelity weights:** anomaly 0.30 / MITRE 0.25 / UEBA 0.25 / source 0.20.
- **Verdicts:** CRITICAL ≥75, HIGH ≥60, MEDIUM ≥40, LOW ≥25, SUPPRESS <25.
- **UEBA:** EMA α=0.15, von Mises circadian, k-means peer groups, neutral score 30.0.
- **Conformal:** α=0.1 (90% coverage), needs ≥50 calibration samples.
- **ADWIN:** δ=0.002, 3 parallel detectors.
- **Kafka:** topic `riskfusion-events`, partition-by-user, `acks=all`.
- **Playbook:** Mistral 7B via Ollama, 5 NIST phases.
- **Frontend:** React 18, Vite 6, React Query, React Flow, **17 pages**.
- **Response tiers:** auto (fidelity ≥90) / approve (15-min) / inform.
- **Agentic layer (4.8):** 4 agents, 10 typed tools (4 read / 6 action), 6-case eval harness, 8 CI tests, 11 modules.

---

## 9a. Measured Performance Numbers (quote these — they're real)

> Every number below came from a benchmark in `backend/benchmarks/` and is
> reproducible with one command. Full methodology + caveats: `BENCHMARKS.md`.
> **Always state the caveat with the number** — an unqualified figure invites
> "on what hardware?" and you lose the room.

| Metric | Value | Caveat to say out loud |
|---|---|---|
| **Scoring throughput** | **~1,700 events/sec** (0.59 ms/event) | single node, **in-process, no ES/Kafka I/O**; peak at 25K batch |
| **Saturation point** | batch **25,000** | 50K gives no gain (1,671 vs 1,693) and doubles latency |
| **Bottleneck** | **per-event Python loop = 94%**; ML ensemble = **6%** | the surprise — it is *not* the ML |
| **End-to-end streaming** | **~50 events/sec** sustained | Kafka→detection→ES, **all co-located on one laptop**, single consumer |
| **Streaming knee** | between **50 and 75/s** | at 75/s lag slope turns positive, p99 → 47s |
| **Manual ingest** | **~3,000–3,800 events/sec**; 100K events (24 MB) in **26.5 s** | `/ingest` **does not score** — parse + index only |
| **Detection accuracy** | **ROC-AUC 0.9732** (XGBoost, ground-truth labels) vs **0.8045** (formula) | **synthetic data with a known generative process** — not a real-world SOC claim |
| **Recall lift** | **0.126 → 0.832** at threshold 60 | same caveat |
| **Conformal coverage** | **90.2%** empirical vs 90% target | after fixing a real calibration bug (below) |
| **MITRE catalog** | **697 techniques**, 15 tactics | was 10 hardcoded entries; TF-IDF resolution ~half right on hard cases |
| **Agent decision quality** | 100% accuracy, **0% over-action** | **6-case set I authored** — say the sample size |
| Agent latency (deterministic path) | ~0.3 ms/incident | LLM-planning path **not measured** (see below) |

### The one story that ties it together
Three independent benchmarks reached the same conclusion:
* §2 — 94% of scoring time is the per-event loop, not the models
* §4c — 34× throughput drop when scoring enters the streaming path
* §4d — 60× faster when scoring is removed entirely (ingest)

> **"Detection is the bottleneck, and the fix is fit-once inference plus
> vectorizing the per-event loop — not tuning the ML."** That's a measured,
> diagnosed conclusion, and it's the strongest engineering line you have.

### Two bugs I found by measuring (great "tell me about a bug" answers)
1. **Conformal calibrated against the wrong target.** `fit_or_update` built its
   target from `_formula_fidelity` while the wrapped model trained on
   `_label_fidelity`, and `cv=5` made MAPIE *refit* the estimator. The interval
   didn't contain its own point estimate (score 90.00, interval [58.62, 69.34]);
   empirical coverage was **2%**. Since `force_tier2` — the autonomous-response
   gate — keys off interval width, it was silently mis-gating the safety tier.
   Fixed via matching labels + `cv="prefit"`: **2% → 90.2%**.
2. **A benchmark that scored 1.000 ROC-AUC.** I didn't report it as success — a
   perfect score is a bug report. My synthetic attacks were defined by action
   type, and `mitre_weight` derives from action type, so the label leaked into a
   feature. Fixed by making both classes share an action pool so the signal is
   *context*.

### Honestly unmeasured (say so if asked)
* **Tokens/cost and decision quality with the LLM actually planning.** Estimated
  ~1,200–2,000 tokens and ~30–60 s per incident on local Mistral 7B, but **not
  measured** — don't quote those.
* **Why the A/B wasn't run:** the deterministic baseline already scores 100% on
  the 6-case set, so the comparison is **ceiling-limited** — the only outcomes
  are "tie" or "worse", and a tie can't distinguish real LLM reasoning from a
  silent fallback. The right fix is a harder, ambiguous eval set first.
  *Recognising that a planned experiment can't produce signal is itself a good
  answer — it shows you design evaluations, not just run them.*
* Multi-consumer horizontal scaling; MTTD; throughput with SecBERT enabled.

---

## 9b. The Agentic Layer (Phase 4.8) — your agentic-AI headline

> This is the section to lead with **if the role is agentic-AI**. It's newer and
> more relevant than the ML core for those interviews. Everything below is
> **built, runnable offline, and test-covered** — not a plan.

### What it is (one breath)
> "I rebuilt the rule-based response agent into a **multi-agent LLM system**: a
> Triage → Investigation → Response → Critic pipeline where the **LLM plans and
> chooses which typed tools to call** — with episodic + RAG memory — all under a
> tiered safety policy, plus an **eval harness** that scores its decisions in CI."

### Why it's *genuinely* agentic (the 5 things they probe)
1. **Tool use, not `if`-statements** — the LLM selects from 10 typed tools (`block_ip`, `query_events`, `escalate_to_human`, …) and fills their args. (`tools.py`)
2. **Plan → act → observe → reflect loop** — investigation runs read tools and reads results; response↔critic re-plan on objection. (`orchestrator.py`)
3. **Memory** — episodic (prior incidents/actions for this IP/user) + semantic RAG (reuses the RAAD attack-pattern index). (`memory.py`)
4. **Multi-agent** — 4 single-responsibility agents coordinated by an explicit state graph (maps 1:1 to LangGraph via `to_langgraph_spec()`). (`agents.py`)
5. **Agent evals** — decision accuracy, over/under-action, escalation accuracy, trajectory quality, cost/latency, gated in CI. (`evals.py`)

### The design decision that wins the room
**Intelligence ≠ authority.** The LLM decides *what* to do; a separate
`SafetyPolicy` decides *whether it may run*. Production-impacting actions are
always inform-only; autonomy requires clearing a per-action **confidence floor**
*and* the kill-switch/dry-run flags. So a prompt-injected or over-eager model
**cannot exceed its blast-radius budget**. Say this — it's the senior signal.

### Measured metrics (real — from `python -m app.agentic.evals`)
- **Decision accuracy 100%**, **over-action 0%**, **under-action 0%**, **escalation accuracy 100%**, trajectory-context 100% — **on a 6-case labeled set**.
- **Honesty flag — volunteer this:** "It's a **6-case** harness that I authored, so 100% shows the pipeline is correct on the scenarios I encoded, not a generalization claim. I'm growing the labeled set to ~30–50 cases and adding an LLM-as-judge trajectory grade to make the number meaningful." Saying this *raises* your credibility; quoting "100%" bare *lowers* it.

### Honest caveats (say before asked)
- **LLM planning** is Ollama/Mistral; when unreachable it uses a **deterministic fallback** (traced `llm_used:false`). Mistral tool-calling is imperfect — the JSON planner is defensive and the fallback guarantees completion. This dual-mode is *why* it runs in CI offline.
- **Action execution is still simulated** (via the existing `ActionExecutor`). Phase 4.3 swaps `block_ip` for a real AWS NACL deny — and because it's a tool behind the registry, **the agent code doesn't change.**
- **Upgrade path:** LangGraph + Amazon Bedrock (Claude) for reliable tool-calling; the graph spec and LLM interface are already shaped for the swap.

### Likely Q&A
- *"What makes it agentic vs. a workflow?"* → "The LLM chooses the tools and their order from the incident context; I don't hardcode the response. The critic can send it back to re-plan. That's a decision loop, not a fixed pipeline."
- *"How do you keep an LLM agent safe?"* → Recite intelligence≠authority above: policy layer, confidence floors, blast-radius caps, kill switch, dry-run default, full trace + undo.
- *"How do you evaluate an agent?"* → "Decision accuracy against a labeled set, plus over/under-action rates and a trajectory check that it gathered context before acting — run in CI so a prompt change that degrades decisions fails the build. I also track tokens/tool-calls/latency per incident for cost."
- *"Why multi-agent instead of one prompt?"* → "Separation of concerns and inspectability — each agent has one job, and the critic is an independent adversarial check before anything executes."

---

## 10. Do / Don't in the Room

**Do:**
- Lead with the data flow — it shows you understand the *system*, not just parts.
- **For agentic-AI roles, lead with §9b** (the Phase 4.8 multi-agent layer), then use the ML core as depth.
- Say "the default runtime uses the formula / heuristic / TF-IDF fallback" — precise beats grand.
- Say "**intelligence ≠ authority**" when asked about agent safety — it's the senior signal.
- Volunteer weaknesses and your Phase 4 plan.
- Use exact terms: ECOD, von Mises, conformal coverage, ADWIN, EMA, HITL, SOAR, tool-calling, trajectory eval.

**Don't:**
- Claim it "blocks IPs" or "isolates hosts" — say **simulated with a real seam** (Phase 4.3 makes one real on AWS).
- Quote the "94% SecBERT accuracy" — it's a comment, not a measured result.
- Quote agentic **"100% decision accuracy"** bare — always add "on a 6-case set I authored; I'm growing it." Small-set honesty beats a suspicious 100%.
- Say "production-ready" or "9/10" — say **measured** things or say "portfolio-grade, hardening in Phase 4."
- Call the causal engine "ML" — it's an expert DAG.
- Bluff on auth — there is none; own it.

---

*Read alongside `DOCSP3.md` (feature docs), `Phase4.md` (what's next), and `AWS_DEPLOYMENT.md` (the deployment story). If a claim in those docs conflicts with §2 here, §2 wins — it's written to the code.*
