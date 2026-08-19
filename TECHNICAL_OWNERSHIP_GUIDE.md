# RiskFusion AI — Personal Technical Ownership Guide

> **Purpose.** This is an interview and debugging study guide, not marketing documentation. Its implementation claims are based on the repository as inspected on 2026-08-19. Treat a feature as real only when the corresponding code is present; treat external effects and metrics conservatively.

## 1. The truthful short explanation

**10 seconds:** RiskFusion AI is a FastAPI/React security-operations MVP that turns uploaded or streamed security events into scored, enriched alerts and correlated incidents, then assists analysts with playbooks and a safety-gated response workflow.

**30 seconds:** It stores normalized events in Elasticsearch, applies anomaly detection and user-behaviour scoring, maps actions to MITRE ATT&CK, combines evidence into a fidelity score, and groups related events into incidents. A React SOC console shows those results. It also includes optional Kafka ingestion and an agentic investigation/response pipeline; unavailable ML/LLM dependencies fall back to deterministic behaviour.

**One minute:** The useful distinction from a basic log viewer is evidence fusion. `SimpleDetector` combines statistical anomaly evidence, UEBA deviation, MITRE danger weighting, source reliability, and—in newer paths—threat intelligence and RAAD retrieval. `CorrelationEngine` then looks for shared IP activity, kill-chain progression, and high-fidelity singletons. RiskFusion is an MVP and should not be presented as a production SIEM/SOAR replacement: Elasticsearch is the required persistence service; live security controls and some integrations are simulated or configurable.

## 2. Capability ledger — say this honestly

| Capability | Status | Evidence / caveat |
|---|---|---|
| FastAPI API, parsing, ES indexing/querying | **[REAL]** | `backend/app/main.py`, `parsers.py`, `elasticsearch_client.py` |
| React analyst console | **[REAL]** | `frontend/src/App.tsx`, pages, `api/client.ts` |
| IForest + COPOD anomaly ensemble | **[REAL]** when PyOD is installed | `detection.py`; fitted from the current retrieved batch |
| EMA UEBA, circadian fit, peer clustering | **[REAL]** | `ueba_engine.py`; persisted in Elasticsearch |
| MITRE static map and TF-IDF mapper | **[REAL]** | `detection.py`; newer BERT mapper is dependency/model contingent |
| XGBoost fidelity, SHAP, conformal interval | **[PARTIALLY REAL]** | Code and persisted artifacts exist; XGBoost/conformal need enough buffer/data and optional packages |
| RAAD knowledge-base retrieval | **[PARTIALLY REAL]** | `raad_engine.py`; vector/embedding backend falls back to bag-of-words/search paths |
| Kafka producer/consumer | **[REAL]** as optional code/infrastructure | Requires Kafka stack; do not imply it runs by default |
| CloudTrail/SQS intake | **[PARTIALLY REAL]** | Consumer code/config exists; needs AWS setup/credentials |
| Ollama playbook generation and LLM planner | **[FALLBACK]** | Uses local Ollama if reachable; templates/deterministic plans otherwise |
| LangGraph orchestration | **[FALLBACK]** | Factory prefers it only when installed; hand-rolled orchestrator is always available |
| Agent response actions | **[SIMULATED / CONFIGURABLE]** | `ActionExecutor` records ES actions; integrations determine any external effect |
| Autonomous production containment | **[NOT VERIFIED]** | Default safety settings are dry-run and autonomous disabled; never claim live firewall/IdP changes from this repository alone |
| Benchmarks / real detection accuracy | **[NOT VERIFIED]** | Benchmark scripts/docs exist, but no current run was performed for this guide |

## 3. Repository map and ownership boundaries

```text
risk-fusion-ai-mvp/
├── backend/
│   ├── app/                 FastAPI application and security-domain modules
│   │   ├── main.py          Composition root; REST/WebSocket endpoints
│   │   ├── detection.py     Features, anomaly ensemble, fidelity, explanations
│   │   ├── ueba_engine.py   Persistent user/peer behavioural baselines
│   │   ├── correlation_engine.py  Incident grouping and triage queues
│   │   ├── agentic/         Multi-agent state, tools, safety, orchestration
│   │   ├── kafka_*.py       Optional streaming producer/consumer
│   │   └── *.py             Threat intel, RAAD, causal/graph, feedback, etc.
│   ├── models/              Serialized catalog/conformal assets
│   ├── data/                Sample logs and generators
│   ├── tests/               Unit/integration-style checks
│   └── benchmarks/          Measurement harnesses (not measurements themselves)
├── frontend/
│   └── src/                 Vite React/TypeScript analyst UI and API client
├── docker-compose.yml       ES/API/frontend stack
├── docker-compose-kafka.yml Optional Kafka stack
└── README.md, DOCSP3.md, backend/docs/architecture.md, guides
```

`main.py` is the backend composition root: it creates shared engines and exposes HTTP handlers. It calls parsers, ES, detector, correlation, agentic/router-adjacent services, and auxiliary modules. It does not make the frontend a source of truth; frontend pages call the API client and map backend shapes for visualization.

Supporting directories are not all critical execution paths. `data/` supports demos/tests; `models/` is runtime state/model artifacts; `tests/` verifies selected behaviour but does not demonstrate a deployed service; many root Markdown files are delivery notes and must be reconciled with code before being quoted.

## 4. Architecture and event lifecycle

```mermaid
flowchart LR
  A[CSV / JSON / syslog\nKafka / CloudTrail option] --> B[Parser / consumer]
  B --> C[Normalized event]
  C --> D[(Elasticsearch events)]
  D --> E[SimpleDetector\nfeature extraction]
  E --> F[IForest + COPOD]
  E --> G[UEBA baseline]
  E --> H[MITRE / threat intel / RAAD]
  F --> I[Fidelity + verdict + uncertainty]
  G --> I
  H --> I
  I --> D
  I --> J[Correlation + triage]
  J --> K[(Correlated incidents)]
  K --> L[Playbook / agentic workflow]
  L --> M[SafetyPolicy]
  M --> N[Recorded action / approval / inform]
  D --> O[FastAPI + WebSocket]
  K --> O
  O --> P[React SOC console]
```

### One representative event, end to end

Use a JSON event such as `{timestamp, user, action: "data_export", source_ip, severity, source_type}`.

1. **Ingest.** `POST /ingest` in `main.py` hands the upload to parser functions in `parsers.py`. A normalized dictionary receives an event ID and preserves source fields/raw context. Parsing/index errors are HTTP failures; malformed input must not be described as silently repaired unless a parser branch proves it.
2. **Persist.** `ElasticsearchClient` indexes it in the events index. At this point it is a log record, not proof of an incident.
3. **Feature extraction.** `/detect/run` fetches events and calls `SimpleDetector.enrich_events()`, which calls `extract_features()` and `detect_anomalies()` in `detection.py`. The detector produces numeric time, severity, IP, volume and behavioural features; exact availability depends on input fields.
4. **Statistical anomaly.** IForest and COPOD decision scores are min–max normalized per batch and averaged. This means a score is relative to that batch, not a stable cross-deployment probability.
5. **Behaviour.** `UebaEngine.score_event()` loads the ES baseline for `user`. It adds evidence for unusual hour, external/new IP, rare action and weekend activity, confidence-weighted by history; no baseline creates a conservative/cold-start result rather than knowledge of normality.
6. **Security context.** `get_mitre_info()` maps action text. Threat intelligence/RAAD paths enrich when configured/seeded, but their absence should not be hidden.
7. **Decision.** `calculate_fidelity()` uses the weighted formula until a trained XGBoost model is available; `classify_severity()` maps score to verdict. `ConformalFidelityScorer` can attach a prediction interval and set `force_tier2` for wide uncertainty.
8. **Writeback and incident formation.** Enriched event fields are written to ES. `CorrelationEngine.correlate()` groups the enriched events and `save_incidents()` persists parent incident documents. It is expert-authored correlation, not causal discovery.
9. **Analyst or agent.** A React page reads the API. Playbook generation calls Ollama or falls back to a template. `/agentic/handle*` builds an `AgentState`; agents propose tool calls; `SafetyPolicy` categorizes them before `ActionExecutor` records/executes the permitted workflow.

Failures are intentionally layered: ES failure blocks persistence/querying; optional LLM, LangGraph, threat-intel, RAAD, MAPIE and some model paths degrade to local deterministic behaviour. Kafka failure affects streaming, not file upload ingestion.

## 5. Core code ownership map

| File | Main responsibility | Key inputs → outputs | Interview defence |
|---|---|---|---|
| `app/main.py` | HTTP/WebSocket composition | Request/query/upload → JSON/stream | Keep domain logic in engines; endpoint layer validates/orchestrates |
| `app/parsers.py` | Format adaptation | raw CSV/JSON/syslog → normalized dicts | Preserve original data and make schema assumptions explicit |
| `app/detection.py` | Detection and explanation | events → enriched events | Formula is interpretable cold-start; XGBoost is an incremental enhancement |
| `app/ueba_engine.py` | User baseline and peer analysis | history/event → score/baseline | EMA reduces sudden poisoning but does not eliminate slow poisoning |
| `app/correlation_engine.py` | Event-to-incident rules | enriched events → incidents/queues | Deterministic rules are auditable and easy to tune |
| `app/threat_intel.py` | IP enrichment/cache | IP → reputation metadata | API is optional, private IPs/failed calls must degrade safely |
| `app/raad_engine.py` | Retrieval augmented anomaly context | event text → pattern matches/boost | Retrieval is supportive evidence, not ground truth |
| `app/response_agent.py` | Legacy HITL action workflow | incident → proposal/action audit | External effects are adapters/config, not automatically real |
| `app/agentic/*.py` | Planner, tools, memory, policy, traces | incident → state/trace/actions | The policy—not the LLM—holds authority |
| `app/kafka_*.py` | Optional asynchronous event transport | messages ↔ events | At-least-once delivery requires idempotency/deduplication design |
| `frontend/src/api/client.ts` | Typed-ish frontend boundary | endpoint calls → UI shapes | A single client prevents ad hoc fetch logic across pages |
| `frontend/src/App.tsx` | UI routes/providers | route → page | React Query is server-state cache, not backend persistence |

## 6. Data contracts to know

### Event evolution

```text
raw record → normalized event → feature row → enriched event → incident child → agent state → action/audit record
```

Important event fields evidenced across the code/docs are `event_id`, `timestamp`, `user`, `action`, `severity`, `source_type`, `source_ip`, `destination_ip`, `hostname`, and raw-log/context fields. Enrichment adds fields such as `anomaly_score`, `ueba_score`, `mitre_technique`, `mitre_tactic`, `fidelity_score`, `verdict`, threat/RAAD values, and possibly uncertainty values. Fields are dictionary-driven rather than a single strict immutable domain schema, so optional/missing-field handling matters.

### Agent data classes (`app/agentic/schemas.py`)

- `ToolCall(tool, args, thought)`: requested capability, not authorization.
- `ToolResult(tool, ok, observation, error)`: tool observation/error.
- `ReasoningStep(agent, thought, tool_call, observation, llm_used)`: one auditable plan-act-observe step.
- `AgentState`: shared blackboard: incident, triage result, context, episodic/semantic recall, proposed actions, critic outcome, resolution/escalation.
- `AgentTrace`: complete steps, final state, executed actions and telemetry. It is the audit/evaluation artifact.

The key interview point is that a proposal exists before execution. State is incrementally mutated by nodes, and a trace makes deterministic fallback versus LLM decisions visible.

## 7. Detection and ML mastery

### Features

`SimpleDetector.extract_features()` constructs a pandas feature matrix. Its basic documented fields include hour, business-hours flag, day-of-week, weekend flag, numerical severity and external-IP flag. Current code also contains richer fidelity/feature paths; state the exact set only after inspecting the function version during an interview.

Time is problematic as a raw linear variable: 23:00 and 00:00 are adjacent semantically but far numerically. `ueba_engine.py` therefore includes circular helpers (`_hour_to_radians`, `_fit_circadian`, `_circadian_score`) using sine/cosine/von-Mises-style reasoning for habitual activity. Missing timestamps, unknown severities, malformed IPs and a small batch all reduce signal quality. Do not say features are independent: time, weekend and business-hours are deliberately correlated, and source/action/MI TRE evidence can correlate too.

Potential leakage: never train/evaluate with analyst labels derived from the same fidelity formula you claim to beat without identifying it as weak supervision. Split chronologically and by entity where possible; do not let later events/baselines influence earlier validation examples.

### IForest and COPOD

**Isolation Forest** randomly partitions feature space. An isolated point has shorter expected path length; a common anomaly score is related to `2^(-E[h(x)] / c(n))`. It is unsupervised, efficient, and useful without labels, but contamination encodes an expected anomaly fraction and can inflate alerts.

**COPOD** estimates tail extremeness using empirical distributions/copula ideas, capturing unusual joint values without a parametric multivariate distribution. It is deterministic but binary/categorical-heavy data and very small batches are weak inputs.

RiskFusion normalizes both decision scores inside `detect_anomalies()` and averages them. That reduces single-model sensitivity but is not a calibrated probability or a guarantee of fewer false positives in every distribution. Complexity is broadly batch/model dependent; avoid quoting latency without running `backend/benchmarks`.

### UEBA and EMA

`UebaEngine._compute_batch_profile()` derives hour/action distributions, external-IP and weekend rates, known IPs and event counts. `update_baselines()` persists a per-user ES document. EMA uses:

`baseline_new = α × batch_value + (1 − α) × baseline_old`

where a larger α adapts faster and is easier to poison; smaller α retains history but lags genuine role changes. `score_event()` adds bounded deviations and uses history confidence. Peer groups use `KMeans` (`PeerGroupUEBA.cluster_users`) over baseline-derived vectors and `score_peer_deviation()` compares a user to the cluster centroid. Peer clustering is useful context, not a ground-truth role model.

### Fidelity, learned model, and uncertainty

The interpretable baseline is a weighted fusion of anomaly, MITRE weight, UEBA and source reliability. Existing docs give a common form:

`fidelity = 0.30 anomaly + 0.25(100 × mitre_weight) + 0.25 ueba + 0.20(100 × source_reliability)`

Use actual runtime settings/config if values differ; do not hard-code docs values in an interview. `SimpleDetector._fidelity_features`, `_train_xgb_if_ready`, and `calculate_fidelity` support an XGBoost replacement/augmentation once enough buffer data exists. It has an advantage in learning nonlinear interactions; it needs representative labels and drift monitoring.

`ConformalFidelityScorer` uses MAPIE when available and the base model/calibration buffer exists. It returns `[low, high]`, width, a categorical uncertainty level, and `force_tier2`. The 90% coverage statement is conditional on conformal assumptions/exchangeability and held-out-style calibration; it is not a guarantee for adversarial distribution shift. Without a fitted wrapper it makes a heuristic interval—explicitly not statistically calibrated.

### RAAD, MITRE, active learning, drift, explainability

- **MITRE:** static mapping plus `MitreTfidfMapper`; `mitre_bert_mapper.py` and catalog assets offer a richer mapper only when dependencies/models are ready. Mapping similarity is not proof that an adversary used a technique.
- **RAAD:** `RAAdEngine` turns event text into an embedding (model if available, bag-of-words fallback) and retrieves attack patterns from ES. Similarity above configured thresholds may add a bounded boost. Retrieval quality depends on the small/seeded knowledge base.
- **Feedback:** `FeedbackEngine` stores analyst feedback and can retrain; `ActiveLearningEngine` ranks uncertain candidates with a committee. This is a workflow scaffold, not verified online learning performance.
- **Drift:** `DriftDetector` provides an ADWIN-like implementation, monitors batch signals, persists drift events, and exposes status/simulation. Detection signals distribution change, not automatically the correct remediation.
- **Explainability:** SHAP is used if a compatible learned model/library is available, else `detection.py` produces rule-based contributions/counterfactuals. Always label the method in the UI/answer.

## 8. Incidents, graphs, and correlation

`CorrelationEngine.correlate()` sorts events, splits windows, and creates incidents using shared source IP, per-user kill-chain progression, and high-fidelity singleton logic. `_build_incident()` produces a title, stage/path, event membership and severity-like aggregate. `TriageEngine` routes/assigns/resolves incidents and checks SLA state.

This is deterministic expert-authored correlation. That choice is defendable: analysts can inspect the rule and tune time windows/stages, whereas supervised incident grouping would require high-quality case labels. Its cost is brittle coverage and false joins (NAT/shared IP) or missed slow attacks outside a window.

`causal_engine.py` and graph modules create domain-knowledge graphs. Describe them as **expert-authored causal reasoning / graph analytics**, not causal ML: edges represent expected relationships and path strengths, not causal effects estimated from randomized/interventional data.

## 9. Agentic system and safety boundary

The agentic graph is:

```text
Triage → [suppress or continue] → Investigation → Response ↔ Critic → SafetyPolicy → execute / approval / inform
```

`TriageAgent`, `InvestigationAgent`, `ResponseAgent`, and `CriticAgent` are implemented in `agentic/agents.py`; the hand-rolled loop is in `orchestrator.py`. LangGraph equivalent orchestration is in `langgraph_orchestrator.py`. `orchestrator_factory.create_orchestrator()` selects LangGraph when available or returns the dependency-free backend. They aim for semantic equivalence but this repository does not prove equivalence through a dedicated differential-test suite—say **not verified from code** if asked.

`llm.py` asks Ollama for structured planning and defensive parsing. Invalid/unavailable output falls back to deterministic plans. Tools in `tools.py` receive typed name/argument handling and return observations; code should reject unknown tool names/invalid arguments rather than execute text directly.

Memory is split between episodic recall (previous incidents/actions, ES-backed where available) and semantic recall (RAAD attack-pattern retrieval). Memory can improve context but may retrieve stale or irrelevant facts; record its source and never let it bypass the policy.

`SafetyPolicy.classify()` is the authority boundary. `ACTION_PROFILE` defines blast radius, reversibility and a confidence floor. High-radius/non-reversible operations become `INFORM`; unknown actions are `BLOCKED`; only low-radius reversible actions can be autonomous when all flags allow it. Defaults are `kill_switch_on=True`, `dry_run=True`, `autonomous_enabled=False`, which means the normal safe posture is approval/proposal—not live autonomy.

Security controls to articulate: tool allowlist, argument validation, kill switch, dry-run, confidence floors, human approval, trace/audit, reversible action preference and deduplication/idempotency as a requirement. The repository records actions/undo paths, but exactly-once execution across Kafka/external systems is **not verified from code**.

## 10. Storage, APIs, streaming, frontend, deployment

### Elasticsearch

ES stores events, UEBA baselines, correlated incidents, threat-intel cache and additional indices for feature modules (feedback, action/proposal/audit, RAAD, etc.). It supplies search, aggregations and persistence. It is not a transactional relational system; code must tolerate index availability and write/search failure. At scale, discuss time-based indices, shard sizing, hot/cold tiers, bulk indexing, retention and queue backpressure as future design—not implemented performance claims.

### Kafka

`kafka_producer.py` and `kafka_consumer.py` plus `docker-compose-kafka.yml` establish optional streaming. Kafka separates producers from detection consumers and supports partitioned replay/scaling. A sound partition key is a user/entity key to preserve that entity's ordering, but it risks hot partitions. Consumer offsets and duplicate delivery make idempotent event IDs/upserts essential; verify actual topic/config fields from code/config before quoting acks/retry/max-in-flight values.

### API overview

| Area | Representative routes | Owner |
|---|---|---|
| Intake/events | `POST /ingest`, `GET /events`, `GET /events/{id}`, `GET /search` | `main.py` + parser/ES |
| Detection | `POST /detect/run`, `/detect/critical`, `/detect/explain/{id}`, `/detect/uncertainty-status` | detector/conformal |
| UEBA/correlation | `/ueba/*`, `POST /correlate/run`, `/correlate/incidents*` | UEBA/correlation |
| Enrichment/ML | `/raad/*`, `/drift/*`, `/feedback/*`, `/explain/*` | respective engines |
| Response/agentic | `/agent/*`, `/agentic/handle*`, `/agentic/traces`, `/agentic/eval` | response/agentic |
| Analyst workflows | `/playbook/*`, `/hunt/*`, `/triage/*`, `/lateral/*` | workflow modules |
| Realtime | `WebSocket /ws/events` | `main.py` |

The source of truth for the exhaustive surface is route decorators in `main.py` and `agentic/router.py`; generated prose lists can become stale. There is no basis here to claim robust authentication/authorization. Treat API auth as **not verified from code** until an actual middleware/dependency review confirms it.

### Frontend

`App.tsx` wires `BrowserRouter`, TanStack Query and dark theme providers. Pages cover dashboard, incidents, correlated incidents, SOC chat, graph/mitre/deception, triage, playbooks, analytics/baselines, lateral movement, explainability and hunting. `api/client.ts` centralizes API calls/types and `lib/mapBackendEvent.ts` / `mapPlaybook.ts` adapt backend shapes. It is an analyst console, not an authorization boundary; rendering a control does not prove the backend safely permits it.

### Deployment

Root `Dockerfile`, `docker-compose.yml`, frontend/backend Dockerfiles, `render.yaml`, `nginx.conf`, and Vercel/Render guides demonstrate deployment intent. Docker/Kafka/AWS documentation is useful operational context but not proof that credentials, production hardening, monitoring or a live cloud deployment exist.

## 11. Testing, debugging, and failure matrix

The repository has focused tests in `backend/tests/`, `test_red_team.py`, frontend Vitest setup/example, validation scripts and benchmark harnesses. They prove only the assertions actually run. Agentic README describes `tests/test_agentic.py`; run it and record the result before citing it. There is no test-run evidence included in this guide.

| Component | Failure | Effect | Current mitigation/status |
|---|---|---|---|
| Parser | malformed/missing fields | unusable or weak event | validation/parser errors; inspect exact parser branch |
| Elasticsearch | unavailable | no durable events/baselines/search | service checks/errors; no verified offline datastore |
| Batch detector | tiny/skewed batch | unstable normalized anomaly score | use baseline/threshold context; no statistical guarantee |
| UEBA | cold start/poisoning | weak or manipulated behavioural score | confidence/EMA; slow poisoning remains a risk |
| Threat intel | API/key/network failure | missing enrichment | optional/cached/fallback path |
| Ollama | model unavailable/bad JSON | no live generated plan | deterministic/template fallback |
| LangGraph/deps | package unavailable | no graph backend | factory falls back hand-rolled |
| Kafka | duplicates/outage | replay/lag/repeated work | idempotency needed; exact delivery guarantees not verified |
| Tool/action | bad target or external integration error | harmful/failed response | policy, dry run, audit, approvals; integration effect must be verified |
| Frontend/backend mismatch | display/API failure | analyst sees stale/error state | centralized client helps; no end-to-end proof |

Useful debugging order: reproduce with a small sample log; inspect the event document before and after `/detect/run`; compare extracted feature values, anomaly/UEBA/MITRE/fidelity components, then correlation membership; inspect the agent trace and safety decision separately from action records. This distinguishes evidence generation, orchestration, and authorization failures.

## 12. Documentation ↔ code discrepancies / claims needing correction

1. **“Autonomous incident response” vs default safety.** Docs describe autonomous actions, but `SafetyPolicy` defaults to dry-run with autonomous execution disabled and action execution is adapter-dependent. **Interview answer:** “The MVP implements safety-gated proposal/audit workflows; real containment requires explicitly enabled, verified integrations.” **Fix:** label UI/docs by simulated/dry-run/live mode.
2. **“Production-grade LangGraph” vs fallback factory.** LangGraph code exists, but it is optional; the factory falls back if packages are absent. **Interview answer:** “Two interchangeable orchestrators; hand-rolled is the reliable dependency-free baseline.” **Fix:** CI matrix test both backends and their outputs.
3. **“90% conformal guarantee” vs heuristic fallback.** MAPIE result has a formal target only after model/calibration prerequisites. Fallback intervals are heuristic. **Interview answer:** “The endpoint always returns uncertainty, but only the fitted conformal path has the stated coverage objective.” **Fix:** surface `method` in UI and persist calibration evaluation.
4. **Root/docs feature claims versus runtime conditions.** BERT, XGBoost, SHAP, RAAD vector search, Kafka, AWS, AbuseIPDB and Ollama each require models/packages/services/config. **Interview answer:** distinguish installed/configured runtime from code-supported capability. **Fix:** add `/system/capabilities` with verified readiness.
5. **Performance and accuracy claims.** Benchmark files and documentation exist, but this review did not execute them. **Interview answer:** “Benchmarks are reproducible harnesses, not numbers I will quote without a recorded run.” **Fix:** commit dated reports with environment/dataset/command.

## 13. System-design answers

**10× traffic:** bulk index, batch detection by bounded windows, stateless API/worker replicas, more Kafka partitions/consumer instances, cache threat intel, ES lifecycle/retention. Preserve per-user ordering where UEBA requires it.

**100× traffic:** isolate ingestion from scoring using Kafka, operate scoring workers separately, use a model-serving boundary, queue backpressure/dead-letter policy, tier ES indices, protect expensive RAAD/LLM calls with budgets and async jobs.

**1M events/s:** the current Python/ES-centered MVP is not sufficient. Partition by stable entity keys, pre-aggregate features in streaming workers, serve models in batched horizontally scaled services, keep hot search data separate from cheap raw storage, and run only high-confidence candidates through enrichment/agents. Design for at-least-once transport and idempotent writes/actions.

## 14. Interview drill

1. Why not a pure ML fidelity model? **Cold-start interpretability and label scarcity; formula provides a known baseline, learned model is gated by data.**
2. Why deterministic correlation? **Auditable security semantics and no incident-label corpus; accept tuning burden.**
3. Is the causal engine causal ML? **No: expert-authored graph reasoning, not an interventionally identified causal model.**
4. How do you stop a prompt injection from blocking a subnet? **LLM only proposes a typed tool; allowlist and `SafetyPolicy` classify it, and high-blast-radius actions are inform-only.**
5. What happens without Ollama? **Template/deterministic fallback; incident triage does not depend on a remote LLM.**
6. What is the biggest ML risk? **Weak labels, batch-relative anomaly normalization, drift, baseline poisoning and unvalidated calibration.**
7. What would you build next? **Strict versioned schemas, auth/RBAC, idempotency keys, capability/readiness reporting, real integration adapters with sandbox tests, and reproducible evaluation reports.**

## 15. Study checklist before an interview

- Trace one sample event through `parsers.py` → `main.py` → `detection.py` → ES → `correlation_engine.py`.
- Read `extract_features`, `detect_anomalies`, `calculate_fidelity`, `enrich_events`, `UebaEngine.score_event`, `CorrelationEngine.correlate`, and `SafetyPolicy.classify` block by block.
- Run focused tests/benchmarks locally and record commands, dependency versions, data set and results; replace all unverified numbers with evidence.
- Demonstrate both deterministic and Ollama/LangGraph paths, clearly showing fallback metadata.
- Verify external integrations in a non-production sandbox before saying any action has real external effect.

