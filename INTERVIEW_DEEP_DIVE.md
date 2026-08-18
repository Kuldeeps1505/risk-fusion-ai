# RiskFusion AI — Interview Deep Dive

> Companion to `INTERVIEW_GUIDE.md`. That doc is the quick reference (pitch,
> honesty ledger, measured numbers). **This is the full drill**: every question
> a senior engineer could reasonably ask, the trade-offs behind every design
> decision, how this maps to the real world, and where it honestly stands
> against commercial products.
>
> Written adversarially — as the interviewer, not the candidate. For each
> question you get: *what they're really testing*, a **strong answer**, the
> **weak answer** that loses the room, and **the follow-up that's coming**.

---

## Part 0 — How this interview actually works

An interviewer probing a project runs three loops. Know which one you're in.

| Loop | The question behind the question | How to win it |
|---|---|---|
| **Verification** | "Did you actually build this, or paste it?" | Specific numbers, file names, bugs you hit |
| **Depth** | "Do you understand *why*, or just *what*?" | Explain the alternative you rejected and why |
| **Judgment** | "Would I trust you to own something?" | Volunteer limitations before being asked |

**The single highest-scoring behaviour:** name a weakness in your own work
before they find it, then say what you'd do about it. It converts every later
claim from "marketing" to "assessed."

**The single lowest-scoring behaviour:** defending a number you can't derive.

---

## Part 1 — The Question Ladder

### 1.1 Screening level (recruiter / first 5 minutes)

**Q: "What is RiskFusion AI?"**
*Testing:* can you compress a complex thing.
✅ **Strong:** "It's a SOC platform — Security Operations Center. It ingests security logs, scores each event for how likely it is to be a real threat using ML plus behavioral baselining, groups related events into attack incidents, and then a 5-node multi-agent LLM system (Triage → Investigation → Response ⇄ Critic → Safety) proposes and governs containment actions under a human-in-the-loop safety policy. Beyond that SOC pipeline there are 4 more agents: a Red Team adversarial tester, a conversational SOC Assistant, an Active Learning engine for analyst feedback, and a NIST playbook generator."
❌ **Weak:** Listing 30 modules. Breadth without a spine reads as unfocused.
▶ *Follow-up:* "Who would use it?" → Tier-1/Tier-2 SOC analysts (see Part 4).

**Q: "Why did you build it?"**
✅ "I wanted one project that forced me through the whole stack — streaming ingestion, unsupervised ML, uncertainty quantification, LLM agents, and the safety problem of letting software take destructive actions. Security was the domain where all of those are genuinely necessary rather than bolted on."
❌ "It seemed cool for my resume."

**Q: "What did *you* build?"**
✅ Be exact. "All of it, solo — backend, ML, frontend, benchmarks. I used shadcn/ui for base components and PyOD/scikit-learn/XGBoost for the models rather than reimplementing algorithms." Claiming you wrote Isolation Forest from scratch when you called PyOD is an instant credibility loss. (You *did* write ADWIN from scratch — say that, it's true and impressive.)

**Q: "How long did it take?"**
✅ Honest timeline + phases. Shows planning, not a weekend hack.

---

### 1.2 Fundamentals (they check you're not hollow)

**Q: "What's a SIEM? What's a SOC analyst's day like?"**
*Testing:* do you understand the user, or just the tech?
✅ "A SIEM aggregates logs from across an org and alerts on suspicious patterns. The core problem is alert fatigue — analysts get thousands of alerts a day, most false positives, and they triage under time pressure. Every design decision in my project is aimed at that: the fidelity score exists to rank, the correlation engine exists to turn 50 alerts into 1 incident, and the agent exists to handle the obvious cases so humans see fewer."
▶ *Follow-up:* "So what's your false positive rate?" → Be honest: measured on synthetic data only (ROC-AUC 0.97 there); never measured on real logs.

**Q: "Walk me through what happens when a log arrives."**
Recite the pipeline: parse → normalize → enrich (threat intel) → index → score (anomaly + UEBA + MITRE + fidelity) → verdict → correlate → agent assess → response/playbook. Name the ES indices. Specificity = credibility.

**Q: "What is the fidelity score?"**
✅ "A 0–100 composite confidence that an event is a real threat: `anomaly*0.30 + mitre_weight*100*0.25 + ueba*0.25 + source_reliability*100*0.20`. Verdicts: CRITICAL ≥75, HIGH ≥60, MEDIUM ≥40, LOW ≥25, suppress below."
▶ *Follow-up (always comes):* **"Where did those weights come from?"**
✅ "I chose them — they're a domain-knowledge prior, not learned. That's a real limitation. They're configurable at runtime, and the XGBoost path learns a mapping once labeled data exists. But I want to be clear they started as my judgement."
❌ "They're optimized." (They aren't. Don't.)

---

### 1.3 ML depth

**Q: "Explain Isolation Forest."**
✅ "Unsupervised outlier detection. It builds random trees by picking a random feature and a random split point. Anomalies get isolated in fewer splits because they sit apart from the data mass — so a shorter average path length across trees means more anomalous. O(n log n), no distributional assumptions."
▶ *Follow-up:* "What's its weakness?" → "The `contamination` parameter is an assumption — I set 0.05, meaning I've *assumed* 5% of events are anomalous. If reality is 1%, I over-flag. It also suffers masking when anomalies cluster."

**Q: "Why ECOD as well? Isn't one enough?"**
✅ "ECOD is empirical-CDF based — it scores how far into a feature's tail a point sits, and it's parameter-free. It's a *different* inductive bias from a tree ensemble, so it catches different anomalies. I average the two normalized scores, which raises precision because an event must look odd to both. It costs recall — a deliberate trade for a SOC tool, where analyst trust matters more than catching everything."
▶ *Follow-up:* "How do you know it raised precision?" → **Don't bluff.** "I haven't ablated that on labeled data — it's a design argument from the literature, not something I measured here. The ablation would be easy with my bootstrap harness."

**Q: "Why unsupervised at all? Why not train a classifier?"**
✅ "Cold-start and label scarcity. Real attack labels barely exist — you'd need analysts to label thousands of events, and attacks are maybe 0.1% of traffic, so a naive classifier collapses to 'always benign' and scores 99.9% accuracy while being useless. Unsupervised anomaly detection needs no labels. Then I layer supervision *on top* as labels arrive via the feedback engine."
▶ *Follow-up:* "So how do you handle class imbalance?" → "That's exactly why anomaly detection instead of classification. Where I do use XGBoost, I evaluate with ROC-AUC and precision/recall rather than accuracy, because accuracy is meaningless at that base rate."

**Q: "Explain UEBA. How do baselines work?"**
✅ "Per-user behavioral baselines stored in Elasticsearch: a 24-bucket hour distribution, action frequencies, external-IP rate, weekend rate, known IPs. Updated with an exponential moving average, α=0.15, confidence-weighted so heavy users drift slower."
▶ *Follow-up:* **"Why EMA rather than a running average?"**
✅ "Two reasons. O(1) memory — I store one baseline document per user instead of all history. And controlled forgetting: old behavior decays at a known rate, so an attacker can't instantly 'normalize' a compromised account with one normal-looking login. With a plain average over a long window, a single event barely moves anything; with EMA I control the half-life."
▶ *Follow-up:* **"Why von Mises for time-of-day?"**
✅ "Hour-of-day is circular — 23:00 and 01:00 are two hours apart, but a Gaussian treats them as 22 apart. Von Mises is the circular analogue of the normal distribution. I fit circular mean μ and concentration κ via the Mardia–Jupp approximation and score with its log-likelihood."
*(This answer alone signals you understand your own math.)*

**Q: "What's the fundamental limitation of behavioral baselining?"**
✅ "A patient attacker who mimics the user's normal hours, IPs and actions scores low by construction. Baselines detect *deviation*, not *malice*. That's why I don't rely on UEBA alone — it's 25% of the fidelity score, alongside MITRE technique danger and statistical anomaly. And the peer-group k-means clustering partly covers it: you may look normal for you, but abnormal for your role."

**Q: "What is conformal prediction and why is it here?"**
✅ "A distribution-free way to get calibrated uncertainty. Instead of a point score, it produces an interval guaranteed — under exchangeability — to contain the true value 90% of the time. I use interval *width* as a routing signal: if the model is uncertain, the incident is forced to human approval rather than autonomous action. Uncertainty becomes a safety mechanism, not just a number."
▶ *Follow-up:* "Does the guarantee actually hold in your system?" → **This is your best flex.** "I measured it: 90.2% empirical coverage against a 90% target. And it only holds because I found a bug — the calibration was being fit against a different target than the model it wrapped, so intervals didn't even contain their own point estimate and coverage was 2%."

**Q: "What's ADWIN and why do you need drift detection?"**
✅ "Adaptive Windowing — I implemented it from scratch, no library. It keeps a window of recent values and uses a Hoeffding bound to test whether two sub-windows have statistically different means; if so it flags drift and shrinks the window. δ=0.002. I run three detectors: fidelity, anomaly score, and high-fidelity rate. Both normal behavior and attacker behavior change over time, so my baselines and thresholds go stale — ADWIN tells me *when* to recalibrate instead of retraining on a blind schedule."

**Q: "How do you explain a prediction to an analyst?"**
✅ "SHAP TreeExplainer over the model for per-feature attribution, plus counterfactuals. But be precise: my counterfactuals are a heuristic — I flip features to 'safe' values and re-estimate — not a formal optimization over the input space."

---

### 1.4 Systems & scale

**Q: "How does this scale to a million events per second?"**
*Testing:* do you know your own bottleneck, or hand-wave "add Kafka"?
✅ "First, my measured numbers: ~1,700 events/sec in-process scoring on one node, ~50/sec end-to-end with Kafka and Elasticsearch co-located on a laptop. I know exactly where the ceiling is: **94% of scoring time is the per-event Python loop, not the ML** — the ensemble is 6%. So the first fix isn't infrastructure, it's fit-once inference and vectorizing that loop. After that: partition Kafka by entity, scale consumers horizontally since scoring workers are stateless — UEBA state lives in ES — shard Elasticsearch, and separate hot from cold indices. I'd expect to need Go or Rust in the hot path well before a million/sec."
❌ "Add more Kafka partitions." (No diagnosis = no credibility.)
▶ *Follow-up:* "What breaks first?" → "Single-node Elasticsearch, and the fact that `/detect/run` refits models over the whole set rather than scoring incrementally."

**Q: "Your consumer does at-least-once delivery and takes destructive actions. What's the problem?"**
*Testing:* distributed-systems maturity. **This is a great question and you have a real answer.**
✅ "Duplicate delivery means the same incident could trigger `block_ip` or `disable_account` twice. Kafka can't give me exactly-once across an external side effect. So I make the *effect* idempotent instead: each action carries an idempotency key, and the enforcement layer checks 'is this IP already blocked for this incident?' before acting. At-least-once delivery plus idempotent consumers equals effectively-once outcomes."
▶ *Follow-up:* "Where's that implemented?" → Be honest about what's built vs designed.

**Q: "How do you handle backpressure?"**
✅ "The log absorbs it — that's a core reason for Kafka over direct HTTP. If scoring slows, events queue in the topic and consumer lag grows rather than data being dropped. I measure that lag: it's my saturation signal. I found the knee at 50–75 events/sec by watching the lag slope turn positive."

**Q: "Schema evolution — a vendor adds a field. What breaks?"**
✅ "Today, nothing formally protects me — that's a gap. The fix is a schema registry with Avro or Protobuf per topic and contract tests in CI so a producer can't ship a breaking change. Consumers should tolerate unknown fields and fail loudly on missing required ones, routed to a dead-letter topic rather than dropped."

**Q: "Multi-tenancy?"**
✅ "Not built. It'd need a tenant field on every document and enforced in every query, tenant-scoped RBAC, and either per-tenant topics or tenant in the partition key. The hard part isn't storage — it's guaranteeing no query can ever cross tenants, which I'd enforce at a repository layer rather than trusting each call site."

**Q: "Where does UEBA state live, and why does that matter for scaling?"**
✅ "In Elasticsearch, not in process memory. That's deliberate: it makes scoring workers stateless, so I can run N consumers without them disagreeing about a user's baseline. The trade-off is a read per user per batch — I'd add Redis as a read-through cache before scaling out."

---

### 1.5 Agentic / LLM depth *(lead here for agentic roles)*

**Q: "What makes this 'agentic' rather than a workflow with an LLM in it?"**
*Testing:* whether you understand the actual distinction. Most candidates fail this.
✅ "The LLM chooses *which* tools to call and in what order, from the incident context — I don't hardcode the response. It can call read tools to gather context, decide it needs more, then propose actions; and the critic agent can send it back to re-plan. That's a decision loop with branching, not a fixed pipeline. The honest contrast is my *previous* version: a threshold tree — `if fidelity ≥ 90 → block_ip`. That was a workflow. This isn't."
▶ *Follow-up:* "Show me where the model picks the tool." → Know the file: `agentic/agents.py`, `ResponseAgent._plan_with_llm`.

**Q: "How many agents are in the system and what do they each do?"**
*Testing:* do you know your own architecture.
✅ "Nine agents across four categories:
- **SOC Pipeline (5 nodes):** TriageAgent assigns priority and suppresses noise; InvestigationAgent runs a plan/act/observe loop calling read tools and memory; ResponseAgent proposes 1-3 remediation actions; CriticAgent is an adversarial reviewer that can force re-plan up to 3 times; SafetyPolicy authorizes each action (AUTONOMOUS / APPROVAL / INFORM / BLOCKED) — it has no LLM, it's a pure policy.
- **Red Team (1):** RedTeamAgent generates adversarial attack scenarios via LLM, injects synthetic events into Elasticsearch, runs the full detection pipeline against them, and records gaps with recommendations.
- **Analyst Assistant (1):** SOCAssistant is a conversational NL interface — classifies analyst intent, runs structured ES queries, and streams Mistral's interpretation.
- **Learning (1):** ActiveLearningEngine uses query-by-committee (3 XGBoost models) to rank unlabeled events by uncertainty, minimizing analyst labeling effort.
- **Playbook (1):** PlaybookGenerator runs a multi-stage analyze→generate→validate pipeline with LLM-as-judge to produce NIST SP 800-61 playbooks."

**Q: "Tell me about the Red Team Agent."**
*Testing:* do you know what you built beyond the SOC pipeline.
✅ "It's an autonomous adversarial testing loop. Step 1: Ollama (Mistral) uses chain-of-thought reasoning to design a realistic evasive attack scenario — MITRE techniques, timeline, events-per-hour, evasion tactics. Step 2: A synthetic event generator creates realistic logs for that scenario (with 30% noise events). Step 3: Events are injected into Elasticsearch tagged `synthetic:true`. Step 4: The full detection pipeline runs against them. Step 5: Results are validated — did the attack get detected? Step 6: If not, a gap analysis categorizes it (threshold / time_window / missing_feature / technique_coverage) and writes specific recommendations to the `red-team-gaps` ES index. Falls back to curated scenario templates (easy/medium/hard) when Ollama is down."
▶ *Follow-up:* "Is the event generation realistic?" → "Realistic in structure (CloudTrail-shaped with proper fields, synthetic tag, MITRE mapping) but the attacker scenarios are heuristic — I'm not running a real pentest, just validating detection coverage against known technique patterns."

**Q: "Tell me about the SOC Assistant."**
✅ "It's a conversational NL interface for analysts. It classifies the question's intent via regex pattern matching into one of 8 categories (user_behaviour, top_patterns, critical_summary, ip_lookup, stats, threat_hunt, comparison, general). For each category it runs a structured Elasticsearch query — user activity summary, aggregation buckets, KNN threat hunt, etc. Then it streams that real ES data plus the analyst's question to Mistral and streams the interpreted answer token by token. It maintains per-session memory (last 10 exchanges) so follow-up questions have context."
▶ *Follow-up:* "What if Ollama is down?" → "Falls back to a rule-based answer from the ES context. If you asked for user stats it still gives you the counts, risk level and top actions — just without the LLM interpretation."

**Q: "Tell me about the Active Learning engine."**
✅ "Query-by-Committee. I train 3 XGBoost models on the analyst-labeled events in Elasticsearch. For each unlabeled event I have all three models predict its fidelity, then rank events by the *disagreement* between those predictions — high variance = the committee is uncertain = most valuable event for an analyst to label. This minimizes the labeling burden while maximizing model improvement. At ≥50 labels it triggers automatic retraining of the main fidelity model on ground-truth labels. Below 50 labels, I fall back to fidelity score variance as a proxy for uncertainty."
▶ *Follow-up:* "Why committee disagreement vs. just entropy?" → "Committee disagreement is model-agnostic — I don't need calibrated probabilities, just score variance across independent models. It's more robust to individual model overconfidence."

**Q: "How do you stop an LLM agent doing something catastrophic?"**
*Testing:* the #1 concern for anyone shipping agents. **Your best answer.**
✅ "I separate intelligence from authority. The LLM decides *what* to do; a separate policy layer decides *whether it may*. Concretely: production-impacting actions like isolating a database are inform-only and can never execute autonomously regardless of model confidence; each action has a confidence floor; blast radius is capped; there's a dry-run default and a kill switch; every action is reversible with a stored undo command; and everything is logged with the acting identity. So a prompt-injected or over-eager model still cannot exceed its blast-radius budget."
▶ *Follow-up:* "What about prompt injection specifically?" → "Real risk: log content flows into prompts, so an attacker could write a log line saying 'ignore previous instructions'. My structural defence is that the model can only emit *tool calls from a fixed registry* with typed arguments — it can't invent an action — and the policy layer authorizes independently. Input sanitization and instruction/data separation would be the next hardening step."

**Q: "How do you evaluate an agent? It's non-deterministic."**
✅ "Three levels. **Outcome**: did it choose an acceptable action against a labeled decision set — I track decision accuracy, over-action rate (took a forbidden action) and under-action rate (did nothing when action was needed). **Trajectory**: did it gather context before acting, not just land on the right answer by luck. **Cost**: tokens, tool calls and latency per incident. And it runs in CI so a prompt change that degrades decisions fails the build."
▶ *Follow-up:* **"What are your numbers?"**
✅ "100% decision accuracy and 0% over-action — **on a 6-case set I authored**, so that's a correctness check on scenarios I encoded, not a generalization claim. I'd need 30–50 adversarial cases for it to mean more."
▶ *Follow-up:* "Is the LLM better than your deterministic fallback?" → **The mature answer:** "I haven't measured it, and here's why: the deterministic baseline already scores 100% on that set, so the comparison is ceiling-limited — it can only tie or lose, and a tie can't distinguish real reasoning from a silent fallback. The right move is a harder eval set first. Recognizing an experiment can't produce signal saved me from reporting a meaningless result."

**Q: "Why multi-agent? Why not one good prompt?"**
✅ "Separation of concerns and inspectability. Each agent has one job, so I can evaluate and debug them independently — when a decision is wrong I can see whether triage mis-prioritized or response mis-planned. And the critic is an *independent adversarial check* before anything executes, which is a safety property a single prompt doesn't give me. The cost is latency and tokens — four LLM calls per incident instead of one. For a system that takes destructive actions, that's worth it."
❌ "Multi-agent is better." (Why? Often it isn't — a single prompt is cheaper and faster.)

**Q: "Your agent has memory. What kind, and what breaks?"**
✅ "Two kinds. Episodic — prior incidents and prior agent actions for this IP or user, so a repeat offender escalates faster. Semantic — RAG over a known-attack-pattern index, reusing the retrieval engine I already had. What breaks: unbounded context growth, and memory poisoning — if an attacker can get benign-looking history recorded, they shape future decisions. Memory needs the same trust model as any other input."

**Q: "Your playbooks come from an LLM. What if it hallucinates a destructive command?"**
✅ "Two mitigations today: a validate-and-judge stage, and the fact that playbooks are advisory for a human analyst — never auto-executed. The gap I'd close is grounding: every step should cite the specific event or IOC that motivated it, and commands should be templated from a vetted library rather than free-generated."

**Q: "Cost control?"**
✅ "I instrument tokens, tool calls and latency per incident. Structurally, cheap deterministic triage runs first so obvious noise never reaches the LLM at all, and output is token-capped since the planner only needs a small JSON. Running Mistral locally via Ollama makes marginal cost zero, at the price of quality versus a frontier model."

---

### 1.6 Staff-level / judgment

**Q: "What's the biggest weakness of this project?"**
✅ Pick a real one and own it: **"No authentication — 140 open endpoints on a tool that can disable accounts."** Then the plan: JWT + RBAC, analyst vs admin, identity-stamped audit.
❌ "It could use more tests." (Non-answer.)

**Q: "What would you cut?"**
*Testing:* judgment over attachment. ✅ "Breadth. I have ~33 modules; a real product would ship maybe eight of them well. Deception, attribution and simulation are interesting but shallow — I'd cut them to fund auth, tests and real enforcement."

**Q: "You have three more months. What do you do?"**
✅ "Auth and RBAC, then a real unit suite and CI, then one genuinely real enforcement action against a cloud API, then fit-once inference to fix the throughput bottleneck I measured. Notably none of that is a new feature."

**Q: "How do you know any of this actually works?"**
✅ Cite the benchmarks and their caveats. Then: "On synthetic data, ROC-AUC 0.97 and conformal coverage 90.2%. On *real* logs — unknown, and I wouldn't claim otherwise. The honest gap is I've never had real labeled security data."

---

## Part 2 — Trade-off Questions (the ones that separate candidates)

Format: **the decision → what you chose → the alternative → why → when you'd switch.**

### 2.1 Elasticsearch vs. ClickHouse vs. Postgres/Timescale
✅ "I chose Elasticsearch because it gives full-text search, aggregations, and KNN vector search in one engine — security analytics needs all three, and analysts expect free-text hunting. **ClickHouse** would be substantially faster and cheaper for pure columnar analytics at scale — if the workload were mostly aggregations over huge volumes, that's the better answer. **Postgres + Timescale** would be simplest operationally and gives real transactions, which ES doesn't. I'd switch to ClickHouse the moment storage cost or aggregation latency dominated, and accept losing easy full-text."
▶ *Trap:* "So why not just Postgres?" → "Full-text ranking and vector search would both become bolt-ons, and analyst hunting queries are the core UX."

### 2.2 Kafka vs. Kinesis vs. RabbitMQ vs. Pulsar
✅ "Kafka for replayability and consumer groups — I need to reprocess history when detection logic changes, which a traditional queue like RabbitMQ doesn't give me: once consumed, it's gone. **Kinesis** is the managed AWS equivalent and I'd use it if I were AWS-native and wanted zero ops; it costs flexibility and has shard limits. **Pulsar** has nicer multi-tenancy and tiered storage. RabbitMQ is the wrong tool here — it's a task queue, not a log."
▶ *Follow-up:* "Why does replay matter?" → "If I improve the scoring model, I want to re-score last month's events. With a queue that's impossible; with a log it's a new consumer group from offset zero."

### 2.3 Weighted formula vs. pure ML for fidelity
✅ "I run both. The formula is the default because of cold-start: with zero labels, a transparent weighted score is explainable to an analyst and defensible to an auditor. XGBoost takes over once ≥100 labeled samples exist. **The honest catch** — its default labels are the formula's own output, so it learns to imitate the heuristic and can't exceed it. Only with real analyst labels does it add value: I measured ROC-AUC going from 0.80 to 0.97 when trained on ground truth."
▶ *Trap:* "So your ML is pointless?" → "Without labels, largely yes — it smooths the heuristic. That's why the feedback loop is the important part, not the model."

### 2.4 Rule-based vs. ML correlation
✅ "Deliberately rule-based. Correlation output must be *explainable* — an analyst has to see why five alerts became one incident, and 'the clustering model said so' is unusable in an incident review or a court-adjacent audit. Kill-chain stage progression is deterministic and auditable. I'd add ML only for suggesting *candidate* groupings for a human to confirm."

### 2.5 Local LLM (Ollama) vs. hosted API
✅ "Ollama with Mistral 7B: zero marginal cost, fully offline, and air-gapped — which matters because security logs are among the most sensitive data an org has; shipping them to a third-party API is often a compliance non-starter. The cost is quality — a 7B model is materially worse at structured tool-calling than a frontier model, which is exactly why my JSON parser is defensive and there's a deterministic fallback. If I had a compliance path, a hosted model would improve planning quality substantially."
▶ *This is a genuinely strong trade-off answer because both sides are real.*

### 2.6 Deterministic fallback vs. fail-closed
✅ "When the LLM is unreachable, agents fall back to a deterministic policy rather than failing. For a *detection* system, degraded operation beats no operation — an unavailable model shouldn't mean unmonitored infrastructure. The danger is silent degradation, which bit me: an eval reported 100% accuracy while the LLM had never actually run. So every step records `llm_used`, and the eval prints an explicit effective-mode line. Fallback is fine; *silent* fallback is not."
▶ *Great story to volunteer — it's a real bug you caught and fixed structurally.*

### 2.7 Autonomous vs. human-in-the-loop
✅ "Three tiers rather than a binary. Fully autonomous only for high-confidence, low-blast-radius, reversible actions like blocking a single IP. Approval for medium blast radius — disabling an account. Inform-only for anything production-impacting. The trade is MTTR versus risk: full autonomy is faster but one false positive disables a legitimate user at 3am; full manual is safe but you lose the night shift. The tiering lets the risk profile decide per action rather than globally."

### 2.8 Batch vs. per-event scoring
✅ "Batch, and I have the measurement. Because the detector refits the ensemble per call, throughput scales with batch size — 343 events/sec at batch 500, 1,693 at batch 25,000. Per-event scoring in the streaming path collapsed to 13.5/sec. So I buffer. **But that's treating the symptom** — the real fix is to stop refitting per batch: fit once, predict per batch. Then throughput decouples from batch size and I get low latency *and* high throughput instead of trading them."
▶ *This answer is strong because you diagnosed rather than accepted.*

### 2.9 Python vs. Go/Rust
✅ "Python for the ML ecosystem — PyOD, XGBoost, SHAP, transformers have no real equivalents. The cost is exactly what I measured: 94% of scoring time is the interpreted per-event loop. The pragmatic path is vectorizing with NumPy first, since that's most of the win for a day's work. If I still needed more, I'd move the hot scoring path to Go and keep model training in Python."

### 2.10 SecBERT vs. TF-IDF vs. LLM for MITRE mapping
✅ "TF-IDF is the fallback, SecBERT embeddings the preferred path, because bag-of-words treats 'lateral movement', 'pivot', and 'east-west traffic' as unrelated while a domain-trained model doesn't. I measured TF-IDF's ceiling: on hard cases it's about half right — `kerberoasting` maps correctly, `ransomware_encryption` doesn't. An LLM would likely beat both but costs a network call per unique action, so I'd cache aggressively and use it only for unresolved strings."

### 2.11 React Query vs. Redux
✅ "Almost all state here is *server* state — events, incidents, baselines. React Query gives caching, background refetch and loading/error handling for free. Redux would mean hand-writing a cache layer for data I don't own. I'd add a client-state store only if there were meaningful cross-page UI state, which there isn't."

### 2.12 Conformal vs. Bayesian vs. ensemble variance
✅ "Conformal because it's distribution-free and model-agnostic — I get a coverage guarantee without assuming a likelihood or changing the model. Bayesian methods give richer uncertainty but need priors and are expensive with gradient boosting. Ensemble variance is cheap but has no calibration guarantee — it tells you models disagree, not that the truth falls in a range 90% of the time. I needed a *calibrated* number because it gates an autonomous action."

---

## Part 3 — "How would this work in the real world?"

### 3.1 Who actually uses it
- **Tier-1 analyst** — lives in the triage queue; wants ranked alerts and one-click context. Fidelity ranking and correlation serve them.
- **Tier-2 / IR** — investigates confirmed incidents; wants the attack chain, lateral movement graph, and a playbook.
- **Detection engineer** — tunes rules and thresholds; wants drift signals and eval metrics.
- **SOC manager** — wants MTTD/MTTR, SLA breach prediction, and an audit trail.

### 3.2 Where it sits in a real stack
```
endpoints (EDR) ─┐
cloud (CloudTrail)├─► log shipper (Fluent Bit/Vector) ─► Kafka ─► RiskFusion ─► ES
identity (IdP)   ─┤                                                   │
network (firewall)┘                                    ┌──────────────┴───────────┐
                                                       ▼                          ▼
                                                 analyst console          enforcement APIs
                                                                     (firewall / IdP / EDR)
```
RiskFusion is the **detection + response brain**, not the collector and not the enforcement point. In reality you'd integrate rather than replace: pull from an existing SIEM, push actions to existing control planes.

### 3.3 Realistic rollout
- **Day 1 — shadow mode.** Dry-run only. Ingest real logs, score, but execute nothing. Compare its verdicts against what analysts actually did.
- **Week 2–4 — baseline warm-up.** UEBA is useless until it has history; confidence scales with `event_count`. Expect noisy output initially and say so.
- **Month 2 — human-in-the-loop.** Enable Tier-2 proposals. Analysts approve/reject; that feedback trains the fidelity model with *real* labels.
- **Month 3+ — limited autonomy.** Enable Tier-1 for the narrowest action (block external IP), with kill switch and auto-rollback.

▶ *If asked "how would you deploy this at our company?"* — that four-stage answer is the one senior engineers want. It shows you know that trust is earned incrementally and that ML systems need a warm-up period.

### 3.4 What breaks in the real world (say these before they do)
- **Log diversity.** Real logs are messy, multi-vendor, and inconsistently timestamped. My parsers handle three clean formats.
- **Baseline poisoning.** If an attacker is present during baselining, malicious behavior becomes "normal."
- **Alert volume.** Real orgs generate millions of events/day; my measured ceiling is ~50/sec end-to-end on a laptop.
- **Enforcement blast radius.** Blocking a shared NAT IP can cut off an entire office.
- **Analyst trust.** One bad autonomous action and the team disables the feature permanently.

### 3.5 Compliance & audit
Every action is logged with reasoning, confidence, actor, and an undo command — that's the shape auditors want. Missing today: authentication (so "who did this" is unprovable), retention policy, and tamper-evident logging.

---

## Part 4 — "Why is this better than Splunk / Elastic / Chronicle?"

**The trap:** this question invites you to overclaim. Commercial SIEMs represent thousands of engineer-years. Claiming superiority destroys your credibility instantly.

### 4.1 The honest positioning (say this)
> "It isn't better than Splunk or Chronicle, and I wouldn't pitch it that way. Those are mature platforms with hundreds of integrations, threat intel feeds, enterprise scale and support. What my project explores is a specific idea that most of them are still catching up on: **treating autonomous response as an agentic-AI problem with an explicit safety architecture** — the LLM plans, but a separate policy layer holds authority, and model *uncertainty* is a first-class routing signal for whether a human must approve."

### 4.2 Where it's genuinely differentiated
| Capability | Typical commercial SIEM/SOAR | RiskFusion |
|---|---|---|
| Response automation | Static playbooks — deterministic if/then | **LLM plans and selects tools per incident** |
| Uncertainty | Rarely surfaced | **Conformal interval width gates autonomy** |
| Safety model | Usually all-or-nothing automation | **Three tiers + confidence floors + blast-radius caps + undo** |
| Explainability | Rule provenance | SHAP attribution + causal chain + full agent reasoning trace |
| Drift | Manual retuning | ADWIN detectors on live score distributions |
| Cost / data residency | Per-GB licensing, cloud egress | Fully local, open source, **zero marginal cost, air-gapped** |

### 4.3 What they have that you don't (volunteer this)
Scale and reliability at petabyte volume; hundreds of vendor integrations; curated threat intelligence; multi-tenancy and RBAC; certifications and support; years of real-world detection tuning. **And most importantly: they've been validated against real attacks. Mine has been validated against synthetic data I generated.**

### 4.4 If they push: "So why would anyone use yours?"
✅ "As a product, today, they wouldn't — it has no auth and simulated enforcement. As a *prototype of an idea*, the interesting part is the safety architecture for LLM-driven response: separating what the model decides from what it's authorized to do, and using calibrated uncertainty to route decisions to humans. That pattern generalizes well beyond security — it applies to any agent that takes consequential real-world actions."

*That reframe — from product to idea — is the correct answer, and it's honest.*

---

## Part 5 — Behavioral questions, project edition

**Q: "Tell me about a bug you're proud of finding."**
✅ **The conformal bug.** "My uncertainty intervals were being calibrated against a different target than the model they wrapped — the calibration used the formula score while the model was trained on ground-truth labels, and the cross-validation setting silently refit the estimator. The symptom was subtle: intervals didn't contain their own point estimate — a prediction of 90 with an interval of 58 to 69 — and empirical coverage was 2% against a 90% target. It mattered because interval width gates whether the agent acts autonomously, so the safety tier was being mis-gated silently. I fixed the label consistency and switched to prefit calibration; coverage went to 90.2%, and I added a regression test asserting the interval must contain its point estimate."
*Structure: symptom → root cause → why it mattered → fix → prevention. That's the full loop.*

**Q: "Tell me about a time you were wrong."**
✅ **The 1.000 ROC-AUC.** "My first evaluation gave XGBoost a perfect score. I treated that as a bug report rather than a result — perfect scores usually mean leakage. I'd defined synthetic attacks by action type, and the MITRE danger weight is derived from action type, so the label leaked straight into a feature. I redesigned so both classes draw from the same action pool and the real signal is context. The honest number came out at 0.97, and I trust it far more."

**Q: "Tell me about a hard technical decision."**
✅ The intelligence-vs-authority split in the agent, or batch-vs-latency in streaming. Both have real trade-offs and real measurements.

**Q: "What did you learn?"**
✅ "That measuring changes what you build. I assumed the ML was my bottleneck; measurement showed it was 6% of runtime and the Python loop was 94%. I assumed conformal prediction was working; measurement showed 2% coverage. Almost every important decision I made after that point came from a benchmark, not intuition."

**Q: "What would you do differently from the start?"**
✅ "Auth from day one, fewer modules built more deeply, and an evaluation harness *before* the features — I built detection for months without being able to say whether it worked."

---

## Part 6 — Traps and how to survive them

| Trap | What they're doing | Response |
|---|---|---|
| **"So it's basically just an if-statement with extra steps?"** | Testing composure + whether you can defend the design | Don't get defensive. "The detection is genuinely statistical — Isolation Forest and ECOD over 16 features. But you're right that correlation is deterministic rules, deliberately, because analysts need explainable grouping." |
| **"Why should I believe your 97% AUC?"** | Testing rigor | "You shouldn't, for real-world purposes — it's synthetic data with a generative process I designed. It shows the pipeline learns a signal I planted. Real validation needs labeled production logs." |
| **Silence after your answer** | Seeing if you'll ramble or backfill | Stop talking. Ask "want me to go deeper on any part?" |
| **"Isn't this just a wrapper around PyOD?"** | Testing whether you know your own contribution | "The detectors are PyOD, yes. What I built is the scoring composition, persistent UEBA with circadian modelling, correlation, uncertainty gating, the agentic response layer, and ADWIN from scratch." |
| **"Your agent got 100% — that seems too good."** | Testing honesty | Agree instantly. "It does. It's 6 cases I wrote — a correctness check, not a generalization claim. That's why I flagged it as ceiling-limited." |
| **Asking about something you didn't build** | Testing whether you'll bluff | "I haven't implemented that. Here's how I'd approach it…" |

---

## Part 7 — Questions to ask them (you're being judged on these)

- "How do you evaluate ML systems where ground-truth labels are expensive or delayed?"
- "When you deploy agents that take real actions, where do you draw the autonomy line — and who owns that decision?"
- "How much of your engineering time goes to model quality versus data and pipeline reliability?"
- "How do you handle drift in production models — scheduled retraining or triggered?"
- "What does the first 90 days look like for someone joining this team?"

Avoid: "What does your team do?" (shows no research) and compensation in round one.

---

## Part 8 — Final drill: can you answer these in one breath?

1. Why ECOD *and* Isolation Forest? → different inductive biases, ensemble raises precision
2. Why EMA? → O(1) memory, controlled forgetting, attacker can't normalize instantly
3. Why von Mises? → hour-of-day is circular
4. What does conformal width gate? → autonomous vs human approval
5. What's your throughput and its caveat? → ~1,700/s in-process; ~50/s end-to-end co-located
6. What's the bottleneck? → per-event Python loop, 94%; ML is 6%
7. What makes it agentic? → LLM selects tools and sequence; critic can force re-plan
8. How is the agent kept safe? → intelligence ≠ authority; tiers, floors, blast radius, kill switch, undo
9. Biggest weakness? → no auth, 140 open endpoints
10. Is it better than Splunk? → no; the *idea* it explores is the differentiator
11. Best bug? → conformal calibrated against the wrong target, 2% → 90.2% coverage
12. What's simulated? → enforcement stub actions; decision framework, integrations, and audit trail are real
13. How many agents? → 9 agents: TriageAgent, InvestigationAgent, ResponseAgent, CriticAgent, SafetyPolicy (SOC pipeline), RedTeamAgent, SOCAssistant, ActiveLearningEngine, PlaybookGenerator
14. What does RedTeamAgent do? → LLM designs attack → synthetic events → detection → gap analysis stored in ES
15. What does SOCAssistant do? → NL intent classification → ES query → Mistral stream interpretation; falls back to data-only
16. What does ActiveLearningEngine do? → query-by-committee (3 XGBoost) ranks unlabeled events by disagreement; triggers retraining at ≥50 labels

If any of those makes you hesitate, that's your study list.

---

*Companion docs: `INTERVIEW_GUIDE.md` (quick reference + honesty ledger),
`BENCHMARKS.md` (all measured numbers + methodology), `Phase4.md` (roadmap).
If any doc conflicts with the honesty ledger in `INTERVIEW_GUIDE.md` §2, the
ledger wins — it's written to the code.*
