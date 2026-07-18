# Phase 4 — From "Impressive Portfolio Project" to "MAANG-Level, Cloud-Deployed Platform"

> **Thesis of Phase 4:** Phase 3 made RiskFusion *wide and smart* (30 modules, SecBERT, conformal
> prediction, autonomous agent). Phase 4 makes it *credible*: real auth, real tests, real scale,
> real enforcement, and a real cloud deployment. Feature count is not the gap anymore — **rigor,
> correctness, and honesty** are. This phase closes the three numbers your own DOCSP3 rating flags:
> Security 5→9, Testing 4→8, Scalability 7→9.
>
> **Anchor:** deploy on **AWS Academy Learner Lab** (see `AWS_DEPLOYMENT.md`) as the college /
> Skill Builder course project. AWS is not just hosting — it converts three simulated features into
> genuine ones.

---

## The One Idea to Internalize

> A MAANG reviewer is not impressed that you have 30 modules. They are impressed that **one flow
> works end-to-end, is authenticated, is tested, is observable, actually enforces something real,
> and you can state its measured accuracy and throughput without flinching.**

So Phase 4 deliberately **adds almost no new features.** It hardens what exists and makes the
autonomous-response loop genuinely real on AWS. Resist the urge to add a 31st module.

---

## Phase 4 at a Glance

| Sub-phase | Theme | Fixes the gap | AWS tie-in | Est. effort |
|---|---|---|---|---|
| **4.0** | Credibility floor: refactor `main.py`, CI, unit tests | Testing 4→7, Code quality | GitHub Actions → ECR | 3–4 days |
| **4.1** | Auth + RBAC + audited identity | **Security 5→9** | JWT (Cognito on upgrade) | 2–3 days |
| **4.2** | Kafka as the backbone (event-driven core) | Scalability 7→9 | Kafka KRaft on EC2 (MSK later) | 3–5 days |
| **4.3** | GENUINE autonomous response | "Is it real?" → yes | NACL/SG block via boto3 | 2–3 days |
| **4.4** | Real multi-domain: identity + cloud + endpoint, fused by causality | Depth / novelty | **Real CloudTrail** ingestion | 4–6 days |
| **4.5** | Observability + measured performance | Reliability, Scalability | CloudWatch metrics/alarms | 2–3 days |
| **4.6** | UI: dense SOC restyle, not "AI-generated" | Product credibility | served via S3 + CloudFront | 3–4 days |
| **4.7** | AWS deployment + course deliverables | The whole point | full stack on Learner Lab | 2–3 days |
| **4.8** ⭐ | **Agentic AI rebuild: LLM tool-calling agent + multi-agent triage + agent evals** | **Makes this an *agentic-AI* project, not just ML** | Bedrock on upgrade; local now | 5–7 days |

**Suggested order:** 4.0 → 4.1 → 4.7(frontend only, get it live early) → **4.8** → 4.3 → 4.4 → 4.2 → 4.5 → 4.6 → 4.7(final).
Get *something live on AWS early* (4.7 frontend) so you're not integrating everything at the end.

> **⭐ Career-goal note:** If your target is **agentic-AI roles**, do **4.8 right after 4.0/4.1** — before the AWS
> and multi-domain work. It's the single change that reframes RiskFusion from "an ML security platform with a
> rule-based agent" into "an LLM agent that autonomously triages and remediates incidents with tool-calling,
> memory, and evaluated decisions." That sentence is what an agentic-AI interviewer wants to hear. 4.8 also
> *composes* with 4.3 (its tools become the genuine AWS enforcement actions).

---

## 4.0 — Credibility Floor (do this first, it's the cheapest win)

**Why first:** A reviewer opening a **4,511-line `main.py`** forms an opinion before reading any ML.
Fixing this is ~a day and changes the first impression completely.

### Tasks
- [ ] **Split `main.py`** into `routers/` by domain: `routers/ingest.py`, `detection.py`, `correlation.py`, `agent.py`, `ueba.py`, `playbook.py`, `hunting.py`, `admin.py`. Keep a thin `main.py` that mounts routers.
- [ ] Introduce a **service layer** (`services/`) so routers call services, services call ES/Kafka — not everything in the endpoint body.
- [ ] Add **dependency injection** for the ES client, response agent, and (4.1) the current user.
- [ ] **Unit test suite** with pytest: start with the pure logic — fidelity math, verdict thresholds, UEBA scoring, kill-chain stage transitions, MITRE mapping. Target: the scoring pipeline has real unit tests with fixed inputs → expected scores.
- [ ] **CI pipeline** (`.github/workflows/ci.yml`): on every push run `ruff`/`black` (lint), `mypy` (types on `app/`), `pytest`. Badge in README.
- [ ] **Contract test** for Kafka message schema (feeds 4.2).

### Acceptance
- `main.py` < 300 lines. Green CI on every push. `pytest` reports > 30 unit tests passing.

### Resume line
> "Refactored a 4.5k-line monolith into a router/service architecture with a pytest suite and GitHub Actions CI (lint + type-check + test on every push)."

---

## 4.1 — Auth + RBAC (closes Security 5→9, the disqualifier)

**Why it matters:** A tool that **disables accounts and blocks IPs** with *no authentication* is an
automatic fail for a security product. This is the single highest-value gap.

### Tasks
- [ ] JWT auth: `POST /auth/login` → issues access token; FastAPI dependency validates it (`python-jose`).
- [ ] Users + **bcrypt-hashed** passwords (`passlib`) in an ES `users` index; seed one `admin`, one `analyst`.
- [ ] **RBAC** via `require_role(...)` dependency:
  - `analyst`: view events/incidents, generate playbooks, propose (Tier-2) actions.
  - `admin`: everything + flip kill switch, `PATCH /agent/config`, approve/execute Tier-2, run autonomous.
- [ ] **Audit identity**: every `agent-action-log` entry records the authenticated `actor`. Every approve/reject records who did it.
- [ ] Rate-limit `/auth/login`; lock the agent kill switch behind `admin` only.

### AWS tie-in
JWT now; **Amazon Cognito** (hosted UI, OIDC, MFA) is the drop-in upgrade if you move to a standard account (see `AWS_DEPLOYMENT.md` §8).

### Acceptance
- Unauthenticated request to any `/agent/*` or `/detect/*` endpoint → `401`. Analyst hitting an admin endpoint → `403`. Action log shows the acting identity.

### Resume line
> "Added JWT auth with role-based access control (analyst/admin) and identity-stamped audit logging across all autonomous-response actions."

---

## 4.2 — Kafka as the Backbone (Scalability 7→9)

**Why:** Today Kafka is a side pipeline; detection runs on `POST /detect/run`. At MAANG level Kafka is
the **spine**. Make every stage an independent consumer group.

### Target topology
```
raw-events ──► [scoring worker] ──► scored-events ──► [correlation worker] ──► incidents ──► [response agent worker]
     │                                                                              │
     └──► dead-letter-events (parse/score failures)                                └──► agent-actions
```

### Tasks
- [ ] **Topic-per-stage:** `raw-events`, `scored-events`, `incidents`, `dead-letter-events`.
- [ ] **Schema** (Avro or JSON Schema) for each topic; a **contract test** so producer/consumer can't drift. (Confluent Schema Registry if available; else a shared `schemas/` module + validation.)
- [ ] **Consumer groups** for real parallelism; **partition by entity** (user/account) to preserve per-entity ordering (you already partition by username — extend it).
- [ ] **Dead-letter topic** for events that fail parsing/scoring instead of dropping them.
- [ ] **Idempotent processing:** every event carries an idempotency key; the response worker uses it so a redelivery can't double-block or double-disable. (Critical because consumers now *trigger actions*.)
- [ ] **Stateful windowed detection:** re-implement brute-force ("N failed logins in 5 min") as a real streaming window (Faust or a stateful consumer), not an after-the-fact ES query.
- [ ] **Consumer lag** exported as a metric (feeds 4.5).

### AWS tie-in
Kafka **KRaft mode** (no Zookeeper) on the EC2 box to fit RAM; **Amazon MSK Serverless** is the upgrade path.

### Acceptance
- Kill the scoring worker → events queue in `raw-events`, lag climbs, no data lost; restart → drains. Run 2 scoring workers → partitions rebalance, throughput ~doubles. Duplicate delivery → single action (idempotency proven by test).

### Resume line
> "Re-architected the pipeline as an event-driven system on Kafka: topic-per-stage, consumer-group parallelism, dead-letter queue, idempotent action processing, and stateful windowed brute-force detection."

---

## 4.3 — GENUINE Autonomous Response (answers "is it actually real?")

**Why:** Right now "block IP" writes to an ES index nothing reads. On AWS you can make **one action
genuinely real** and prove it — the biggest single credibility jump per hour of work.

### Tasks
- [ ] `aws_enforcement.py`: `block_ip` adds a **DENY entry to a Network ACL** via boto3 (Learner Lab `LabRole` permits it). Store the `RuleNumber` as the **undo command**.
- [ ] Wire into the existing 3-tier framework: **Tier-1 autonomous** → real NACL deny; keep `dry_run=True` default and the **kill switch** gating real calls.
- [ ] **Closed loop:** after acting, *verify* (`describe-network-acls` shows the deny) and record verification in the action log. If the incident is later marked false-positive → **auto-rollback** (delete the entry).
- [ ] **Idempotency** (from 4.2): same incident can't create duplicate deny rules.
- [ ] Keep the other five actions honestly labeled **`SIMULATED`** in the UI. (Honesty about the boundary is itself a senior signal.)
- [ ] *(Optional)* A **Lambda** enforcement hook the agent invokes, so enforcement is decoupled from the API box.

### Acceptance
- Trigger a CRITICAL incident from a test IP → agent adds a real NACL deny → `aws ec2 describe-network-acls` shows it → mark false-positive → rule auto-removed. Whole loop in the action log with acting identity.

### Resume line
> "Implemented genuine autonomous enforcement: the agent modifies real AWS network ACLs to block malicious IPs, verifies the change, and auto-rolls-back on false-positive — all gated by a dry-run default, kill switch, and idempotency keys."

---

## 4.4 — Real Multi-Domain, Fused by Causality (depth + the novel headline)

**Why:** "Multi-domain" as *more log types* is unimpressive. Three domains that **correlate across
each other via your existing `causal_engine.py`** is research-grade and uniquely yours.

### The three domains
1. **Identity** — sign-in logs: impossible travel, MFA fatigue, new-device. (Cognito/IdP logs; simulate if needed.)
2. **Cloud** — **REAL CloudTrail** from the lab account (create trail → S3 → ingest). Detect: new IAM key, public S3, unusual region, mass GET.
3. **Endpoint** — process-tree / Sysmon-style events feeding the lateral-movement graph with real edges.

### The differentiator — cross-domain causal chain
- [ ] Extend `causal_engine.py` so an incident is a **causal chain across domains**, not a pile of alerts:
  > *identity compromise → caused → cloud priv-esc (new IAM key) → caused → data exfil (S3 mass GET)*
- [ ] Correlation rule that fires only on **cross-domain** sequences no single domain would flag.
- [ ] UI: render the incident as a **causal timeline across domain lanes**.

### AWS tie-in
The cloud domain is **genuine telemetry** — stage a real attack on your own lab account (odd-IP access-key creation + S3 mass-GET) and watch RiskFusion detect → correlate → respond. That recorded demo is your strongest artifact.

### Acceptance
- A staged multi-step attack produces **one** correlated incident spanning identity+cloud+endpoint with a rendered causal chain — not three disconnected alerts.

### Resume line
> "Built cross-domain causal fusion: correlates identity, cloud (real AWS CloudTrail), and endpoint telemetry into a single causal attack chain, surfacing multi-stage attacks invisible to any single domain."

---

## 4.5 — Observability & Measured Performance (Reliability + defensible numbers)

**Why:** "Handles 10k events/sec at p99 < 2s" ends an interview in your favor. You can't say it without
measuring it.

### Tasks
- [ ] **CloudWatch Logs**: ship container logs (awslogs driver). Structured JSON logs with a `trace_id` per event through all stages.
- [ ] **Custom metrics** (boto3 `put_metric_data`): events/sec, consumer lag, scoring p99 latency, action success rate, false-positive rate.
- [ ] **Alarms**: high lag, high CPU, and a crude **cost guard** (alarm if instance up > N hours).
- [ ] **CloudWatch dashboard** screenshot for the report. (Prometheus + Grafana is the self-hosted alt.)
- [ ] **Evaluation harness** (turn `generate_attack_scenarios.py` into a benchmark): inject known attacks → measure **precision / recall / MTTD / FP-rate** → put the numbers on the dashboard and in the README.
- [ ] **Load test** (Locust/k6) producing to `raw-events` → record the throughput/latency number you'll quote.

### Acceptance
- A dashboard shows live throughput + lag. README states measured precision/recall and a defended throughput number from an actual load test.

### Resume line
> "Instrumented the pipeline with CloudWatch metrics/alarms and a labeled evaluation harness; measured precision/recall/MTTD and load-tested to a defensible throughput/latency figure."

---

## 4.6 — UI: Dense SOC Restyle (looks hand-built, not AI-generated)

**Why:** The "AI-generated look" (neon-gradient hero, glassmorphism, emoji icons, even 3-col card grids,
one accent color on everything) reads as a template. Real SOC tools (Elastic Security, Chronicle,
Splunk) are **dense, restrained, monospace, keyboard-driven.**

### Tasks
- [ ] **Kill the tells:** no gradient hero, no glow/`backdrop-blur` everywhere, **no emoji in product UI** (use Lucide — already installed).
- [ ] **Theme tokens:** near-monochrome deep-slate base (`#0B0E14`-ish), **one** restrained accent, semantic color **reserved for severity only** (red=critical, amber=high — nothing else competes).
- [ ] **Real monospace** (JetBrains Mono / IBM Plex Mono) for IPs, hashes, timestamps, log lines; tabular numbers.
- [ ] **Density:** tighten spacing, left-align, data-first. Virtualized tables, sticky headers, keyboard nav (`j/k`, `/` to search).
- [ ] **Wire up ⌘K command palette** (you already have shadcn `command.tsx`).
- [ ] **Subtle motion only** (a pulse on a live counter, not sliding panels).
- [ ] Restyle **one flagship page first** (Dashboard or TriageQueue) as the template, then propagate.

### AWS tie-in
Built static, served from **S3 + CloudFront** (always-on, free TLS) per `AWS_DEPLOYMENT.md` §5A.

### Acceptance
- Side-by-side: the restyled flagship page next to Elastic Security reads as the same *category* of tool. A stranger can't tell it was scaffolded from a template.

### Resume line
> "Redesigned the console around SOC-analyst density conventions — monospace telemetry, severity-only semantic color, virtualized tables, ⌘K command palette — served from S3 + CloudFront."

---

## 4.7 — AWS Deployment & Course Deliverables

Follow `AWS_DEPLOYMENT.md` end-to-end. Milestones:
- [ ] Frontend live on **S3 + CloudFront** (do this early — §4.7-frontend).
- [ ] Backend stack on **EC2** (t3.large, docker-compose, KRaft Kafka) with the **session runbook**.
- [ ] Images in **ECR**; config in **SSM Parameter Store**; instance uses **`LabRole`**.
- [ ] **Real CloudTrail** trail delivering to S3 and ingested (4.4).
- [ ] **CloudFormation/Terraform** template stands the stack up from one command.
- [ ] Recorded end-to-end demo: staged attack → detect → correlate → **real NACL block** → undo.
- [ ] Cost table with actual credit burn; teardown checklist run.

---

## 4.8 ⭐ — Agentic AI Rebuild (turns this into an *agentic-AI* project)

**Why this is the highest-leverage sub-phase for your career goal:** Today the "response agent" is a
**rule-based decision tree** (`if fidelity ≥ 90 and confidence ≥ 0.9 → tier 1`) with an Ollama call that
only writes *reasoning text*. That is an orchestrator with thresholds, **not an agent** in the sense
agentic-AI teams hire for. This sub-phase rebuilds it into a genuine LLM agent so the project honestly
signals: **tool use, planning loop, memory, multi-agent coordination, and agent evals** — the five things
those interviews probe.

> **The honesty test it must pass:** an interviewer asks "what makes it *agentic*?" and you can answer
> "the LLM decides *which* tools to call and in what order — I don't hardcode the response; it plans,
> acts, observes the result, and reflects" — and then show the code that proves it.

### 4.8.1 — Tool-calling response agent (replace the `if`-tree)
- [ ] Define the response actions as **typed tools** (function-calling schema): `block_ip`, `disable_account`,
      `isolate_host`, `revoke_sessions`, `query_events` (read ES for context), `get_user_baseline`,
      `escalate_to_human`. Each tool = a real Python function with a JSON schema.
- [ ] Let the **LLM choose and sequence tools** based on the incident, instead of the threshold table.
      Use **function/tool calling** (Ollama tool-calling, or an API model; **Amazon Bedrock** on upgrade).
- [ ] Keep the **3-tier safety as guardrails around the agent, not as the decision logic**: the agent
      *proposes* a tool call; the tier/blast-radius/kill-switch layer decides whether it executes
      autonomously, needs approval, or is inform-only. (Safety = policy layer; intelligence = agent layer.)
- [ ] The tools it calls are exactly the **genuine AWS enforcement actions from 4.3** — so "agent decides"
      + "action is real" compose into one story.

### 4.8.2 — Planning / reasoning loop (make it an agent, not a single call)
- [ ] Implement a **plan → act → observe → reflect** loop (ReAct-style, or LangGraph state machine):
      the agent gathers context (calls `query_events`), forms a plan, executes a tool, reads the result,
      and decides the next step — looping until the incident is resolved or escalated.
- [ ] Cap iterations + add a reflection step ("did that action address the root cause? what's left?").
- [ ] Log the **full reasoning trace** (thought → tool → observation per step) to ES — this is both an
      audit trail *and* your demo artifact.

### 4.8.3 — Memory
- [ ] **Episodic memory:** the agent recalls prior incidents for the same IP/user ("I've blocked this IP
      before; escalate faster this time"). Store/retrieve from ES; you already have the events index.
- [ ] **Semantic memory (RAG):** reuse your existing **RAAD** attack-pattern index as the agent's
      retrieval memory — "this matches a known lateral-movement signature." (Ties your ML work into the agent.)

### 4.8.4 — Multi-agent coordination (the headline)
- [ ] Split into cooperating agents with distinct roles:
  - **Triage Agent** — ranks/labels the incident, decides if it's worth pursuing.
  - **Investigation Agent** — queries ES, UEBA baselines, threat intel; builds the case.
  - **Response Agent** — chooses remediation tools under the safety policy.
  - **(Optional) Critic/Reviewer Agent** — adversarially checks the response plan before execution
    (this doubles as a safety mechanism *and* an agentic-design talking point).
- [ ] Orchestrate with **LangGraph** (a graph of agents) so the coordination is explicit and inspectable —
      and it lines up with the LangGraph experience already on your resume (AgentLens).

### 4.8.5 — Agent evals (this is what separates you from demos)
- [ ] Build a **labeled decision set**: N incidents with the "correct" action(s). Measure **did the agent
      choose the right tool(s)** — accuracy, over-action rate (blocked something it shouldn't), and
      under-action rate (missed a needed containment).
- [ ] **Trajectory evals:** score not just the final action but the *reasoning path* (did it gather context
      before acting?). Use an **LLM-as-judge** to grade traces (you already have the judge pattern in
      `playbook_generator`).
- [ ] **Regression guardrail:** run the eval set in CI so an agent/prompt change that degrades decisions
      fails the build. This is exactly the "LLM observability / evals" interest on your resume — made real.
- [ ] Track **cost/latency per incident** (tokens, tool calls) — agentic teams care about this; it also
      connects to your "AI Cost Management" interest.

### AWS tie-in
Local Ollama tool-calling now; **Amazon Bedrock** (Claude) is the upgrade for reliable tool-calling and the
best agent quality (see `AWS_DEPLOYMENT.md` §8). The agent's tools *are* the real AWS enforcement calls (4.3).

### Acceptance (the demo that proves it's agentic)
- Feed a novel multi-step incident. The agent **autonomously**: queries context → recalls it saw the IP
  before → plans → calls `block_ip` (real AWS NACL from 4.3) → observes → revokes sessions → reflects →
  escalates the residual to a human. Show the **full reasoning trace**, the **multi-agent handoff**, and
  the **eval scoreboard** (decision accuracy, over/under-action rate, cost/latency per incident).

### Resume line (the one that targets agentic-AI roles)
> "Rebuilt the incident-response engine as a multi-agent LLM system (LangGraph): a triage → investigation →
> response → critic pipeline where the LLM plans and calls typed tools (with episodic + RAG memory) under a
> tiered human-in-the-loop safety policy; built a decision + trajectory eval harness (LLM-as-judge) run in CI
> to guard against regressions, tracking decision accuracy and cost/latency per incident."

### What this unlocks
After 4.8, RiskFusion stops being "an ML platform with a rule-based agent" and becomes a **defensible
agentic-AI project** — the headline project for agentic-AI applications, sitting alongside AgentLens and your
GenfoxAI voice-agent work. All three then tell one coherent story: *you build, debug, and evaluate LLM agents.*

---

## What NOT to Do in Phase 4

- ❌ Don't add a 31st detection module. Breadth is done; depth and rigor are the job now.
- ❌ Don't add finance/healthcare "verticals." Three *correlating* domains beat ten that don't.
- ❌ Don't chase managed services that blow the $199 (MSK, OpenSearch, Fargate all-on). Describe them as the upgrade path; deploy the affordable form.
- ❌ Don't leave the EC2 running overnight. The auto-stop is a feature — use it.
- ❌ Don't claim "production-ready" or "9/10" in docs. Claim **measured** numbers. Reviewers trust measurements, not adjectives.

---

## Definition of Done for Phase 4

RiskFusion is "Phase 4 complete" when you can, in one 5-minute recorded demo:

1. Log in as `analyst` (auth works), see you **can't** flip the kill switch (RBAC works).
2. Stage a real attack against your **own AWS lab account** (identity + cloud + endpoint).
3. Watch it flow **through Kafka** stages (show consumer lag moving).
4. See **one correlated cross-domain incident** with a causal chain.
5. Log in as `admin`, approve the response → agent adds a **real AWS NACL deny** → verify it exists.
6. Mark false-positive → **auto-rollback** removes the rule.
7. Open the **CloudWatch dashboard** showing throughput, lag, and action success.
8. State the **measured** precision/recall and throughput from your eval harness and load test.

Every one of those is a sentence a MAANG interviewer will lean forward at — and none of them is "I added another module."

---

## Updated Project Rating Target (Phase 4 exit)

| Dimension | Phase 3 | Phase 4 target | How |
|---|---|---|---|
| Architecture | 9.5 | 9.5 | routers/services, event-driven core |
| Feature Depth | 9.5 | 9.5 | (unchanged — intentionally) |
| ML Quality | 9 | 9 | + measured eval harness |
| Code Quality | 8 | 9 | refactor + types + CI |
| **Security** | **5** | **9** | **auth + RBAC + audited identity** |
| **Scalability** | **7** | **9** | **Kafka backbone + load-tested + AWS** |
| Reliability | 7 | 9 | observability + alarms + DLQ |
| **Testing** | **4** | **8** | **pytest suite + CI + contract tests** |
| Cloud/Deploy | — | 9 | **live on AWS, IaC, genuine enforcement** |
| **Overall** | **9.0** | **honest 9.3** | **credible, deployed, measured** |

*The point of Phase 4 isn't a higher self-score — it's that every number is now backed by something a
skeptic can verify.*
