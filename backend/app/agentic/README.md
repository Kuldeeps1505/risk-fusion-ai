# RiskFusion Agentic AI (Phase 4.8)

A genuine **multi-agent LLM system** for incident triage and response — the
upgrade from the rule-based `response_agent.py` (an `if fidelity ≥ 90` tree)
into a system where the **LLM plans and chooses which tools to call**, with
memory, a multi-agent pipeline, a safety policy, and an eval harness.

**Now with LangGraph support!** Run on production-grade orchestration or lightweight hand-rolled backend.
See [LANGGRAPH_MIGRATION.md](LANGGRAPH_MIGRATION.md) for setup and deployment guide.

> **Why this exists:** to make RiskFusion honestly signal *agentic AI* — tool
> use, a planning loop, memory, multi-agent coordination, and agent evals — the
> five things agentic-AI interviews probe. See `../../../Phase4.md` §4.8.

---

## What makes it *agentic* (the 60-second answer)

- **Tool use, not `if`-statements.** The LLM selects from typed tools
  (`block_ip`, `disable_account`, `query_events`, `escalate_to_human`, …) and
  supplies their args. `tools.py`.
- **Plan → act → observe → reflect loop.** The investigation agent decides which
  read tools to run and reads the results; the response↔critic loop re-plans on
  objection. `orchestrator.py`.
- **Memory.** Episodic (prior incidents/actions for this IP/user) + semantic RAG
  (known-attack-pattern retrieval, reusing RAAD). `memory.py`.
- **Multi-agent.** Triage → Investigation → Response → Critic, each a
  single-responsibility node. `agents.py`.
- **Agent evals.** Decision accuracy, over/under-action, escalation accuracy,
  trajectory quality, cost/latency — run in CI. `evals.py`.

## The key design decision: intelligence ≠ authority

The **LLM decides what to do; the `SafetyPolicy` decides whether it may run.**
A prompt-injected or over-eager model can never exceed its blast-radius budget:
production-impacting actions are always inform-only, autonomy requires clearing
a per-action confidence floor *and* the kill-switch/dry-run flags. This is the
safety story **and** a senior talking point.

## Architecture

```
incident ─▶ Triage ─(worth pursuing?)─▶ Investigation ─▶ Response ⇄ Critic ─▶ Safety ─▶ execute / propose / escalate
                │ no                        (read tools,     (choose    (adversarial   (tier: autonomous
                ▼                            memory recall)   tools)      review)        / approval / inform)
             suppress                                                                          │
                                                                                               ▼
                                                                              AgentTrace (audit + telemetry) ─▶ ES
```

Maps 1:1 onto a LangGraph `StateGraph` — see `AgenticOrchestrator.to_langgraph_spec()`.

## File map

| File | Responsibility |
|---|---|
| `schemas.py` | `AgentState` (blackboard), `AgentTrace`, `ReasoningStep`, `ToolCall` |
| `llm.py` | Pluggable LLM (Ollama now, Bedrock later); JSON-planning + offline fallback |
| `tools.py` | Typed tool registry (read tools + gated action tools over `ActionExecutor`) |
| `memory.py` | Episodic (ES) + semantic RAG (RAAD / attack-pattern index) |
| `safety.py` | Tiered policy: autonomous / approval / inform, confidence floors, kill switch |
| `agents.py` | Triage, Investigation, Response, Critic — each LLM path + deterministic fallback |
| `orchestrator.py` | The state graph, safety application, execution, trace persistence |
| `evals.py` | Offline eval harness + metrics (CI gate) |
| `eval_dataset.json` | Labeled incident-decision set (ground truth) |
| `demo.py` | Prints a full reasoning trace (interview/course demo) |
| `router.py` | FastAPI endpoints under `/agentic/*` |

## Run it

```bash
cd backend

# Offline demo — full reasoning trace, no ES/Ollama needed
python -m app.agentic.demo
python -m app.agentic.demo --autonomous     # show real execution path
python -m app.agentic.demo --use-llm         # let Ollama plan (if running)

# Eval harness (deterministic, CI-safe)
python -m app.agentic.evals
python -m app.agentic.evals --fail-under 0.8 # CI gate: exit 1 if below
python -m app.agentic.evals --use-llm        # grade the live-LLM path

# Tests
python -m pytest tests/test_agentic.py -q
```

### API

| Endpoint | Purpose |
|---|---|
| `POST /agentic/handle?incident_id=...` | run the pipeline on a stored incident |
| `POST /agentic/handle-inline` | run on an incident in the request body |
| `GET  /agentic/traces` | recent reasoning traces (audit) |
| `GET  /agentic/graph` | the node/edge (LangGraph) spec |
| `POST /agentic/eval` | run the eval harness, return metrics |

## Current status & honesty notes (for interviews)

- ✅ **Real & runnable now, offline:** multi-agent pipeline, tool selection,
  memory recall, safety policy, eval harness, trace/telemetry — all verified by
  `tests/test_agentic.py` (8 passing) and the demo.
- ⚠️ **LLM planning** uses Ollama/Mistral; when unreachable it uses a
  **deterministic fallback** (traced as `llm_used: false`). Mistral's tool-calling
  is imperfect — the JSON planner is defensive, and the fallback guarantees the
  loop always completes. Say this plainly.
- 🟡 **Action execution** is still simulated via the existing `ActionExecutor`
  (ES writes). Phase 4.3 swaps `block_ip` for a real AWS NACL deny — the tool
  interface does not change.
- 🔜 **Upgrade path:** LangGraph for orchestration + Amazon Bedrock (Claude) for
  reliable tool-calling. The graph spec and LLM interface are already shaped for
  this swap.

## Metrics you can honestly quote (after running the eval)

Run `python -m app.agentic.evals` and cite *its actual output* — e.g. decision
accuracy, over-action rate (proposed a forbidden action), under-action rate, and
mean tool-calls/latency per incident. These are measured on the bundled labeled
set, so the interview follow-up ("how did you measure it?") is a layup. **Do not
quote numbers you have not run.**
