"""
The cooperating agents
=======================
Four single-responsibility agents. Each exposes `run(state, trace)` and mutates
the shared `AgentState`. Every agent has:

  * an LLM path  — the model reasons/plans, and
  * a deterministic fallback — a transparent rule that runs when the LLM is
    offline or returns unparseable output.

The fallback isn't a cop-out: it keeps the pipeline (and the CI eval harness)
runnable offline, and it gives every agent a defensible floor. Traces record
`llm_used` per step so you can prove which path ran.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List

from .schemas import AgentRole, AgentState, AgentTrace, ReasoningStep, ToolCall
from .llm import LLMClient
from .tools import ToolRegistry
from .memory import AgentMemory
from .safety import SafetyPolicy, Tier

logger = logging.getLogger(__name__)


# ── verdict/priority helpers (shared, deterministic) ─────────────────────────
def _priority_from_incident(inc: Dict[str, Any]) -> str:
    fid = float(inc.get("fidelity_score", 0) or 0)
    verdict = (inc.get("verdict") or "").upper()
    if verdict == "CRITICAL" or fid >= 75:
        return "CRITICAL"
    if verdict == "HIGH" or fid >= 60:
        return "HIGH"
    if fid >= 40:
        return "MEDIUM"
    if fid >= 25:
        return "LOW"
    return "NOISE"


class TriageAgent:
    """Ranks the incident and decides whether it's worth pursuing."""

    role = AgentRole.TRIAGE
    SYSTEM = ("You are a SOC triage analyst. Given a security incident, assign a priority "
              "(CRITICAL/HIGH/MEDIUM/LOW/NOISE) and decide if it warrants investigation. "
              "Be decisive and avoid alert fatigue: suppress obvious noise.")

    def __init__(self, llm: LLMClient):
        self.llm = llm

    def run(self, state: AgentState, trace: AgentTrace) -> None:
        inc = state.incident
        det_priority = _priority_from_incident(inc)
        llm_used = False
        rationale = f"Deterministic: fidelity={inc.get('fidelity_score')}, verdict={inc.get('verdict')}"
        priority = det_priority

        if self.llm.available():
            user = (f"Incident: action={inc.get('action')}, user={inc.get('user')}, "
                    f"source_ip={inc.get('source_ip')}, fidelity={inc.get('fidelity_score')}, "
                    f"verdict={inc.get('verdict')}, hostname={inc.get('hostname')}.\n"
                    'Respond JSON: {"thought":"...","priority":"CRITICAL|HIGH|MEDIUM|LOW|NOISE","pursue":true|false}')
            resp = self.llm.complete(user, system=self.SYSTEM)
            trace.llm_calls += 1
            trace.llm_tokens_estimated += resp.tokens_estimated
            if resp.parsed and resp.parsed.get("priority"):
                priority = str(resp.parsed["priority"]).upper()
                state.triage_worth_pursuing = bool(resp.parsed.get("pursue", True))
                rationale = resp.parsed.get("thought", rationale)
                llm_used = True

        state.triage_priority = priority
        if not llm_used:
            state.triage_worth_pursuing = priority != "NOISE"
        state.triage_rationale = rationale

        trace.add_step(ReasoningStep(
            agent=self.role.value,
            thought=f"Priority={priority}; pursue={state.triage_worth_pursuing}. {rationale}",
            llm_used=llm_used,
        ))


class InvestigationAgent:
    """
    Gathers context by calling READ tools + consulting memory. This is a real
    plan/act/observe loop: it decides which read tools to run, executes them,
    and records observations.
    """

    role = AgentRole.INVESTIGATION
    SYSTEM = ("You are a SOC investigator. Use read-only tools to gather the context needed "
              "to decide a response. Query the user's events and baseline, check IP threat intel, "
              "and review prior incidents. Stop when you have enough to act.")

    def __init__(self, llm: LLMClient, tools: ToolRegistry, memory: AgentMemory, max_steps: int = 4):
        self.llm = llm
        self.tools = tools
        self.memory = memory
        self.max_steps = max_steps

    def run(self, state: AgentState, trace: AgentTrace) -> None:
        inc = state.incident
        user = inc.get("user")
        ip = inc.get("source_ip")

        # Memory first (always) — cheap and grounds the LLM's plan
        state.episodic_recall = self.memory.recall_episodic(user, ip)
        state.semantic_recall = self.memory.recall_semantic(inc)
        repeat = self.memory.repeat_offender_score(state.episodic_recall)
        state.context["repeat_offender_score"] = round(repeat, 2)
        trace.add_step(ReasoningStep(
            agent=self.role.value,
            thought=f"Recalled {len(state.episodic_recall)} prior events, "
                    f"{len(state.semantic_recall)} signature matches; repeat_offender={repeat:.2f}",
            observation={"episodic": state.episodic_recall[:3], "semantic": state.semantic_recall[:2]},
            llm_used=False,
        ))

        read_schemas = self.tools.schemas(read_only=True)
        planned: List[ToolCall] = []

        if self.llm.available():
            planned = self._plan_with_llm(state, trace, read_schemas)
        if not planned:
            planned = self._plan_deterministic(user, ip)  # fallback: fixed sensible sweep

        for call in planned:
            tool = self.tools.get(call.tool)
            if not tool or tool.is_action:
                continue
            try:
                obs = tool.fn(**call.args)
            except Exception as e:
                obs = {"error": str(e)}
            state.context[call.tool] = obs
            trace.add_step(ReasoningStep(
                agent=self.role.value, thought=call.thought or f"run {call.tool}",
                tool_call=call.to_dict(), observation=_truncate(obs),
                llm_used=bool(call.thought),
            ))

    def _plan_with_llm(self, state, trace, schemas) -> List[ToolCall]:
        inc = state.incident
        user = (f"Incident: {inc.get('action')} by user={inc.get('user')} from ip={inc.get('source_ip')}, "
                f"fidelity={inc.get('fidelity_score')}, verdict={inc.get('verdict')}.\n"
                "List up to 3 read tools to run to gather context. "
                'Respond JSON: {"thought":"...","calls":[{"tool":"name","args":{...}}]}')
        resp = self.llm.plan(self.SYSTEM, user, schemas)
        trace.llm_calls += 1
        trace.llm_tokens_estimated += resp.tokens_estimated
        calls: List[ToolCall] = []
        if resp.parsed and isinstance(resp.parsed.get("calls"), list):
            thought = resp.parsed.get("thought", "")
            for c in resp.parsed["calls"][:3]:
                if isinstance(c, dict) and c.get("tool"):
                    calls.append(ToolCall(tool=c["tool"], args=c.get("args", {}) or {}, thought=thought))
        return calls

    @staticmethod
    def _plan_deterministic(user, ip) -> List[ToolCall]:
        calls = []
        if user:
            calls.append(ToolCall("query_events", {"field": "user", "value": user}, thought=""))
            calls.append(ToolCall("get_user_baseline", {"username": user}, thought=""))
        if ip:
            calls.append(ToolCall("check_threat_intel", {"ip": ip}, thought=""))
        return calls


class ResponseAgent:
    """
    Chooses remediation tools. LLM path: the model proposes which action tools
    to call. Fallback: a transparent policy over priority + repeat-offender.
    Proposals are NOT executed here — the orchestrator runs them through the
    SafetyPolicy.
    """

    role = AgentRole.RESPONSE
    SYSTEM = ("You are a SOC response agent. Given the incident and gathered context, choose the "
              "remediation actions. Prefer the least-invasive action that contains the threat. "
              "Use escalate_to_human when confidence is low or blast radius is large. "
              "Do NOT propose production-impacting actions autonomously.")

    def __init__(self, llm: LLMClient, tools: ToolRegistry):
        self.llm = llm
        self.tools = tools

    def run(self, state: AgentState, trace: AgentTrace) -> None:
        action_schemas = self.tools.schemas(action_only=True)
        proposals: List[Dict[str, Any]] = []
        llm_used = False

        if self.llm.available():
            proposals, llm_used = self._plan_with_llm(state, trace, action_schemas)
        if not proposals:
            proposals = self._plan_deterministic(state)

        state.proposed_actions = proposals
        trace.add_step(ReasoningStep(
            agent=self.role.value,
            thought=f"Proposed {len(proposals)} action(s): "
                    + ", ".join(p['action'] for p in proposals),
            observation=proposals,
            llm_used=llm_used,
        ))

    def _confidence(self, state: AgentState) -> float:
        inc = state.incident
        base = min(1.0, float(inc.get("fidelity_score", 0) or 0) / 100.0)
        # memory nudges confidence up; wide conformal interval nudges it down
        base = min(1.0, base + 0.15 * state.context.get("repeat_offender_score", 0))
        if inc.get("force_tier2"):
            base = min(base, 0.6)
        return round(base, 3)

    def _plan_with_llm(self, state, trace, schemas):
        inc = state.incident
        ctx_summary = {
            "priority": state.triage_priority,
            "repeat_offender": state.context.get("repeat_offender_score"),
            "signature_matches": len(state.semantic_recall),
            "threat_intel": state.context.get("check_threat_intel"),
        }
        user = (f"Incident: {inc.get('action')} by {inc.get('user')} from {inc.get('source_ip')}; "
                f"hostname={inc.get('hostname')}; fidelity={inc.get('fidelity_score')}.\n"
                f"Context: {ctx_summary}.\n"
                "Choose 1-3 remediation actions. "
                'Respond JSON: {"thought":"...","actions":[{"action":"tool_name","target":"ip-or-user"}]}')
        resp = self.llm.plan(self.SYSTEM, user, schemas)
        trace.llm_calls += 1
        trace.llm_tokens_estimated += resp.tokens_estimated
        proposals = []
        if resp.parsed and isinstance(resp.parsed.get("actions"), list):
            conf = self._confidence(state)
            for a in resp.parsed["actions"][:3]:
                if isinstance(a, dict) and a.get("action"):
                    proposals.append({
                        "action": a["action"],
                        "target": a.get("target") or self._default_target(a["action"], inc),
                        "reason": resp.parsed.get("thought", "LLM-proposed"),
                        "confidence": conf,
                    })
            if proposals:
                return proposals, True
        return [], False

    def _plan_deterministic(self, state: AgentState) -> List[Dict[str, Any]]:
        inc = state.incident
        conf = self._confidence(state)
        priority = state.triage_priority or _priority_from_incident(inc)
        ip, user, host = inc.get("source_ip"), inc.get("user"), inc.get("hostname", "")
        proposals: List[Dict[str, Any]] = []

        if priority in ("CRITICAL", "HIGH"):
            if ip:
                proposals.append({"action": "block_ip", "target": ip,
                                  "reason": f"{priority} incident from {ip}", "confidence": conf})
            if user:
                proposals.append({"action": "revoke_sessions", "target": user,
                                  "reason": f"contain possible account compromise ({user})", "confidence": conf})
            if user and priority == "CRITICAL":
                proposals.append({"action": "disable_account", "target": user,
                                  "reason": f"CRITICAL: disable {user}", "confidence": conf})
        elif priority == "MEDIUM":
            if user:
                proposals.append({"action": "increase_logging", "target": user,
                                  "reason": "watch medium-risk user", "confidence": conf})
        # production host => escalate
        if "database" in host.lower() or "prod" in host.lower():
            proposals.append({"action": "escalate_to_human", "target": host,
                              "reason": "production host involved", "confidence": conf})
        if not proposals:
            proposals.append({"action": "escalate_to_human", "target": inc.get("incident_id", "?"),
                              "reason": "no confident automated action", "confidence": conf})
        return proposals

    @staticmethod
    def _default_target(action: str, inc: Dict[str, Any]) -> str:
        if action in ("block_ip",):
            return inc.get("source_ip", "")
        if action in ("disable_account", "revoke_sessions", "increase_logging"):
            return inc.get("user", "")
        if action in ("isolate_host",):
            return inc.get("hostname", "")
        return inc.get("incident_id", "")


class CriticAgent:
    """
    Adversarial reviewer. Checks the response plan for over-reach BEFORE
    execution — a safety mechanism *and* an agentic-design talking point.
    Deterministic checks always run; the LLM adds a second opinion when present.
    """

    role = AgentRole.CRITIC
    SYSTEM = ("You are a skeptical SOC lead reviewing a proposed automated response. "
              "Object if an action is disproportionate, likely a false positive, or too broad. "
              "Approve only if the response is justified and minimal.")

    def __init__(self, llm: LLMClient):
        self.llm = llm

    def run(self, state: AgentState, trace: AgentTrace) -> None:
        objections: List[str] = []
        inc = state.incident

        # Deterministic guardrails
        fid = float(inc.get("fidelity_score", 0) or 0)
        destructive = [p for p in state.proposed_actions
                       if p["action"] in ("disable_account", "isolate_host")]
        if destructive and fid < 70:
            objections.append(f"Destructive action(s) {[d['action'] for d in destructive]} "
                              f"with only fidelity={fid:.0f} (<70) — risk of false positive.")
        if inc.get("force_tier2") and any(p["action"] != "escalate_to_human"
                                          for p in state.proposed_actions):
            objections.append("Model uncertainty flagged (wide conformal interval) — "
                              "auto-actions should require approval.")
        if len(state.proposed_actions) > 3:
            objections.append("Too many simultaneous actions — narrow the blast radius.")

        llm_used = False
        if self.llm.available():
            user = (f"Incident fidelity={fid}, verdict={inc.get('verdict')}. "
                    f"Proposed actions: {[(p['action'], p['target']) for p in state.proposed_actions]}.\n"
                    'Respond JSON: {"thought":"...","approve":true|false,"objection":"..."}')
            resp = self.llm.complete(user, system=self.SYSTEM)
            trace.llm_calls += 1
            trace.llm_tokens_estimated += resp.tokens_estimated
            if resp.parsed and "approve" in resp.parsed:
                llm_used = True
                if not resp.parsed.get("approve", True) and resp.parsed.get("objection"):
                    objections.append(f"LLM: {resp.parsed['objection']}")

        state.critic_objections = objections
        state.critic_approved = len(objections) == 0
        trace.add_step(ReasoningStep(
            agent=self.role.value,
            thought=("Approved" if state.critic_approved
                     else f"Objected: {objections}"),
            llm_used=llm_used,
        ))


def _truncate(obj: Any, limit: int = 600) -> Any:
    s = str(obj)
    return obj if len(s) <= limit else s[:limit] + "…"
