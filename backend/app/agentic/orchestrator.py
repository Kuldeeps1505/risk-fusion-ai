"""
Multi-agent orchestrator
========================
The explicit state graph that coordinates the agents:

    triage ──▶ (worth pursuing?) ──▶ investigation ──▶ response ──▶ critic
                     │ no                                              │
                     ▼                                     approved?   ▼
                   suppress                        ┌── no ──▶ downgrade to APPROVAL
                                                   └── yes ─▶ apply SafetyPolicy ─▶ execute
                                                                                       │
                                                                                       ▼
                                                                          persist trace + telemetry

This is a hand-rolled graph (nodes = agents, edges = conditional transitions)
kept dependency-free so it always runs. It maps 1:1 onto a LangGraph
`StateGraph` — see `to_langgraph_spec()` for the node/edge description you'd
hand to LangGraph on the Bedrock upgrade path.

Public API:
    orch = AgenticOrchestrator(es_client, executor, ...)
    trace = orch.handle_incident(incident_dict)
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional

from .schemas import AgentState, AgentTrace, ReasoningStep
from .llm import LLMClient
from .tools import ToolRegistry
from .memory import AgentMemory
from .safety import SafetyPolicy, Tier
from .agents import TriageAgent, InvestigationAgent, ResponseAgent, CriticAgent

logger = logging.getLogger(__name__)


class AgenticOrchestrator:
    def __init__(
        self,
        es_client=None,
        executor=None,
        response_agent_legacy=None,   # existing ResponseAgent, for proposal creation
        threat_intel=None,
        ueba_engine=None,
        raad_engine=None,
        llm: Optional[LLMClient] = None,
        kill_switch_on: bool = True,
        dry_run: bool = True,
        autonomous_enabled: bool = False,
        max_response_iterations: int = 3,
    ):
        self.es_client = es_client
        self.legacy = response_agent_legacy
        self.llm = llm or LLMClient()
        self.tools = ToolRegistry(es_client=es_client, executor=executor,
                                  threat_intel=threat_intel, ueba_engine=ueba_engine)
        self.memory = AgentMemory(es_client=es_client, raad_engine=raad_engine)
        self.policy = SafetyPolicy(kill_switch_on=kill_switch_on, dry_run=dry_run,
                                   autonomous_enabled=autonomous_enabled)
        self.max_response_iterations = max_response_iterations

        # Agents (nodes)
        self.triage = TriageAgent(self.llm)
        self.investigation = InvestigationAgent(self.llm, self.tools, self.memory)
        self.response = ResponseAgent(self.llm, self.tools)
        self.critic = CriticAgent(self.llm)

        self.trace_index = "agent-traces"
        if es_client:
            self._ensure_index()

    # ── main entry ───────────────────────────────────────────────────────────
    def handle_incident(self, incident: Dict[str, Any]) -> AgentTrace:
        t0 = time.perf_counter()
        incident_id = incident.get("incident_id", "unknown")
        state = AgentState(incident_id=incident_id, incident=incident)
        trace = AgentTrace(incident_id=incident_id)

        # NODE: triage
        self.triage.run(state, trace)
        if not state.triage_worth_pursuing:
            state.resolution = "suppressed_noise"
            trace.add_step(ReasoningStep(agent="orchestrator",
                           thought="Triage suppressed as noise — pipeline halted.", llm_used=False))
            return self._finish(state, trace, t0)

        # NODE: investigation
        self.investigation.run(state, trace)

        # NODE: response (may loop with critic — plan/act/observe/reflect)
        for iteration in range(self.max_response_iterations):
            self.response.run(state, trace)
            self.critic.run(state, trace)
            if state.critic_approved:
                break
            # Reflection: critic objected — record and retry once with objections in context
            state.context["critic_objections"] = state.critic_objections
            trace.add_step(ReasoningStep(
                agent="orchestrator",
                thought=f"Reflection {iteration+1}: critic objected, re-planning response.",
                llm_used=False,
            ))
            if iteration == self.max_response_iterations - 1:
                # Give up on autonomy — downgrade everything to escalation
                state.proposed_actions = [{
                    "action": "escalate_to_human", "target": incident_id,
                    "reason": "critic did not approve automated plan", "confidence": 0.0,
                }]

        # NODE: safety + execution
        self._apply_and_execute(state, trace)

        return self._finish(state, trace, t0)

    # ── safety + execution node ───────────────────────────────────────────────
    def _apply_and_execute(self, state: AgentState, trace: AgentTrace) -> None:
        for proposal in state.proposed_actions:
            action = proposal["action"]
            confidence = float(proposal.get("confidence", 0.0))
            decision = self.policy.classify(action, confidence, context=state.context)

            step_thought = (f"SafetyPolicy: {action} → {decision.tier.value} "
                            f"({decision.reason})")

            if action == "escalate_to_human" or decision.tier == Tier.INFORM:
                state.escalated_to_human = state.escalated_to_human or action == "escalate_to_human"
                trace.add_step(ReasoningStep(agent="safety", thought=step_thought,
                               tool_call=proposal, observation={"tier": decision.tier.value},
                               llm_used=False))
                continue

            if decision.tier == Tier.BLOCKED:
                trace.add_step(ReasoningStep(agent="safety",
                               thought=step_thought + " (blocked)", tool_call=proposal, llm_used=False))
                continue

            if decision.tier == Tier.APPROVAL:
                self._create_proposal(state, proposal, decision)
                trace.add_step(ReasoningStep(agent="safety",
                               thought=step_thought + " → created approval proposal",
                               tool_call=proposal, observation={"tier": "approval"}, llm_used=False))
                continue

            # AUTONOMOUS → execute for real (dry-run aware inside executor)
            result = self.tools.execute_action(
                name=action, target=proposal.get("target", ""),
                incident_id=state.incident_id, reason=proposal.get("reason", "agentic response"),
            )
            trace.executed_actions.append({"action": action, "target": proposal.get("target"),
                                           "result": result})
            trace.add_step(ReasoningStep(agent="safety",
                           thought=step_thought + " → EXECUTED",
                           tool_call=proposal, observation=result, llm_used=False))

        if state.escalated_to_human:
            state.resolution = "escalated"
        elif trace.executed_actions:
            state.resolution = "auto_remediated"
        elif any(True for _ in state.proposed_actions):
            state.resolution = "awaiting_approval"
        else:
            state.resolution = "no_action"

    def _create_proposal(self, state: AgentState, proposal: Dict[str, Any], decision) -> None:
        if not self.legacy:
            return
        try:
            self.legacy.create_proposal(state.incident_id, {
                "action_type": proposal["action"],
                "target": proposal.get("target", ""),
                "reasoning": proposal.get("reason", ""),
                "confidence": proposal.get("confidence", 0.0),
                "risk_level": "medium",
                "reversible": decision.reversible,
                "blast_radius": decision.blast_radius,
            })
        except Exception as e:
            logger.debug("proposal creation failed: %s", e)

    # ── finish / persist ──────────────────────────────────────────────────────
    def _finish(self, state: AgentState, trace: AgentTrace, t0: float) -> AgentTrace:
        trace.latency_ms = (time.perf_counter() - t0) * 1000.0
        trace.final_state = state.to_dict()
        self._persist(trace)
        return trace

    def _ensure_index(self) -> None:
        try:
            if not self.es_client.es.indices.exists(index=self.trace_index):
                self.es_client.es.indices.create(index=self.trace_index)
        except Exception as e:
            logger.debug("trace index create failed: %s", e)

    def _persist(self, trace: AgentTrace) -> None:
        if not self.es_client:
            return
        try:
            self.es_client.es.index(index=self.trace_index, id=None, body=trace.to_dict())
        except Exception as e:
            logger.debug("trace persist failed: %s", e)

    # ── LangGraph mapping (upgrade path documentation) ─────────────────────────
    @staticmethod
    def to_langgraph_spec() -> Dict[str, Any]:
        """
        The node/edge spec this hand-rolled graph maps onto. On the Bedrock
        upgrade you instantiate a LangGraph StateGraph with exactly these nodes
        and conditional edges; agent .run() methods become node callables.
        """
        return {
            "state": "AgentState",
            "nodes": ["triage", "investigation", "response", "critic", "safety"],
            "edges": [
                {"from": "triage", "to": "investigation", "cond": "worth_pursuing"},
                {"from": "triage", "to": "END", "cond": "noise"},
                {"from": "investigation", "to": "response"},
                {"from": "response", "to": "critic"},
                {"from": "critic", "to": "response", "cond": "not_approved & iterations_left"},
                {"from": "critic", "to": "safety", "cond": "approved | out_of_iterations"},
                {"from": "safety", "to": "END"},
            ],
        }
