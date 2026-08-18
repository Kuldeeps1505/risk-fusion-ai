"""
LangGraph-based multi-agent orchestrator
==========================================
Production orchestrator using LangGraph StateGraph. Maintains identical semantics
to the hand-rolled AgenticOrchestrator but runs on LangGraph infrastructure for
better scalability, monitoring, and integration with LangServe.

State graph:
    triage ──▶ [worth_pursuing?] ──▶ investigation ──▶ response ──▶ critic
                  │ no                                              │
                  ▼                                    [approved?]   ▼
                suppress                        ┌─ no ─▶ downgrade ──┐
                                               └ yes ─▶ safety       │
                                                           │         ▼
                                                           └────▶ end

Public API:
    orch = LangGraphAgenticOrchestrator(...)
    trace = orch.handle_incident(incident_dict)
    app = orch.to_langgraph()  # for LangServe deployment
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Literal, Optional

from langgraph.graph import StateGraph, END

from .schemas import AgentState, AgentTrace, ReasoningStep
from .llm import LLMClient
from .tools import ToolRegistry
from .memory import AgentMemory
from .safety import SafetyPolicy, Tier
from .agents import TriageAgent, InvestigationAgent, ResponseAgent, CriticAgent

logger = logging.getLogger(__name__)


class LangGraphAgenticOrchestrator:
    """LangGraph-based orchestrator compatible with AgenticOrchestrator API."""

    def __init__(
        self,
        es_client=None,
        executor=None,
        response_agent_legacy=None,
        threat_intel=None,
        ueba_engine=None,
        raad_engine=None,
        llm: Optional[LLMClient] = None,
        kill_switch_on: bool = True,
        dry_run: bool = True,
        autonomous_enabled: bool = False,
        max_response_iterations: int = 3,
    ):
        """Initialize orchestrator with shared resources."""
        self.es_client = es_client
        self.legacy = response_agent_legacy
        self.llm = llm or LLMClient()
        self.tools = ToolRegistry(
            es_client=es_client,
            executor=executor,
            threat_intel=threat_intel,
            ueba_engine=ueba_engine,
        )
        self.memory = AgentMemory(es_client=es_client, raad_engine=raad_engine)
        self.policy = SafetyPolicy(
            kill_switch_on=kill_switch_on,
            dry_run=dry_run,
            autonomous_enabled=autonomous_enabled,
        )
        self.max_response_iterations = max_response_iterations

        # Agents
        self.triage = TriageAgent(self.llm)
        self.investigation = InvestigationAgent(self.llm, self.tools, self.memory)
        self.response = ResponseAgent(self.llm, self.tools)
        self.critic = CriticAgent(self.llm)

        self.trace_index = "agent-traces"
        if es_client:
            self._ensure_index()

        # Build LangGraph
        self._build_graph()

    def _build_graph(self) -> None:
        """Construct the LangGraph StateGraph with nodes and conditional edges."""
        graph = StateGraph(AgentState)

        # ── Register nodes (agent callables) ──────────────────────────────────
        graph.add_node("triage", self._node_triage)
        graph.add_node("investigation", self._node_investigation)
        graph.add_node("response", self._node_response)
        graph.add_node("critic", self._node_critic)
        graph.add_node("safety", self._node_safety)

        # ── Entry point ───────────────────────────────────────────────────────
        graph.set_entry_point("triage")

        # ── Conditional edges ─────────────────────────────────────────────────
        # Triage → investigation or suppress
        graph.add_conditional_edges(
            "triage",
            self._route_after_triage,
            {
                "investigation": "investigation",
                "suppress": END,
            },
        )

        # Investigation → response (unconditional)
        graph.add_edge("investigation", "response")

        # Response → critic (unconditional)
        graph.add_edge("response", "critic")

        # Critic → response or safety (with iteration tracking)
        graph.add_conditional_edges(
            "critic",
            self._route_after_critic,
            {
                "response": "response",
                "safety": "safety",
            },
        )

        # Safety → end
        graph.add_edge("safety", END)

        self.graph = graph.compile()

    # ── Node implementations (map 1:1 to agents) ─────────────────────────────
    def _node_triage(self, state: AgentState) -> AgentState:
        """Triage node: rank incident and decide if worth pursuing."""
        # Create a minimal trace for the node execution
        _trace = AgentTrace(incident_id=state.incident_id)
        self.triage.run(state, _trace)
        # Merge trace steps into state context for audit trail
        if not hasattr(state, "_trace_steps"):
            state._trace_steps = []
        state._trace_steps.extend([s.to_dict() for s in _trace.steps])
        return state

    def _node_investigation(self, state: AgentState) -> AgentState:
        """Investigation node: gather context via read-only tools."""
        _trace = AgentTrace(incident_id=state.incident_id)
        self.investigation.run(state, _trace)
        if not hasattr(state, "_trace_steps"):
            state._trace_steps = []
        state._trace_steps.extend([s.to_dict() for s in _trace.steps])
        return state

    def _node_response(self, state: AgentState) -> AgentState:
        """Response node: generate proposed actions."""
        _trace = AgentTrace(incident_id=state.incident_id)
        self.response.run(state, _trace)
        if not hasattr(state, "_trace_steps"):
            state._trace_steps = []
        state._trace_steps.extend([s.to_dict() for s in _trace.steps])

        # Track iteration count for critic loop
        if not hasattr(state, "_response_iteration"):
            state._response_iteration = 0
        state._response_iteration += 1
        return state

    def _node_critic(self, state: AgentState) -> AgentState:
        """Critic node: review and approve/reject responses."""
        _trace = AgentTrace(incident_id=state.incident_id)
        self.critic.run(state, _trace)
        if not hasattr(state, "_trace_steps"):
            state._trace_steps = []
        state._trace_steps.extend([s.to_dict() for s in _trace.steps])
        return state

    def _node_safety(self, state: AgentState) -> AgentState:
        """Safety node: apply policy and execute approved actions."""
        _trace = AgentTrace(incident_id=state.incident_id)
        self._apply_and_execute(state, _trace)
        if not hasattr(state, "_trace_steps"):
            state._trace_steps = []
        state._trace_steps.extend([s.to_dict() for s in _trace.steps])
        return state

    # ── Routing functions ─────────────────────────────────────────────────────
    def _route_after_triage(self, state: AgentState) -> Literal["investigation", "suppress"]:
        """Route after triage: if noise, suppress; otherwise investigate."""
        if state.triage_worth_pursuing:
            return "investigation"
        return "suppress"

    def _route_after_critic(self, state: AgentState) -> Literal["response", "safety"]:
        """Route after critic: if not approved and iterations left, re-plan; else safety."""
        if (
            not state.critic_approved
            and getattr(state, "_response_iteration", 0) < self.max_response_iterations
        ):
            return "response"
        return "safety"

    # ── Safety + Execution ────────────────────────────────────────────────────
    def _apply_and_execute(self, state: AgentState, trace: AgentTrace) -> None:
        """Apply safety policy and execute approved actions."""
        for proposal in state.proposed_actions:
            action = proposal["action"]
            confidence = float(proposal.get("confidence", 0.0))
            decision = self.policy.classify(action, confidence, context=state.context)

            step_thought = (
                f"SafetyPolicy: {action} → {decision.tier.value} ({decision.reason})"
            )

            if action == "escalate_to_human" or decision.tier == Tier.INFORM:
                state.escalated_to_human = (
                    state.escalated_to_human or action == "escalate_to_human"
                )
                trace.add_step(
                    ReasoningStep(
                        agent="safety",
                        thought=step_thought,
                        tool_call=proposal,
                        observation={"tier": decision.tier.value},
                        llm_used=False,
                    )
                )
                continue

            if decision.tier == Tier.BLOCKED:
                trace.add_step(
                    ReasoningStep(
                        agent="safety",
                        thought=step_thought + " (blocked)",
                        tool_call=proposal,
                        llm_used=False,
                    )
                )
                continue

            if decision.tier == Tier.APPROVAL:
                self._create_proposal(state, proposal, decision)
                trace.add_step(
                    ReasoningStep(
                        agent="safety",
                        thought=step_thought + " → created approval proposal",
                        tool_call=proposal,
                        observation={"tier": "approval"},
                        llm_used=False,
                    )
                )
                continue

            # AUTONOMOUS → execute
            result = self.tools.execute_action(
                name=action,
                target=proposal.get("target", ""),
                incident_id=state.incident_id,
                reason=proposal.get("reason", "agentic response"),
            )
            trace.executed_actions.append(
                {"action": action, "target": proposal.get("target"), "result": result}
            )
            trace.add_step(
                ReasoningStep(
                    agent="safety",
                    thought=step_thought + " → EXECUTED",
                    tool_call=proposal,
                    observation=result,
                    llm_used=False,
                )
            )

        # Finalize resolution
        if state.escalated_to_human:
            state.resolution = "escalated"
        elif trace.executed_actions:
            state.resolution = "auto_remediated"
        elif any(True for _ in state.proposed_actions):
            state.resolution = "awaiting_approval"
        else:
            state.resolution = "no_action"

    def _create_proposal(
        self, state: AgentState, proposal: Dict[str, Any], decision
    ) -> None:
        """Create an approval proposal via legacy ResponseAgent if available."""
        if not self.legacy:
            return
        try:
            self.legacy.create_proposal(
                state.incident_id,
                {
                    "action_type": proposal["action"],
                    "target": proposal.get("target", ""),
                    "reasoning": proposal.get("reason", ""),
                    "confidence": proposal.get("confidence", 0.0),
                    "risk_level": "medium",
                    "reversible": decision.reversible,
                    "blast_radius": decision.blast_radius,
                },
            )
        except Exception as e:
            logger.debug("proposal creation failed: %s", e)

    # ── Public API ────────────────────────────────────────────────────────────
    def handle_incident(self, incident: Dict[str, Any]) -> AgentTrace:
        """
        Main entry point: process incident through LangGraph.
        Returns audit trace compatible with original AgenticOrchestrator.
        """
        t0 = time.perf_counter()
        incident_id = incident.get("incident_id", "unknown")
        state = AgentState(incident_id=incident_id, incident=incident)
        state._trace_steps = []

        # Invoke the graph
        final_state = self.graph.invoke(state)

        # Reconstruct AgentTrace from state for backward compatibility
        trace = AgentTrace(incident_id=incident_id)
        for step_dict in getattr(final_state, "_trace_steps", []):
            trace.add_step(ReasoningStep(**step_dict))

        trace.latency_ms = (time.perf_counter() - t0) * 1000.0
        trace.final_state = final_state.to_dict()
        self._persist(trace)
        return trace

    def to_langgraph(self):
        """Return compiled LangGraph for LangServe deployment."""
        return self.graph

    # ── Persistence ───────────────────────────────────────────────────────────
    def _ensure_index(self) -> None:
        """Ensure ElasticSearch index exists."""
        try:
            if not self.es_client.es.indices.exists(index=self.trace_index):
                self.es_client.es.indices.create(index=self.trace_index)
        except Exception as e:
            logger.debug("trace index create failed: %s", e)

    def _persist(self, trace: AgentTrace) -> None:
        """Persist execution trace to ElasticSearch."""
        if not self.es_client:
            return
        try:
            self.es_client.es.index(
                index=self.trace_index, id=None, body=trace.to_dict()
            )
        except Exception as e:
            logger.debug("trace persist failed: %s", e)

    # ── LangGraph spec (for documentation/debugging) ────────────────────────
    @staticmethod
    def to_langgraph_spec() -> Dict[str, Any]:
        """Export LangGraph spec for visualization and documentation."""
        return {
            "state": "AgentState",
            "nodes": ["triage", "investigation", "response", "critic", "safety"],
            "edges": [
                {"from": "triage", "to": "investigation", "cond": "worth_pursuing"},
                {"from": "triage", "to": "END", "cond": "noise"},
                {"from": "investigation", "to": "response"},
                {"from": "response", "to": "critic"},
                {
                    "from": "critic",
                    "to": "response",
                    "cond": "not_approved & iterations_left",
                },
                {"from": "critic", "to": "safety", "cond": "approved | out_of_iterations"},
                {"from": "safety", "to": "END"},
            ],
        }
