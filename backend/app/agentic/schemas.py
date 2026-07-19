"""
Agentic data models
====================
Typed state that flows through the multi-agent pipeline, plus the reasoning
trace that makes the agent's decisions auditable (and demoable).

These are plain dataclasses (no pydantic dependency) so the package stays light
and importable anywhere, including the offline eval harness.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional


class AgentRole(str, Enum):
    """The cooperating agents in the pipeline."""
    TRIAGE = "triage"
    INVESTIGATION = "investigation"
    RESPONSE = "response"
    CRITIC = "critic"


@dataclass
class ToolCall:
    """A single tool invocation the LLM decided to make."""
    tool: str
    args: Dict[str, Any] = field(default_factory=dict)
    thought: str = ""              # the LLM's reasoning for this call

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ToolResult:
    """The observation returned by executing a ToolCall."""
    tool: str
    ok: bool
    observation: Any
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ReasoningStep:
    """One turn of the plan -> act -> observe loop, for the audit trace."""
    agent: str
    thought: str
    tool_call: Optional[Dict[str, Any]] = None
    observation: Optional[Any] = None
    llm_used: bool = False          # False => deterministic fallback was used

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AgentState:
    """
    The shared state passed between agents (the "blackboard").

    Populated incrementally: triage sets `triage_*`, investigation appends
    `context`, response fills `proposed_actions`, critic sets `critic_*`.
    """
    incident_id: str
    incident: Dict[str, Any]

    # Triage agent output
    triage_priority: Optional[str] = None       # CRITICAL/HIGH/MEDIUM/LOW/NOISE
    triage_worth_pursuing: bool = True
    triage_rationale: str = ""

    # Investigation agent output (gathered context)
    context: Dict[str, Any] = field(default_factory=dict)

    # Memory recalls
    episodic_recall: List[Dict[str, Any]] = field(default_factory=list)
    semantic_recall: List[Dict[str, Any]] = field(default_factory=list)

    # Response agent output — proposed tool calls (NOT yet executed)
    proposed_actions: List[Dict[str, Any]] = field(default_factory=list)

    # Critic agent output
    critic_approved: bool = True
    critic_objections: List[str] = field(default_factory=list)

    # Final resolution
    resolution: str = ""                        # e.g. "resolved", "escalated"
    escalated_to_human: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AgentTrace:
    """
    The full record of a run: every reasoning step, the final state, and
    cost/latency telemetry. This is both the audit artifact and the object the
    eval harness scores.
    """
    incident_id: str
    steps: List[ReasoningStep] = field(default_factory=list)
    final_state: Optional[Dict[str, Any]] = None
    executed_actions: List[Dict[str, Any]] = field(default_factory=list)

    # Telemetry (agentic teams care about this — ties to "AI cost management")
    llm_calls: int = 0
    llm_tokens_estimated: int = 0
    tool_calls: int = 0
    latency_ms: float = 0.0
    fallback_steps: int = 0                     # steps that used the deterministic path

    def add_step(self, step: ReasoningStep) -> None:
        self.steps.append(step)
        if step.tool_call:
            self.tool_calls += 1
        if not step.llm_used:
            self.fallback_steps += 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "steps": [s.to_dict() for s in self.steps],
            "final_state": self.final_state,
            "executed_actions": self.executed_actions,
            "telemetry": {
                "llm_calls": self.llm_calls,
                "llm_tokens_estimated": self.llm_tokens_estimated,
                "tool_calls": self.tool_calls,
                "latency_ms": round(self.latency_ms, 1),
                "fallback_steps": self.fallback_steps,
            },
        }
