"""
RiskFusion Agentic AI (Phase 4.8)
=================================
A genuine multi-agent LLM system for incident triage and response.

This package upgrades the rule-based `response_agent.py` into a real agentic
system: the LLM *plans* and *chooses which tools to call* (instead of an
if/threshold tree), with episodic + semantic memory, a multi-agent pipeline
(triage -> investigation -> response -> critic), and an evaluation harness.

Design principles
-----------------
1. Intelligence vs. safety are separate layers. The LLM decides *what* to do;
   the tiered safety policy (`safety.py`) decides *whether it may* run
   autonomously, needs approval, or is inform-only. The existing dry-run /
   kill-switch guarantees are preserved.
2. Graceful degradation. Every LLM call falls back to a deterministic policy
   when Ollama is unreachable, so the agent — and the eval harness — run
   offline and in CI.
3. Everything is traced. Each step (thought -> tool -> observation) is recorded
   for audit and for the interview demo.

Public entry point: `AgenticOrchestrator` in `orchestrator.py`.
"""

from .schemas import (
    AgentRole,
    ToolCall,
    ToolResult,
    ReasoningStep,
    AgentState,
    AgentTrace,
)

__all__ = [
    "AgentRole",
    "ToolCall",
    "ToolResult",
    "ReasoningStep",
    "AgentState",
    "AgentTrace",
]
