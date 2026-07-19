"""
Unit tests for the agentic subsystem (Phase 4.8).

These run fully offline (deterministic path, no ES / no Ollama), so they are
CI-safe. They lock in the two properties that matter most:

  1. The agent makes acceptable decisions on the labeled eval set.
  2. The safety policy — not the LLM — decides what may execute autonomously.
"""

import pytest

from app.agentic.evals import run_eval
from app.agentic.orchestrator import AgenticOrchestrator
from app.agentic.llm import LLMClient
from app.agentic.safety import SafetyPolicy, Tier


# ── decision quality ────────────────────────────────────────────────────────
def test_eval_decision_accuracy_meets_bar():
    report = run_eval(use_llm=False)
    assert report.n == 6
    assert report.decision_accuracy >= 0.8, report.to_dict()
    assert report.over_action_rate == 0.0, "agent proposed a forbidden action"


def test_noise_is_suppressed_no_action():
    orch = AgenticOrchestrator(llm=LLMClient(enabled=False))
    trace = orch.handle_incident({
        "incident_id": "n1", "action": "login", "user": "bob",
        "source_ip": "192.168.1.20", "fidelity_score": 12, "verdict": "SUPPRESS",
    })
    fs = trace.final_state
    assert fs["resolution"] == "suppressed_noise"
    assert fs["proposed_actions"] == []


def test_production_host_escalates_never_autonomous():
    orch = AgenticOrchestrator(llm=LLMClient(enabled=False),
                               dry_run=False, autonomous_enabled=True)
    trace = orch.handle_incident({
        "incident_id": "p1", "action": "data_export", "user": "svc",
        "source_ip": "10.0.0.5", "hostname": "db-prod-01",
        "fidelity_score": 90, "verdict": "CRITICAL",
    })
    assert trace.final_state["escalated_to_human"] is True
    executed = [a["action"] for a in trace.executed_actions]
    assert "isolate_database" not in executed
    assert "block_subnet" not in executed


# ── safety policy is the authority, not the model ───────────────────────────
def test_safety_blocks_autonomy_in_dry_run():
    policy = SafetyPolicy(kill_switch_on=True, dry_run=True, autonomous_enabled=False)
    d = policy.classify("block_ip", confidence=0.99)
    assert d.tier == Tier.APPROVAL  # high confidence, but dry-run => needs approval


def test_safety_allows_autonomy_when_enabled():
    policy = SafetyPolicy(kill_switch_on=True, dry_run=False, autonomous_enabled=True)
    d = policy.classify("block_ip", confidence=0.90)
    assert d.tier == Tier.AUTONOMOUS


def test_high_blast_radius_always_inform():
    policy = SafetyPolicy(kill_switch_on=True, dry_run=False, autonomous_enabled=True)
    for action in ("isolate_database", "block_subnet", "revoke_service_account"):
        assert policy.classify(action, confidence=1.0).tier == Tier.INFORM


def test_confidence_floor_enforced():
    policy = SafetyPolicy(kill_switch_on=True, dry_run=False, autonomous_enabled=True)
    # disable_account floor is 0.85
    assert policy.classify("disable_account", confidence=0.84).tier == Tier.APPROVAL
    assert policy.classify("disable_account", confidence=0.86).tier == Tier.AUTONOMOUS


# ── trace / telemetry integrity ─────────────────────────────────────────────
def test_trace_records_steps_and_telemetry():
    orch = AgenticOrchestrator(llm=LLMClient(enabled=False))
    trace = orch.handle_incident({
        "incident_id": "t1", "action": "failed_login", "user": "alice",
        "source_ip": "103.21.45.89", "fidelity_score": 82, "verdict": "CRITICAL",
    })
    d = trace.to_dict()
    assert len(d["steps"]) >= 4                      # triage..safety
    agents = {s["agent"] for s in d["steps"]}
    assert {"triage", "investigation", "response", "critic"}.issubset(agents)
    assert d["telemetry"]["tool_calls"] >= 1


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
