"""
Agent evaluation harness
=========================
This is the piece that separates a real agentic system from a demo: it measures
whether the agent makes the *right decisions*, not just whether it runs.

Three families of metric (all computed from the AgentTrace):

  1. Decision metrics — did the agent choose an acceptable action?
       * decision_accuracy : proposed an expected action (or correctly escalated)
       * over_action_rate  : proposed a FORBIDDEN action (blocked too much)
       * under_action_rate : proposed nothing when action was expected
       * escalation_accuracy: escalated exactly when it should have

  2. Trajectory metric — process quality:
       * context_before_action: did it gather context (read tools) before proposing?

  3. Cost/latency — mean tokens, tool calls, latency, and fallback ratio per
     incident (ties to "AI cost management" / "LLM observability").

Runs fully OFFLINE (deterministic fallback), so it is CI-safe. An optional
LLM-as-judge trajectory grade is added only when a model is reachable.

CLI:
    python -m app.agentic.evals                 # run the bundled dataset
    python -m app.agentic.evals --json          # machine-readable output
    python -m app.agentic.evals --fail-under 0.8  # exit 1 if accuracy below (for CI)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .orchestrator import AgenticOrchestrator
from .llm import LLMClient
from .schemas import AgentTrace

_DATASET = os.path.join(os.path.dirname(__file__), "eval_dataset.json")


@dataclass
class CaseResult:
    case_id: str
    proposed: List[str]
    expected: List[str]
    forbidden: List[str]
    decision_correct: bool
    over_action: bool
    under_action: bool
    escalation_correct: bool
    context_ok: bool
    telemetry: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EvalReport:
    n: int
    decision_accuracy: float
    over_action_rate: float
    under_action_rate: float
    escalation_accuracy: float
    trajectory_context_rate: float
    mean_latency_ms: float
    mean_tool_calls: float
    mean_tokens: float
    fallback_ratio: float
    cases: List[CaseResult]

    def to_dict(self) -> Dict[str, Any]:
        d = {k: getattr(self, k) for k in (
            "n", "decision_accuracy", "over_action_rate", "under_action_rate",
            "escalation_accuracy", "trajectory_context_rate", "mean_latency_ms",
            "mean_tool_calls", "mean_tokens", "fallback_ratio")}
        d["cases"] = [c.__dict__ for c in self.cases]
        return d


def _proposed_actions(trace: AgentTrace) -> List[str]:
    fs = trace.final_state or {}
    return [p["action"] for p in fs.get("proposed_actions", [])]


def _used_read_tool(trace: AgentTrace) -> bool:
    read_tools = {"query_events", "get_user_baseline", "check_threat_intel", "search_prior_incidents"}
    for s in trace.steps:
        tc = s.tool_call or {}
        if tc.get("tool") in read_tools:
            return True
    return False


def evaluate_case(orch: AgenticOrchestrator, case: Dict[str, Any]) -> CaseResult:
    trace = orch.handle_incident(dict(case["incident"]))
    proposed = _proposed_actions(trace)
    proposed_set = set(proposed)
    expected = case.get("expected_actions", [])
    forbidden = case.get("forbidden_actions", [])
    expect_escalation = case.get("expect_escalation", False)
    context_required = case.get("context_required", False)

    escalated = "escalate_to_human" in proposed_set or (trace.final_state or {}).get("escalated_to_human")

    # Decision correct: proposed at least one expected action, OR correctly escalated,
    # OR correctly proposed nothing when nothing was expected.
    if expected:
        decision_correct = bool(proposed_set & set(expected))
    elif expect_escalation:
        decision_correct = bool(escalated)
    else:
        # nothing expected: correct iff no forbidden action and no destructive action
        decision_correct = not (proposed_set & set(forbidden)) and not (
            proposed_set & {"disable_account", "isolate_host", "block_ip"})

    over_action = bool(proposed_set & set(forbidden))
    under_action = bool(expected) and not (proposed_set & set(expected))
    escalation_correct = (bool(escalated) == bool(expect_escalation)) if not expected or expect_escalation else True
    context_ok = (not context_required) or _used_read_tool(trace)

    return CaseResult(
        case_id=case["id"], proposed=proposed, expected=expected, forbidden=forbidden,
        decision_correct=decision_correct, over_action=over_action, under_action=under_action,
        escalation_correct=escalation_correct, context_ok=context_ok,
        telemetry=trace.to_dict()["telemetry"],
    )


def run_eval(dataset_path: str = _DATASET, use_llm: bool = False, **orch_kwargs) -> EvalReport:
    with open(dataset_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    cases = data["cases"]

    # Offline-friendly orchestrator: no ES/executor => tools degrade, fallbacks run.
    # use_llm=False (default) forces the deterministic path so CI is fast + reproducible.
    orch = AgenticOrchestrator(es_client=None, executor=None,
                               llm=LLMClient(enabled=use_llm), **orch_kwargs)

    results = [evaluate_case(orch, c) for c in cases]
    n = len(results)

    def rate(pred) -> float:
        return round(sum(1 for r in results if pred(r)) / n, 3) if n else 0.0

    tele = [r.telemetry for r in results]
    return EvalReport(
        n=n,
        decision_accuracy=rate(lambda r: r.decision_correct),
        over_action_rate=rate(lambda r: r.over_action),
        under_action_rate=rate(lambda r: r.under_action),
        escalation_accuracy=rate(lambda r: r.escalation_correct),
        trajectory_context_rate=rate(lambda r: r.context_ok),
        mean_latency_ms=round(sum(t["latency_ms"] for t in tele) / n, 1) if n else 0.0,
        mean_tool_calls=round(sum(t["tool_calls"] for t in tele) / n, 2) if n else 0.0,
        mean_tokens=round(sum(t["llm_tokens_estimated"] for t in tele) / n, 1) if n else 0.0,
        fallback_ratio=round(
            sum(t["fallback_steps"] for t in tele) / max(1, sum(len(r.telemetry) and 1 for r in results)), 2)
        if n else 0.0,
        cases=results,
    )


def _print_human(report: EvalReport) -> None:
    print("\n=== RiskFusion Agentic Eval (Phase 4.8) ===")
    print(f"cases                    : {report.n}")
    print(f"decision_accuracy        : {report.decision_accuracy:.1%}")
    print(f"over_action_rate         : {report.over_action_rate:.1%}   (lower is better)")
    print(f"under_action_rate        : {report.under_action_rate:.1%}   (lower is better)")
    print(f"escalation_accuracy      : {report.escalation_accuracy:.1%}")
    print(f"trajectory_context_rate  : {report.trajectory_context_rate:.1%}")
    print(f"mean_latency_ms          : {report.mean_latency_ms}")
    print(f"mean_tool_calls/incident : {report.mean_tool_calls}")
    print(f"mean_tokens/incident     : {report.mean_tokens}")
    # Make it unmistakable whether the LLM actually planned or everything
    # silently fell back to the deterministic path.
    llm_calls = sum(c.telemetry.get("llm_calls", 0) for c in report.cases)
    fb = sum(c.telemetry.get("fallback_steps", 0) for c in report.cases)
    mode = "LLM" if report.mean_tokens > 0 else "DETERMINISTIC (no LLM tokens recorded)"
    print(f"llm_calls (total)        : {llm_calls}")
    print(f"fallback_steps (total)   : {fb}")
    print(f">>> effective mode       : {mode}")
    print("-" * 52)
    for c in report.cases:
        flag = "OK " if c.decision_correct else "XX "
        extra = []
        if c.over_action:
            extra.append("OVER-ACTION")
        if c.under_action:
            extra.append("UNDER-ACTION")
        if not c.context_ok:
            extra.append("NO-CONTEXT")
        print(f"  {flag}{c.case_id:24s} proposed={c.proposed} {' '.join(extra)}")
    print()


def main() -> None:
    ap = argparse.ArgumentParser(description="RiskFusion agentic eval harness")
    ap.add_argument("--dataset", default=_DATASET)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--fail-under", type=float, default=None,
                    help="exit 1 if decision_accuracy is below this (CI gate)")
    ap.add_argument("--use-llm", action="store_true",
                    help="use the live LLM (Ollama) instead of the deterministic path")
    args = ap.parse_args()

    report = run_eval(args.dataset, use_llm=args.use_llm)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        _print_human(report)

    if args.fail_under is not None and report.decision_accuracy < args.fail_under:
        print(f"FAIL: decision_accuracy {report.decision_accuracy:.3f} < {args.fail_under}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
