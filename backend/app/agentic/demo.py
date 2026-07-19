"""
Agentic pipeline demo (Phase 4.8)
=================================
Runs the multi-agent pipeline on a scripted multi-step incident and prints the
full reasoning trace — the artifact to show in an interview / course demo.

    python -m app.agentic.demo            # deterministic (offline) — always works
    python -m app.agentic.demo --use-llm  # let Ollama plan (if running)

No Elasticsearch or Ollama required for the default run.
"""

from __future__ import annotations

import argparse
import json

from .orchestrator import AgenticOrchestrator
from .llm import LLMClient

# A repeat-offender, high-confidence lateral-movement incident.
DEMO_INCIDENT = {
    "incident_id": "demo-inc-001",
    "action": "lateral_movement",
    "user": "eve.martinez",
    "source_ip": "103.21.45.89",
    "hostname": "app-07",
    "fidelity_score": 84,
    "verdict": "CRITICAL",
    "confidence": 0.9,
    "mitre_tactic": "Lateral Movement",
    "kill_chain_path": "RECON -> EXPLOIT -> LATERAL",
}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--use-llm", action="store_true")
    ap.add_argument("--autonomous", action="store_true",
                    help="simulate autonomous mode enabled (still dry-run without an executor)")
    args = ap.parse_args()

    orch = AgenticOrchestrator(
        es_client=None, executor=None,
        llm=LLMClient(enabled=args.use_llm),
        dry_run=not args.autonomous,
        autonomous_enabled=args.autonomous,
    )

    trace = orch.handle_incident(dict(DEMO_INCIDENT))
    d = trace.to_dict()

    print("\n================ AGENTIC REASONING TRACE ================")
    for i, step in enumerate(d["steps"], 1):
        tag = "LLM" if step["llm_used"] else "det"
        line = f"[{i:02d}] ({step['agent']:>13s} | {tag}) {step['thought']}"
        print(line)
        if step.get("tool_call"):
            tc = step["tool_call"]
            print(f"        -> tool: {tc.get('tool')}({tc.get('args', {})})")
    print("--------------------------------------------------------")
    fs = d["final_state"]
    print(f"triage priority     : {fs['triage_priority']}")
    print(f"proposed actions    : {[p['action'] for p in fs['proposed_actions']]}")
    print(f"critic approved     : {fs['critic_approved']}  objections={fs['critic_objections']}")
    print(f"executed actions    : {[a['action'] for a in d['executed_actions']]}")
    print(f"resolution          : {fs['resolution']}   escalated={fs['escalated_to_human']}")
    print(f"telemetry           : {d['telemetry']}")
    print("========================================================\n")


if __name__ == "__main__":
    main()
