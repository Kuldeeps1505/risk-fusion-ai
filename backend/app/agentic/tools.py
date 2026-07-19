"""
Tool registry
=============
The typed tools the LLM agent can call. This is the heart of what makes the
system *agentic*: instead of a hardcoded if/threshold tree, the model chooses
from these tools and supplies their arguments.

Two families of tools:
  * READ tools (safe, always executable): query events, look up a user's UEBA
    baseline, check threat intel, search prior incidents. Used by the
    Investigation agent to gather context.
  * ACTION tools (gated by the safety policy): block_ip, disable_account,
    isolate_host, revoke_sessions, escalate_to_human. Proposed by the Response
    agent; the safety layer decides whether they execute autonomously, need
    approval, or are inform-only.

Action tools delegate to the existing, battle-tested `ActionExecutor` so all
the dry-run / undo / audit-trail guarantees are preserved. On the AWS upgrade
(Phase 4.3) `block_ip` becomes a real NACL deny — the tool interface does not
change, only the executor behind it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class Tool:
    name: str
    description: str
    args: Dict[str, str]                 # arg_name -> human description
    fn: Callable[..., Any]
    is_action: bool = False              # True => routed through the safety policy

    def schema(self) -> Dict[str, Any]:
        return {"name": self.name, "description": self.description, "args": self.args}


class ToolRegistry:
    """
    Holds tools and exposes them to the planner. Read tools run directly;
    action tools are *not* run here — they're returned as proposals for the
    safety layer to gate.
    """

    def __init__(self, es_client=None, executor=None, threat_intel=None, ueba_engine=None):
        self.es_client = es_client
        self.executor = executor            # ActionExecutor (may be None in offline/eval mode)
        self.threat_intel = threat_intel
        self.ueba_engine = ueba_engine
        self._tools: Dict[str, Tool] = {}
        self._register_defaults()

    # ── registration ──────────────────────────────────────────────────────
    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Optional[Tool]:
        return self._tools.get(name)

    def schemas(self, action_only: bool = False, read_only: bool = False) -> List[Dict[str, Any]]:
        out = []
        for t in self._tools.values():
            if action_only and not t.is_action:
                continue
            if read_only and t.is_action:
                continue
            out.append(t.schema())
        return out

    def _register_defaults(self) -> None:
        # ── READ tools ──────────────────────────────────────────────────
        self.register(Tool(
            name="query_events",
            description="Fetch recent security events for a user or source IP to build context.",
            args={"field": "user|source_ip", "value": "the username or IP", "limit": "max events (default 20)"},
            fn=self._query_events,
        ))
        self.register(Tool(
            name="get_user_baseline",
            description="Get a user's UEBA behavioral baseline (typical hours, known IPs, action mix).",
            args={"username": "the user to look up"},
            fn=self._get_user_baseline,
        ))
        self.register(Tool(
            name="check_threat_intel",
            description="Check an IP's threat-intelligence reputation (AbuseIPDB score/country/ISP).",
            args={"ip": "the IP address to check"},
            fn=self._check_threat_intel,
        ))
        self.register(Tool(
            name="search_prior_incidents",
            description="Search past incidents involving this user or IP (episodic memory).",
            args={"field": "user|source_ip", "value": "the username or IP"},
            fn=self._search_prior_incidents,
        ))

        # ── ACTION tools (gated by safety policy — not executed here) ────
        for name, desc, args in [
            ("block_ip", "Block a malicious source IP.", {"ip": "IP to block", "reason": "why"}),
            ("disable_account", "Disable a compromised user account.", {"username": "account", "reason": "why"}),
            ("isolate_host", "Network-isolate a compromised host.", {"hostname": "host", "reason": "why"}),
            ("revoke_sessions", "Force re-authentication for a user.", {"username": "account", "reason": "why"}),
            ("send_alert", "Notify the security team.", {"target": "recipient", "reason": "why"}),
            ("escalate_to_human", "Hand off to a human analyst when confidence/blast-radius demands it.",
             {"reason": "why escalation is needed"}),
        ]:
            self.register(Tool(name=name, description=desc, args=args, fn=self._noop_action, is_action=True))

    # ── READ tool implementations (graceful when ES is absent) ─────────────
    def _query_events(self, field: str, value: str, limit: int = 20, **_) -> Dict[str, Any]:
        if not self.es_client:
            return {"available": False, "events": [], "note": "ES not connected"}
        try:
            res = self.es_client.es.search(
                index="risk-fusion-events",
                body={
                    "query": {"term": {f"{field}.keyword" if field == "user" else field: value}},
                    "size": int(limit),
                    "sort": [{"timestamp": "desc"}],
                },
            )
            hits = [h["_source"] for h in res["hits"]["hits"]]
            actions = {}
            for h in hits:
                actions[h.get("action", "unknown")] = actions.get(h.get("action", "unknown"), 0) + 1
            return {"available": True, "count": len(hits), "action_breakdown": actions, "events": hits[:5]}
        except Exception as e:
            return {"available": False, "events": [], "error": str(e)}

    def _get_user_baseline(self, username: str, **_) -> Dict[str, Any]:
        if self.ueba_engine:
            try:
                b = self.ueba_engine.get_stored_baseline(username)
                if b:
                    return {"available": True, "baseline": b}
            except Exception as e:
                logger.debug("baseline lookup failed: %s", e)
        # Fallback: read the baseline doc directly
        if self.es_client:
            try:
                doc = self.es_client.es.get(index="ueba-baselines", id=username)
                return {"available": True, "baseline": doc["_source"]}
            except Exception:
                pass
        return {"available": False, "note": "no baseline"}

    def _check_threat_intel(self, ip: str, **_) -> Dict[str, Any]:
        if self.threat_intel:
            try:
                return {"available": True, "intel": self.threat_intel.check_ip(ip)}
            except Exception as e:
                logger.debug("threat intel failed: %s", e)
        return {"available": False, "note": "threat intel not connected"}

    def _search_prior_incidents(self, field: str, value: str, **_) -> Dict[str, Any]:
        if not self.es_client:
            return {"available": False, "incidents": []}
        try:
            key = "affected_users" if field == "user" else "source_ips"
            res = self.es_client.es.search(
                index="correlated-incidents",
                body={"query": {"match": {key: value}}, "size": 10, "sort": [{"created_at": "desc"}]},
            )
            hits = [h["_source"] for h in res["hits"]["hits"]]
            return {"available": True, "count": len(hits), "incidents": hits}
        except Exception as e:
            return {"available": False, "incidents": [], "error": str(e)}

    def _noop_action(self, **kwargs) -> Dict[str, Any]:
        # Action tools are never executed inside the registry — the safety
        # policy + ActionExecutor own execution. This is a guard.
        return {"note": "action tools are executed via the safety policy, not the registry", "args": kwargs}

    # ── execution of a gated action (called by the safety layer) ───────────
    def execute_action(self, name: str, target: str, incident_id: str, reason: str) -> Dict[str, Any]:
        """Run an ACTION tool through the real ActionExecutor (dry-run aware)."""
        if not self.executor:
            return {"success": True, "simulated": True,
                    "message": f"[NO-EXECUTOR] would {name} {target}", "undo": None}
        result = self.executor.execute(action_type=name, target=target,
                                       incident_id=incident_id, reasoning=reason)
        return {
            "success": result.success,
            "message": result.result_message,
            "undo": result.undo_command,
            "action_id": result.action_id,
            "error": result.error,
        }
