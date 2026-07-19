"""
Agent memory
============
Two kinds, both grounded in Elasticsearch so nothing new needs to be stood up:

* Episodic memory — "have I seen this entity before?" Recalls prior incidents
  and prior agent actions for the same IP/user. Lets the agent escalate faster
  on a repeat offender ("I blocked this IP last week").

* Semantic memory (RAG) — "does this match a known attack pattern?" Reuses the
  RAAD known-attack-pattern index as a retrieval store. When SecBERT embeddings
  are available it's a true semantic match; otherwise it degrades to a keyword
  match. Either way the agent gets a grounded signature hint.

Both degrade gracefully: with no ES connection they return empty recalls and
the agents simply proceed without memory.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class AgentMemory:
    def __init__(self, es_client=None, raad_engine=None):
        self.es_client = es_client
        self.raad_engine = raad_engine
        self.action_log_index = "agent-action-log"
        self.incidents_index = "correlated-incidents"

    # ── episodic ───────────────────────────────────────────────────────────
    def recall_episodic(self, user: Optional[str], source_ip: Optional[str]) -> List[Dict[str, Any]]:
        """
        Prior incidents + prior agent actions touching this user or IP.
        Returns a compact list the LLM can reason over.
        """
        if not self.es_client:
            return []
        recalls: List[Dict[str, Any]] = []
        try:
            # Prior agent actions on the same target
            targets = [t for t in (user, source_ip) if t]
            if targets:
                res = self.es_client.es.search(
                    index=self.action_log_index,
                    body={
                        "query": {"terms": {"target": targets}},
                        "size": 10,
                        "sort": [{"executed_at": "desc"}],
                    },
                )
                for h in res["hits"]["hits"]:
                    s = h["_source"]
                    recalls.append({
                        "kind": "prior_action",
                        "action_type": s.get("action_type"),
                        "target": s.get("target"),
                        "executed_at": s.get("executed_at"),
                        "success": s.get("success"),
                    })
        except Exception as e:
            logger.debug("episodic recall (actions) failed: %s", e)

        try:
            if source_ip:
                res = self.es_client.es.search(
                    index=self.incidents_index,
                    body={"query": {"match": {"source_ips": source_ip}}, "size": 5,
                          "sort": [{"created_at": "desc"}]},
                )
                for h in res["hits"]["hits"]:
                    s = h["_source"]
                    recalls.append({
                        "kind": "prior_incident",
                        "incident_id": s.get("incident_id"),
                        "verdict": s.get("verdict") or s.get("severity"),
                        "created_at": s.get("created_at"),
                    })
        except Exception as e:
            logger.debug("episodic recall (incidents) failed: %s", e)

        return recalls

    def repeat_offender_score(self, recalls: List[Dict[str, Any]]) -> float:
        """0..1 heuristic: how much history argues for faster/harsher response."""
        prior_actions = sum(1 for r in recalls if r.get("kind") == "prior_action")
        prior_incidents = sum(1 for r in recalls if r.get("kind") == "prior_incident")
        return min(1.0, 0.25 * prior_actions + 0.35 * prior_incidents)

    # ── semantic (RAG) ───────────────────────────────────────────────────────
    def recall_semantic(self, incident: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Retrieve known attack patterns matching this incident. Prefers RAAD's
        embedding search; falls back to a keyword search over the pattern index.
        """
        text = self._incident_text(incident)

        if self.raad_engine is not None:
            try:
                matches = self.raad_engine.retrieve_similar(text, top_k=3)
                if matches:
                    return [{"kind": "signature", **m} for m in matches]
            except Exception as e:
                logger.debug("RAAD retrieve failed, falling back: %s", e)

        if self.es_client:
            try:
                res = self.es_client.es.search(
                    index="known-attack-patterns",
                    body={"query": {"match": {"description": text}}, "size": 3},
                )
                return [{"kind": "signature", "score": h["_score"], **h["_source"]}
                        for h in res["hits"]["hits"]]
            except Exception as e:
                logger.debug("semantic keyword recall failed: %s", e)
        return []

    @staticmethod
    def _incident_text(incident: Dict[str, Any]) -> str:
        parts = [
            incident.get("action", ""),
            incident.get("verdict", ""),
            incident.get("mitre_tactic", ""),
            incident.get("kill_chain_path", ""),
            f"user {incident.get('user', '')}",
            f"from {incident.get('source_ip', '')}",
        ]
        return " ".join(str(p) for p in parts if p)
