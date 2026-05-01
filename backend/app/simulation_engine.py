"""
Attack Simulation & Rule Scoring Engine
=========================================
Before deploying a detection rule, simulate it against historical data:

"This rule would have caught 847 events, 23 of which were confirmed
incidents. Precision: 2.7%. Recommend tuning."

Simulation types:
  threshold_rule  — "flag events with fidelity > X"
  action_rule     — "flag events with action = X"
  composite_rule  — "flag events matching multiple conditions"
  mitre_rule      — "flag events with MITRE technique X"

Output:
  total_matched   — how many events the rule would catch
  confirmed_tp    — events already labeled as true_positive
  confirmed_fp    — events already labeled as false_positive
  precision       — TP / (TP + FP) from labeled data
  recall_estimate — estimated recall based on verdict distribution
  recommendation  — DEPLOY | TUNE | REJECT with reasoning
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class SimulationEngine:
    """
    Simulates detection rules against historical ES data.
    """

    def __init__(self, es_client):
        self.es    = es_client.es
        self.index = es_client.index_name

    def simulate_rule(self, rule: Dict) -> Dict:
        """
        Simulate a detection rule against historical data.

        Rule format:
          {
            "name":        "High fidelity external logins",
            "description": "Flag logins from external IPs with fidelity > 60",
            "conditions": [
              {"field": "fidelity_score", "op": "gte", "value": 60},
              {"field": "is_external_ip", "op": "eq",  "value": 1},
              {"field": "action",         "op": "eq",  "value": "login"},
            ],
            "time_window_days": 30,
          }
        """
        conditions = rule.get("conditions", [])
        days       = rule.get("time_window_days", 30)

        # Build ES query from conditions
        must_clauses = [
            {"range": {"timestamp": {"gte": f"now-{days}d"}}}
        ]

        for cond in conditions:
            field = cond.get("field", "")
            op    = cond.get("op", "eq")
            value = cond.get("value")

            if op == "eq":
                must_clauses.append({"term": {field: value}})
            elif op == "gte":
                must_clauses.append({"range": {field: {"gte": value}}})
            elif op == "lte":
                must_clauses.append({"range": {field: {"lte": value}}})
            elif op == "gt":
                must_clauses.append({"range": {field: {"gt": value}}})
            elif op == "lt":
                must_clauses.append({"range": {field: {"lt": value}}})
            elif op == "in":
                must_clauses.append({"terms": {field: value}})
            elif op == "contains":
                must_clauses.append({"match": {field: value}})
            elif op == "exists":
                must_clauses.append({"exists": {"field": field}})

        query = {"bool": {"must": must_clauses}}

        # Execute simulation
        try:
            result = self.es.search(
                index=self.index,
                body={
                    "query": query,
                    "size":  0,
                    "aggs": {
                        "total":          {"value_count": {"field": "event_id"}},
                        "by_verdict":     {"terms": {"field": "verdict", "size": 6}},
                        "by_action":      {"terms": {"field": "action", "size": 10}},
                        "avg_fidelity":   {"avg":   {"field": "fidelity_score"}},
                        "critical_count": {"filter": {"term": {"verdict": "CRITICAL"}}},
                        "high_count":     {"filter": {"term": {"verdict": "HIGH"}}},
                        "suppress_count": {"filter": {"term": {"verdict": "SUPPRESS"}}},
                        "by_user":        {"terms": {"field": "user", "size": 5}},
                        "by_mitre":       {"terms": {"field": "mitre_technique", "size": 5}},
                    }
                }
            )
        except Exception as e:
            logger.error(f"Simulation query failed: {e}")
            return {"error": str(e)}

        aggs = result["aggregations"]
        total_matched = result["hits"]["total"]["value"]

        by_verdict = {b["key"]: b["doc_count"] for b in aggs["by_verdict"]["buckets"]}
        critical   = aggs["critical_count"]["doc_count"]
        high       = aggs["high_count"]["doc_count"]
        suppress   = aggs["suppress_count"]["doc_count"]
        avg_fid    = round(aggs["avg_fidelity"]["value"] or 0, 1)

        # Estimate precision from verdict distribution
        # CRITICAL + HIGH = likely TP, SUPPRESS = likely FP
        likely_tp = critical + high
        likely_fp = suppress
        precision = round(likely_tp / max(total_matched, 1) * 100, 1)

        # Recommendation logic
        if total_matched == 0:
            recommendation = "NO_MATCH"
            reasoning = "Rule matches no historical events. Check conditions."
        elif precision >= 70:
            recommendation = "DEPLOY"
            reasoning = f"High precision ({precision}%). {likely_tp} likely TPs out of {total_matched} matches."
        elif precision >= 30:
            recommendation = "TUNE"
            reasoning = (
                f"Moderate precision ({precision}%). {likely_fp} likely FPs. "
                f"Consider adding conditions to reduce noise."
            )
        elif total_matched > 1000 and precision < 10:
            recommendation = "REJECT"
            reasoning = (
                f"Very low precision ({precision}%) with {total_matched} matches. "
                f"Rule is too broad — would flood analysts with noise."
            )
        else:
            recommendation = "TUNE"
            reasoning = f"Low precision ({precision}%). Needs refinement before deployment."

        # Sample matching events
        sample_result = self.es.search(
            index=self.index,
            body={"query": query, "size": 5, "sort": [{"fidelity_score": "desc"}]}
        )
        sample_events = [{
            "event_id":  h["_source"].get("event_id", "")[:16],
            "action":    h["_source"].get("action"),
            "user":      h["_source"].get("user"),
            "verdict":   h["_source"].get("verdict"),
            "fidelity":  h["_source"].get("fidelity_score"),
            "timestamp": h["_source"].get("timestamp"),
        } for h in sample_result["hits"]["hits"]]

        return {
            "rule_name":       rule.get("name", "Unnamed Rule"),
            "time_window_days":days,
            "total_matched":   total_matched,
            "likely_tp":       likely_tp,
            "likely_fp":       likely_fp,
            "precision_pct":   precision,
            "avg_fidelity":    avg_fid,
            "by_verdict":      by_verdict,
            "top_actions":     [b["key"] for b in aggs["by_action"]["buckets"][:5]],
            "top_users":       [b["key"] for b in aggs["by_user"]["buckets"][:5]],
            "top_mitre":       [b["key"] for b in aggs["by_mitre"]["buckets"][:5]],
            "recommendation":  recommendation,
            "reasoning":       reasoning,
            "sample_events":   sample_events,
            "simulated_at":    datetime.now(timezone.utc).isoformat(),
        }

    def simulate_threshold(self, fidelity_threshold: float, days: int = 30) -> Dict:
        """Quick simulation: what if we alert on fidelity >= X?"""
        return self.simulate_rule({
            "name": f"Fidelity threshold ≥ {fidelity_threshold}",
            "conditions": [{"field": "fidelity_score", "op": "gte", "value": fidelity_threshold}],
            "time_window_days": days,
        })

    def compare_thresholds(self, thresholds: List[float], days: int = 30) -> List[Dict]:
        """Compare multiple fidelity thresholds to find the optimal one."""
        results = []
        for t in thresholds:
            r = self.simulate_threshold(t, days)
            results.append({
                "threshold":    t,
                "matched":      r.get("total_matched", 0),
                "precision":    r.get("precision_pct", 0),
                "recommendation": r.get("recommendation", ""),
            })
        return results
