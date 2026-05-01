"""
SLA Breach Prediction Engine
==============================
Predicts which open incidents will breach their SLA before an analyst
can resolve them, based on:
  - Incident complexity (fidelity, event count, kill-chain stages)
  - Current analyst workload (open incidents per analyst)
  - Historical MTTR per queue and analyst
  - Time remaining until SLA deadline

Uses a simple scoring model (no ML training needed — rule-based with
learned MTTR averages from historical data).

Output per incident:
  breach_probability: 0-1
  predicted_resolution_time: minutes
  time_to_sla: minutes remaining
  recommended_action: REASSIGN | ESCALATE | MONITOR | OK
  reasoning: human-readable explanation
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

# Default MTTR estimates by queue (minutes) — updated from real data
DEFAULT_MTTR = {
    "senior":     45,
    "mid":        120,
    "junior":     480,
    "suppressed": 10080,  # 7 days
}

# Complexity multipliers
COMPLEXITY_FACTORS = {
    "kill_chain_stages": 1.3,   # each additional stage adds 30% time
    "cross_user":        1.5,   # cross-user incidents take 50% longer
    "high_fidelity":     0.8,   # high fidelity = clearer = faster to resolve
    "many_events":       1.2,   # >10 events adds 20% time
    "malicious_ip":      1.1,   # threat intel adds investigation time
}


class SLAPredictor:
    """
    Predicts SLA breaches and recommends proactive actions.
    """

    def __init__(self, es_client):
        self.es    = es_client.es
        self.index = "correlated-incidents"
        self._mttr_cache: Dict[str, float] = {}
        self._workload_cache: Dict[str, int] = {}

    def _load_historical_mttr(self) -> Dict[str, float]:
        """Load average MTTR per queue from resolved incidents."""
        try:
            result = self.es.search(
                index=self.index,
                body={
                    "size": 0,
                    "query": {"term": {"status": "resolved"}},
                    "aggs": {
                        "by_queue": {
                            "terms": {"field": "triage_queue", "size": 10},
                            "aggs": {"avg_mttr": {"avg": {"field": "mttr_minutes"}}}
                        }
                    }
                }
            )
            mttr = dict(DEFAULT_MTTR)
            for b in result["aggregations"]["by_queue"]["buckets"]:
                if b["avg_mttr"]["value"]:
                    mttr[b["key"]] = b["avg_mttr"]["value"]
            return mttr
        except Exception:
            return dict(DEFAULT_MTTR)

    def _load_analyst_workload(self) -> Dict[str, int]:
        """Count open incidents per analyst."""
        try:
            result = self.es.search(
                index=self.index,
                body={
                    "size": 0,
                    "query": {"terms": {"status": ["open", "investigating"]}},
                    "aggs": {
                        "by_analyst": {"terms": {"field": "assigned_to", "size": 50}}
                    }
                }
            )
            return {b["key"]: b["doc_count"]
                    for b in result["aggregations"]["by_analyst"]["buckets"]}
        except Exception:
            return {}

    def predict_incident(self, incident: Dict) -> Dict:
        """
        Predict SLA breach risk for a single incident.
        """
        # Load fresh data
        mttr_by_queue = self._load_historical_mttr()
        workload      = self._load_analyst_workload()

        queue       = incident.get("triage_queue", "mid")
        assigned_to = incident.get("assigned_to")
        sla_deadline= incident.get("sla_deadline")
        fidelity    = float(incident.get("fidelity_score", 50) or 50)
        event_count = int(incident.get("event_count", 1) or 1)
        kill_chain  = incident.get("kill_chain_path", [])
        source      = incident.get("correlation_source", "")
        created_at  = incident.get("created_at", datetime.now(timezone.utc).isoformat())

        # Base MTTR for this queue
        base_mttr = mttr_by_queue.get(queue, DEFAULT_MTTR.get(queue, 120))

        # Complexity adjustments
        complexity = 1.0
        reasons    = []

        if len(kill_chain) >= 3:
            complexity *= COMPLEXITY_FACTORS["kill_chain_stages"] ** (len(kill_chain) - 2)
            reasons.append(f"{len(kill_chain)}-stage kill-chain (+{int((complexity-1)*100)}% time)")

        if source == "cross_user_ip":
            complexity *= COMPLEXITY_FACTORS["cross_user"]
            reasons.append("cross-user incident (+50% time)")

        if fidelity >= 75:
            complexity *= COMPLEXITY_FACTORS["high_fidelity"]
            reasons.append("high fidelity (clearer evidence, -20% time)")

        if event_count > 10:
            complexity *= COMPLEXITY_FACTORS["many_events"]
            reasons.append(f"{event_count} events to review (+20% time)")

        # Analyst workload adjustment
        if assigned_to:
            analyst_load = workload.get(assigned_to, 0)
            if analyst_load > 5:
                load_factor = 1.0 + (analyst_load - 5) * 0.1
                complexity *= load_factor
                reasons.append(f"{assigned_to} has {analyst_load} open incidents (+{int((load_factor-1)*100)}% time)")
        else:
            # Unassigned — add assignment delay
            complexity *= 1.3
            reasons.append("unassigned (+30% time for assignment delay)")

        predicted_mttr = base_mttr * complexity

        # Time remaining until SLA
        time_to_sla = None
        if sla_deadline:
            try:
                deadline_dt = datetime.fromisoformat(sla_deadline.replace("Z", "+00:00"))
                now         = datetime.now(timezone.utc)
                time_to_sla = (deadline_dt - now).total_seconds() / 60
            except Exception:
                pass

        # Breach probability
        if time_to_sla is None:
            breach_prob = 0.3  # unknown deadline
        elif time_to_sla <= 0:
            breach_prob = 1.0  # already breached
        elif predicted_mttr >= time_to_sla:
            # Predicted resolution time exceeds remaining SLA
            breach_prob = min(0.95, predicted_mttr / max(time_to_sla, 1) * 0.7)
        else:
            # Comfortable margin
            margin = (time_to_sla - predicted_mttr) / max(time_to_sla, 1)
            breach_prob = max(0.05, 1.0 - margin)

        breach_prob = round(min(breach_prob, 1.0), 3)

        # Recommendation
        if breach_prob >= 0.8:
            action    = "ESCALATE"
            action_desc = "Escalate immediately — SLA breach highly likely"
        elif breach_prob >= 0.6:
            action    = "REASSIGN"
            action_desc = "Reassign to less loaded analyst or senior queue"
        elif breach_prob >= 0.4:
            action    = "MONITOR"
            action_desc = "Monitor closely — moderate breach risk"
        else:
            action    = "OK"
            action_desc = "On track — no action needed"

        return {
            "incident_id":              incident.get("incident_id", ""),
            "breach_probability":       breach_prob,
            "breach_probability_pct":   round(breach_prob * 100, 1),
            "predicted_mttr_minutes":   round(predicted_mttr, 0),
            "time_to_sla_minutes":      round(time_to_sla, 0) if time_to_sla is not None else None,
            "recommended_action":       action,
            "action_description":       action_desc,
            "complexity_factors":       reasons,
            "queue":                    queue,
            "assigned_to":              assigned_to,
        }

    def predict_all_open(self, limit: int = 200) -> List[Dict]:
        """Predict SLA breach risk for all open incidents, sorted by risk."""
        try:
            result = self.es.search(
                index=self.index,
                body={
                    "query": {"terms": {"status": ["open", "investigating"]}},
                    "size":  limit,
                    "sort":  [{"priority_score": "desc"}],
                }
            )
            incidents = [h["_source"] for h in result["hits"]["hits"]]
        except Exception as e:
            logger.error(f"SLA prediction load error: {e}")
            return []

        predictions = [self.predict_incident(inc) for inc in incidents]
        predictions.sort(key=lambda x: -x["breach_probability"])
        return predictions

    def get_at_risk_summary(self) -> Dict:
        """Return summary of incidents at risk of SLA breach."""
        predictions = self.predict_all_open(limit=500)
        critical_risk = [p for p in predictions if p["breach_probability"] >= 0.8]
        high_risk     = [p for p in predictions if 0.6 <= p["breach_probability"] < 0.8]
        escalate      = [p for p in predictions if p["recommended_action"] == "ESCALATE"]
        reassign      = [p for p in predictions if p["recommended_action"] == "REASSIGN"]

        return {
            "total_open":       len(predictions),
            "critical_risk":    len(critical_risk),
            "high_risk":        len(high_risk),
            "need_escalation":  len(escalate),
            "need_reassignment":len(reassign),
            "top_at_risk":      predictions[:10],
        }
