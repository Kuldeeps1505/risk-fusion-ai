"""
Causal AI Reasoning Engine
===========================
Finds WHY an attack happened, not just THAT it happened.

Instead of: "failed_login followed by data_export = suspicious"
Produces:   "The failed_login caused the account lockout bypass,
             which enabled the privilege_escalation,
             which is the root cause of the data_export."

Approach:
  1. Build a causal DAG (Directed Acyclic Graph) from domain knowledge
     about how attack stages causally relate to each other
  2. For each incident, find the causal path through the DAG
  3. Score causal strength using temporal ordering + action co-occurrence
  4. Identify the ROOT CAUSE (the first causally necessary event)
  5. Identify FALSE POSITIVES: correlations without causal paths

Uses networkx for graph operations (already available via scipy deps).
DoWhy-style do-calculus is approximated without the full library
to avoid heavy dependencies.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

try:
    import networkx as nx
    NX_AVAILABLE = True
except ImportError:
    NX_AVAILABLE = False
    logger.warning("networkx not installed — causal engine using fallback. pip install networkx")

# ── Causal Domain Knowledge Graph ────────────────────────────────────────────
#
# Each edge (A → B) means: "A can causally enable B"
# Weight = causal strength (0-1)
# This encodes MITRE ATT&CK kill-chain causal relationships

CAUSAL_EDGES = [
    # Recon enables Exploit
    ("failed_login",        "login",               0.85, "Brute force enables credential access"),
    ("failed_login",        "unauthorized_access",  0.70, "Failed auth leads to bypass attempts"),
    ("after_hours_login",   "data_export",          0.60, "After-hours access enables exfiltration"),
    ("unauthorized_access", "privilege_escalation", 0.80, "Unauthorized access enables privilege escalation"),

    # Exploit enables Lateral
    ("login",               "lateral_movement",     0.75, "Valid account access enables lateral movement"),
    ("privilege_escalation","lateral_movement",     0.90, "Elevated privileges enable lateral movement"),
    ("privilege_escalation","data_export",          0.85, "Elevated privileges enable data access"),

    # Lateral enables Exfil
    ("lateral_movement",    "data_export",          0.95, "Lateral movement enables data exfiltration"),
    ("lateral_movement",    "bulk_query",           0.80, "Lateral movement enables bulk data access"),
    ("lateral_movement",    "file_access",          0.85, "Lateral movement enables file access"),

    # Direct paths
    ("login",               "data_export",          0.50, "Direct data access after login"),
    ("login",               "bulk_query",           0.55, "Direct bulk query after login"),
    ("login",               "file_access",          0.50, "Direct file access after login"),
    ("bulk_query",          "data_export",          0.70, "Bulk query precedes exfiltration"),
    ("file_access",         "data_export",          0.65, "File access precedes exfiltration"),
    ("query_db",            "data_export",          0.75, "DB query precedes exfiltration"),
    ("query_db",            "bulk_query",           0.60, "DB query escalates to bulk access"),
]

# Actions that are typically ROOT CAUSES (not caused by other actions)
ROOT_CAUSE_ACTIONS = {
    "failed_login", "after_hours_login", "unauthorized_access"
}

# Actions that are typically TERMINAL EFFECTS (end of kill-chain)
TERMINAL_ACTIONS = {
    "data_export", "bulk_query"
}


def _parse_ts(ts) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    except Exception:
        return None


class CausalEngine:
    """
    Builds causal explanations for security incidents.
    """

    def __init__(self):
        self._dag = self._build_dag()

    def _build_dag(self):
        """Build the causal DAG from domain knowledge."""
        if not NX_AVAILABLE:
            return None
        G = nx.DiGraph()
        for src, dst, weight, reason in CAUSAL_EDGES:
            G.add_edge(src, dst, weight=weight, reason=reason)
        logger.info(f"Causal DAG: {G.number_of_nodes()} nodes, {G.number_of_edges()} edges")
        return G

    # ── Core analysis ─────────────────────────────────────────────────────────

    def analyze_incident(self, events: List[Dict]) -> Dict:
        """
        Perform causal analysis on a list of events from one incident.

        Returns:
          root_cause:        the causally first event
          causal_chain:      ordered list of causally linked events
          causal_path:       action sequence with causal strengths
          false_positive_risk: 0-1 (high = correlation without causation)
          explanation:       natural language causal explanation
          causal_score:      0-100 (how strong is the causal evidence)
          method:            'networkx' | 'rule_based'
        """
        if not events:
            return self._empty_result()

        # Sort by timestamp
        events_sorted = sorted(
            events,
            key=lambda e: _parse_ts(e.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc)
        )

        actions = [str(e.get("action", "")) for e in events_sorted]
        unique_actions = list(dict.fromkeys(a for a in actions if a))

        if NX_AVAILABLE and self._dag:
            return self._analyze_with_dag(events_sorted, unique_actions)
        else:
            return self._analyze_rule_based(events_sorted, unique_actions)

    def _analyze_with_dag(self, events: List[Dict], actions: List[str]) -> Dict:
        """Full causal analysis using networkx DAG."""
        G = self._dag

        # Find which actions in this incident exist in the DAG
        present = [a for a in actions if a in G.nodes]

        if len(present) < 2:
            return self._single_event_result(events, actions)

        # Build incident subgraph
        subgraph = G.subgraph(present)

        # Find causal paths between all pairs
        causal_paths = []
        for i, src in enumerate(present):
            for dst in present[i+1:]:
                if nx.has_path(G, src, dst):
                    try:
                        path = nx.shortest_path(G, src, dst, weight=None)
                        # Compute path strength (product of edge weights)
                        strength = 1.0
                        for j in range(len(path) - 1):
                            strength *= G[path[j]][path[j+1]].get("weight", 0.5)
                        causal_paths.append({
                            "from":     src,
                            "to":       dst,
                            "path":     path,
                            "strength": round(strength, 3),
                        })
                    except nx.NetworkXNoPath:
                        pass

        if not causal_paths:
            return self._no_causal_path_result(events, actions)

        # Sort by strength
        causal_paths.sort(key=lambda x: -x["strength"])
        strongest = causal_paths[0]

        # Find root cause: earliest action that has no causal predecessors in this incident
        root_cause_action = self._find_root_cause(present, G)
        root_cause_event  = next(
            (e for e in events if e.get("action") == root_cause_action), events[0]
        )

        # Build ordered causal chain
        causal_chain = self._build_causal_chain(events, strongest["path"])

        # Compute causal score
        causal_score = round(strongest["strength"] * 100, 1)

        # False positive risk: low if strong causal path, high if only correlation
        fp_risk = round(1.0 - strongest["strength"], 3)

        # Build explanation
        explanation = self._build_explanation(
            root_cause_event, causal_chain, strongest, events
        )

        # Annotate each event with its causal role
        annotated = self._annotate_events(events, strongest["path"])

        return {
            "root_cause":         self._event_summary(root_cause_event),
            "causal_chain":       causal_chain,
            "causal_path":        strongest["path"],
            "all_causal_paths":   causal_paths[:5],
            "false_positive_risk":fp_risk,
            "explanation":        explanation,
            "causal_score":       causal_score,
            "annotated_events":   annotated,
            "method":             "networkx",
        }

    def _find_root_cause(self, present_actions: List[str], G) -> str:
        """Find the action with no causal predecessors in the incident."""
        # Prefer known root cause actions
        for a in present_actions:
            if a in ROOT_CAUSE_ACTIONS:
                return a

        # Otherwise: action with no in-edges from other present actions
        for a in present_actions:
            predecessors = set(G.predecessors(a))
            if not predecessors.intersection(set(present_actions)):
                return a

        return present_actions[0]

    def _build_causal_chain(self, events: List[Dict], path: List[str]) -> List[Dict]:
        """Build ordered causal chain matching events to path actions."""
        chain = []
        used_ids = set()
        for action in path:
            for ev in events:
                eid = ev.get("event_id", "")
                if ev.get("action") == action and eid not in used_ids:
                    chain.append({
                        "action":    action,
                        "event_id":  eid,
                        "user":      ev.get("user"),
                        "source_ip": ev.get("source_ip"),
                        "timestamp": ev.get("timestamp"),
                        "fidelity":  ev.get("fidelity_score"),
                        "causal_role": "root_cause" if action in ROOT_CAUSE_ACTIONS
                                       else "terminal" if action in TERMINAL_ACTIONS
                                       else "intermediate",
                    })
                    used_ids.add(eid)
                    break
        return chain

    def _annotate_events(self, events: List[Dict], causal_path: List[str]) -> List[Dict]:
        """Add causal_role field to each event."""
        annotated = []
        for ev in events:
            action = ev.get("action", "")
            if action in causal_path:
                idx = causal_path.index(action)
                role = ("root_cause"    if idx == 0 else
                        "terminal"      if idx == len(causal_path) - 1 else
                        "intermediate")
            else:
                role = "uncorrelated"
            annotated.append({**ev, "causal_role": role})
        return annotated

    def _build_explanation(
        self, root_cause: Dict, chain: List[Dict], strongest_path: Dict, events: List[Dict]
    ) -> str:
        """Build natural language causal explanation."""
        if not chain:
            return "Insufficient causal evidence to determine attack chain."

        user    = root_cause.get("user", "unknown")
        src_ip  = root_cause.get("source_ip", "unknown")
        rc_act  = root_cause.get("action", "unknown").replace("_", " ")

        # Build chain description
        path_actions = strongest_path.get("path", [])
        if len(path_actions) >= 2:
            steps = []
            G = self._dag
            for i in range(len(path_actions) - 1):
                a, b = path_actions[i], path_actions[i+1]
                reason = G[a][b].get("reason", f"{a} enabled {b}") if G.has_edge(a, b) else f"{a} preceded {b}"
                steps.append(reason)

            chain_str = "; which ".join(steps)
            terminal  = path_actions[-1].replace("_", " ")

            return (
                f"ROOT CAUSE: {rc_act} by {user} from {src_ip}. "
                f"Causal chain: {chain_str}. "
                f"This causally enabled the {terminal} (terminal effect). "
                f"Causal strength: {round(strongest_path['strength'] * 100)}%."
            )

        return f"Single-stage incident: {rc_act} by {user} from {src_ip}."

    def _analyze_rule_based(self, events: List[Dict], actions: List[str]) -> Dict:
        """Fallback rule-based causal analysis when networkx unavailable."""
        # Build adjacency from CAUSAL_EDGES
        causal_map = {(s, d): (w, r) for s, d, w, r in CAUSAL_EDGES}

        chain = []
        total_strength = 0.0
        n_links = 0

        for i in range(len(actions) - 1):
            a, b = actions[i], actions[i+1]
            if (a, b) in causal_map:
                w, reason = causal_map[(a, b)]
                chain.append({"from": a, "to": b, "strength": w, "reason": reason})
                total_strength += w
                n_links += 1

        causal_score = round((total_strength / max(n_links, 1)) * 100, 1) if n_links else 0.0
        fp_risk      = round(1.0 - (total_strength / max(n_links, 1)), 3) if n_links else 0.8

        root_action = next((a for a in actions if a in ROOT_CAUSE_ACTIONS), actions[0] if actions else "")
        root_event  = next((e for e in events if e.get("action") == root_action), events[0])

        explanation = (
            f"ROOT CAUSE: {root_action.replace('_', ' ')} by {root_event.get('user', 'unknown')}. "
            f"{n_links} causal link(s) found. Causal score: {causal_score}%."
        ) if n_links else "No direct causal links found — may be coincidental correlation."

        return {
            "root_cause":         self._event_summary(root_event),
            "causal_chain":       [{"action": c["from"], "causal_role": "intermediate"} for c in chain],
            "causal_path":        actions,
            "all_causal_paths":   chain,
            "false_positive_risk":fp_risk,
            "explanation":        explanation,
            "causal_score":       causal_score,
            "annotated_events":   events,
            "method":             "rule_based",
        }

    def _event_summary(self, ev: Dict) -> Dict:
        return {
            "event_id":  ev.get("event_id", ""),
            "action":    ev.get("action", ""),
            "user":      ev.get("user", ""),
            "source_ip": ev.get("source_ip", ""),
            "timestamp": ev.get("timestamp", ""),
            "fidelity":  ev.get("fidelity_score", 0),
        }

    def _empty_result(self) -> Dict:
        return {"root_cause": None, "causal_chain": [], "causal_path": [],
                "false_positive_risk": 1.0, "explanation": "No events to analyse.",
                "causal_score": 0, "method": "none"}

    def _single_event_result(self, events: List[Dict], actions: List[str]) -> Dict:
        ev = events[0]
        return {
            "root_cause":         self._event_summary(ev),
            "causal_chain":       [{"action": actions[0], "causal_role": "root_cause"}] if actions else [],
            "causal_path":        actions[:1],
            "all_causal_paths":   [],
            "false_positive_risk":0.3,
            "explanation":        f"Single event: {actions[0].replace('_', ' ')} by {ev.get('user', 'unknown')}.",
            "causal_score":       50.0,
            "annotated_events":   events,
            "method":             "networkx" if NX_AVAILABLE else "rule_based",
        }

    def _no_causal_path_result(self, events: List[Dict], actions: List[str]) -> Dict:
        return {
            "root_cause":         self._event_summary(events[0]),
            "causal_chain":       [],
            "causal_path":        actions,
            "all_causal_paths":   [],
            "false_positive_risk":0.75,
            "explanation":        (
                f"Actions {' → '.join(actions)} are correlated but no direct causal path found. "
                "This may be a false positive — the events may be coincidental."
            ),
            "causal_score":       15.0,
            "annotated_events":   events,
            "method":             "networkx",
        }

    def get_dag_info(self) -> Dict:
        """Return information about the causal DAG."""
        if not NX_AVAILABLE or not self._dag:
            return {"available": False, "nodes": 0, "edges": 0}
        G = self._dag
        return {
            "available": True,
            "nodes":     G.number_of_nodes(),
            "edges":     G.number_of_edges(),
            "node_list": list(G.nodes()),
            "edge_list": [
                {"from": u, "to": v, "weight": d.get("weight"), "reason": d.get("reason")}
                for u, v, d in G.edges(data=True)
            ],
        }
