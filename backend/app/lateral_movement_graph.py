"""
Graph-Based Lateral Movement Detection
=======================================
Uses NetworkX to model entity relationships and detect lateral movement paths
that rule-based systems miss.

Approach:
  1. Build a live entity graph from events: User → Host → Service → Data
  2. Detect lateral movement patterns: multi-hop traversal, new edges, pivot nodes
  3. Score paths by suspicion: time compression, privilege changes, data sensitivity
  4. Identify pivot nodes (hosts used as stepping stones)
  5. Detect island-hopping: attacker moves through multiple hosts to reach target

ES Indices:
  lateral-movement-graphs  — stored graph snapshots per incident
  lateral-movement-paths   — detected suspicious paths
"""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Tuple, Set
import json

logger = logging.getLogger(__name__)

try:
    import networkx as nx
    NX_AVAILABLE = True
except ImportError:
    NX_AVAILABLE = False
    logger.warning("networkx not installed — lateral movement graph disabled")

GRAPH_INDEX = "lateral-movement-graphs"
PATHS_INDEX = "lateral-movement-paths"

# Node types in the entity graph
NODE_USER    = "user"
NODE_HOST    = "host"
NODE_SERVICE = "service"
NODE_DATA    = "data"
NODE_IP      = "ip"

# Edge types
EDGE_ACCESSED   = "accessed"       # user → host
EDGE_PIVOTED    = "pivoted"        # host → host (lateral movement)
EDGE_ESCALATED  = "escalated"      # user → user (privilege escalation)
EDGE_EXFILTRATED = "exfiltrated"   # host/user → data
EDGE_CONNECTED  = "connected"      # ip → host

# Suspicion weights per action
ACTION_SUSPICION = {
    "lateral_movement":     0.95,
    "privilege_escalation": 0.90,
    "data_export":          0.85,
    "bulk_query":           0.75,
    "unauthorized_access":  0.80,
    "after_hours_login":    0.65,
    "failed_login":         0.60,
    "file_access":          0.50,
    "login":                0.20,
    "query_db":             0.40,
}

# Data sensitivity scores
DATA_SENSITIVITY = {
    "PII":        1.0,
    "FINANCIAL":  0.95,
    "HEALTHCARE": 0.90,
    "INTERNAL":   0.60,
    "PUBLIC":     0.10,
    "UNKNOWN":    0.50,
}


def _parse_ts(ts) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    except Exception:
        return None


class LateralMovementGraph:
    """
    Builds and analyzes entity relationship graphs to detect lateral movement.
    """

    def __init__(self, es_client=None):
        self.es = es_client.es if es_client else None
        self._ensure_indices()

    def _ensure_indices(self):
        if not self.es:
            return
        for index in [GRAPH_INDEX, PATHS_INDEX]:
            try:
                if not self.es.indices.exists(index=index):
                    self.es.indices.create(index=index, body={
                        "mappings": {
                            "properties": {
                                "incident_id":  {"type": "keyword"},
                                "created_at":   {"type": "date"},
                                "node_count":   {"type": "integer"},
                                "edge_count":   {"type": "integer"},
                                "suspicion_score": {"type": "float"},
                                "path_length":  {"type": "integer"},
                                "pivot_nodes":  {"type": "keyword"},
                            }
                        }
                    })
                    logger.info(f"Created index: {index}")
            except Exception as e:
                logger.debug(f"Index {index} already exists or error: {e}")

    # ── Graph Construction ────────────────────────────────────────────────────

    def build_graph(self, events: List[Dict]) -> "nx.DiGraph":
        """
        Build a directed entity graph from a list of events.

        Nodes: users, hosts, IPs, services, data assets
        Edges: access relationships with timestamps and suspicion scores
        """
        if not NX_AVAILABLE:
            return None

        G = nx.DiGraph()

        for ev in events:
            user      = ev.get("user") or ev.get("canonical_user", "unknown")
            host      = ev.get("hostname") or ev.get("canonical_host", "unknown")
            src_ip    = ev.get("source_ip", "")
            action    = ev.get("action", "unknown")
            ts        = ev.get("timestamp", "")
            severity  = ev.get("severity", "MEDIUM")
            fidelity  = float(ev.get("fidelity_score", 0))
            suspicion = ACTION_SUSPICION.get(action, 0.3)

            # Add user node
            if user and user != "unknown":
                if not G.has_node(user):
                    G.add_node(user, type=NODE_USER, risk_score=0.0, event_count=0)
                G.nodes[user]["event_count"] = G.nodes[user].get("event_count", 0) + 1
                G.nodes[user]["risk_score"]  = max(G.nodes[user].get("risk_score", 0), fidelity)
                G.nodes[user]["last_seen"]   = ts

            # Add host node
            if host and host != "unknown":
                if not G.has_node(host):
                    G.add_node(host, type=NODE_HOST, risk_score=0.0, event_count=0)
                G.nodes[host]["event_count"] = G.nodes[host].get("event_count", 0) + 1
                G.nodes[host]["risk_score"]  = max(G.nodes[host].get("risk_score", 0), fidelity)

            # Add IP node
            if src_ip and not src_ip.startswith(("10.", "192.168.", "172.")):
                ip_node = f"ip:{src_ip}"
                if not G.has_node(ip_node):
                    G.add_node(ip_node, type=NODE_IP, ip=src_ip, external=True)

            # Add edges
            if user and user != "unknown" and host and host != "unknown":
                edge_key = (user, host)
                if G.has_edge(*edge_key):
                    # Update existing edge
                    G[user][host]["weight"]    = max(G[user][host]["weight"], suspicion)
                    G[user][host]["count"]     = G[user][host].get("count", 1) + 1
                    G[user][host]["actions"].add(action)
                    if fidelity > G[user][host].get("max_fidelity", 0):
                        G[user][host]["max_fidelity"] = fidelity
                else:
                    G.add_edge(user, host,
                        type=EDGE_ACCESSED,
                        weight=suspicion,
                        count=1,
                        actions={action},
                        max_fidelity=fidelity,
                        first_seen=ts,
                        last_seen=ts,
                    )

            # IP → host edge (external access)
            if src_ip and not src_ip.startswith(("10.", "192.168.", "172.")):
                ip_node = f"ip:{src_ip}"
                if host and host != "unknown":
                    if not G.has_edge(ip_node, host):
                        G.add_edge(ip_node, host,
                            type=EDGE_CONNECTED,
                            weight=0.7,
                            count=1,
                            actions={action},
                        )

            # Lateral movement: host → host edges
            if action == "lateral_movement":
                dst_host = ev.get("destination_ip") or ev.get("hostname", "")
                if dst_host and dst_host != host and dst_host != "unknown":
                    if not G.has_node(dst_host):
                        G.add_node(dst_host, type=NODE_HOST, risk_score=0.0)
                    if not G.has_edge(host, dst_host):
                        G.add_edge(host, dst_host,
                            type=EDGE_PIVOTED,
                            weight=0.95,
                            count=1,
                            actions={"lateral_movement"},
                            max_fidelity=fidelity,
                        )

            # Data exfiltration: user/host → data
            if action in ("data_export", "bulk_query", "file_access"):
                data_node = f"data:{host}"
                if not G.has_node(data_node):
                    G.add_node(data_node, type=NODE_DATA, sensitivity="UNKNOWN")
                if user and user != "unknown":
                    if not G.has_edge(user, data_node):
                        G.add_edge(user, data_node,
                            type=EDGE_EXFILTRATED,
                            weight=suspicion,
                            count=1,
                            actions={action},
                        )

        return G

    # ── Lateral Movement Detection ────────────────────────────────────────────

    def detect_lateral_movement(self, events: List[Dict], incident_id: str = "") -> Dict:
        """
        Analyze events for lateral movement patterns.

        Returns:
          graph_stats:       node/edge counts by type
          suspicious_paths:  ranked list of suspicious traversal paths
          pivot_nodes:       hosts used as stepping stones
          attack_surface:    data assets reachable from attacker entry point
          suspicion_score:   0-100 overall lateral movement score
          visualization:     node/edge data for frontend graph rendering
          method:            'networkx' | 'rule_based'
        """
        if not events:
            return self._empty_result()

        if not NX_AVAILABLE:
            return self._rule_based_detection(events, incident_id)

        G = self.build_graph(events)
        if G is None or G.number_of_nodes() == 0:
            return self._empty_result()

        # Detect suspicious paths
        suspicious_paths = self._find_suspicious_paths(G, events)

        # Find pivot nodes (high betweenness centrality)
        pivot_nodes = self._find_pivot_nodes(G)

        # Find attack surface (data reachable from external IPs)
        attack_surface = self._find_attack_surface(G)

        # Compute overall suspicion score
        suspicion_score = self._compute_suspicion_score(G, suspicious_paths, pivot_nodes)

        # Build visualization data
        viz = self._build_visualization(G, suspicious_paths, pivot_nodes)

        # Graph stats
        stats = self._graph_stats(G)

        result = {
            "incident_id":      incident_id,
            "graph_stats":      stats,
            "suspicious_paths": suspicious_paths[:10],
            "pivot_nodes":      pivot_nodes[:5],
            "attack_surface":   attack_surface,
            "suspicion_score":  suspicion_score,
            "visualization":    viz,
            "method":           "networkx",
            "node_count":       G.number_of_nodes(),
            "edge_count":       G.number_of_edges(),
        }

        # Store in ES
        self._store_result(result, incident_id)

        return result

    def _find_suspicious_paths(self, G: "nx.DiGraph", events: List[Dict]) -> List[Dict]:
        """Find suspicious traversal paths through the entity graph."""
        paths = []

        # Get external IP nodes as potential entry points
        entry_nodes = [n for n, d in G.nodes(data=True)
                       if d.get("type") in (NODE_IP, NODE_USER)
                       and d.get("external", False) or d.get("risk_score", 0) > 60]

        # Get data nodes as targets
        target_nodes = [n for n, d in G.nodes(data=True)
                        if d.get("type") in (NODE_DATA, NODE_HOST)
                        and "data:" in str(n)]

        # Find all simple paths from entry to target
        for entry in entry_nodes[:5]:  # limit to avoid explosion
            for target in target_nodes[:5]:
                if entry == target:
                    continue
                try:
                    for path in nx.all_simple_paths(G, entry, target, cutoff=5):
                        if len(path) < 2:
                            continue

                        # Score the path
                        path_score = self._score_path(G, path)
                        if path_score < 0.3:
                            continue

                        # Build path description
                        path_desc = []
                        for i in range(len(path) - 1):
                            src, dst = path[i], path[i+1]
                            edge_data = G[src][dst]
                            path_desc.append({
                                "from":       src,
                                "to":         dst,
                                "edge_type":  edge_data.get("type", "unknown"),
                                "weight":     round(edge_data.get("weight", 0), 3),
                                "actions":    list(edge_data.get("actions", [])),
                                "count":      edge_data.get("count", 1),
                            })

                        paths.append({
                            "path":          path,
                            "path_length":   len(path),
                            "suspicion":     round(path_score * 100, 1),
                            "entry_point":   entry,
                            "target":        target,
                            "steps":         path_desc,
                            "description":   self._describe_path(path, G),
                        })
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    pass

        # Also find high-weight direct paths
        for u, v, data in G.edges(data=True):
            if data.get("weight", 0) >= 0.8:
                paths.append({
                    "path":        [u, v],
                    "path_length": 2,
                    "suspicion":   round(data["weight"] * 100, 1),
                    "entry_point": u,
                    "target":      v,
                    "steps":       [{
                        "from":      u,
                        "to":        v,
                        "edge_type": data.get("type", "unknown"),
                        "weight":    round(data.get("weight", 0), 3),
                        "actions":   list(data.get("actions", [])),
                        "count":     data.get("count", 1),
                    }],
                    "description": self._describe_path([u, v], G),
                })

        # Sort by suspicion score
        paths.sort(key=lambda x: -x["suspicion"])

        # Deduplicate
        seen = set()
        unique_paths = []
        for p in paths:
            key = tuple(p["path"])
            if key not in seen:
                seen.add(key)
                unique_paths.append(p)

        return unique_paths

    def _score_path(self, G: "nx.DiGraph", path: List[str]) -> float:
        """Score a path by its suspicion level."""
        if len(path) < 2:
            return 0.0

        scores = []
        for i in range(len(path) - 1):
            src, dst = path[i], path[i+1]
            if G.has_edge(src, dst):
                scores.append(G[src][dst].get("weight", 0.3))

        if not scores:
            return 0.0

        # Multi-hop paths are more suspicious
        hop_bonus = min(0.2 * (len(path) - 2), 0.4)
        base_score = sum(scores) / len(scores)

        # Bonus if path ends at data node
        if "data:" in str(path[-1]):
            hop_bonus += 0.15

        return min(base_score + hop_bonus, 1.0)

    def _find_pivot_nodes(self, G: "nx.DiGraph") -> List[Dict]:
        """Find nodes with high betweenness centrality (pivot/stepping-stone hosts)."""
        if G.number_of_nodes() < 3:
            return []

        try:
            # Betweenness centrality: how often a node lies on shortest paths
            centrality = nx.betweenness_centrality(G, weight="weight", normalized=True)

            pivots = []
            for node, score in centrality.items():
                if score < 0.1:
                    continue
                node_data = G.nodes[node]
                node_type = node_data.get("type", "unknown")

                # Only hosts and IPs can be pivots
                if node_type not in (NODE_HOST, NODE_IP):
                    continue

                in_degree  = G.in_degree(node)
                out_degree = G.out_degree(node)

                pivots.append({
                    "node":             node,
                    "type":             node_type,
                    "centrality":       round(score, 3),
                    "pivot_score":      round(score * 100, 1),
                    "in_connections":   in_degree,
                    "out_connections":  out_degree,
                    "risk_score":       node_data.get("risk_score", 0),
                    "description":      f"{node} is a pivot point ({in_degree} in, {out_degree} out connections)",
                })

            pivots.sort(key=lambda x: -x["pivot_score"])
            return pivots

        except Exception as e:
            logger.debug(f"Betweenness centrality failed: {e}")
            return []

    def _find_attack_surface(self, G: "nx.DiGraph") -> List[Dict]:
        """Find data assets reachable from external entry points."""
        if not NX_AVAILABLE:
            return []

        external_nodes = [n for n, d in G.nodes(data=True) if d.get("external", False)]
        data_nodes     = [n for n in G.nodes() if "data:" in str(n)]

        reachable = []
        for ext in external_nodes:
            for data in data_nodes:
                try:
                    if nx.has_path(G, ext, data):
                        path = nx.shortest_path(G, ext, data)
                        reachable.append({
                            "entry":       ext,
                            "data_asset":  data,
                            "path_length": len(path),
                            "path":        path,
                            "sensitivity": G.nodes[data].get("sensitivity", "UNKNOWN"),
                        })
                except (nx.NetworkXNoPath, nx.NodeNotFound):
                    pass

        reachable.sort(key=lambda x: x["path_length"])
        return reachable[:10]

    def _compute_suspicion_score(self, G: "nx.DiGraph",
                                  paths: List[Dict],
                                  pivots: List[Dict]) -> float:
        """Compute overall lateral movement suspicion score 0-100."""
        score = 0.0

        # High-suspicion paths
        if paths:
            top_path_score = paths[0]["suspicion"] if paths else 0
            score += top_path_score * 0.5

        # Pivot nodes
        if pivots:
            score += min(len(pivots) * 10, 30)

        # Multi-hop paths (3+ hops = very suspicious)
        multi_hop = [p for p in paths if p["path_length"] >= 3]
        if multi_hop:
            score += min(len(multi_hop) * 5, 20)

        # High-weight edges
        high_weight_edges = [(u, v) for u, v, d in G.edges(data=True) if d.get("weight", 0) >= 0.85]
        score += min(len(high_weight_edges) * 3, 15)

        return round(min(score, 100.0), 1)

    def _describe_path(self, path: List[str], G: "nx.DiGraph") -> str:
        """Generate human-readable path description."""
        if len(path) < 2:
            return "Single node"

        parts = []
        for i in range(len(path) - 1):
            src, dst = path[i], path[i+1]
            src_type = G.nodes[src].get("type", "entity") if G.has_node(src) else "entity"
            dst_type = G.nodes[dst].get("type", "entity") if G.has_node(dst) else "entity"
            edge_type = G[src][dst].get("type", "accessed") if G.has_edge(src, dst) else "accessed"

            src_label = src.replace("ip:", "IP ").replace("data:", "data on ")
            dst_label = dst.replace("ip:", "IP ").replace("data:", "data on ")

            parts.append(f"{src_label} {edge_type.replace('_', ' ')} {dst_label}")

        return " → ".join(parts)

    def _build_visualization(self, G: "nx.DiGraph",
                              suspicious_paths: List[Dict],
                              pivot_nodes: List[Dict]) -> Dict:
        """Build node/edge data for frontend graph rendering."""
        pivot_set = {p["node"] for p in pivot_nodes}

        # Collect nodes on suspicious paths
        path_nodes: Set[str] = set()
        for p in suspicious_paths[:5]:
            path_nodes.update(p["path"])

        nodes = []
        for node, data in G.nodes(data=True):
            node_type = data.get("type", "unknown")
            risk      = data.get("risk_score", 0)
            is_pivot  = node in pivot_set
            on_path   = node in path_nodes

            # Color by type and risk
            color = {
                NODE_USER:    "#3b82f6",   # blue
                NODE_HOST:    "#8b5cf6",   # purple
                NODE_IP:      "#ef4444",   # red (external)
                NODE_DATA:    "#f59e0b",   # amber
                NODE_SERVICE: "#10b981",   # green
            }.get(node_type, "#6b7280")

            if is_pivot:
                color = "#f97316"  # orange for pivots
            if risk > 70:
                color = "#ef4444"  # red for high risk

            nodes.append({
                "id":        node,
                "label":     node.replace("ip:", "").replace("data:", ""),
                "type":      node_type,
                "color":     color,
                "size":      max(8, min(30, data.get("event_count", 1) * 3)),
                "risk":      round(risk, 1),
                "is_pivot":  is_pivot,
                "on_path":   on_path,
                "data":      {k: v for k, v in data.items() if k not in ("actions",)},
            })

        edges = []
        for u, v, data in G.edges(data=True):
            weight    = data.get("weight", 0.3)
            edge_type = data.get("type", "accessed")
            on_path   = any(
                u in p["path"] and v in p["path"] and
                abs(p["path"].index(u) - p["path"].index(v)) == 1
                for p in suspicious_paths[:5]
                if u in p["path"] and v in p["path"]
            )

            color = {
                EDGE_PIVOTED:     "#ef4444",
                EDGE_EXFILTRATED: "#f59e0b",
                EDGE_ESCALATED:   "#8b5cf6",
                EDGE_ACCESSED:    "#3b82f6",
                EDGE_CONNECTED:   "#6b7280",
            }.get(edge_type, "#6b7280")

            edges.append({
                "id":       f"{u}->{v}",
                "source":   u,
                "target":   v,
                "type":     edge_type,
                "weight":   round(weight, 3),
                "color":    color,
                "width":    max(1, int(weight * 4)),
                "on_path":  on_path,
                "actions":  list(data.get("actions", [])),
                "count":    data.get("count", 1),
            })

        return {"nodes": nodes, "edges": edges}

    def _graph_stats(self, G: "nx.DiGraph") -> Dict:
        """Compute graph statistics."""
        by_type: Dict[str, int] = defaultdict(int)
        for _, data in G.nodes(data=True):
            by_type[data.get("type", "unknown")] += 1

        edge_by_type: Dict[str, int] = defaultdict(int)
        for _, _, data in G.edges(data=True):
            edge_by_type[data.get("type", "unknown")] += 1

        return {
            "total_nodes":    G.number_of_nodes(),
            "total_edges":    G.number_of_edges(),
            "nodes_by_type":  dict(by_type),
            "edges_by_type":  dict(edge_by_type),
            "density":        round(nx.density(G), 4),
            "is_connected":   nx.is_weakly_connected(G) if G.number_of_nodes() > 0 else False,
        }

    def _rule_based_detection(self, events: List[Dict], incident_id: str) -> Dict:
        """Fallback when networkx unavailable."""
        lateral_events = [e for e in events if e.get("action") == "lateral_movement"]
        exfil_events   = [e for e in events if e.get("action") in ("data_export", "bulk_query")]
        priv_events    = [e for e in events if e.get("action") == "privilege_escalation"]

        score = 0.0
        if lateral_events: score += 40
        if exfil_events:   score += 30
        if priv_events:    score += 30

        paths = []
        if lateral_events and exfil_events:
            paths.append({
                "path":        ["attacker", "pivot_host", "data"],
                "path_length": 3,
                "suspicion":   85.0,
                "description": "Lateral movement followed by data exfiltration",
            })

        return {
            "incident_id":      incident_id,
            "graph_stats":      {"total_nodes": len(events), "total_edges": 0},
            "suspicious_paths": paths,
            "pivot_nodes":      [],
            "attack_surface":   [],
            "suspicion_score":  score,
            "visualization":    {"nodes": [], "edges": []},
            "method":           "rule_based",
            "node_count":       0,
            "edge_count":       0,
        }

    def _store_result(self, result: Dict, incident_id: str):
        """Store analysis result in Elasticsearch."""
        if not self.es or not incident_id:
            return
        try:
            doc = {
                "incident_id":    incident_id,
                "created_at":     datetime.now(timezone.utc).isoformat(),
                "node_count":     result.get("node_count", 0),
                "edge_count":     result.get("edge_count", 0),
                "suspicion_score":result.get("suspicion_score", 0),
                "pivot_count":    len(result.get("pivot_nodes", [])),
                "path_count":     len(result.get("suspicious_paths", [])),
                "method":         result.get("method", "unknown"),
            }
            self.es.index(index=GRAPH_INDEX, id=incident_id, body=doc)
        except Exception as e:
            logger.debug(f"Could not store graph result: {e}")

    def _empty_result(self) -> Dict:
        return {
            "incident_id":      "",
            "graph_stats":      {"total_nodes": 0, "total_edges": 0},
            "suspicious_paths": [],
            "pivot_nodes":      [],
            "attack_surface":   [],
            "suspicion_score":  0.0,
            "visualization":    {"nodes": [], "edges": []},
            "method":           "none",
            "node_count":       0,
            "edge_count":       0,
        }

    # ── Batch analysis across all incidents ──────────────────────────────────

    def analyze_recent_events(self, events: List[Dict], time_window_hours: int = 24) -> Dict:
        """
        Analyze all recent events for lateral movement patterns.
        Groups events by user and builds a global entity graph.
        """
        cutoff = datetime.now(timezone.utc) - timedelta(hours=time_window_hours)

        # Filter to time window
        recent = []
        for ev in events:
            ts = _parse_ts(ev.get("timestamp"))
            if ts and ts >= cutoff:
                recent.append(ev)

        if not recent:
            recent = events  # use all if no timestamps

        result = self.detect_lateral_movement(recent, incident_id="global")
        result["time_window_hours"] = time_window_hours
        result["events_analyzed"]   = len(recent)
        return result
