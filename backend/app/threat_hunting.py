"""
Threat Hunting Workbench
========================
Allows analysts to write, save, and run threat hunting queries.
Combines NL query engine with saved hunt templates and results tracking.

Features:
  1. Hunt Query Builder — NL or raw ES query
  2. Saved Hunts Library — reusable hunt templates
  3. Hunt Results — track what each hunt found
  4. Hunt Scheduler — run hunts on a schedule (future)
  5. IOC Matching — match events against known indicators

ES Indices:
  hunt-queries   — saved hunt templates
  hunt-results   — results of each hunt run
  hunt-iocs      — indicators of compromise
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

HUNTS_INDEX   = "hunt-queries"
RESULTS_INDEX = "hunt-results"
IOCS_INDEX    = "hunt-iocs"

# ── Built-in hunt templates ───────────────────────────────────────────────────

BUILTIN_HUNTS = [
    {
        "hunt_id":    "builtin-brute-force",
        "name":       "Brute Force Detection",
        "description":"Find accounts with repeated failed logins (>5 in 1 hour)",
        "category":   "Credential Access",
        "mitre":      ["T1110"],
        "query_nl":   "failed logins in the last 24 hours",
        "query_es":   {
            "bool": {
                "must": [
                    {"term": {"action": "failed_login"}},
                    {"range": {"timestamp": {"gte": "now-24h"}}}
                ]
            }
        },
        "severity_filter": "HIGH",
        "builtin":    True,
        "tags":       ["credential", "brute-force", "authentication"],
    },
    {
        "hunt_id":    "builtin-after-hours",
        "name":       "After-Hours Access",
        "description":"Detect logins and data access outside business hours (9am-6pm)",
        "category":   "Insider Threat",
        "mitre":      ["T1078"],
        "query_nl":   "after hours login in the last 7 days",
        "query_es":   {
            "bool": {
                "must": [
                    {"terms": {"action": ["after_hours_login", "login", "data_export"]}},
                    {"range": {"timestamp": {"gte": "now-7d"}}}
                ]
            }
        },
        "severity_filter": None,
        "builtin":    True,
        "tags":       ["insider", "after-hours", "access"],
    },
    {
        "hunt_id":    "builtin-data-exfil",
        "name":       "Data Exfiltration Hunt",
        "description":"Find bulk data exports and large transfers to external IPs",
        "category":   "Exfiltration",
        "mitre":      ["T1041", "T1530"],
        "query_nl":   "data export or bulk query in the last 7 days",
        "query_es":   {
            "bool": {
                "must": [
                    {"terms": {"action": ["data_export", "bulk_query"]}},
                    {"range": {"timestamp": {"gte": "now-7d"}}}
                ]
            }
        },
        "severity_filter": None,
        "builtin":    True,
        "tags":       ["exfiltration", "data-theft", "bulk"],
    },
    {
        "hunt_id":    "builtin-priv-esc",
        "name":       "Privilege Escalation",
        "description":"Detect privilege escalation attempts and unauthorized admin access",
        "category":   "Privilege Escalation",
        "mitre":      ["T1068", "T1078"],
        "query_nl":   "privilege escalation in the last 7 days",
        "query_es":   {
            "bool": {
                "must": [
                    {"term": {"action": "privilege_escalation"}},
                    {"range": {"timestamp": {"gte": "now-7d"}}}
                ]
            }
        },
        "severity_filter": "HIGH",
        "builtin":    True,
        "tags":       ["privilege", "escalation", "admin"],
    },
    {
        "hunt_id":    "builtin-lateral-movement",
        "name":       "Lateral Movement Hunt",
        "description":"Find hosts accessed from multiple users or unusual pivot patterns",
        "category":   "Lateral Movement",
        "mitre":      ["T1021"],
        "query_nl":   "lateral movement in the last 7 days",
        "query_es":   {
            "bool": {
                "must": [
                    {"term": {"action": "lateral_movement"}},
                    {"range": {"timestamp": {"gte": "now-7d"}}}
                ]
            }
        },
        "severity_filter": None,
        "builtin":    True,
        "tags":       ["lateral", "movement", "pivot"],
    },
    {
        "hunt_id":    "builtin-external-ip",
        "name":       "External IP Access",
        "description":"All access from external (non-RFC1918) IP addresses",
        "category":   "Initial Access",
        "mitre":      ["T1078", "T1110"],
        "query_nl":   "external IP access in the last 24 hours",
        "query_es":   {
            "bool": {
                "must": [
                    {"term": {"is_external_ip": 1}},
                    {"range": {"timestamp": {"gte": "now-24h"}}}
                ]
            }
        },
        "severity_filter": None,
        "builtin":    True,
        "tags":       ["external", "ip", "access"],
    },
    {
        "hunt_id":    "builtin-malicious-ip",
        "name":       "Known Malicious IPs",
        "description":"Events from IPs flagged by AbuseIPDB threat intelligence",
        "category":   "Threat Intelligence",
        "mitre":      ["T1078"],
        "query_nl":   "malicious IP access",
        "query_es":   {
            "bool": {
                "must": [
                    {"term": {"threat_is_malicious": True}},
                    {"range": {"timestamp": {"gte": "now-7d"}}}
                ]
            }
        },
        "severity_filter": None,
        "builtin":    True,
        "tags":       ["threat-intel", "malicious", "abuseipdb"],
    },
    {
        "hunt_id":    "builtin-critical-fidelity",
        "name":       "High Fidelity Threats",
        "description":"Events with fidelity score ≥ 80 — highest confidence detections",
        "category":   "Detection",
        "mitre":      [],
        "query_nl":   "critical high fidelity events",
        "query_es":   {
            "bool": {
                "must": [
                    {"range": {"fidelity_score": {"gte": 80}}},
                    {"range": {"timestamp": {"gte": "now-7d"}}}
                ]
            }
        },
        "severity_filter": "CRITICAL",
        "builtin":    True,
        "tags":       ["high-fidelity", "critical", "detection"],
    },
]

# ── Hunt categories ───────────────────────────────────────────────────────────

HUNT_CATEGORIES = [
    "Credential Access",
    "Lateral Movement",
    "Privilege Escalation",
    "Exfiltration",
    "Initial Access",
    "Insider Threat",
    "Threat Intelligence",
    "Detection",
    "Custom",
]


class ThreatHuntingEngine:
    """
    Manages threat hunting queries, templates, and results.
    """

    def __init__(self, es_client, nl_engine=None):
        self.es = es_client.es
        self.es_client = es_client
        self.nl_engine = nl_engine
        self._ensure_indices()
        self._seed_builtin_hunts()

    def _ensure_indices(self):
        for index in [HUNTS_INDEX, RESULTS_INDEX, IOCS_INDEX]:
            try:
                if not self.es.indices.exists(index=index):
                    self.es.indices.create(index=index, body={
                        "mappings": {
                            "properties": {
                                "hunt_id":     {"type": "keyword"},
                                "name":        {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                                "category":    {"type": "keyword"},
                                "mitre":       {"type": "keyword"},
                                "tags":        {"type": "keyword"},
                                "created_at":  {"type": "date"},
                                "last_run":    {"type": "date"},
                                "run_count":   {"type": "integer"},
                                "last_hits":   {"type": "integer"},
                                "builtin":     {"type": "boolean"},
                                "created_by":  {"type": "keyword"},
                            }
                        }
                    })
                    logger.info(f"Created index: {index}")
            except Exception as e:
                logger.debug(f"Index {index}: {e}")

    def _seed_builtin_hunts(self):
        """Seed built-in hunt templates if not already present."""
        for hunt in BUILTIN_HUNTS:
            try:
                if not self.es.exists(index=HUNTS_INDEX, id=hunt["hunt_id"]):
                    doc = {
                        **hunt,
                        "created_at": datetime.now(timezone.utc).isoformat(),
                        "run_count":  0,
                        "last_hits":  0,
                        "created_by": "system",
                    }
                    self.es.index(index=HUNTS_INDEX, id=hunt["hunt_id"], body=doc)
            except Exception:
                pass

    # ── Hunt CRUD ─────────────────────────────────────────────────────────────

    def create_hunt(self, name: str, description: str, query_nl: str = "",
                    query_es: Dict = None, category: str = "Custom",
                    mitre: List[str] = None, tags: List[str] = None,
                    created_by: str = "analyst") -> Dict:
        """Create a new hunt template."""
        hunt_id = f"hunt-{uuid.uuid4().hex[:12]}"

        # If NL query provided and no ES query, translate it
        if query_nl and not query_es and self.nl_engine:
            try:
                result = self.nl_engine.translate(query_nl)
                query_es = result.get("query", {"match_all": {}})
            except Exception:
                query_es = {"match_all": {}}

        doc = {
            "hunt_id":     hunt_id,
            "name":        name,
            "description": description,
            "category":    category,
            "mitre":       mitre or [],
            "tags":        tags or [],
            "query_nl":    query_nl,
            "query_es":    query_es or {"match_all": {}},
            "builtin":     False,
            "created_by":  created_by,
            "created_at":  datetime.now(timezone.utc).isoformat(),
            "run_count":   0,
            "last_hits":   0,
            "last_run":    None,
        }

        self.es.index(index=HUNTS_INDEX, id=hunt_id, body=doc)
        logger.info(f"Created hunt: {hunt_id} — {name}")
        return doc

    def list_hunts(self, category: str = None, tags: List[str] = None,
                   limit: int = 50) -> List[Dict]:
        """List all saved hunt templates."""
        must = []
        if category:
            must.append({"term": {"category": category}})
        if tags:
            must.append({"terms": {"tags": tags}})

        query = {"bool": {"must": must}} if must else {"match_all": {}}

        try:
            resp = self.es.search(
                index=HUNTS_INDEX,
                body={"query": query, "size": limit, "sort": [{"created_at": "desc"}]}
            )
            return [h["_source"] for h in resp["hits"]["hits"]]
        except Exception as e:
            logger.warning(f"list_hunts failed: {e}")
            return BUILTIN_HUNTS[:limit]

    def get_hunt(self, hunt_id: str) -> Optional[Dict]:
        """Get a specific hunt by ID."""
        try:
            return self.es.get(index=HUNTS_INDEX, id=hunt_id)["_source"]
        except Exception:
            # Check builtins
            for h in BUILTIN_HUNTS:
                if h["hunt_id"] == hunt_id:
                    return h
            return None

    def delete_hunt(self, hunt_id: str) -> bool:
        """Delete a hunt (cannot delete builtins)."""
        hunt = self.get_hunt(hunt_id)
        if not hunt:
            return False
        if hunt.get("builtin"):
            raise ValueError("Cannot delete built-in hunt templates")
        try:
            self.es.delete(index=HUNTS_INDEX, id=hunt_id)
            return True
        except Exception:
            return False

    # ── Hunt Execution ────────────────────────────────────────────────────────

    def run_hunt(self, hunt_id: str, analyst: str = "analyst",
                 limit: int = 200) -> Dict:
        """
        Execute a hunt query and return results.

        Returns:
          hunt_id, name, query_used, hit_count, events, summary, run_at
        """
        hunt = self.get_hunt(hunt_id)
        if not hunt:
            raise ValueError(f"Hunt not found: {hunt_id}")

        query_es = hunt.get("query_es", {"match_all": {}})
        run_at   = datetime.now(timezone.utc).isoformat()

        # Execute query against events index
        try:
            resp = self.es.search(
                index=self.es_client.index_name,
                body={
                    "query": query_es,
                    "size":  limit,
                    "sort":  [{"timestamp": {"order": "desc"}}],
                }
            )
            events = [h["_source"] for h in resp["hits"]["hits"]]
            total  = resp["hits"]["total"]["value"]
        except Exception as e:
            logger.warning(f"Hunt query failed: {e}")
            events = []
            total  = 0

        # Apply severity filter if set
        sev_filter = hunt.get("severity_filter")
        if sev_filter:
            events = [e for e in events if e.get("severity") == sev_filter
                      or e.get("verdict") == sev_filter]

        # Build summary
        summary = self._summarize_results(events, hunt)

        # Store result
        result_id = f"result-{uuid.uuid4().hex[:12]}"
        result_doc = {
            "result_id":  result_id,
            "hunt_id":    hunt_id,
            "hunt_name":  hunt["name"],
            "analyst":    analyst,
            "run_at":     run_at,
            "hit_count":  len(events),
            "total_hits": total,
            "summary":    summary,
            "query_used": query_es,
        }
        try:
            self.es.index(index=RESULTS_INDEX, id=result_id, body=result_doc)
            # Update hunt stats
            self.es.update(
                index=HUNTS_INDEX, id=hunt_id,
                body={"doc": {
                    "last_run":  run_at,
                    "last_hits": len(events),
                    "run_count": hunt.get("run_count", 0) + 1,
                }}
            )
        except Exception as e:
            logger.debug(f"Could not store hunt result: {e}")

        return {
            "result_id":   result_id,
            "hunt_id":     hunt_id,
            "hunt_name":   hunt["name"],
            "category":    hunt.get("category", "Custom"),
            "mitre":       hunt.get("mitre", []),
            "query_used":  query_es,
            "hit_count":   len(events),
            "total_hits":  total,
            "events":      events[:100],  # cap at 100 for response
            "summary":     summary,
            "run_at":      run_at,
            "analyst":     analyst,
        }

    def run_nl_hunt(self, question: str, analyst: str = "analyst",
                    limit: int = 200) -> Dict:
        """
        Run an ad-hoc hunt from a natural language question.
        Does not save the hunt — just executes and returns results.
        """
        if not self.nl_engine:
            return {"error": "NL engine not available", "events": [], "hit_count": 0}

        # Translate NL to ES query
        translation = self.nl_engine.translate(question)
        query_es    = translation.get("query", {"match_all": {}})
        explanation = translation.get("explanation", question)
        method      = translation.get("method", "rule_based")

        run_at = datetime.now(timezone.utc).isoformat()

        try:
            resp = self.es.search(
                index=self.es_client.index_name,
                body={
                    "query": query_es,
                    "size":  limit,
                    "sort":  [{"timestamp": {"order": "desc"}}],
                }
            )
            events = [h["_source"] for h in resp["hits"]["hits"]]
            total  = resp["hits"]["total"]["value"]
        except Exception as e:
            logger.warning(f"NL hunt query failed: {e}")
            events = []
            total  = 0

        summary = self._summarize_results(events, {"name": question, "mitre": []})

        return {
            "question":    question,
            "explanation": explanation,
            "method":      method,
            "query_used":  query_es,
            "hit_count":   len(events),
            "total_hits":  total,
            "events":      events[:100],
            "summary":     summary,
            "run_at":      run_at,
            "analyst":     analyst,
        }

    def _summarize_results(self, events: List[Dict], hunt: Dict) -> Dict:
        """Build a summary of hunt results."""
        if not events:
            return {
                "total": 0,
                "by_severity": {},
                "by_action": {},
                "by_user": {},
                "top_ips": [],
                "verdict": "No matches found",
            }

        from collections import Counter

        by_severity = Counter(e.get("severity", "UNKNOWN") for e in events)
        by_action   = Counter(e.get("action", "unknown") for e in events)
        by_user     = Counter(e.get("user", "unknown") for e in events)
        by_ip       = Counter(e.get("source_ip", "") for e in events if e.get("source_ip"))

        critical_count = by_severity.get("CRITICAL", 0) + by_severity.get("HIGH", 0)

        if critical_count > 10:
            verdict = "HIGH PRIORITY — Multiple critical/high severity matches"
        elif critical_count > 0:
            verdict = f"INVESTIGATE — {critical_count} critical/high severity matches"
        elif len(events) > 50:
            verdict = "REVIEW — High volume of matches"
        else:
            verdict = "LOW PRIORITY — Few matches, likely benign"

        return {
            "total":       len(events),
            "by_severity": dict(by_severity.most_common(5)),
            "by_action":   dict(by_action.most_common(5)),
            "by_user":     dict(by_user.most_common(5)),
            "top_ips":     [ip for ip, _ in by_ip.most_common(5)],
            "verdict":     verdict,
        }

    # ── Hunt Results History ──────────────────────────────────────────────────

    def get_hunt_results(self, hunt_id: str = None, limit: int = 20) -> List[Dict]:
        """Get historical results for a hunt."""
        must = []
        if hunt_id:
            must.append({"term": {"hunt_id": hunt_id}})

        query = {"bool": {"must": must}} if must else {"match_all": {}}

        try:
            resp = self.es.search(
                index=RESULTS_INDEX,
                body={"query": query, "size": limit, "sort": [{"run_at": "desc"}]}
            )
            return [h["_source"] for h in resp["hits"]["hits"]]
        except Exception:
            return []

    # ── IOC Management ────────────────────────────────────────────────────────

    def add_ioc(self, ioc_type: str, value: str, description: str = "",
                severity: str = "HIGH", source: str = "analyst") -> Dict:
        """
        Add an Indicator of Compromise.
        ioc_type: ip, domain, hash, user, email
        """
        ioc_id = f"ioc-{uuid.uuid4().hex[:12]}"
        doc = {
            "ioc_id":      ioc_id,
            "ioc_type":    ioc_type,
            "value":       value,
            "description": description,
            "severity":    severity,
            "source":      source,
            "created_at":  datetime.now(timezone.utc).isoformat(),
            "active":      True,
        }
        self.es.index(index=IOCS_INDEX, id=ioc_id, body=doc)
        return doc

    def match_iocs(self, events: List[Dict]) -> List[Dict]:
        """Match events against known IOCs."""
        try:
            resp = self.es.search(
                index=IOCS_INDEX,
                body={"query": {"term": {"active": True}}, "size": 1000}
            )
            iocs = [h["_source"] for h in resp["hits"]["hits"]]
        except Exception:
            return []

        ip_iocs   = {i["value"] for i in iocs if i["ioc_type"] == "ip"}
        user_iocs = {i["value"] for i in iocs if i["ioc_type"] == "user"}

        matches = []
        for ev in events:
            matched = []
            if ev.get("source_ip") in ip_iocs:
                matched.append({"type": "ip", "value": ev["source_ip"]})
            if ev.get("user") in user_iocs:
                matched.append({"type": "user", "value": ev["user"]})
            if matched:
                matches.append({**ev, "ioc_matches": matched})

        return matches

    def list_iocs(self, ioc_type: str = None, limit: int = 100) -> List[Dict]:
        """List all IOCs."""
        must = [{"term": {"active": True}}]
        if ioc_type:
            must.append({"term": {"ioc_type": ioc_type}})
        try:
            resp = self.es.search(
                index=IOCS_INDEX,
                body={"query": {"bool": {"must": must}}, "size": limit}
            )
            return [h["_source"] for h in resp["hits"]["hits"]]
        except Exception:
            return []

    def get_stats(self) -> Dict:
        """Get hunting statistics."""
        try:
            hunt_count  = self.es.count(index=HUNTS_INDEX)["count"]
            result_count = self.es.count(index=RESULTS_INDEX)["count"]
            ioc_count   = self.es.count(index=IOCS_INDEX)["count"]
        except Exception:
            hunt_count = result_count = ioc_count = 0

        return {
            "total_hunts":   hunt_count,
            "total_runs":    result_count,
            "total_iocs":    ioc_count,
            "categories":    HUNT_CATEGORIES,
            "builtin_count": len(BUILTIN_HUNTS),
        }
