"""
Incident Correlation Engine
============================
Groups raw ES events into parent "incident" records by detecting:

1. Shared source IP across multiple users (lateral movement indicator)
2. Kill-chain patterns: recon → exploit → lateral → exfil
3. Time-windowed event clusters per user/IP

Kill-chain stages (MITRE-aligned):
  RECON      → failed_login, after_hours_login, unauthorized_access
  EXPLOIT    → privilege_escalation, login (after recon)
  LATERAL    → lateral_movement
  EXFIL      → data_export, bulk_query

A correlated incident is stored in ES index: correlated-incidents
Each incident links child event IDs and carries:
  - incident_id       UUID
  - title             human-readable summary
  - severity          CRITICAL / HIGH / MEDIUM / LOW
  - kill_chain_stage  highest stage reached
  - kill_chain_path   ordered list of stages detected
  - affected_users    list of users involved
  - source_ips        list of IPs involved
  - event_ids         list of child event IDs
  - event_count       total events
  - start_time        earliest event timestamp
  - end_time          latest event timestamp
  - duration_minutes  span of the incident
  - fidelity_score    avg fidelity of child events
  - mitre_techniques  unique MITRE IDs seen
  - created_at        when this incident was created
  - status            open / investigating / contained / resolved
"""

from __future__ import annotations

import hashlib
import logging
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

INCIDENTS_INDEX = "correlated-incidents"

INCIDENTS_MAPPING = {
    "mappings": {
        "properties": {
            "incident_id":       {"type": "keyword"},
            "title":             {"type": "text"},
            "severity":          {"type": "keyword"},
            "kill_chain_stage":  {"type": "keyword"},
            "kill_chain_path":   {"type": "keyword"},
            "affected_users":    {"type": "keyword"},
            "source_ips":        {"type": "keyword"},
            "event_ids":         {"type": "keyword"},
            "event_count":       {"type": "integer"},
            "start_time":        {"type": "date"},
            "end_time":          {"type": "date"},
            "duration_minutes":  {"type": "float"},
            "fidelity_score":    {"type": "float"},
            "mitre_techniques":  {"type": "keyword"},
            "created_at":        {"type": "date"},
            "status":            {"type": "keyword"},
            # ── Upgrade 5: Triage fields ──────────────────────────────────────
            "triage_queue":      {"type": "keyword"},   # senior / mid / junior / suppressed
            "triage_reason":     {"type": "text"},
            "assigned_to":       {"type": "keyword"},
            "sla_deadline":      {"type": "date"},
            "sla_breached":      {"type": "boolean"},
            "resolved_at":       {"type": "date"},
            "mttr_minutes":      {"type": "float"},     # mean time to resolve
            "acknowledged_at":   {"type": "date"},
            "acknowledged_by":   {"type": "keyword"},
            "priority_score":    {"type": "float"},     # computed routing score
        }
    }
}

# ── Kill-chain stage mapping ──────────────────────────────────────────────────

STAGE_MAP: Dict[str, str] = {
    "failed_login":        "RECON",
    "after_hours_login":   "RECON",
    "unauthorized_access": "RECON",
    "login":               "EXPLOIT",
    "privilege_escalation":"EXPLOIT",
    "lateral_movement":    "LATERAL",
    "data_export":         "EXFIL",
    "bulk_query":          "EXFIL",
    "file_access":         "EXFIL",
    "query_db":            "EXFIL",
}

STAGE_ORDER = ["RECON", "EXPLOIT", "LATERAL", "EXFIL"]
STAGE_SEVERITY = {
    "EXFIL":   "CRITICAL",
    "LATERAL": "HIGH",
    "EXPLOIT": "HIGH",
    "RECON":   "MEDIUM",
}


def _stage_rank(stage: str) -> int:
    try:
        return STAGE_ORDER.index(stage)
    except ValueError:
        return -1


def _highest_stage(stages: List[str]) -> str:
    ranked = sorted(stages, key=_stage_rank, reverse=True)
    return ranked[0] if ranked else "RECON"


def _parse_ts(ts) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _incident_id(event_ids: List[str]) -> str:
    """Deterministic ID based on sorted event IDs."""
    key = ",".join(sorted(event_ids))
    return hashlib.sha256(key.encode()).hexdigest()[:32]


def _build_title(users: List[str], ips: List[str], kill_chain_path: List[str], stage: str) -> str:
    user_str = users[0] if len(users) == 1 else f"{len(users)} users"
    ip_str   = ips[0]   if len(ips)   == 1 else f"{len(ips)} IPs"
    path_str = " → ".join(kill_chain_path) if kill_chain_path else stage
    return f"{path_str} · {user_str} from {ip_str}"


# ── Main engine ───────────────────────────────────────────────────────────────

class CorrelationEngine:

    def __init__(self, es_client):
        self.es = es_client.es
        self._ensure_index()

    def _ensure_index(self):
        try:
            if not self.es.indices.exists(index=INCIDENTS_INDEX):
                self.es.indices.create(index=INCIDENTS_INDEX, body=INCIDENTS_MAPPING)
                logger.info(f"Created correlated-incidents index")
        except Exception as e:
            logger.warning(f"Could not create incidents index: {e}")

    # ── Correlation logic ─────────────────────────────────────────────────────

    def correlate(
        self,
        events: List[Dict],
        time_window_minutes: int = 60,
    ) -> List[Dict]:
        """
        Run full correlation on a list of events.
        Returns list of correlated incident dicts (not yet saved to ES).
        """
        if not events:
            return []

        # Sort by timestamp
        def ts_key(e):
            t = _parse_ts(e.get("timestamp"))
            return t or datetime.min.replace(tzinfo=timezone.utc)

        events_sorted = sorted(events, key=ts_key)

        incidents: List[Dict] = []

        # ── Pass 1: Group by source_ip (cross-user correlation) ───────────────
        ip_groups: Dict[str, List[Dict]] = defaultdict(list)
        for ev in events_sorted:
            ip = ev.get("source_ip")
            if ip:
                ip_groups[ip].append(ev)

        # IPs that touched multiple users are suspicious
        cross_user_ips = {
            ip: evs for ip, evs in ip_groups.items()
            if len({e.get("user") for e in evs if e.get("user")}) > 1
        }

        processed_event_ids: Set[str] = set()

        for ip, ip_events in cross_user_ips.items():
            inc = self._build_incident(ip_events, time_window_minutes, source="cross_user_ip")
            if inc:
                incidents.append(inc)
                processed_event_ids.update(inc["event_ids"])

        # ── Pass 2: Kill-chain detection per user ─────────────────────────────
        user_groups: Dict[str, List[Dict]] = defaultdict(list)
        for ev in events_sorted:
            user = ev.get("user")
            if user:
                user_groups[user].append(ev)

        for user, user_events in user_groups.items():
            # Split into time windows
            windows = self._split_time_windows(user_events, time_window_minutes)
            for window in windows:
                stages = [STAGE_MAP.get(e.get("action", ""), None) for e in window]
                stages = [s for s in stages if s]
                unique_stages = list(dict.fromkeys(stages))  # ordered, deduped

                # Only create incident if we see a kill-chain progression
                if len(unique_stages) >= 2 or _highest_stage(unique_stages) in ("LATERAL", "EXFIL"):
                    # Skip if all events already covered by cross-user incident
                    new_ids = [e.get("event_id") for e in window if e.get("event_id") not in processed_event_ids]
                    if not new_ids:
                        continue
                    inc = self._build_incident(window, time_window_minutes, source="kill_chain")
                    if inc:
                        incidents.append(inc)
                        processed_event_ids.update(inc["event_ids"])

        # ── Pass 3: High-fidelity singletons not yet correlated ───────────────
        for ev in events_sorted:
            eid = ev.get("event_id")
            if eid in processed_event_ids:
                continue
            fidelity = float(ev.get("fidelity_score", 0))
            verdict  = str(ev.get("verdict", ""))
            if fidelity >= 75 or verdict == "CRITICAL":
                inc = self._build_incident([ev], time_window_minutes, source="high_fidelity")
                if inc:
                    incidents.append(inc)
                    processed_event_ids.add(eid)

        logger.info(f"Correlation: {len(incidents)} incidents from {len(events)} events")
        return incidents

    def _split_time_windows(self, events: List[Dict], window_minutes: int) -> List[List[Dict]]:
        """Split a user's events into time-contiguous windows."""
        if not events:
            return []
        windows: List[List[Dict]] = []
        current: List[Dict] = [events[0]]
        for ev in events[1:]:
            last_ts = _parse_ts(current[-1].get("timestamp"))
            curr_ts = _parse_ts(ev.get("timestamp"))
            if last_ts and curr_ts:
                gap = (curr_ts - last_ts).total_seconds() / 60
                if gap > window_minutes:
                    windows.append(current)
                    current = []
            current.append(ev)
        if current:
            windows.append(current)
        return windows

    def _build_incident(
        self,
        events: List[Dict],
        time_window_minutes: int,
        source: str = "generic",
    ) -> Optional[Dict]:
        if not events:
            return None

        event_ids    = [str(e.get("event_id", "")) for e in events if e.get("event_id")]
        users        = list({str(e.get("user", "")) for e in events if e.get("user")})
        ips          = list({str(e.get("source_ip", "")) for e in events if e.get("source_ip")})
        mitre_ids    = list({str(e.get("mitre_technique", "")) for e in events if e.get("mitre_technique") and e.get("mitre_technique") != "T0000"})
        actions      = [e.get("action", "") for e in events]
        stages       = [STAGE_MAP.get(a, None) for a in actions]
        stages       = [s for s in stages if s]
        unique_stages= list(dict.fromkeys(stages))
        top_stage    = _highest_stage(unique_stages) if unique_stages else "RECON"

        timestamps   = [_parse_ts(e.get("timestamp")) for e in events]
        timestamps   = [t for t in timestamps if t]
        start_time   = min(timestamps) if timestamps else datetime.now(timezone.utc)
        end_time     = max(timestamps) if timestamps else datetime.now(timezone.utc)
        duration_min = (end_time - start_time).total_seconds() / 60

        fidelity_vals = [float(e.get("fidelity_score", 0)) for e in events if e.get("fidelity_score")]
        avg_fidelity  = sum(fidelity_vals) / len(fidelity_vals) if fidelity_vals else 0.0

        severity = STAGE_SEVERITY.get(top_stage, "MEDIUM")
        # Upgrade severity if cross-user or high fidelity
        if source == "cross_user_ip" and severity != "CRITICAL":
            severity = "HIGH"
        if avg_fidelity >= 75:
            severity = "CRITICAL"

        inc_id = _incident_id(event_ids)
        title  = _build_title(users, ips, unique_stages, top_stage)

        return {
            "incident_id":      inc_id,
            "title":            title,
            "severity":         severity,
            "kill_chain_stage": top_stage,
            "kill_chain_path":  unique_stages,
            "affected_users":   users,
            "source_ips":       ips,
            "event_ids":        event_ids,
            "event_count":      len(events),
            "start_time":       start_time.isoformat(),
            "end_time":         end_time.isoformat(),
            "duration_minutes": round(duration_min, 1),
            "fidelity_score":   round(avg_fidelity, 1),
            "mitre_techniques": mitre_ids,
            "created_at":       datetime.now(timezone.utc).isoformat(),
            "status":           "open",
            "correlation_source": source,
        }

    # ── ES persistence ────────────────────────────────────────────────────────

    def save_incidents(self, incidents: List[Dict]) -> int:
        """Upsert correlated incidents into ES. Returns count saved."""
        if not incidents:
            return 0
        saved = 0
        for inc in incidents:
            try:
                self.es.index(
                    index=INCIDENTS_INDEX,
                    id=inc["incident_id"],
                    body=inc,
                )
                saved += 1
            except Exception as e:
                logger.warning(f"Could not save incident {inc.get('incident_id')}: {e}")
        return saved

    def get_incidents(
        self,
        limit: int = 100,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        kill_chain_stage: Optional[str] = None,
    ) -> List[Dict]:
        must = []
        if severity:
            must.append({"term": {"severity": severity.upper()}})
        if status:
            must.append({"term": {"status": status}})
        if kill_chain_stage:
            must.append({"term": {"kill_chain_stage": kill_chain_stage.upper()}})

        query = {"bool": {"must": must}} if must else {"match_all": {}}
        try:
            result = self.es.search(
                index=INCIDENTS_INDEX,
                body={
                    "query": query,
                    "sort": [{"fidelity_score": "desc"}, {"created_at": "desc"}],
                    "size": limit,
                }
            )
            return [h["_source"] for h in result["hits"]["hits"]]
        except Exception as e:
            logger.error(f"get_incidents error: {e}")
            return []

    def get_incident(self, incident_id: str) -> Optional[Dict]:
        try:
            r = self.es.get(index=INCIDENTS_INDEX, id=incident_id)
            return r["_source"]
        except Exception:
            return None

    def update_incident_status(self, incident_id: str, status: str) -> bool:
        try:
            self.es.update(
                index=INCIDENTS_INDEX,
                id=incident_id,
                body={"doc": {"status": status}}
            )
            return True
        except Exception:
            return False

    def get_stats(self) -> Dict:
        try:
            result = self.es.search(
                index=INCIDENTS_INDEX,
                body={
                    "size": 0,
                    "aggs": {
                        "by_severity":    {"terms": {"field": "severity"}},
                        "by_stage":       {"terms": {"field": "kill_chain_stage"}},
                        "by_status":      {"terms": {"field": "status"}},
                        "avg_fidelity":   {"avg":   {"field": "fidelity_score"}},
                        "avg_duration":   {"avg":   {"field": "duration_minutes"}},
                    }
                }
            )
            aggs = result["aggregations"]
            return {
                "total":       result["hits"]["total"]["value"],
                "by_severity": {b["key"]: b["doc_count"] for b in aggs["by_severity"]["buckets"]},
                "by_stage":    {b["key"]: b["doc_count"] for b in aggs["by_stage"]["buckets"]},
                "by_status":   {b["key"]: b["doc_count"] for b in aggs["by_status"]["buckets"]},
                "avg_fidelity":  round(aggs["avg_fidelity"]["value"] or 0, 1),
                "avg_duration_minutes": round(aggs["avg_duration"]["value"] or 0, 1),
            }
        except Exception:
            return {"total": 0}


# ===========================================================================
# Upgrade 5 — Smart Triage Engine
# ===========================================================================

# SLA deadlines by queue (hours from incident creation)
SLA_HOURS = {
    "senior":     1,    # CRITICAL/EXFIL — 1 hour
    "mid":        4,    # HIGH — 4 hours
    "junior":     24,   # MEDIUM — 24 hours
    "suppressed": 168,  # LOW — weekly digest
}

# Analyst pool (in production, load from a users store)
DEFAULT_ANALYSTS = {
    "senior": ["senior-analyst-1", "senior-analyst-2"],
    "mid":    ["mid-analyst-1",    "mid-analyst-2"],
    "junior": ["junior-analyst-1", "junior-analyst-2"],
}


class TriageEngine:
    """
    Routes incidents to the right analyst queue based on severity,
    kill-chain stage, fidelity, and context signals.

    Queues:
      senior    — CRITICAL or EXFIL reached, fidelity ≥ 75
      mid       — HIGH severity, new user/IP, fidelity 50-75
      junior    — MEDIUM severity, known pattern, fidelity 25-50
      suppressed— LOW severity, fidelity < 25 → weekly digest only
    """

    def __init__(self, es_client):
        self.es    = es_client.es
        self.index = INCIDENTS_INDEX

    # ── Routing logic ─────────────────────────────────────────────────────────

    def route(self, incident: Dict) -> Dict:
        """
        Compute triage routing for an incident.
        Returns dict with: triage_queue, triage_reason, priority_score,
                           sla_deadline, assigned_to
        """
        severity    = incident.get("severity", "LOW")
        stage       = incident.get("kill_chain_stage", "RECON")
        fidelity    = float(incident.get("fidelity_score", 0))
        kill_chain  = incident.get("kill_chain_path", [])
        event_count = int(incident.get("event_count", 1))
        users       = incident.get("affected_users", [])
        created_at  = incident.get("created_at", datetime.now(timezone.utc).isoformat())

        # ── Priority score (0-100) ────────────────────────────────────────────
        priority = 0.0
        priority += fidelity * 0.40                          # fidelity weight
        priority += {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 0}.get(severity, 0)
        priority += {"EXFIL": 20, "LATERAL": 15, "EXPLOIT": 10, "RECON": 5}.get(stage, 0)
        priority += min(event_count * 0.5, 10)               # more events = higher priority
        priority += len(users) * 2                           # cross-user = higher priority
        priority = min(round(priority, 1), 100.0)

        # ── Queue routing rules ───────────────────────────────────────────────
        reasons = []

        if severity == "CRITICAL" or stage == "EXFIL" or fidelity >= 75:
            queue = "senior"
            if severity == "CRITICAL": reasons.append("CRITICAL severity")
            if stage == "EXFIL":       reasons.append("exfiltration stage reached")
            if fidelity >= 75:         reasons.append(f"high fidelity ({fidelity:.0f}/100)")

        elif severity == "HIGH" or (len(kill_chain) >= 2 and fidelity >= 50):
            queue = "mid"
            if severity == "HIGH":     reasons.append("HIGH severity")
            if len(kill_chain) >= 2:   reasons.append(f"kill-chain progression ({' → '.join(kill_chain)})")
            if len(users) > 1:         reasons.append(f"{len(users)} users affected")

        elif severity == "MEDIUM" or fidelity >= 25:
            queue = "junior"
            if severity == "MEDIUM":   reasons.append("MEDIUM severity")
            reasons.append("known attack pattern")

        else:
            queue = "suppressed"
            reasons.append(f"low fidelity ({fidelity:.0f}/100) — auto-suppressed")

        # ── SLA deadline ──────────────────────────────────────────────────────
        try:
            created_dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
        except Exception:
            created_dt = datetime.now(timezone.utc)

        sla_hours    = SLA_HOURS.get(queue, 24)
        sla_deadline = (created_dt + timedelta(hours=sla_hours)).isoformat()

        return {
            "triage_queue":   queue,
            "triage_reason":  "; ".join(reasons),
            "priority_score": priority,
            "sla_deadline":   sla_deadline,
            "sla_breached":   False,
            "assigned_to":    None,
            "resolved_at":    None,
            "mttr_minutes":   None,
        }

    def triage_incident(self, incident: Dict) -> Dict:
        """Apply triage routing to an incident and return the enriched dict."""
        triage = self.route(incident)
        return {**incident, **triage}

    def triage_all(self, incidents: List[Dict]) -> List[Dict]:
        """Triage a list of incidents."""
        return [self.triage_incident(inc) for inc in incidents]

    # ── SLA breach check ──────────────────────────────────────────────────────

    def check_sla_breaches(self) -> int:
        """
        Scan all open incidents and mark SLA breaches.
        Returns count of newly breached incidents.
        """
        now = datetime.now(timezone.utc)
        try:
            result = self.es.search(
                index=self.index,
                body={
                    "query": {
                        "bool": {
                            "must": [
                                {"terms": {"status": ["open", "investigating"]}},
                                {"term":  {"sla_breached": False}},
                                {"range": {"sla_deadline": {"lt": now.isoformat()}}}
                            ]
                        }
                    },
                    "size": 500,
                }
            )
            breached = [h["_source"] for h in result["hits"]["hits"]]
            for inc in breached:
                self.es.update(
                    index=self.index,
                    id=inc["incident_id"],
                    body={"doc": {"sla_breached": True}}
                )
            if breached:
                logger.warning(f"Triage: {len(breached)} SLA breaches marked")
            return len(breached)
        except Exception as e:
            logger.error(f"SLA check error: {e}")
            return 0

    # ── Assignment ────────────────────────────────────────────────────────────

    def assign(self, incident_id: str, analyst: str) -> bool:
        """Assign an incident to an analyst."""
        try:
            self.es.update(
                index=self.index,
                id=incident_id,
                body={"doc": {
                    "assigned_to":     analyst,
                    "acknowledged_at": datetime.now(timezone.utc).isoformat(),
                    "acknowledged_by": analyst,
                    "status":          "investigating",
                }}
            )
            return True
        except Exception as e:
            logger.error(f"Assign error: {e}")
            return False

    def resolve(self, incident_id: str, analyst: str) -> Dict:
        """Mark incident as resolved and compute MTTR."""
        try:
            inc = self.es.get(index=self.index, id=incident_id)["_source"]
            created_at  = inc.get("created_at", datetime.now(timezone.utc).isoformat())
            resolved_at = datetime.now(timezone.utc)

            try:
                created_dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                mttr = (resolved_at - created_dt).total_seconds() / 60
            except Exception:
                mttr = None

            self.es.update(
                index=self.index,
                id=incident_id,
                body={"doc": {
                    "status":      "resolved",
                    "resolved_at": resolved_at.isoformat(),
                    "mttr_minutes":round(mttr, 1) if mttr else None,
                    "assigned_to": analyst,
                }}
            )
            return {"resolved": True, "mttr_minutes": mttr}
        except Exception as e:
            logger.error(f"Resolve error: {e}")
            return {"resolved": False}

    # ── Queue stats ───────────────────────────────────────────────────────────

    def get_queue_stats(self) -> Dict:
        """Return counts per queue, SLA breach count, and MTTR stats."""
        try:
            result = self.es.search(
                index=self.index,
                body={
                    "size": 0,
                    "aggs": {
                        "by_queue":    {"terms": {"field": "triage_queue", "size": 10}},
                        "by_analyst":  {"terms": {"field": "assigned_to",  "size": 20}},
                        "sla_breached":{"filter": {"term": {"sla_breached": True}}},
                        "unassigned":  {"filter": {"bool": {"must_not": [{"exists": {"field": "assigned_to"}}]}}},
                        "avg_mttr":    {"avg":    {"field": "mttr_minutes"}},
                        "by_status":   {"terms":  {"field": "status", "size": 6}},
                    }
                }
            )
            aggs = result["aggregations"]
            return {
                "total":        result["hits"]["total"]["value"],
                "by_queue":     {b["key"]: b["doc_count"] for b in aggs["by_queue"]["buckets"]},
                "by_analyst":   {b["key"]: b["doc_count"] for b in aggs["by_analyst"]["buckets"]},
                "sla_breached": aggs["sla_breached"]["doc_count"],
                "unassigned":   aggs["unassigned"]["doc_count"],
                "avg_mttr_minutes": round(aggs["avg_mttr"]["value"] or 0, 1),
                "by_status":    {b["key"]: b["doc_count"] for b in aggs["by_status"]["buckets"]},
            }
        except Exception:
            return {"total": 0, "by_queue": {}, "sla_breached": 0}

    def get_queue(
        self,
        queue: str,
        status: Optional[str] = None,
        assigned_to: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict]:
        """Get incidents for a specific queue."""
        must = [{"term": {"triage_queue": queue}}]
        if status:
            must.append({"term": {"status": status}})
        if assigned_to:
            must.append({"term": {"assigned_to": assigned_to}})

        try:
            result = self.es.search(
                index=self.index,
                body={
                    "query": {"bool": {"must": must}},
                    "sort":  [{"priority_score": "desc"}, {"sla_deadline": "asc"}],
                    "size":  limit,
                }
            )
            return [h["_source"] for h in result["hits"]["hits"]]
        except Exception:
            return []

    def get_analyst_workload(self) -> List[Dict]:
        """Return per-analyst incident counts and avg MTTR."""
        try:
            result = self.es.search(
                index=self.index,
                body={
                    "size": 0,
                    "aggs": {
                        "analysts": {
                            "terms": {"field": "assigned_to", "size": 50},
                            "aggs": {
                                "open":     {"filter": {"terms": {"status": ["open", "investigating"]}}},
                                "resolved": {"filter": {"term":  {"status": "resolved"}}},
                                "breached": {"filter": {"term":  {"sla_breached": True}}},
                                "avg_mttr": {"avg":    {"field": "mttr_minutes"}},
                            }
                        }
                    }
                }
            )
            workload = []
            for b in result["aggregations"]["analysts"]["buckets"]:
                workload.append({
                    "analyst":      b["key"],
                    "open":         b["open"]["doc_count"],
                    "resolved":     b["resolved"]["doc_count"],
                    "sla_breached": b["breached"]["doc_count"],
                    "avg_mttr":     round(b["avg_mttr"]["value"] or 0, 1),
                    "total":        b["doc_count"],
                })
            return sorted(workload, key=lambda x: -x["open"])
        except Exception:
            return []
