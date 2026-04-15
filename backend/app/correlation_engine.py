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
