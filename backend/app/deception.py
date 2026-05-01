"""
Deception Technology Engine
============================
Manages honeypot assets (accounts, IPs, files, hostnames).
Any event touching a honeypot = automatic CRITICAL verdict, zero false positives.

"User admin accessed /honeypot/customer_ssn.csv — this file doesn't exist
in production. Guaranteed malicious."

Honeypot types:
  account   — fake user accounts (e.g. svc-honeypot-01, admin-backup)
  ip        — honeypot IP addresses that should never receive traffic
  file      — fake sensitive files (e.g. /honeypot/customer_ssn.csv)
  hostname  — fake internal hostnames

Stored in ES index: deception-assets
Checked at ingest time — matching events get:
  is_honeypot: true
  honeypot_type: account|ip|file|hostname
  honeypot_asset: the specific asset that was touched
  verdict: CRITICAL (overrides ML scoring)
  fidelity_score: 100.0 (guaranteed malicious)

OpenCanary integration:
  OpenCanary webhooks POST to /deception/webhook
  Events are normalized and ingested as honeypot events
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

DECEPTION_INDEX = "deception-assets"

DECEPTION_MAPPING = {
    "mappings": {
        "properties": {
            "asset_id":    {"type": "keyword"},
            "asset_type":  {"type": "keyword"},   # account|ip|file|hostname
            "asset_value": {"type": "keyword"},
            "description": {"type": "text"},
            "active":      {"type": "boolean"},
            "created_at":  {"type": "date"},
            "trigger_count":{"type": "integer"},
            "last_triggered":{"type": "date"},
        }
    }
}

# ── Default honeypot assets (seeded on first run) ─────────────────────────────

DEFAULT_HONEYPOTS = [
    # Fake accounts — should never be used
    {"asset_type": "account", "asset_value": "svc-honeypot-01",    "description": "Honeypot service account"},
    {"asset_type": "account", "asset_value": "admin-backup",        "description": "Fake backup admin account"},
    {"asset_type": "account", "asset_value": "test-admin",          "description": "Fake test admin account"},
    {"asset_type": "account", "asset_value": "honeypot",            "description": "Obvious honeypot account"},
    # Fake files — should never be accessed
    {"asset_type": "file",    "asset_value": "/honeypot/customer_ssn.csv",    "description": "Fake PII file"},
    {"asset_type": "file",    "asset_value": "/honeypot/passwords.txt",        "description": "Fake password file"},
    {"asset_type": "file",    "asset_value": "/honeypot/credit_cards.csv",     "description": "Fake financial data"},
    {"asset_type": "file",    "asset_value": "/honeypot/api_keys.json",        "description": "Fake API keys"},
    {"asset_type": "file",    "asset_value": "C:\\honeypot\\admin_creds.txt",  "description": "Fake Windows credentials"},
    # Fake hostnames — should never receive connections
    {"asset_type": "hostname","asset_value": "honeypot-db-01",      "description": "Fake database server"},
    {"asset_type": "hostname","asset_value": "fake-dc-01",           "description": "Fake domain controller"},
    # Fake IPs — should never receive traffic (use RFC 5737 documentation ranges)
    {"asset_type": "ip",      "asset_value": "192.0.2.100",          "description": "Honeypot IP (TEST-NET-1)"},
    {"asset_type": "ip",      "asset_value": "198.51.100.50",        "description": "Honeypot IP (TEST-NET-2)"},
]


class DeceptionEngine:
    """
    Manages honeypot assets and detects honeypot interactions.
    """

    def __init__(self, es_client):
        self.es = es_client.es
        self._honeypots: Dict[str, Dict] = {}   # value → asset doc (in-memory cache)
        self._ensure_index()
        self._seed_defaults()
        self._load_cache()

    def _ensure_index(self):
        try:
            if not self.es.indices.exists(index=DECEPTION_INDEX):
                self.es.indices.create(index=DECEPTION_INDEX, body=DECEPTION_MAPPING)
                logger.info(f"Created deception index: {DECEPTION_INDEX}")
        except Exception as e:
            logger.warning(f"Could not create deception index: {e}")

    def _seed_defaults(self):
        """Seed default honeypot assets if index is empty."""
        try:
            count = self.es.count(index=DECEPTION_INDEX)["count"]
            if count == 0:
                for i, hp in enumerate(DEFAULT_HONEYPOTS):
                    self.es.index(
                        index=DECEPTION_INDEX,
                        id=f"default-{i}",
                        body={
                            **hp,
                            "asset_id":     f"default-{i}",
                            "active":       True,
                            "created_at":   datetime.now(timezone.utc).isoformat(),
                            "trigger_count":0,
                        }
                    )
                logger.info(f"Seeded {len(DEFAULT_HONEYPOTS)} default honeypot assets")
        except Exception as e:
            logger.warning(f"Could not seed honeypots: {e}")

    def _load_cache(self):
        """Load all active honeypots into memory."""
        try:
            result = self.es.search(
                index=DECEPTION_INDEX,
                body={"query": {"term": {"active": True}}, "size": 500}
            )
            for hit in result["hits"]["hits"]:
                doc = hit["_source"]
                val = doc.get("asset_value", "").lower()
                self._honeypots[val] = doc
            logger.info(f"Deception cache: {len(self._honeypots)} active honeypots")
        except Exception as e:
            logger.warning(f"Could not load deception cache: {e}")

    # ── Detection ─────────────────────────────────────────────────────────────

    def check_event(self, event: Dict) -> Optional[Dict]:
        """
        Check if an event touches any honeypot asset.
        Returns the matching honeypot doc, or None if clean.
        """
        # Check user/account
        user = str(event.get("user", "") or "").lower()
        if user and user in self._honeypots:
            return self._honeypots[user]

        # Check source IP
        ip = str(event.get("source_ip", "") or "")
        if ip and ip in self._honeypots:
            return self._honeypots[ip]

        # Check hostname
        host = str(event.get("hostname", "") or "").lower()
        if host and host in self._honeypots:
            return self._honeypots[host]

        # Check resource_accessed (file paths)
        resource = str(event.get("resource_accessed", "") or "").lower()
        if resource:
            for hp_val, hp_doc in self._honeypots.items():
                if hp_doc.get("asset_type") == "file" and hp_val in resource:
                    return hp_doc

        # Check raw_log for any honeypot value
        raw = str(event.get("raw_log", "") or "").lower()
        if raw:
            for hp_val, hp_doc in self._honeypots.items():
                if len(hp_val) > 5 and hp_val in raw:
                    return hp_doc

        return None

    def enrich_events(self, events: List[Dict]) -> List[Dict]:
        """
        Check all events against honeypot assets.
        Matching events get is_honeypot=True, verdict=CRITICAL, fidelity=100.
        """
        enriched = []
        triggered = 0
        for event in events:
            hp = self.check_event(event)
            if hp:
                event["is_honeypot"]    = True
                event["honeypot_type"]  = hp.get("asset_type", "unknown")
                event["honeypot_asset"] = hp.get("asset_value", "")
                event["honeypot_desc"]  = hp.get("description", "")
                # Override verdict — guaranteed malicious
                event["verdict"]        = "CRITICAL"
                event["fidelity_score"] = 100.0
                event["anomaly_score"]  = 100.0
                # Update trigger count in ES (async, best-effort)
                try:
                    self.es.update(
                        index=DECEPTION_INDEX,
                        id=hp.get("asset_id", ""),
                        body={"script": {
                            "source": "ctx._source.trigger_count += 1; ctx._source.last_triggered = params.ts",
                            "params": {"ts": datetime.now(timezone.utc).isoformat()}
                        }}
                    )
                except Exception:
                    pass
                triggered += 1
                logger.warning(
                    f"HONEYPOT TRIGGERED: {hp['asset_type']} '{hp['asset_value']}' "
                    f"by user={event.get('user')} ip={event.get('source_ip')}"
                )
            else:
                event["is_honeypot"] = False
            enriched.append(event)

        if triggered:
            logger.warning(f"Deception: {triggered} honeypot event(s) detected in batch")
        return enriched

    # ── Management ────────────────────────────────────────────────────────────

    def add_honeypot(self, asset_type: str, asset_value: str, description: str = "") -> Dict:
        """Add a new honeypot asset."""
        import uuid
        asset_id = str(uuid.uuid4())[:16]
        doc = {
            "asset_id":      asset_id,
            "asset_type":    asset_type,
            "asset_value":   asset_value,
            "description":   description,
            "active":        True,
            "created_at":    datetime.now(timezone.utc).isoformat(),
            "trigger_count": 0,
        }
        try:
            self.es.index(index=DECEPTION_INDEX, id=asset_id, body=doc)
            self._honeypots[asset_value.lower()] = doc
            logger.info(f"Added honeypot: {asset_type} '{asset_value}'")
        except Exception as e:
            logger.error(f"Could not add honeypot: {e}")
        return doc

    def deactivate_honeypot(self, asset_id: str) -> bool:
        try:
            self.es.update(index=DECEPTION_INDEX, id=asset_id, body={"doc": {"active": False}})
            # Remove from cache
            self._honeypots = {k: v for k, v in self._honeypots.items() if v.get("asset_id") != asset_id}
            return True
        except Exception:
            return False

    def list_honeypots(self, active_only: bool = True) -> List[Dict]:
        try:
            query = {"term": {"active": True}} if active_only else {"match_all": {}}
            result = self.es.search(
                index=DECEPTION_INDEX,
                body={"query": query, "sort": [{"trigger_count": "desc"}], "size": 200}
            )
            return [h["_source"] for h in result["hits"]["hits"]]
        except Exception:
            return []

    def get_stats(self) -> Dict:
        try:
            result = self.es.search(
                index=DECEPTION_INDEX,
                body={
                    "size": 0,
                    "aggs": {
                        "total":        {"value_count": {"field": "asset_id"}},
                        "active":       {"filter": {"term": {"active": True}}},
                        "by_type":      {"terms": {"field": "asset_type", "size": 10}},
                        "total_triggers":{"sum": {"field": "trigger_count"}},
                    }
                }
            )
            aggs = result["aggregations"]
            return {
                "total_honeypots":  aggs["total"]["value"],
                "active_honeypots": aggs["active"]["doc_count"],
                "by_type":          {b["key"]: b["doc_count"] for b in aggs["by_type"]["buckets"]},
                "total_triggers":   int(aggs["total_triggers"]["value"] or 0),
            }
        except Exception:
            return {"total_honeypots": 0, "active_honeypots": 0}

    # ── OpenCanary webhook handler ────────────────────────────────────────────

    def parse_opencanary_event(self, payload: Dict) -> Optional[Dict]:
        """
        Parse an OpenCanary webhook payload into a RiskFusion event.
        OpenCanary sends JSON with: dst_host, dst_port, src_host, src_port,
        logtype, logdata, utctime, node_id
        """
        try:
            logtype  = payload.get("logtype", 0)
            src_ip   = payload.get("src_host", "")
            dst_host = payload.get("dst_host", "")
            utctime  = payload.get("utctime", datetime.now(timezone.utc).isoformat())
            logdata  = payload.get("logdata", {})

            # Map OpenCanary log types to actions
            action_map = {
                1000: "ssh_login",          # SSH login attempt
                1001: "ssh_new_connection",
                2000: "http_access",        # HTTP canary
                3000: "ftp_login",
                4000: "telnet_login",
                5000: "smb_access",         # SMB file canary
                6000: "vnc_login",
                7000: "mysql_login",
                8000: "mssql_login",
                9000: "rdp_login",
                10000:"snmp_request",
                11000:"ntp_request",
                12000:"tftp_request",
                13000:"http_proxy_request",
                14000:"git_clone",
                15000:"redis_command",
                16000:"tcp_banner",
                17000:"sip_request",
                18000:"port_scan",
            }

            action = action_map.get(logtype, f"canary_event_{logtype}")
            user   = logdata.get("USERNAME", logdata.get("username", "unknown"))

            import uuid
            return {
                "event_id":        str(uuid.uuid4()),
                "timestamp":       utctime,
                "source_type":     "honeypot",
                "action":          action,
                "user":            user,
                "source_ip":       src_ip,
                "hostname":        dst_host,
                "severity":        "CRITICAL",
                "outcome":         "honeypot_trigger",
                "raw_log":         f"OpenCanary: {action} from {src_ip} to {dst_host} | {logdata}",
                "is_honeypot":     True,
                "honeypot_type":   "opencanary",
                "honeypot_asset":  dst_host,
                "verdict":         "CRITICAL",
                "fidelity_score":  100.0,
                "anomaly_score":   100.0,
            }
        except Exception as e:
            logger.error(f"OpenCanary parse error: {e}")
            return None
