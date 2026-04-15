"""
Threat Intelligence Engine
==========================
Enriches source IPs with threat data from AbuseIPDB.
Results are cached in Elasticsearch (index: threat-intel-cache) with a 24h TTL
so the same IP is never looked up twice in a day.

Fields added to each event:
  threat_score        int   0-100 (AbuseIPDB confidence score)
  threat_country      str   ISO country code  e.g. "CN"
  threat_isp          str   ISP / org name
  threat_is_malicious bool  True if score >= threshold (default 25)
  threat_reports      int   total abuse reports
  threat_source       str   "abuseipdb" | "cache" | "private" | "unavailable"
  threat_last_checked str   ISO timestamp

Set ABUSEIPDB_API_KEY in .env to enable live lookups.
Without a key the engine still classifies private/reserved IPs and
returns a neutral score for public IPs.
"""

from __future__ import annotations

import ipaddress
import logging
import os
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional

import requests as _requests

logger = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────

ABUSEIPDB_KEY       = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_URL       = "https://api.abuseipdb.com/api/v2/check"
CACHE_INDEX         = "threat-intel-cache"
CACHE_TTL_HOURS     = 24
MALICIOUS_THRESHOLD = int(os.getenv("THREAT_MALICIOUS_THRESHOLD", "25"))
REQUEST_TIMEOUT     = 5   # seconds per lookup

# ── Private / reserved ranges (never looked up) ───────────────────────────────

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

CACHE_MAPPING = {
    "mappings": {
        "properties": {
            "ip":           {"type": "ip"},
            "threat_score": {"type": "integer"},
            "country":      {"type": "keyword"},
            "isp":          {"type": "keyword"},
            "is_malicious": {"type": "boolean"},
            "reports":      {"type": "integer"},
            "source":       {"type": "keyword"},
            "checked_at":   {"type": "date"},
            "expires_at":   {"type": "date"},
        }
    }
}


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


class ThreatIntelEngine:
    """
    Enriches IPs with threat intelligence.
    Uses ES as a persistent cache to avoid redundant API calls.
    """

    def __init__(self, es_client):
        self.es = es_client.es
        self._mem_cache: Dict[str, Dict] = {}   # in-process cache (current run)
        self._ensure_index()
        if ABUSEIPDB_KEY:
            logger.info("ThreatIntelEngine: AbuseIPDB key configured — live lookups enabled")
        else:
            logger.warning("ThreatIntelEngine: No ABUSEIPDB_API_KEY — set it in .env for live lookups")

    # ── Index ─────────────────────────────────────────────────────────────────

    def _ensure_index(self):
        try:
            if not self.es.indices.exists(index=CACHE_INDEX):
                self.es.indices.create(index=CACHE_INDEX, body=CACHE_MAPPING)
                logger.info(f"Created threat intel cache index: {CACHE_INDEX}")
        except Exception as e:
            logger.warning(f"Could not create threat intel index: {e}")

    # ── Cache ─────────────────────────────────────────────────────────────────

    def _get_cached(self, ip: str) -> Optional[Dict]:
        # Check in-process memory first
        if ip in self._mem_cache:
            return self._mem_cache[ip]
        # Check ES cache
        try:
            result = self.es.get(index=CACHE_INDEX, id=ip)
            doc = result["_source"]
            # Check TTL
            expires = datetime.fromisoformat(doc["expires_at"].replace("Z", "+00:00"))
            if datetime.now(timezone.utc) < expires:
                self._mem_cache[ip] = doc
                return doc
        except Exception:
            pass
        return None

    def _save_cache(self, ip: str, data: Dict):
        now = datetime.now(timezone.utc)
        doc = {
            **data,
            "ip":         ip,
            "checked_at": now.isoformat(),
            "expires_at": (now + timedelta(hours=CACHE_TTL_HOURS)).isoformat(),
        }
        self._mem_cache[ip] = doc
        try:
            self.es.index(index=CACHE_INDEX, id=ip, body=doc)
        except Exception as e:
            logger.debug(f"Could not cache threat intel for {ip}: {e}")

    # ── AbuseIPDB lookup ──────────────────────────────────────────────────────

    def _lookup_abuseipdb(self, ip: str) -> Dict:
        try:
            resp = _requests.get(
                ABUSEIPDB_URL,
                headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": False},
                timeout=REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            d = resp.json().get("data", {})
            score    = int(d.get("abuseConfidenceScore", 0))
            country  = str(d.get("countryCode", ""))
            isp      = str(d.get("isp", "") or d.get("domain", "") or "")
            reports  = int(d.get("totalReports", 0))
            return {
                "threat_score":        score,
                "country":             country,
                "isp":                 isp,
                "is_malicious":        score >= MALICIOUS_THRESHOLD,
                "reports":             reports,
                "source":              "abuseipdb",
            }
        except _requests.exceptions.Timeout:
            logger.debug(f"AbuseIPDB timeout for {ip}")
        except _requests.exceptions.RequestException as e:
            logger.debug(f"AbuseIPDB error for {ip}: {e}")
        return self._unavailable_result()

    def _unavailable_result(self) -> Dict:
        return {
            "threat_score":  0,
            "country":       "",
            "isp":           "",
            "is_malicious":  False,
            "reports":       0,
            "source":        "unavailable",
        }

    # ── Public API ────────────────────────────────────────────────────────────

    def enrich_ip(self, ip: str) -> Dict:
        """
        Return threat intel for a single IP.
        Order: memory cache → ES cache → AbuseIPDB API → unavailable fallback.
        """
        if not ip or not ip.strip():
            return self._unavailable_result()

        ip = ip.strip()

        # Private / reserved — never malicious, no lookup needed
        if _is_private(ip):
            return {
                "threat_score":  0,
                "country":       "private",
                "isp":           "internal",
                "is_malicious":  False,
                "reports":       0,
                "source":        "private",
            }

        # Check cache
        cached = self._get_cached(ip)
        if cached:
            return {
                "threat_score":  cached.get("threat_score", 0),
                "country":       cached.get("country", ""),
                "isp":           cached.get("isp", ""),
                "is_malicious":  cached.get("is_malicious", False),
                "reports":       cached.get("reports", 0),
                "source":        "cache",
            }

        # Live lookup
        if ABUSEIPDB_KEY:
            result = self._lookup_abuseipdb(ip)
        else:
            result = self._unavailable_result()

        self._save_cache(ip, result)
        return result

    def enrich_events(self, events: List[Dict]) -> List[Dict]:
        """
        Enrich a batch of events with threat intel for their source_ip.
        Deduplicates IPs so each unique IP is only looked up once per batch.
        """
        # Collect unique public IPs
        unique_ips = {
            str(e["source_ip"])
            for e in events
            if e.get("source_ip") and not _is_private(str(e["source_ip"]))
        }

        logger.info(f"ThreatIntel: enriching {len(unique_ips)} unique IPs "
                    f"({'live' if ABUSEIPDB_KEY else 'cache/unavailable'})")

        # Look up each unique IP
        ip_results: Dict[str, Dict] = {}
        for ip in unique_ips:
            ip_results[ip] = self.enrich_ip(ip)

        # Apply to events
        for event in events:
            ip = str(event.get("source_ip", ""))
            if ip and ip in ip_results:
                ti = ip_results[ip]
            elif ip and _is_private(ip):
                ti = self.enrich_ip(ip)
            else:
                ti = self._unavailable_result()

            event["threat_score"]        = ti["threat_score"]
            event["threat_country"]      = ti["country"]
            event["threat_isp"]          = ti["isp"]
            event["threat_is_malicious"] = ti["is_malicious"]
            event["threat_reports"]      = ti["reports"]
            event["threat_source"]       = ti["source"]
            event["threat_last_checked"] = datetime.now(timezone.utc).isoformat()

        return events

    def get_cache_stats(self) -> Dict:
        """Return stats about the threat intel cache."""
        try:
            result = self.es.count(index=CACHE_INDEX)
            total = result["count"]
            malicious = self.es.count(
                index=CACHE_INDEX,
                body={"query": {"term": {"is_malicious": True}}}
            )["count"]
            return {
                "cached_ips":    total,
                "malicious_ips": malicious,
                "api_key_set":   bool(ABUSEIPDB_KEY),
                "cache_ttl_hours": CACHE_TTL_HOURS,
                "malicious_threshold": MALICIOUS_THRESHOLD,
            }
        except Exception:
            return {"cached_ips": 0, "malicious_ips": 0, "api_key_set": bool(ABUSEIPDB_KEY)}
