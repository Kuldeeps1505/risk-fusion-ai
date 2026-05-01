"""
Entity Resolution Engine
========================
Maps variant identities across log sources to canonical entities.

Problems solved:
  - john.doe, john.doe@corp.com, jdoe, CORP\\jdoe → canonical: john.doe
  - 10.0.1.50, db-prod-customer, db01.corp.com → canonical: db-prod-customer
  - Multiple source types reporting the same event with different field names

Approach:
  1. Rule-based normalization (strip domain, lowercase, remove prefixes)
  2. Fuzzy matching (Levenshtein + token overlap) for near-duplicates
  3. ES alias index stores canonical → variants mapping
  4. Enriches events at ingest time with canonical_user, canonical_host

ES Indices:
  entity-users  — canonical user identities
  entity-assets — canonical host/IP/service identities
"""

from __future__ import annotations

import logging
import re
import unicodedata
from difflib import SequenceMatcher
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

ENTITY_USERS_INDEX  = "entity-users"
ENTITY_ASSETS_INDEX = "entity-assets"

ENTITY_USERS_MAPPING = {
    "mappings": {
        "properties": {
            "canonical":    {"type": "keyword"},
            "variants":     {"type": "keyword"},
            "email":        {"type": "keyword"},
            "display_name": {"type": "text"},
            "department":   {"type": "keyword"},
            "role":         {"type": "keyword"},
            "risk_score":   {"type": "float"},
            "last_seen":    {"type": "date"},
            "event_count":  {"type": "long"},
        }
    }
}

ENTITY_ASSETS_MAPPING = {
    "mappings": {
        "properties": {
            "canonical":     {"type": "keyword"},
            "variants":      {"type": "keyword"},
            "ip_addresses":  {"type": "ip"},
            "hostnames":     {"type": "keyword"},
            "service_name":  {"type": "keyword"},
            "data_class":    {"type": "keyword"},  # PII, FINANCIAL, INTERNAL, PUBLIC
            "criticality":   {"type": "keyword"},  # CRITICAL, HIGH, MEDIUM, LOW
            "owner":         {"type": "keyword"},
            "last_seen":     {"type": "date"},
        }
    }
}

# ── Normalization rules ───────────────────────────────────────────────────────

def normalize_username(raw: str) -> str:
    """
    Normalize a username to a canonical form.
    CORP\\john.doe → john.doe
    john.doe@corp.com → john.doe
    John.Doe → john.doe
    jdoe → jdoe (kept as-is, fuzzy matching handles the rest)
    """
    if not raw:
        return ""
    s = str(raw).strip()

    # Remove domain prefix: DOMAIN\\user or domain/user
    if "\\" in s:
        s = s.split("\\")[-1]
    if "/" in s and not s.startswith("http"):
        s = s.split("/")[-1]

    # Remove email domain: user@domain.com → user
    if "@" in s:
        s = s.split("@")[0]

    # Lowercase, strip whitespace
    s = s.lower().strip()

    # Remove common service account prefixes
    for prefix in ["svc-", "svc_", "service-", "service_", "sa-", "sa_"]:
        if s.startswith(prefix):
            s = s  # keep service accounts as-is for now

    # Normalize unicode
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()

    return s


def normalize_hostname(raw: str) -> str:
    """
    Normalize a hostname/IP to canonical form.
    ws-admin-01.corp.com → ws-admin-01
    DB-PROD-CUSTOMER → db-prod-customer
    """
    if not raw:
        return ""
    s = str(raw).strip().lower()

    # Remove FQDN suffix (keep first label)
    if "." in s and not _is_ip(s):
        parts = s.split(".")
        # Keep if it looks like a meaningful hostname (not just 'db' etc.)
        if len(parts[0]) > 3:
            s = parts[0]

    return s


def _is_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _similarity(a: str, b: str) -> float:
    """Compute string similarity (0-1) using SequenceMatcher."""
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def _token_overlap(a: str, b: str) -> float:
    """Token-level Jaccard similarity."""
    ta = set(re.split(r'[._\-\s]+', a))
    tb = set(re.split(r'[._\-\s]+', b))
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _match_score(a: str, b: str) -> float:
    """Combined similarity score."""
    return max(_similarity(a, b), _token_overlap(a, b))


# ── Main engine ───────────────────────────────────────────────────────────────

class EntityResolutionEngine:
    """
    Resolves variant identities to canonical entities.
    Enriches events with canonical_user and canonical_host fields.
    """

    FUZZY_THRESHOLD = 0.75  # minimum similarity to merge identities

    def __init__(self, es_client):
        self.es = es_client.es
        self._user_cache:  Dict[str, str] = {}   # variant → canonical
        self._asset_cache: Dict[str, str] = {}   # variant → canonical
        self._ensure_indices()
        self._load_cache()

    def _ensure_indices(self):
        for index, mapping in [
            (ENTITY_USERS_INDEX,  ENTITY_USERS_MAPPING),
            (ENTITY_ASSETS_INDEX, ENTITY_ASSETS_MAPPING),
        ]:
            try:
                if not self.es.indices.exists(index=index):
                    self.es.indices.create(index=index, body=mapping)
                    logger.info(f"Created entity index: {index}")
            except Exception as e:
                logger.warning(f"Could not create {index}: {e}")

    def _load_cache(self):
        """Load all entity mappings into memory for fast lookup."""
        try:
            for hit in self._scroll(ENTITY_USERS_INDEX):
                canonical = hit.get("canonical", "")
                for v in hit.get("variants", []):
                    self._user_cache[v] = canonical
                self._user_cache[canonical] = canonical

            for hit in self._scroll(ENTITY_ASSETS_INDEX):
                canonical = hit.get("canonical", "")
                for v in hit.get("variants", []):
                    self._asset_cache[v] = canonical
                for ip in hit.get("ip_addresses", []):
                    self._asset_cache[ip] = canonical
                self._asset_cache[canonical] = canonical

            logger.info(f"Entity cache: {len(self._user_cache)} users, {len(self._asset_cache)} assets")
        except Exception as e:
            logger.warning(f"Could not load entity cache: {e}")

    def _scroll(self, index: str) -> List[Dict]:
        try:
            r = self.es.search(index=index, body={"query": {"match_all": {}}, "size": 1000})
            return [h["_source"] for h in r["hits"]["hits"]]
        except Exception:
            return []

    # ── User resolution ───────────────────────────────────────────────────────

    def resolve_user(self, raw_user: str) -> str:
        """
        Resolve a raw username to its canonical form.
        Returns canonical name, or normalized raw if no match found.
        """
        if not raw_user:
            return raw_user

        normalized = normalize_username(raw_user)

        # 1. Exact cache hit
        if normalized in self._user_cache:
            return self._user_cache[normalized]
        if raw_user in self._user_cache:
            return self._user_cache[raw_user]

        # 2. Fuzzy match against known canonicals
        best_match, best_score = None, 0.0
        for known in set(self._user_cache.values()):
            score = _match_score(normalized, known)
            if score > best_score:
                best_score, best_match = score, known

        if best_score >= self.FUZZY_THRESHOLD and best_match:
            # Register this variant
            self._user_cache[normalized] = best_match
            self._add_variant_to_entity(ENTITY_USERS_INDEX, best_match, normalized)
            return best_match

        # 3. New identity — register it
        self._register_user(normalized)
        return normalized

    def resolve_host(self, raw_host: str, ip: Optional[str] = None) -> str:
        """
        Resolve a hostname or IP to its canonical asset name.
        """
        if not raw_host and not ip:
            return raw_host or ""

        normalized = normalize_hostname(raw_host) if raw_host else ""

        # Check IP first (more reliable)
        if ip and ip in self._asset_cache:
            return self._asset_cache[ip]

        if normalized and normalized in self._asset_cache:
            return self._asset_cache[normalized]

        # Fuzzy match
        best_match, best_score = None, 0.0
        for known in set(self._asset_cache.values()):
            score = _match_score(normalized, known)
            if score > best_score:
                best_score, best_match = score, known

        if best_score >= self.FUZZY_THRESHOLD and best_match:
            if normalized:
                self._asset_cache[normalized] = best_match
            if ip:
                self._asset_cache[ip] = best_match
            return best_match

        # New asset
        canonical = normalized or ip or "unknown"
        self._register_asset(canonical, ip=ip)
        return canonical

    # ── Batch event enrichment ────────────────────────────────────────────────

    def enrich_events(self, events: List[Dict]) -> List[Dict]:
        """
        Add canonical_user and canonical_host fields to each event.
        Also normalizes the user field in-place for consistent UEBA scoring.
        """
        enriched = []
        for ev in events:
            raw_user = str(ev.get("user", "") or "")
            raw_host = str(ev.get("hostname", "") or "")
            raw_ip   = str(ev.get("source_ip", "") or "")

            canonical_user = self.resolve_user(raw_user) if raw_user else raw_user
            canonical_host = self.resolve_host(raw_host, raw_ip) if (raw_host or raw_ip) else raw_host

            ev["canonical_user"] = canonical_user
            ev["canonical_host"] = canonical_host

            # If canonical differs from raw, note the resolution
            if canonical_user and canonical_user != raw_user:
                ev["user_resolved"] = True
                ev["user_raw"]      = raw_user
            if canonical_host and canonical_host != raw_host:
                ev["host_resolved"] = True
                ev["host_raw"]      = raw_host

            enriched.append(ev)

        return enriched

    # ── Registration ──────────────────────────────────────────────────────────

    def _register_user(self, canonical: str):
        if not canonical or canonical in self._user_cache:
            return
        self._user_cache[canonical] = canonical
        try:
            self.es.index(
                index=ENTITY_USERS_INDEX,
                id=canonical,
                body={
                    "canonical":    canonical,
                    "variants":     [canonical],
                    "risk_score":   0.0,
                    "event_count":  0,
                    "last_seen":    None,
                }
            )
        except Exception:
            pass

    def _register_asset(self, canonical: str, ip: Optional[str] = None):
        if not canonical or canonical in self._asset_cache:
            return
        self._asset_cache[canonical] = canonical
        if ip:
            self._asset_cache[ip] = canonical
        try:
            self.es.index(
                index=ENTITY_ASSETS_INDEX,
                id=canonical,
                body={
                    "canonical":    canonical,
                    "variants":     [canonical],
                    "ip_addresses": [ip] if ip else [],
                    "hostnames":    [canonical],
                    "data_class":   self._infer_data_class(canonical),
                    "criticality":  self._infer_criticality(canonical),
                }
            )
        except Exception:
            pass

    def _add_variant_to_entity(self, index: str, canonical: str, variant: str):
        try:
            self.es.update(
                index=index, id=canonical,
                body={"script": {
                    "source": "if (!ctx._source.variants.contains(params.v)) { ctx._source.variants.add(params.v) }",
                    "params": {"v": variant}
                }}
            )
        except Exception:
            pass

    def _infer_data_class(self, name: str) -> str:
        n = name.lower()
        if any(k in n for k in ["customer", "pii", "personal", "user_data", "profile"]):
            return "PII"
        if any(k in n for k in ["payment", "transaction", "financial", "billing", "account"]):
            return "FINANCIAL"
        if any(k in n for k in ["patient", "medical", "health", "clinical"]):
            return "HEALTHCARE"
        if any(k in n for k in ["internal", "corp", "private"]):
            return "INTERNAL"
        return "UNKNOWN"

    def _infer_criticality(self, name: str) -> str:
        n = name.lower()
        if any(k in n for k in ["prod", "production", "critical", "pii", "payment"]):
            return "CRITICAL"
        if any(k in n for k in ["staging", "db", "database", "auth"]):
            return "HIGH"
        if any(k in n for k in ["dev", "test", "qa"]):
            return "LOW"
        return "MEDIUM"

    # ── Manual registration API ───────────────────────────────────────────────

    def register_user_alias(self, canonical: str, variants: List[str], metadata: Dict = None):
        """Manually register known aliases for a user."""
        for v in variants:
            norm = normalize_username(v)
            self._user_cache[norm] = canonical
            self._user_cache[v]    = canonical

        doc = {
            "canonical":    canonical,
            "variants":     list(set([canonical] + [normalize_username(v) for v in variants])),
            **(metadata or {}),
        }
        try:
            self.es.index(index=ENTITY_USERS_INDEX, id=canonical, body=doc)
        except Exception as e:
            logger.warning(f"Could not register user alias: {e}")

    def register_asset(self, canonical: str, ips: List[str], hostnames: List[str],
                       service_name: str = "", data_class: str = "UNKNOWN",
                       criticality: str = "MEDIUM", owner: str = ""):
        """Manually register a known asset with its IPs and hostnames."""
        for ip in ips:
            self._asset_cache[ip] = canonical
        for h in hostnames:
            self._asset_cache[normalize_hostname(h)] = canonical
        self._asset_cache[canonical] = canonical

        doc = {
            "canonical":    canonical,
            "variants":     list(set([canonical] + [normalize_hostname(h) for h in hostnames])),
            "ip_addresses": ips,
            "hostnames":    hostnames,
            "service_name": service_name,
            "data_class":   data_class,
            "criticality":  criticality,
            "owner":        owner,
        }
        try:
            self.es.index(index=ENTITY_ASSETS_INDEX, id=canonical, body=doc)
        except Exception as e:
            logger.warning(f"Could not register asset: {e}")

    # ── Query ─────────────────────────────────────────────────────────────────

    def get_user_entity(self, canonical: str) -> Optional[Dict]:
        try:
            return self.es.get(index=ENTITY_USERS_INDEX, id=canonical)["_source"]
        except Exception:
            return None

    def get_asset_entity(self, canonical: str) -> Optional[Dict]:
        try:
            return self.es.get(index=ENTITY_ASSETS_INDEX, id=canonical)["_source"]
        except Exception:
            return None

    def list_users(self, limit: int = 100) -> List[Dict]:
        return self._scroll(ENTITY_USERS_INDEX)[:limit]

    def list_assets(self, limit: int = 100) -> List[Dict]:
        return self._scroll(ENTITY_ASSETS_INDEX)[:limit]

    def get_stats(self) -> Dict:
        try:
            u = self.es.count(index=ENTITY_USERS_INDEX)["count"]
            a = self.es.count(index=ENTITY_ASSETS_INDEX)["count"]
            return {
                "canonical_users":  u,
                "canonical_assets": a,
                "cached_user_variants":  len(self._user_cache),
                "cached_asset_variants": len(self._asset_cache),
            }
        except Exception:
            return {"canonical_users": 0, "canonical_assets": 0}
