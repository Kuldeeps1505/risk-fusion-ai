"""
Dynamic MITRE ATT&CK catalog
=============================
Replaces the ~10 hardcoded action->technique entries with the **real MITRE
ATT&CK Enterprise catalog** (600+ techniques) loaded from the official STIX 2.1
bundle, with derived (not hand-typed) danger weights.

Why this matters
----------------
Before: `MITRE_MAP` was 10 hand-written entries. Any action outside that dict
mapped to nothing, and every weight was a magic number someone typed.

After: the full published catalog is loaded and cached; unknown actions resolve
by semantic-ish similarity over real technique names/descriptions; weights are
**derived from the technique's tactic(s)** using one documented rubric instead
of 10 arbitrary constants.

Resolution order (first hit wins), so existing behaviour is preserved:
  1. Explicit alias overrides (the original hardcoded map — keeps current
     results stable and lets analysts pin a mapping)
  2. Exact/normalized name match against the catalog
  3. TF-IDF cosine similarity over technique name + description
  4. None (caller falls back to its own default)

Sources & caching
-----------------
* Downloads `enterprise-attack.json` from the MITRE CTI repo (~35 MB).
* Caches a slim parsed version to `backend/models/mitre_attack_catalog.json`
  so startup is offline and fast (no re-download).
* If both the cache and the network are unavailable, degrades to the built-in
  seed map — never raises.

CLI
---
    python -m app.mitre_catalog --refresh    # download + rebuild the cache
    python -m app.mitre_catalog --stats      # what's currently loaded
    python -m app.mitre_catalog --lookup lateral_movement
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

MITRE_STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)

_CACHE_PATH = os.path.join(os.path.dirname(__file__), "..", "models",
                           "mitre_attack_catalog.json")

# ── Tactic -> danger weight rubric ──────────────────────────────────────────
# ONE documented rubric instead of 10 hand-typed magic numbers. Ordered by how
# late/impactful the tactic is in an intrusion: impact & exfiltration are worst,
# recon is cheapest. A technique's weight = max over its tactics.
TACTIC_WEIGHTS: Dict[str, float] = {
    "impact": 0.98,
    "exfiltration": 0.95,
    "privilege-escalation": 0.95,
    "credential-access": 0.90,
    "lateral-movement": 0.90,
    "command-and-control": 0.88,
    "persistence": 0.85,
    # Current ATT&CK splits the old "defense-evasion" tactic into these two.
    # Both are kept alongside the legacy name so older bundles still resolve.
    "defense-impairment": 0.82,
    "stealth": 0.80,
    "defense-evasion": 0.80,          # legacy name (pre-split bundles)
    "collection": 0.78,
    "execution": 0.75,
    "initial-access": 0.72,
    "discovery": 0.55,
    "resource-development": 0.45,
    "reconnaissance": 0.40,
}
_DEFAULT_WEIGHT = 0.60

# ── Alias overrides: the original hardcoded map ─────────────────────────────
# Kept so existing behaviour/tests stay stable and analysts can pin a mapping.
ACTION_ALIASES: Dict[str, str] = {
    "failed_login": "T1110",
    "login": "T1078",
    "after_hours_login": "T1078",
    "unauthorized_access": "T1078",
    "lateral_movement": "T1021",
    "privilege_escalation": "T1068",
    "data_export": "T1041",
    "bulk_query": "T1530",
    "query_db": "T1530",
    "file_access": "T1005",
}

# Weight overrides preserving the original tuned values for known actions.
ACTION_WEIGHT_OVERRIDES: Dict[str, float] = {
    "failed_login": 0.70,
    "login": 0.40,
    "after_hours_login": 0.65,
    "unauthorized_access": 0.75,
    "lateral_movement": 0.90,
    "privilege_escalation": 0.95,
    "data_export": 0.95,
    "bulk_query": 0.80,
    "query_db": 0.50,
    "file_access": 0.60,
}

# Minimal seed used only if cache AND network are both unavailable.
_SEED: List[Dict[str, Any]] = [
    {"id": "T1110", "name": "Brute Force", "tactics": ["credential-access"], "description": "Adversaries may use brute force to gain access to accounts."},
    {"id": "T1078", "name": "Valid Accounts", "tactics": ["initial-access", "persistence"], "description": "Adversaries may obtain and abuse credentials of existing accounts."},
    {"id": "T1021", "name": "Remote Services", "tactics": ["lateral-movement"], "description": "Adversaries may use valid accounts to log into remote services."},
    {"id": "T1068", "name": "Exploitation for Privilege Escalation", "tactics": ["privilege-escalation"], "description": "Adversaries may exploit software vulnerabilities to elevate privileges."},
    {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactics": ["exfiltration"], "description": "Adversaries may steal data by exfiltrating it over an existing C2 channel."},
    {"id": "T1530", "name": "Data from Cloud Storage", "tactics": ["collection"], "description": "Adversaries may access data from improperly secured cloud storage."},
    {"id": "T1005", "name": "Data from Local System", "tactics": ["collection"], "description": "Adversaries may search local system sources to find files of interest."},
]


def _normalize(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(text).lower()).strip()


class MitreCatalog:
    """Loads and queries the MITRE ATT&CK technique catalog."""

    def __init__(self, cache_path: str = _CACHE_PATH, auto_load: bool = True):
        self.cache_path = os.path.abspath(cache_path)
        self.techniques: List[Dict[str, Any]] = []
        self.by_id: Dict[str, Dict[str, Any]] = {}
        self.source: str = "unloaded"
        self._vectorizer = None
        self._matrix = None
        if auto_load:
            self.load()

    # ── loading ──────────────────────────────────────────────────────────────
    def load(self) -> str:
        """Cache -> (no download here) -> seed. Returns the source used."""
        if self._load_cache():
            self.source = "cache"
        else:
            logger.info("MITRE catalog cache miss; using built-in seed. "
                        "Run `python -m app.mitre_catalog --refresh` for the full catalog.")
            self.techniques = list(_SEED)
            self.source = "seed"
        self._index()
        return self.source

    def _load_cache(self) -> bool:
        try:
            if not os.path.exists(self.cache_path):
                return False
            with open(self.cache_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            techs = data.get("techniques") or []
            if not techs:
                return False
            self.techniques = techs
            return True
        except Exception as e:
            logger.warning("MITRE catalog cache unreadable: %s", e)
            return False

    def refresh(self, url: str = MITRE_STIX_URL, timeout: int = 120) -> int:
        """Download the STIX bundle, parse it, and write the slim cache."""
        import requests  # local import: only needed on refresh

        logger.info("Downloading MITRE ATT&CK STIX bundle …")
        resp = requests.get(url, timeout=timeout)
        resp.raise_for_status()
        bundle = resp.json()

        techniques = self._parse_stix(bundle)
        if not techniques:
            raise RuntimeError("STIX parsed to zero techniques — aborting cache write")

        os.makedirs(os.path.dirname(self.cache_path), exist_ok=True)
        with open(self.cache_path, "w", encoding="utf-8") as f:
            json.dump({"source_url": url, "count": len(techniques),
                       "techniques": techniques}, f)

        self.techniques = techniques
        self.source = "stix"
        self._index()
        logger.info("MITRE catalog refreshed: %d techniques", len(techniques))
        return len(techniques)

    @staticmethod
    def _parse_stix(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract attack-pattern objects into slim technique records."""
        out: List[Dict[str, Any]] = []
        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            ext = next((r for r in obj.get("external_references", [])
                        if r.get("source_name") == "mitre-attack"), None)
            if not ext or not ext.get("external_id"):
                continue
            tactics = [p.get("phase_name") for p in obj.get("kill_chain_phases", [])
                       if p.get("kill_chain_name") == "mitre-attack"]
            out.append({
                "id": ext["external_id"],
                "name": obj.get("name", ""),
                "tactics": tactics,
                "description": (obj.get("description") or "")[:600],
                "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
                "platforms": obj.get("x_mitre_platforms", []),
            })
        return out

    # ── indexing / search ────────────────────────────────────────────────────
    def _index(self) -> None:
        self.by_id = {t["id"]: t for t in self.techniques}
        self._vectorizer = None
        self._matrix = None
        try:
            from sklearn.feature_extraction.text import TfidfVectorizer
            corpus = [f"{t['name']} {t.get('description','')}" for t in self.techniques]
            if corpus:
                self._vectorizer = TfidfVectorizer(stop_words="english", max_features=20000)
                self._matrix = self._vectorizer.fit_transform(corpus)
        except Exception as e:
            logger.debug("TF-IDF index unavailable: %s", e)

    @staticmethod
    def weight_for(technique: Dict[str, Any]) -> float:
        """Derive danger weight from the technique's tactics (max wins)."""
        tactics = technique.get("tactics") or []
        weights = [TACTIC_WEIGHTS[t] for t in tactics if t in TACTIC_WEIGHTS]
        return max(weights) if weights else _DEFAULT_WEIGHT

    def lookup_action(self, action: str, min_similarity: float = 0.18) -> Optional[Dict[str, Any]]:
        """
        Resolve a log action string to a technique.
        Returns {'id','name','weight','tactic','match'} or None.
        """
        if not action:
            return None
        key = str(action).strip().lower()

        # 1) alias override (preserves original behaviour)
        tid = ACTION_ALIASES.get(key)
        if tid:
            t = self.by_id.get(tid) or {"id": tid, "name": tid, "tactics": []}
            return self._result(t, ACTION_WEIGHT_OVERRIDES.get(key, self.weight_for(t)), "alias")

        # 2) normalized exact name match
        norm = _normalize(key)
        for t in self.techniques:
            if _normalize(t["name"]) == norm:
                return self._result(t, self.weight_for(t), "exact_name")

        # 3) TF-IDF similarity over name + description
        if self._vectorizer is not None and self._matrix is not None:
            try:
                from sklearn.metrics.pairwise import cosine_similarity
                q = self._vectorizer.transform([norm.replace("_", " ")])
                sims = cosine_similarity(q, self._matrix)[0]
                best = int(sims.argmax())
                if float(sims[best]) >= min_similarity:
                    t = self.techniques[best]
                    return self._result(t, self.weight_for(t), f"tfidf:{sims[best]:.2f}")
            except Exception as e:
                logger.debug("TF-IDF lookup failed: %s", e)

        return None

    @staticmethod
    def _result(t: Dict[str, Any], weight: float, match: str) -> Dict[str, Any]:
        tactics = t.get("tactics") or []
        return {
            "id": t["id"],
            "name": t.get("name", t["id"]),
            "weight": round(float(weight), 3),
            "tactic": tactics[0] if tactics else "unknown",
            "tactics": tactics,
            "match": match,
        }

    def stats(self) -> Dict[str, Any]:
        tactics: Dict[str, int] = {}
        for t in self.techniques:
            for tac in t.get("tactics") or []:
                tactics[tac] = tactics.get(tac, 0) + 1
        return {
            "source": self.source,
            "technique_count": len(self.techniques),
            "subtechnique_count": sum(1 for t in self.techniques if t.get("is_subtechnique")),
            "tactic_count": len(tactics),
            "tactics": dict(sorted(tactics.items(), key=lambda kv: -kv[1])),
            "cache_path": self.cache_path,
            "cache_exists": os.path.exists(self.cache_path),
        }


# Module-level singleton (lazy) so callers share one parsed catalog.
_CATALOG: Optional[MitreCatalog] = None


def get_catalog() -> MitreCatalog:
    global _CATALOG
    if _CATALOG is None:
        _CATALOG = MitreCatalog()
    return _CATALOG


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    ap = argparse.ArgumentParser(description="MITRE ATT&CK dynamic catalog")
    ap.add_argument("--refresh", action="store_true", help="download STIX and rebuild cache")
    ap.add_argument("--stats", action="store_true", help="show catalog stats")
    ap.add_argument("--lookup", type=str, help="resolve an action string")
    args = ap.parse_args()

    cat = MitreCatalog(auto_load=not args.refresh)
    if args.refresh:
        n = cat.refresh()
        print(f"Refreshed: {n} techniques cached to {cat.cache_path}")

    if args.stats or args.refresh:
        s = cat.stats()
        print(f"\nsource            : {s['source']}")
        print(f"techniques        : {s['technique_count']}")
        print(f"  sub-techniques  : {s['subtechnique_count']}")
        print(f"tactics           : {s['tactic_count']}")
        for tac, c in list(s["tactics"].items())[:15]:
            print(f"    {tac:<24s} {c}")

    if args.lookup:
        r = cat.lookup_action(args.lookup)
        print(f"\nlookup '{args.lookup}' -> {r}")


if __name__ == "__main__":
    main()
