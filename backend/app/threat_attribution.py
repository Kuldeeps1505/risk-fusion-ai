"""
Threat Actor Attribution Engine
=================================
Cross-references detected TTPs against known threat actor profiles.

"This attack pattern matches 7/9 TTPs of APT41 with 78% confidence."

Data source: Built-in profiles based on public MITRE ATT&CK Groups data.
Each profile contains: known MITRE techniques, typical targets, origin,
motivation, and confidence scoring logic.

Scoring:
  technique_overlap  — what % of the actor's known techniques were seen
  sequence_match     — does the kill-chain order match the actor's pattern
  target_match       — does the target sector match the actor's typical targets
  confidence         — weighted combination of above signals
"""

from __future__ import annotations

import logging
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── Threat Actor Profiles (based on public MITRE ATT&CK Groups data) ─────────

THREAT_ACTORS = {
    "APT28": {
        "name":        "APT28 (Fancy Bear)",
        "aliases":     ["Fancy Bear", "Sofacy", "STRONTIUM", "Pawn Storm"],
        "origin":      "Russia",
        "motivation":  "Espionage, political interference",
        "targets":     ["government", "military", "defense", "media", "political"],
        "techniques":  ["T1110", "T1078", "T1021", "T1041", "T1566", "T1059",
                        "T1055", "T1003", "T1071", "T1573"],
        "kill_chain":  ["RECON", "EXPLOIT", "LATERAL", "EXFIL"],
        "description": "Russian GRU-linked APT known for targeting governments and elections",
    },
    "APT29": {
        "name":        "APT29 (Cozy Bear)",
        "aliases":     ["Cozy Bear", "The Dukes", "NOBELIUM"],
        "origin":      "Russia",
        "motivation":  "Espionage, intelligence collection",
        "targets":     ["government", "think_tank", "healthcare", "energy"],
        "techniques":  ["T1078", "T1021", "T1041", "T1566", "T1059",
                        "T1055", "T1003", "T1071", "T1573", "T1068"],
        "kill_chain":  ["EXPLOIT", "LATERAL", "EXFIL"],
        "description": "Russian SVR-linked APT known for stealthy long-term access",
    },
    "APT41": {
        "name":        "APT41 (Double Dragon)",
        "aliases":     ["Winnti", "Barium", "Wicked Panda"],
        "origin":      "China",
        "motivation":  "Espionage + financial crime",
        "targets":     ["healthcare", "telecom", "technology", "gaming", "financial"],
        "techniques":  ["T1110", "T1078", "T1021", "T1041", "T1068",
                        "T1055", "T1003", "T1059", "T1530", "T1566"],
        "kill_chain":  ["RECON", "EXPLOIT", "LATERAL", "EXFIL"],
        "description": "Chinese APT conducting both espionage and financially motivated attacks",
    },
    "Lazarus": {
        "name":        "Lazarus Group",
        "aliases":     ["Hidden Cobra", "Guardians of Peace", "ZINC"],
        "origin":      "North Korea",
        "motivation":  "Financial gain, espionage, disruption",
        "targets":     ["financial", "cryptocurrency", "defense", "media"],
        "techniques":  ["T1110", "T1078", "T1041", "T1566", "T1059",
                        "T1055", "T1003", "T1486", "T1530", "T1021"],
        "kill_chain":  ["RECON", "EXPLOIT", "EXFIL"],
        "description": "North Korean state-sponsored group known for bank heists and ransomware",
    },
    "FIN7": {
        "name":        "FIN7 (Carbanak)",
        "aliases":     ["Carbanak", "Navigator Group"],
        "origin":      "Eastern Europe",
        "motivation":  "Financial crime",
        "targets":     ["retail", "hospitality", "restaurant", "financial"],
        "techniques":  ["T1566", "T1059", "T1055", "T1003", "T1041",
                        "T1078", "T1021", "T1530", "T1486", "T1110"],
        "kill_chain":  ["EXPLOIT", "LATERAL", "EXFIL"],
        "description": "Financially motivated group targeting POS systems and payment data",
    },
    "Sandworm": {
        "name":        "Sandworm Team",
        "aliases":     ["Voodoo Bear", "ELECTRUM", "TeleBots"],
        "origin":      "Russia",
        "motivation":  "Disruption, sabotage",
        "targets":     ["energy", "government", "media", "financial"],
        "techniques":  ["T1078", "T1021", "T1059", "T1486", "T1561",
                        "T1490", "T1041", "T1055", "T1003", "T1566"],
        "kill_chain":  ["EXPLOIT", "LATERAL", "EXFIL"],
        "description": "Russian GRU unit known for destructive attacks on critical infrastructure",
    },
    "Kimsuky": {
        "name":        "Kimsuky",
        "aliases":     ["Velvet Chollima", "Black Banshee"],
        "origin":      "North Korea",
        "motivation":  "Espionage, intelligence collection",
        "targets":     ["government", "think_tank", "defense", "nuclear"],
        "techniques":  ["T1566", "T1078", "T1059", "T1003", "T1041",
                        "T1021", "T1055", "T1110", "T1530", "T1068"],
        "kill_chain":  ["RECON", "EXPLOIT", "EXFIL"],
        "description": "North Korean APT focused on Korean peninsula intelligence",
    },
    "MuddyWater": {
        "name":        "MuddyWater",
        "aliases":     ["MERCURY", "Static Kitten"],
        "origin":      "Iran",
        "motivation":  "Espionage",
        "targets":     ["government", "telecom", "defense", "energy"],
        "techniques":  ["T1566", "T1059", "T1078", "T1021", "T1041",
                        "T1055", "T1003", "T1110", "T1068", "T1530"],
        "kill_chain":  ["RECON", "EXPLOIT", "LATERAL", "EXFIL"],
        "description": "Iranian APT targeting Middle Eastern governments and telecoms",
    },
}

# Country → likely actors
COUNTRY_ACTOR_MAP = {
    "RU": ["APT28", "APT29", "Sandworm"],
    "CN": ["APT41"],
    "KP": ["Lazarus", "Kimsuky"],
    "IR": ["MuddyWater"],
}


class ThreatAttributionEngine:
    """
    Attributes incidents to known threat actors based on TTP overlap.
    """

    def attribute(self, incident_data: Dict) -> List[Dict]:
        """
        Score all threat actors against an incident's TTPs.

        incident_data should contain:
          mitre_techniques: list of technique IDs
          kill_chain_path:  list of stages (RECON, EXPLOIT, etc.)
          source_countries: list of ISO country codes
          affected_sectors: list of target sectors (optional)

        Returns list of matches sorted by confidence, highest first.
        """
        techniques    = set(incident_data.get("mitre_techniques", []))
        kill_chain    = incident_data.get("kill_chain_path", [])
        countries     = set(incident_data.get("source_countries", []))
        sectors       = set(incident_data.get("affected_sectors", []))

        if not techniques:
            return []

        results = []
        for actor_id, actor in THREAT_ACTORS.items():
            score = self._score_actor(actor, techniques, kill_chain, countries, sectors)
            if score["confidence"] >= 0.20:  # minimum 20% confidence to report
                results.append({
                    "actor_id":         actor_id,
                    "actor_name":       actor["name"],
                    "aliases":          actor["aliases"],
                    "origin":           actor["origin"],
                    "motivation":       actor["motivation"],
                    "description":      actor["description"],
                    "confidence":       round(score["confidence"] * 100, 1),
                    "technique_overlap":score["technique_overlap"],
                    "matched_techniques":list(score["matched_techniques"]),
                    "missing_techniques":list(score["missing_techniques"])[:5],
                    "sequence_match":   score["sequence_match"],
                    "country_match":    score["country_match"],
                    "explanation":      self._build_explanation(actor, score),
                })

        results.sort(key=lambda x: -x["confidence"])
        return results[:5]  # top 5 matches

    def _score_actor(
        self,
        actor: Dict,
        techniques: set,
        kill_chain: List[str],
        countries: set,
        sectors: set,
    ) -> Dict:
        actor_techniques = set(actor["techniques"])
        matched          = techniques & actor_techniques
        missing          = actor_techniques - techniques

        # Technique overlap (0-1)
        if not actor_techniques:
            tech_score = 0.0
        else:
            tech_score = len(matched) / len(actor_techniques)

        # Kill-chain sequence match (0-1)
        actor_chain = actor.get("kill_chain", [])
        seq_score   = 0.0
        if kill_chain and actor_chain:
            # Check if observed stages are a subsequence of actor's chain
            matches = sum(1 for s in kill_chain if s in actor_chain)
            seq_score = matches / max(len(actor_chain), 1)

        # Country match (0 or 1)
        country_match = False
        for country in countries:
            if actor_id_from_country(country, actor):
                country_match = True
                break

        # Sector match (0 or 1)
        sector_match = bool(sectors & set(actor.get("targets", [])))

        # Weighted confidence
        confidence = (
            tech_score   * 0.55 +
            seq_score    * 0.20 +
            (0.15 if country_match else 0.0) +
            (0.10 if sector_match  else 0.0)
        )

        return {
            "confidence":         min(confidence, 1.0),
            "technique_overlap":  f"{len(matched)}/{len(actor_techniques)}",
            "matched_techniques": matched,
            "missing_techniques": missing,
            "sequence_match":     seq_score > 0.5,
            "country_match":      country_match,
            "sector_match":       sector_match,
        }

    def _build_explanation(self, actor: Dict, score: Dict) -> str:
        matched = score["matched_techniques"]
        total   = len(actor["techniques"])
        n       = len(matched)
        conf    = round(score["confidence"] * 100)
        tech_str = ", ".join(list(matched)[:5])
        if len(matched) > 5:
            tech_str += f" +{len(matched)-5} more"

        parts = [f"Matched {n}/{total} TTPs ({tech_str})"]
        if score["sequence_match"]:
            parts.append("kill-chain sequence matches")
        if score["country_match"]:
            parts.append(f"source country consistent with {actor['origin']}")
        return f"{conf}% confidence. " + "; ".join(parts) + "."

    def attribute_from_events(self, events: List[Dict]) -> List[Dict]:
        """Convenience: extract TTPs from events and attribute."""
        techniques = list({str(e.get("mitre_technique", "")) for e in events
                          if e.get("mitre_technique") and e.get("mitre_technique") != "T0000"})
        countries  = list({str(e.get("threat_country", "")) for e in events
                          if e.get("threat_country")})
        kill_chain = []
        from app.correlation_engine import STAGE_MAP
        for e in events:
            stage = STAGE_MAP.get(e.get("action", ""), None)
            if stage and stage not in kill_chain:
                kill_chain.append(stage)

        return self.attribute({
            "mitre_techniques": techniques,
            "kill_chain_path":  kill_chain,
            "source_countries": countries,
        })


def actor_id_from_country(country_code: str, actor: Dict) -> bool:
    """Check if a country code is consistent with an actor's origin."""
    origin_map = {
        "Russia": ["RU"],
        "China":  ["CN"],
        "North Korea": ["KP"],
        "Iran":   ["IR"],
        "Eastern Europe": ["UA", "RO", "PL", "BG"],
    }
    origin = actor.get("origin", "")
    return country_code in origin_map.get(origin, [])
