"""
Natural Language Query Engine
==============================
Translates natural language questions into Elasticsearch queries.

"Show me all failed logins from Russia in the last 7 days"
→ { "bool": { "must": [
      {"term": {"action": "failed_login"}},
      {"term": {"threat_country": "RU"}},
      {"range": {"timestamp": {"gte": "now-7d"}}}
   ]}}

Approach:
  1. Rule-based pattern matching for common query patterns (fast, no LLM)
  2. LLM fallback for complex queries (Ollama)
  3. Returns both the ES query and a human-readable explanation

Supported patterns:
  - Time ranges: "last 7 days", "past 24 hours", "this week", "yesterday"
  - Severity: "critical", "high severity", "low risk"
  - Actions: "failed logins", "data exports", "lateral movement"
  - Users: "by john.doe", "user admin"
  - IPs/Countries: "from Russia", "from 103.21.45.89", "external IPs"
  - MITRE: "T1110", "brute force", "exfiltration"
  - Verdicts: "confirmed threats", "suppressed events"
  - Combinations: "failed logins from Russia in the last 7 days"
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import requests

logger = logging.getLogger(__name__)

OLLAMA_URL   = os.getenv("OLLAMA_URL",   "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "mistral")

# ── Country code mapping ──────────────────────────────────────────────────────

COUNTRY_CODES = {
    "russia": "RU", "russian": "RU",
    "china": "CN", "chinese": "CN",
    "india": "IN", "indian": "IN",
    "usa": "US", "united states": "US", "america": "US", "american": "US",
    "uk": "GB", "britain": "GB", "england": "GB",
    "germany": "DE", "german": "DE",
    "france": "FR", "french": "FR",
    "north korea": "KP", "korean": "KP",
    "iran": "IR", "iranian": "IR",
    "brazil": "BR", "brazilian": "BR",
    "singapore": "SG",
    "netherlands": "NL",
    "ukraine": "UA",
}

# ── Action keyword mapping ────────────────────────────────────────────────────

ACTION_KEYWORDS = {
    r"failed.?login|login.?fail|brute.?force|auth.?fail": "failed_login",
    r"lateral.?movement|lateral.?move|pivot": "lateral_movement",
    r"data.?export|exfil|exfiltrat": "data_export",
    r"privilege.?escal|priv.?esc|escalat": "privilege_escalation",
    r"bulk.?quer|mass.?quer": "bulk_query",
    r"after.?hours.?login|off.?hours": "after_hours_login",
    r"unauthorized.?access|unauth": "unauthorized_access",
    r"file.?access|file.?read": "file_access",
    r"query.?db|database.?quer": "query_db",
    r"\blogin\b|logon|sign.?in": "login",
}

# ── Time range mapping ────────────────────────────────────────────────────────

def _parse_time_range(text: str) -> Optional[str]:
    """Extract ES time range from natural language."""
    t = text.lower()
    patterns = [
        (r"last\s+(\d+)\s+hour",  lambda m: f"now-{m.group(1)}h"),
        (r"past\s+(\d+)\s+hour",  lambda m: f"now-{m.group(1)}h"),
        (r"last\s+(\d+)\s+day",   lambda m: f"now-{m.group(1)}d"),
        (r"past\s+(\d+)\s+day",   lambda m: f"now-{m.group(1)}d"),
        (r"last\s+(\d+)\s+week",  lambda m: f"now-{int(m.group(1))*7}d"),
        (r"last\s+(\d+)\s+month", lambda m: f"now-{int(m.group(1))*30}d"),
        (r"last\s+hour",          lambda m: "now-1h"),
        (r"last\s+24\s*h",        lambda m: "now-24h"),
        (r"today",                lambda m: "now/d"),
        (r"yesterday",            lambda m: "now-1d/d"),
        (r"this\s+week",          lambda m: "now/w"),
        (r"this\s+month",         lambda m: "now/M"),
        (r"last\s+week",          lambda m: "now-1w/w"),
    ]
    for pattern, builder in patterns:
        m = re.search(pattern, t)
        if m:
            return builder(m)
    return None


class NLQueryEngine:
    """
    Translates natural language to Elasticsearch queries.
    """

    def translate(self, question: str) -> Dict:
        """
        Main entry point. Returns:
          {
            "query":       ES query dict,
            "explanation": human-readable description of what was searched,
            "method":      "rule_based" | "llm",
            "limit":       suggested result limit,
          }
        """
        # Try rule-based first (fast, reliable)
        result = self._rule_based(question)
        if result["confidence"] >= 0.6:
            return {
                "query":       result["query"],
                "explanation": result["explanation"],
                "method":      "rule_based",
                "limit":       result.get("limit", 100),
            }

        # Fall back to LLM
        llm_result = self._llm_translate(question)
        if llm_result:
            return llm_result

        # Last resort: full-text search
        return {
            "query":       {"match": {"raw_log": question}},
            "explanation": f"Full-text search for: {question}",
            "method":      "fulltext",
            "limit":       100,
        }

    def _rule_based(self, question: str) -> Dict:
        """Rule-based query construction."""
        q = question.lower()
        must_clauses = []
        explanation_parts = []
        confidence = 0.0

        # ── Time range ────────────────────────────────────────────────────────
        time_gte = _parse_time_range(q)
        if time_gte:
            must_clauses.append({"range": {"timestamp": {"gte": time_gte}}})
            explanation_parts.append(f"from {time_gte.replace('now-', 'last ').replace('now/', 'this ')}")
            confidence += 0.2

        # ── Action ────────────────────────────────────────────────────────────
        for pattern, action in ACTION_KEYWORDS.items():
            if re.search(pattern, q):
                must_clauses.append({"term": {"action": action}})
                explanation_parts.append(action.replace("_", " "))
                confidence += 0.3
                break

        # ── Severity ──────────────────────────────────────────────────────────
        sev_map = {
            r"\bcritical\b": "CRITICAL",
            r"\bhigh\b":     "HIGH",
            r"\bmedium\b":   "MEDIUM",
            r"\blow\b":      "LOW",
        }
        for pattern, sev in sev_map.items():
            if re.search(pattern, q):
                must_clauses.append({"term": {"severity": sev}})
                explanation_parts.append(f"{sev} severity")
                confidence += 0.2
                break

        # ── Verdict ───────────────────────────────────────────────────────────
        if re.search(r"confirmed|true.?positive|real.?threat", q):
            must_clauses.append({"terms": {"verdict": ["CRITICAL", "HIGH"]}})
            explanation_parts.append("confirmed threats")
            confidence += 0.2
        elif re.search(r"suppress|false.?positive|noise", q):
            must_clauses.append({"term": {"verdict": "SUPPRESS"}})
            explanation_parts.append("suppressed events")
            confidence += 0.2

        # ── Country ───────────────────────────────────────────────────────────
        for country_name, code in COUNTRY_CODES.items():
            if country_name in q:
                must_clauses.append({"term": {"threat_country": code}})
                explanation_parts.append(f"from {country_name.title()}")
                confidence += 0.3
                break

        # ── Specific IP ───────────────────────────────────────────────────────
        ip_match = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', question)
        if ip_match:
            must_clauses.append({"term": {"source_ip": ip_match.group(1)}})
            explanation_parts.append(f"from IP {ip_match.group(1)}")
            confidence += 0.4

        # ── User ──────────────────────────────────────────────────────────────
        user_match = re.search(r'(?:by|user|from)\s+([a-zA-Z][a-zA-Z0-9._-]{2,})', question)
        if user_match:
            candidate = user_match.group(1).lower()
            # Skip common words
            if candidate not in ("the", "all", "any", "last", "past", "this", "that", "russia", "china"):
                must_clauses.append({"term": {"user": candidate}})
                explanation_parts.append(f"by user {candidate}")
                confidence += 0.3

        # ── MITRE technique ───────────────────────────────────────────────────
        mitre_match = re.search(r'\b(T\d{4}(?:\.\d{3})?)\b', question, re.IGNORECASE)
        if mitre_match:
            must_clauses.append({"term": {"mitre_technique": mitre_match.group(1).upper()}})
            explanation_parts.append(f"MITRE {mitre_match.group(1).upper()}")
            confidence += 0.4

        # ── External IPs ─────────────────────────────────────────────────────
        if re.search(r"external.?ip|outside|foreign", q):
            must_clauses.append({"term": {"is_external_ip": 1}})
            explanation_parts.append("from external IPs")
            confidence += 0.2

        # ── Malicious IPs ─────────────────────────────────────────────────────
        if re.search(r"malicious|known.?bad|threat.?intel|abuseipdb", q):
            must_clauses.append({"term": {"threat_is_malicious": True}})
            explanation_parts.append("from malicious IPs")
            confidence += 0.3

        # ── Honeypot events ───────────────────────────────────────────────────
        if re.search(r"honeypot|canary|deception", q):
            must_clauses.append({"term": {"is_honeypot": True}})
            explanation_parts.append("honeypot events")
            confidence += 0.4

        # ── Limit ─────────────────────────────────────────────────────────────
        limit = 100
        limit_match = re.search(r'(?:top|first|show|limit)\s+(\d+)', q)
        if limit_match:
            limit = min(int(limit_match.group(1)), 1000)

        if not must_clauses:
            return {"query": {"match_all": {}}, "explanation": "All events", "confidence": 0.1, "limit": limit}

        query = {"bool": {"must": must_clauses}} if len(must_clauses) > 1 else must_clauses[0]
        explanation = "Events: " + ", ".join(explanation_parts) if explanation_parts else "Filtered events"

        return {"query": query, "explanation": explanation, "confidence": confidence, "limit": limit}

    def _llm_translate(self, question: str) -> Optional[Dict]:
        """Use Ollama to translate complex queries."""
        prompt = f"""You are an Elasticsearch query builder for a security platform.
Convert this natural language query to a valid Elasticsearch query JSON.

Available fields: timestamp, action, user, source_ip, severity, verdict, 
mitre_technique, fidelity_score, threat_country, threat_is_malicious, is_honeypot, raw_log

Query: "{question}"

Respond with ONLY valid JSON in this format:
{{"query": <ES_QUERY>, "explanation": "<human readable description>"}}

Common values:
- action: failed_login, data_export, lateral_movement, privilege_escalation, login
- severity: LOW, MEDIUM, HIGH, CRITICAL  
- verdict: SUPPRESS, LOW, MEDIUM, HIGH, CRITICAL
- threat_country: 2-letter ISO code (RU, CN, IN, US, etc.)
- Time: use "now-7d" for last 7 days, "now-24h" for last 24 hours"""

        try:
            resp = requests.post(
                f"{OLLAMA_URL}/api/generate",
                json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False,
                      "options": {"temperature": 0.1, "num_predict": 300}},
                timeout=30,
            )
            resp.raise_for_status()
            text = resp.json().get("response", "")

            # Extract JSON from response
            json_match = re.search(r'\{.*\}', text, re.DOTALL)
            if json_match:
                parsed = json.loads(json_match.group())
                return {
                    "query":       parsed.get("query", {"match_all": {}}),
                    "explanation": parsed.get("explanation", "LLM-generated query"),
                    "method":      "llm",
                    "limit":       100,
                }
        except Exception as e:
            logger.debug(f"LLM query translation failed: {e}")
        return None
