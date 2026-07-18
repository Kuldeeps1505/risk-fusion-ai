"""
Conversational SOC Assistant
=============================
Analyst asks questions in natural language. The assistant:
1. Classifies the intent (which ES query to run)
2. Executes the query against real Elasticsearch data
3. Interprets the results with the LLM
4. Streams the answer back token by token

Supported question types:
  - User behaviour:   "Is john.doe behaving normally?"
  - Top patterns:     "What's the top attack pattern today?"
  - Incident summary: "Summarise the last 5 critical incidents"
  - IP lookup:        "Is 103.21.45.89 malicious?"
  - Stats:            "How many events in the last 24 hours?"
  - Threat hunt:      "Any lateral movement this week?"
  - Comparison:       "Compare this week vs last week"
  - General:          Anything else — answered from context
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Generator, List, Optional

import requests

logger = logging.getLogger(__name__)

OLLAMA_URL   = os.getenv("OLLAMA_URL",   "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "mistral")

# ── Intent patterns ───────────────────────────────────────────────────────────

INTENT_PATTERNS = [
    ("user_behaviour",   r"\b(user|behav|normal|baseline|activity|john|eve|admin)\b"),
    ("top_patterns",     r"\b(top|most|common|frequent|pattern|attack|technique)\b"),
    ("critical_summary", r"\b(critical|high|incident|summary|recent|last \d+)\b"),
    ("ip_lookup",        r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|ip|address|malicious)\b"),
    ("stats",            r"\b(how many|count|total|number|stat|volume|24h|hour|today)\b"),
    ("threat_hunt",      r"\b(lateral|exfil|brute|privilege|escalat|hunt|search|any)\b"),
    ("comparison",       r"\b(compar|vs|versus|week|trend|change|increase|decrease)\b"),
]

def classify_intent(question: str) -> str:
    q = question.lower()
    for intent, pattern in INTENT_PATTERNS:
        if re.search(pattern, q):
            return intent
    return "general"


# ── ES query functions ────────────────────────────────────────────────────────

class ESQueryEngine:
    """Executes structured ES queries and returns analyst-friendly summaries."""

    def __init__(self, es_client):
        self.es = es_client.es
        self.index = es_client.index_name

    def _search(self, body: Dict, size: int = 20) -> List[Dict]:
        try:
            r = self.es.search(index=self.index, body={**body, "size": size})
            return [h["_source"] for h in r["hits"]["hits"]]
        except Exception as e:
            logger.warning(f"ES query failed: {e}")
            return []

    def _agg(self, body: Dict) -> Dict:
        try:
            r = self.es.search(index=self.index, body={**body, "size": 0})
            return r.get("aggregations", {})
        except Exception as e:
            logger.warning(f"ES agg failed: {e}")
            return {}

    # ── Query implementations ─────────────────────────────────────────────────

    def user_behaviour(self, username: str, hours: int = 168) -> Dict:
        """Get user activity summary for the last N hours."""
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        events = self._search({
            "query": {"bool": {"must": [
                {"term": {"user": username}},
                {"range": {"timestamp": {"gte": since}}}
            ]}},
            "sort": [{"timestamp": "desc"}]
        }, size=100)

        if not events:
            return {"found": False, "user": username, "message": f"No events found for '{username}' in the last {hours}h"}

        actions = {}
        severities = {}
        ips = set()
        ueba_scores = []
        for ev in events:
            a = ev.get("action", "unknown")
            s = ev.get("severity", "UNKNOWN")
            actions[a] = actions.get(a, 0) + 1
            severities[s] = severities.get(s, 0) + 1
            if ev.get("source_ip"):
                ips.add(ev["source_ip"])
            if ev.get("ueba_score") is not None:
                ueba_scores.append(float(ev["ueba_score"]))

        avg_ueba = sum(ueba_scores) / len(ueba_scores) if ueba_scores else None
        high_sev = severities.get("HIGH", 0) + severities.get("CRITICAL", 0)

        return {
            "found": True,
            "user": username,
            "hours": hours,
            "total_events": len(events),
            "top_actions": sorted(actions.items(), key=lambda x: -x[1])[:5],
            "severity_breakdown": severities,
            "unique_ips": list(ips)[:10],
            "avg_ueba_score": round(avg_ueba, 1) if avg_ueba is not None else None,
            "high_critical_count": high_sev,
            "risk_level": "HIGH" if high_sev > 5 or (avg_ueba or 0) > 60 else
                          "MEDIUM" if high_sev > 0 or (avg_ueba or 0) > 30 else "LOW",
        }

    def top_patterns(self, hours: int = 24) -> Dict:
        """Get top attack patterns, MITRE techniques, and actions."""
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        aggs = self._agg({
            "query": {"range": {"timestamp": {"gte": since}}},
            "aggs": {
                "top_actions":    {"terms": {"field": "action",          "size": 10}},
                "top_mitre":      {"terms": {"field": "mitre_technique", "size": 10}},
                "top_users":      {"terms": {"field": "user",            "size": 5}},
                "top_ips":        {"terms": {"field": "source_ip",       "size": 5}},
                "by_verdict":     {"terms": {"field": "verdict",         "size": 6}},
                "avg_fidelity":   {"avg":   {"field": "fidelity_score"}},
            }
        })

        def buckets(key):
            return [(b["key"], b["doc_count"])
                    for b in aggs.get(key, {}).get("buckets", [])]

        return {
            "hours": hours,
            "top_actions":   buckets("top_actions"),
            "top_mitre":     buckets("top_mitre"),
            "top_users":     buckets("top_users"),
            "top_ips":       buckets("top_ips"),
            "verdict_dist":  buckets("by_verdict"),
            "avg_fidelity":  round(aggs.get("avg_fidelity", {}).get("value") or 0, 1),
        }

    def critical_incidents(self, limit: int = 5) -> Dict:
        """Get the most recent critical/high incidents."""
        events = self._search({
            "query": {"terms": {"verdict": ["CRITICAL", "HIGH"]}},
            "sort": [{"fidelity_score": "desc"}, {"timestamp": "desc"}]
        }, size=limit)

        return {
            "count": len(events),
            "incidents": [{
                "id":        ev.get("event_id", "")[:16],
                "action":    ev.get("action"),
                "user":      ev.get("user"),
                "source_ip": ev.get("source_ip"),
                "verdict":   ev.get("verdict"),
                "fidelity":  ev.get("fidelity_score"),
                "mitre":     ev.get("mitre_technique"),
                "timestamp": ev.get("timestamp"),
            } for ev in events]
        }

    def ip_lookup(self, ip: str) -> Dict:
        """Look up threat intel and activity for a specific IP."""
        events = self._search({
            "query": {"term": {"source_ip": ip}},
            "sort": [{"timestamp": "desc"}]
        }, size=50)

        if not events:
            return {"ip": ip, "found": False, "message": f"No events found for IP {ip}"}

        # Get threat intel from first event that has it
        threat_info = {}
        for ev in events:
            if ev.get("threat_score") is not None:
                threat_info = {
                    "score":        ev.get("threat_score"),
                    "country":      ev.get("threat_country"),
                    "isp":          ev.get("threat_isp"),
                    "is_malicious": ev.get("threat_is_malicious"),
                    "reports":      ev.get("threat_reports"),
                }
                break

        users = list({ev.get("user") for ev in events if ev.get("user")})
        actions = {}
        for ev in events:
            a = ev.get("action", "unknown")
            actions[a] = actions.get(a, 0) + 1

        return {
            "ip": ip,
            "found": True,
            "event_count": len(events),
            "affected_users": users[:5],
            "top_actions": sorted(actions.items(), key=lambda x: -x[1])[:5],
            "threat_intel": threat_info,
            "first_seen": events[-1].get("timestamp") if events else None,
            "last_seen":  events[0].get("timestamp")  if events else None,
        }

    def event_stats(self, hours: int = 24) -> Dict:
        """Get event volume and severity stats."""
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        aggs = self._agg({
            "query": {"range": {"timestamp": {"gte": since}}},
            "aggs": {
                "total":       {"value_count": {"field": "event_id"}},
                "by_severity": {"terms": {"field": "severity", "size": 5}},
                "by_verdict":  {"terms": {"field": "verdict",  "size": 6}},
                "avg_fidelity":{"avg":   {"field": "fidelity_score"}},
                "avg_anomaly": {"avg":   {"field": "anomaly_score"}},
                "avg_ueba":    {"avg":   {"field": "ueba_score"}},
            }
        })

        def buckets(key):
            return {b["key"]: b["doc_count"]
                    for b in aggs.get(key, {}).get("buckets", [])}

        return {
            "hours":        hours,
            "total":        aggs.get("total", {}).get("value", 0),
            "by_severity":  buckets("by_severity"),
            "by_verdict":   buckets("by_verdict"),
            "avg_fidelity": round(aggs.get("avg_fidelity", {}).get("value") or 0, 1),
            "avg_anomaly":  round(aggs.get("avg_anomaly",  {}).get("value") or 0, 1),
            "avg_ueba":     round(aggs.get("avg_ueba",     {}).get("value") or 0, 1),
        }

    def threat_hunt(self, technique_or_action: str, hours: int = 168) -> Dict:
        """Hunt for specific attack patterns."""
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()

        # Map common hunt terms to actions/techniques
        hunt_map = {
            "lateral":    {"action": "lateral_movement"},
            "exfil":      {"action": "data_export"},
            "brute":      {"action": "failed_login"},
            "privilege":  {"action": "privilege_escalation"},
            "escalat":    {"action": "privilege_escalation"},
        }

        query_filter = None
        for keyword, mapping in hunt_map.items():
            if keyword in technique_or_action.lower():
                query_filter = {"term": mapping}
                break

        if not query_filter:
            query_filter = {"multi_match": {
                "query": technique_or_action,
                "fields": ["action", "mitre_technique", "mitre_tactic", "raw_log"]
            }}

        events = self._search({
            "query": {"bool": {"must": [
                query_filter,
                {"range": {"timestamp": {"gte": since}}}
            ]}},
            "sort": [{"fidelity_score": "desc"}]
        }, size=20)

        users = list({ev.get("user") for ev in events if ev.get("user")})
        ips   = list({ev.get("source_ip") for ev in events if ev.get("source_ip")})

        return {
            "hunt_term":     technique_or_action,
            "hours":         hours,
            "matches":       len(events),
            "affected_users": users[:10],
            "source_ips":    ips[:10],
            "top_events": [{
                "action":    ev.get("action"),
                "user":      ev.get("user"),
                "source_ip": ev.get("source_ip"),
                "fidelity":  ev.get("fidelity_score"),
                "timestamp": ev.get("timestamp"),
            } for ev in events[:5]],
        }

    def weekly_comparison(self) -> Dict:
        """Compare this week vs last week."""
        now   = datetime.now(timezone.utc)
        w0_start = (now - timedelta(days=7)).isoformat()
        w1_start = (now - timedelta(days=14)).isoformat()

        def week_stats(gte, lte):
            aggs = self._agg({
                "query": {"range": {"timestamp": {"gte": gte, "lte": lte}}},
                "aggs": {
                    "total":      {"value_count": {"field": "event_id"}},
                    "critical":   {"filter": {"term": {"verdict": "CRITICAL"}}},
                    "high":       {"filter": {"term": {"verdict": "HIGH"}}},
                    "avg_fid":    {"avg": {"field": "fidelity_score"}},
                }
            })
            return {
                "total":    aggs.get("total",    {}).get("value", 0),
                "critical": aggs.get("critical", {}).get("doc_count", 0),
                "high":     aggs.get("high",     {}).get("doc_count", 0),
                "avg_fid":  round(aggs.get("avg_fid", {}).get("value") or 0, 1),
            }

        this_week = week_stats(w0_start, now.isoformat())
        last_week = week_stats(w1_start, w0_start)

        def pct_change(a, b):
            if b == 0: return None
            return round(((a - b) / b) * 100, 1)

        return {
            "this_week": this_week,
            "last_week": last_week,
            "changes": {
                "total_pct":    pct_change(this_week["total"],    last_week["total"]),
                "critical_pct": pct_change(this_week["critical"], last_week["critical"]),
                "fidelity_pct": pct_change(this_week["avg_fid"],  last_week["avg_fid"]),
            }
        }


# ── Main SOC Assistant ────────────────────────────────────────────────────────

class SOCAssistant:
    """
    Conversational SOC assistant.
    Classifies intent → queries ES → interprets with LLM → streams answer.
    """

    SYSTEM_PROMPT = """You are an expert SOC (Security Operations Center) analyst assistant for RiskFusion AI.
You have access to real security event data from Elasticsearch.
Answer questions concisely and professionally. Use specific numbers from the data provided.
If something looks suspicious, say so clearly. If data is normal, reassure the analyst.
Format: plain text, no markdown headers. Use bullet points sparingly. Be direct."""

    def __init__(self, es_client, ollama_url: str = None, model: str = None):
        self.query_engine = ESQueryEngine(es_client)
        self.ollama_url   = ollama_url or OLLAMA_URL
        self.model        = model or OLLAMA_MODEL
        self._conversation_history: List[Dict] = []  # per-session memory

    def _extract_username(self, question: str) -> Optional[str]:
        """Extract username from question."""
        # Match quoted names, email-like patterns, or words after 'user'
        patterns = [
            r'"([^"]+)"',
            r"'([^']+)'",
            r'\b([a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+)\b',
            r'\buser\s+([a-zA-Z0-9._-]+)',
            r'\b([a-zA-Z][a-zA-Z0-9._-]{2,})\b(?=\s+behav|\s+normal|\s+activ|\s+doing)',
        ]
        for p in patterns:
            m = re.search(p, question, re.IGNORECASE)
            if m:
                candidate = m.group(1)
                # Skip common words
                if candidate.lower() not in ('the', 'this', 'that', 'user', 'is', 'are', 'was'):
                    return candidate
        return None

    def _extract_ip(self, question: str) -> Optional[str]:
        m = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', question)
        return m.group(1) if m else None

    def _extract_hours(self, question: str) -> int:
        """Extract time window from question."""
        patterns = [
            (r'(\d+)\s*hour', 1),
            (r'(\d+)\s*day',  24),
            (r'(\d+)\s*week', 168),
            (r'today',        24),
            (r'this week',    168),
            (r'last week',    168),
        ]
        for p, mult in patterns:
            m = re.search(p, question, re.IGNORECASE)
            if m:
                try:
                    return int(m.group(1)) * mult
                except (IndexError, ValueError):
                    return mult
        return 24  # default

    def _gather_context(self, question: str, intent: str) -> Dict[str, Any]:
        """Run the appropriate ES query based on intent."""
        hours = self._extract_hours(question)

        if intent == "user_behaviour":
            username = self._extract_username(question)
            if not username:
                return {"error": "Could not identify a username in your question. Please specify the user, e.g. 'Is john.doe behaving normally?'"}
            return self.query_engine.user_behaviour(username, hours)

        elif intent == "top_patterns":
            return self.query_engine.top_patterns(hours)

        elif intent == "critical_summary":
            # Extract number if present
            m = re.search(r'last\s+(\d+)', question, re.IGNORECASE)
            limit = int(m.group(1)) if m else 5
            return self.query_engine.critical_incidents(min(limit, 20))

        elif intent == "ip_lookup":
            ip = self._extract_ip(question)
            if not ip:
                return {"error": "Could not find an IP address in your question."}
            return self.query_engine.ip_lookup(ip)

        elif intent == "stats":
            return self.query_engine.event_stats(hours)

        elif intent == "threat_hunt":
            # Extract hunt term
            hunt_terms = ['lateral', 'exfil', 'brute', 'privilege', 'escalat',
                          'lateral movement', 'data export', 'failed login']
            q_lower = question.lower()
            term = next((t for t in hunt_terms if t in q_lower), question)
            return self.query_engine.threat_hunt(term, hours)

        elif intent == "comparison":
            return self.query_engine.weekly_comparison()

        else:
            # General — provide overall stats as context
            return self.query_engine.event_stats(24)

    def _build_prompt(self, question: str, context: Dict, intent: str) -> str:
        """Build the LLM prompt with ES data as context."""
        context_str = json.dumps(context, indent=2, default=str)

        history_str = ""
        if self._conversation_history:
            recent = self._conversation_history[-4:]  # last 2 exchanges
            history_str = "\nConversation history:\n" + "\n".join(
                f"{'Analyst' if m['role']=='user' else 'Assistant'}: {m['content']}"
                for m in recent
            ) + "\n"

        return f"""{self.SYSTEM_PROMPT}
{history_str}
Real-time data from Elasticsearch (intent: {intent}):
{context_str}

Analyst question: {question}

Answer (be specific, use the numbers above, flag anything suspicious):"""

    def stream_response(self, question: str) -> Generator[str, None, None]:
        """
        Main entry point. Yields response tokens as they arrive from Ollama.
        Also yields a special JSON line at the start with the ES context data.
        """
        # 1. Classify intent
        intent = classify_intent(question)
        logger.info(f"SOC chat — intent: {intent}, question: {question[:80]}")

        # 2. Query ES
        context = self._gather_context(question, intent)

        # 3. Yield context metadata first (frontend can show "querying ES...")
        yield f"__CONTEXT__{json.dumps({'intent': intent, 'data': context})}\n"

        # 4. Build prompt
        prompt = self._build_prompt(question, context, intent)

        # 5. Stream from Ollama
        try:
            resp = requests.post(
                f"{self.ollama_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": True,
                    "options": {"temperature": 0.2, "num_predict": 500},
                },
                timeout=120,   # 2 minutes — Mistral on CPU can take 60-90s
                stream=True,
            )
            resp.raise_for_status()

            full_response = []
            for line in resp.iter_lines():
                if line:
                    chunk = json.loads(line)
                    token = chunk.get("response", "")
                    if token:
                        full_response.append(token)
                        yield token
                    if chunk.get("done"):
                        break

            # 6. Store in conversation history
            self._conversation_history.append({"role": "user",      "content": question})
            self._conversation_history.append({"role": "assistant",  "content": "".join(full_response)})
            # Keep last 10 exchanges
            self._conversation_history = self._conversation_history[-20:]

        except requests.exceptions.ConnectionError:
            # Ollama not running — answer from context only
            yield self._fallback_answer(question, context, intent)
        except (requests.exceptions.Timeout, requests.exceptions.ReadTimeout):
            # Ollama too slow — return what we have from ES context
            yield self._fallback_answer(question, context, intent) + "\n\n(Note: Ollama timed out — showing data-only answer. Try a smaller model like llama3.2:1b for faster responses.)"
        except Exception as e:
            logger.error(f"SOC assistant error: {e}")
            yield f"Error generating response: {e}"

    def _fallback_answer(self, question: str, context: Dict, intent: str) -> str:
        """Rule-based fallback when Ollama is unavailable."""
        if "error" in context:
            return context["error"]

        if intent == "user_behaviour":
            u = context
            if not u.get("found"):
                return u.get("message", "User not found.")
            risk = u.get("risk_level", "UNKNOWN")
            ueba = u.get("avg_ueba_score")
            high = u.get("high_critical_count", 0)
            return (
                f"User {u['user']}: {u['total_events']} events in {u['hours']}h. "
                f"Risk level: {risk}. "
                f"{'⚠ ' + str(high) + ' HIGH/CRITICAL events. ' if high else ''}"
                f"{'UEBA deviation: ' + str(ueba) + '/100. ' if ueba else ''}"
                f"Top actions: {', '.join(a for a,_ in u.get('top_actions',[])[:3])}."
            )

        elif intent == "stats":
            s = context
            return (
                f"Last {s['hours']}h: {s['total']} total events. "
                f"Avg fidelity: {s['avg_fidelity']}. "
                f"Verdicts: {s.get('by_verdict', {})}."
            )

        elif intent == "top_patterns":
            t = context
            top = t.get("top_actions", [])
            return (
                f"Top attack patterns (last {t['hours']}h): "
                + ", ".join(f"{a}({n})" for a, n in top[:5])
                + f". Avg fidelity: {t['avg_fidelity']}."
            )

        return "Ollama is not running. ES data retrieved but LLM interpretation unavailable."

    def clear_history(self):
        self._conversation_history.clear()
