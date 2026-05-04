"""
RAAD: Retrieval-Augmented Anomaly Detection
============================================
Boosts fidelity scores by matching events against a knowledge base
of known attack patterns using SecBERT semantic embeddings.

Why this matters:
  Pure anomaly detection (IForest + ECOD) is statistical — it detects
  deviations from the distribution but has no concept of WHAT specific
  attacks look like. A "low and slow" exfiltration that stays within
  statistical norms scores MEDIUM even if it matches APT29 exactly.

  RAAD adds a retrieval step: encode the event as a SecBERT embedding,
  find the top-3 most similar known attack patterns, and boost the
  fidelity score proportionally to the similarity.

Architecture:
  1. KnowledgeBaseBuilder  — seeds ES index with MITRE + CISA + red team outputs
  2. RAAdEngine             — encodes events, retrieves similar patterns, boosts score
  3. Hook in enrich_events  — adds signature_boost + matched_pattern fields

ES Index: known-attack-patterns
  Each document: {
    "pattern_id":    "apt29-spearphish-001",
    "title":         "APT29 Spear Phishing with Credential Harvesting",
    "description":   "Targeted spear phishing email with malicious attachment...",
    "mitre_ids":     ["T1566", "T1078"],
    "actor":         "APT29",
    "severity":      "CRITICAL",
    "source":        "mitre_attack",
    "embedding":     [0.12, -0.34, ...]   # 768-dim SecBERT vector
  }

Boost formula:
  signature_boost = max_similarity * MAX_BOOST
  enhanced_fidelity = min(100, base_fidelity + signature_boost)

  MAX_BOOST = 25 points (capped — never replaces anomaly detection)
  Threshold = 0.70 similarity to trigger boost
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────────────────
PATTERNS_INDEX   = "known-attack-patterns"
MAX_BOOST        = 25.0    # max fidelity points added by signature match
BOOST_THRESHOLD  = 0.65    # minimum similarity to trigger any boost
ATTRIBUTION_THRESHOLD = 0.80  # minimum similarity for actor attribution
TOP_K            = 3       # retrieve top-3 similar patterns

# ── Built-in attack pattern knowledge base ────────────────────────────────────
# Sourced from: MITRE ATT&CK, CISA advisories, common APT TTPs
# Each pattern has rich text description for semantic matching

BUILTIN_PATTERNS: List[Dict] = [
    {
        "pattern_id": "brute-force-credential-001",
        "title": "Brute Force Credential Attack",
        "description": (
            "Adversary attempts to gain access by systematically trying passwords. "
            "Multiple failed authentication attempts from same source IP. "
            "Account lockout triggered. Password spray across multiple accounts. "
            "Credential stuffing using leaked password databases."
        ),
        "mitre_ids": ["T1110"],
        "actor": "Multiple",
        "severity": "HIGH",
        "source": "mitre_attack",
        "tags": ["credential", "brute-force", "authentication"],
    },
    {
        "pattern_id": "apt29-spearphish-001",
        "title": "APT29 Spear Phishing with Credential Harvesting",
        "description": (
            "APT29 (Cozy Bear) uses targeted spear phishing emails with malicious attachments "
            "or links to harvest credentials. After initial access via phishing, "
            "the actor uses valid accounts to move laterally. "
            "Unusual login from new IP after phishing email click."
        ),
        "mitre_ids": ["T1566", "T1078", "T1021"],
        "actor": "APT29",
        "severity": "CRITICAL",
        "source": "cisa_advisory",
        "tags": ["apt29", "phishing", "credential-harvesting"],
    },
    {
        "pattern_id": "data-exfil-s3-001",
        "title": "Cloud Storage Data Exfiltration via S3",
        "description": (
            "Attacker exfiltrates data by uploading bulk files to external cloud storage. "
            "Large S3 PutObject operations to unknown bucket. "
            "Unusual outbound data transfer to cloud storage endpoint. "
            "Exfiltration over application layer protocol to cloud account."
        ),
        "mitre_ids": ["T1537", "T1041"],
        "actor": "Multiple",
        "severity": "CRITICAL",
        "source": "mitre_attack",
        "tags": ["exfiltration", "s3", "cloud", "data-theft"],
    },
    {
        "pattern_id": "lateral-movement-rdp-001",
        "title": "Lateral Movement via Remote Desktop Protocol",
        "description": (
            "Adversary uses RDP to move laterally between hosts after initial compromise. "
            "Remote desktop connections to multiple internal hosts. "
            "Pivot from compromised workstation to server. "
            "East-west movement using stolen credentials over RDP."
        ),
        "mitre_ids": ["T1021"],
        "actor": "Multiple",
        "severity": "HIGH",
        "source": "mitre_attack",
        "tags": ["lateral-movement", "rdp", "pivot"],
    },
    {
        "pattern_id": "priv-esc-sudo-001",
        "title": "Linux Privilege Escalation via Sudo Abuse",
        "description": (
            "Attacker escalates privileges by abusing sudo misconfiguration. "
            "Sudo command executed to gain root access. "
            "Privilege escalation from regular user to administrator. "
            "Exploitation of SUID binary for privilege escalation."
        ),
        "mitre_ids": ["T1068", "T1078"],
        "actor": "Multiple",
        "severity": "HIGH",
        "source": "mitre_attack",
        "tags": ["privilege-escalation", "sudo", "linux"],
    },
    {
        "pattern_id": "ransomware-deploy-001",
        "title": "Ransomware Deployment and File Encryption",
        "description": (
            "Ransomware encrypts files across the network after lateral movement. "
            "Mass file encryption across multiple directories. "
            "Ransom note dropped in encrypted directories. "
            "Shadow copy deletion before encryption. "
            "Rapid file modification across network shares."
        ),
        "mitre_ids": ["T1486", "T1021"],
        "actor": "Multiple",
        "severity": "CRITICAL",
        "source": "cisa_advisory",
        "tags": ["ransomware", "encryption", "impact"],
    },
    {
        "pattern_id": "c2-beaconing-001",
        "title": "Command and Control Beaconing",
        "description": (
            "Malware communicates with command and control server via periodic beaconing. "
            "Regular outbound connections to external IP at fixed intervals. "
            "C2 communication over HTTP or DNS. "
            "Unusual periodic outbound connection to unknown external host."
        ),
        "mitre_ids": ["T1071"],
        "actor": "Multiple",
        "severity": "HIGH",
        "source": "mitre_attack",
        "tags": ["c2", "beaconing", "malware"],
    },
    {
        "pattern_id": "insider-bulk-query-001",
        "title": "Insider Threat Bulk Database Query",
        "description": (
            "Malicious insider performs bulk database queries to collect sensitive data. "
            "Unusual volume of database queries by single user. "
            "After-hours bulk data access from internal account. "
            "Mass download of customer records or financial data."
        ),
        "mitre_ids": ["T1530", "T1078"],
        "actor": "Insider",
        "severity": "HIGH",
        "source": "internal",
        "tags": ["insider", "bulk-query", "data-collection"],
    },
    {
        "pattern_id": "apt41-supply-chain-001",
        "title": "APT41 Supply Chain Compromise",
        "description": (
            "APT41 compromises software supply chain to gain access to downstream targets. "
            "Malicious code injected into legitimate software update. "
            "Unusual process execution from trusted software. "
            "Lateral movement after supply chain compromise."
        ),
        "mitre_ids": ["T1195", "T1059", "T1021"],
        "actor": "APT41",
        "severity": "CRITICAL",
        "source": "cisa_advisory",
        "tags": ["apt41", "supply-chain", "code-injection"],
    },
    {
        "pattern_id": "web-app-exploit-001",
        "title": "Web Application Exploitation for Initial Access",
        "description": (
            "Attacker exploits vulnerability in public-facing web application. "
            "SQL injection attack on login form. "
            "Remote code execution via web application vulnerability. "
            "Unusual web server process spawning child processes."
        ),
        "mitre_ids": ["T1190", "T1059"],
        "actor": "Multiple",
        "severity": "HIGH",
        "source": "mitre_attack",
        "tags": ["web-exploit", "sql-injection", "rce"],
    },
    {
        "pattern_id": "defense-evasion-disable-001",
        "title": "Defense Evasion by Disabling Security Tools",
        "description": (
            "Attacker disables antivirus and security monitoring to evade detection. "
            "Security software process terminated. "
            "Windows Defender disabled via registry modification. "
            "Audit logging disabled to cover tracks."
        ),
        "mitre_ids": ["T1562"],
        "actor": "Multiple",
        "severity": "HIGH",
        "source": "mitre_attack",
        "tags": ["defense-evasion", "antivirus", "logging"],
    },
    {
        "pattern_id": "fin7-pos-malware-001",
        "title": "FIN7 Point-of-Sale Malware Deployment",
        "description": (
            "FIN7 deploys POS malware to steal payment card data. "
            "Unusual process on POS terminal. "
            "Memory scraping of payment card data. "
            "Lateral movement to POS systems after initial compromise."
        ),
        "mitre_ids": ["T1055", "T1021", "T1041"],
        "actor": "FIN7",
        "severity": "CRITICAL",
        "source": "cisa_advisory",
        "tags": ["fin7", "pos", "payment-card"],
    },
]


class KnowledgeBaseBuilder:
    """
    Seeds and maintains the known-attack-patterns ES index.
    Computes SecBERT embeddings for each pattern and stores them.
    """

    def __init__(self, es_client, bert_mapper=None):
        self.es = es_client.es
        self.bert_mapper = bert_mapper
        self._ensure_index()

    def _ensure_index(self):
        """Create the patterns index with dense_vector mapping for KNN search."""
        try:
            if not self.es.indices.exists(index=PATTERNS_INDEX):
                self.es.indices.create(
                    index=PATTERNS_INDEX,
                    body={
                        "mappings": {
                            "properties": {
                                "pattern_id":  {"type": "keyword"},
                                "title":       {"type": "text"},
                                "description": {"type": "text"},
                                "mitre_ids":   {"type": "keyword"},
                                "actor":       {"type": "keyword"},
                                "severity":    {"type": "keyword"},
                                "source":      {"type": "keyword"},
                                "tags":        {"type": "keyword"},
                                "embedding":   {
                                    "type": "dense_vector",
                                    "dims": 768,
                                    "index": True,
                                    "similarity": "cosine",
                                },
                            }
                        }
                    },
                )
                logger.info(f"Created index: {PATTERNS_INDEX}")
        except Exception as e:
            logger.debug(f"Index {PATTERNS_INDEX} already exists or error: {e}")

    def seed_builtin_patterns(self, force: bool = False) -> int:
        """
        Index all built-in patterns with SecBERT embeddings.
        Skips patterns already indexed unless force=True.

        Returns:
            Number of patterns indexed
        """
        indexed = 0
        for pattern in BUILTIN_PATTERNS:
            pid = pattern["pattern_id"]
            try:
                if not force and self.es.exists(index=PATTERNS_INDEX, id=pid):
                    continue

                embedding = self._encode(pattern["title"] + " " + pattern["description"])
                doc = {**pattern, "embedding": embedding.tolist()}
                self.es.index(index=PATTERNS_INDEX, id=pid, body=doc)
                indexed += 1
                logger.debug(f"Indexed pattern: {pid}")
            except Exception as e:
                logger.warning(f"Failed to index pattern {pid}: {e}")

        if indexed > 0:
            logger.info(f"Seeded {indexed} attack patterns into {PATTERNS_INDEX}")
        return indexed

    def add_pattern(self, pattern: Dict) -> bool:
        """Add a custom attack pattern (e.g., from red team agent output)."""
        try:
            pid = pattern.get("pattern_id", f"custom-{hash(pattern.get('title',''))}")
            embedding = self._encode(
                pattern.get("title", "") + " " + pattern.get("description", "")
            )
            doc = {**pattern, "pattern_id": pid, "embedding": embedding.tolist()}
            self.es.index(index=PATTERNS_INDEX, id=pid, body=doc)
            logger.info(f"Added custom pattern: {pid}")
            return True
        except Exception as e:
            logger.warning(f"Failed to add pattern: {e}")
            return False

    def _encode(self, text: str) -> np.ndarray:
        """Encode text using SecBERT (via bert_mapper model)."""
        if self.bert_mapper and self.bert_mapper._model is not None:
            try:
                vec = self.bert_mapper._model.encode(
                    [text], convert_to_numpy=True, show_progress_bar=False
                )[0]
                norm = np.linalg.norm(vec)
                return vec / (norm + 1e-9)
            except Exception as e:
                logger.debug(f"SecBERT encode failed: {e}")

        # Fallback: TF-IDF-style bag-of-words embedding (no model needed)
        return self._bow_embedding(text)

    def _bow_embedding(self, text: str) -> np.ndarray:
        """Simple bag-of-words fallback embedding (768-dim, zero-padded)."""
        words = text.lower().split()
        vec = np.zeros(768)
        for i, word in enumerate(words[:768]):
            vec[i] = hash(word) % 100 / 100.0
        norm = np.linalg.norm(vec)
        return vec / (norm + 1e-9) if norm > 0 else vec

    def get_stats(self) -> Dict:
        """Return knowledge base statistics."""
        try:
            count = self.es.count(index=PATTERNS_INDEX)["count"]
            sample = self.es.search(
                index=PATTERNS_INDEX,
                body={"query": {"match_all": {}}, "size": 5, "_source": ["pattern_id", "title", "actor"]}
            )
            return {
                "total_patterns": count,
                "sample_patterns": [h["_source"] for h in sample["hits"]["hits"]],
            }
        except Exception:
            return {"total_patterns": 0, "sample_patterns": []}


class RAAdEngine:
    """
    Retrieval-Augmented Anomaly Detection engine.

    For each event:
    1. Encode event description as SecBERT embedding
    2. KNN search against known-attack-patterns index
    3. Compute signature_boost = max_similarity * MAX_BOOST
    4. Add boost to fidelity score (capped at 100)
    5. Attach matched pattern metadata for attribution
    """

    def __init__(self, es_client, bert_mapper=None):
        self.es = es_client.es
        self.bert_mapper = bert_mapper
        self.kb_builder = KnowledgeBaseBuilder(es_client, bert_mapper)
        self._ready = False
        self._init()

    def _init(self):
        """Initialize: ensure index exists and seed patterns."""
        try:
            seeded = self.kb_builder.seed_builtin_patterns()
            count = self.es.count(index=PATTERNS_INDEX).get("count", 0)
            self._ready = count > 0
            logger.info(
                f"RAAdEngine ready — {count} patterns in knowledge base "
                f"({seeded} newly seeded)"
            )
        except Exception as e:
            logger.warning(f"RAAdEngine init failed: {e}")

    def enrich_event(self, event: Dict) -> Dict:
        """
        Enrich a single event with signature boost from knowledge base.

        Adds fields:
          signature_boost:       float (0-25 fidelity points added)
          matched_pattern_id:    str | None
          matched_pattern_title: str | None
          matched_actor:         str | None
          matched_similarity:    float (0-1)
          raad_enhanced_fidelity: float (original + boost)

        Args:
            event: Enriched event dict (must have fidelity_score set)

        Returns:
            Event dict with RAAD fields added
        """
        if not self._ready:
            event["signature_boost"] = 0.0
            event["matched_pattern_id"] = None
            event["matched_pattern_title"] = None
            event["matched_actor"] = None
            event["matched_similarity"] = 0.0
            event["raad_enhanced_fidelity"] = event.get("fidelity_score", 0.0)
            return event

        try:
            # Build event text for embedding
            event_text = self._event_to_text(event)

            # Encode with SecBERT
            query_vec = self.kb_builder._encode(event_text)

            # KNN search in ES
            matches = self._knn_search(query_vec, k=TOP_K)

            if not matches:
                event["signature_boost"] = 0.0
                event["matched_pattern_id"] = None
                event["matched_pattern_title"] = None
                event["matched_actor"] = None
                event["matched_similarity"] = 0.0
                event["raad_enhanced_fidelity"] = event.get("fidelity_score", 0.0)
                return event

            # Best match
            best = matches[0]
            similarity = best["similarity"]
            base_fidelity = float(event.get("fidelity_score", 0))

            # Compute boost
            if similarity >= BOOST_THRESHOLD:
                # Boost scales linearly from threshold to 1.0
                boost_factor = (similarity - BOOST_THRESHOLD) / (1.0 - BOOST_THRESHOLD)
                signature_boost = round(boost_factor * MAX_BOOST, 2)
            else:
                signature_boost = 0.0

            enhanced_fidelity = round(min(100.0, base_fidelity + signature_boost), 2)

            # Attribution only at high similarity
            actor = best["actor"] if similarity >= ATTRIBUTION_THRESHOLD else None

            event["signature_boost"]        = signature_boost
            event["matched_pattern_id"]     = best["pattern_id"]
            event["matched_pattern_title"]  = best["title"]
            event["matched_actor"]          = actor
            event["matched_similarity"]     = round(similarity, 3)
            event["matched_mitre_ids"]      = best.get("mitre_ids", [])
            event["raad_enhanced_fidelity"] = enhanced_fidelity
            event["raad_top_matches"]       = [
                {
                    "pattern_id": m["pattern_id"],
                    "title":      m["title"],
                    "similarity": round(m["similarity"], 3),
                    "actor":      m["actor"],
                    "severity":   m["severity"],
                }
                for m in matches
            ]

            if signature_boost > 0:
                logger.debug(
                    f"RAAD boost: {base_fidelity} + {signature_boost} = {enhanced_fidelity} "
                    f"(matched: {best['title']}, sim={similarity:.3f})"
                )

        except Exception as e:
            logger.debug(f"RAAD enrichment failed: {e}")
            event["signature_boost"] = 0.0
            event["matched_pattern_id"] = None
            event["matched_pattern_title"] = None
            event["matched_actor"] = None
            event["matched_similarity"] = 0.0
            event["raad_enhanced_fidelity"] = event.get("fidelity_score", 0.0)

        return event

    def enrich_batch(self, events: List[Dict]) -> List[Dict]:
        """Enrich a batch of events with RAAD."""
        return [self.enrich_event(ev) for ev in events]

    def _event_to_text(self, event: Dict) -> str:
        """
        Convert event fields to a rich text description for embedding.
        More context = better semantic matching.
        """
        parts = []

        action = event.get("action", "")
        if action:
            parts.append(action.replace("_", " "))

        severity = event.get("severity", "")
        if severity:
            parts.append(f"{severity} severity")

        mitre_name = event.get("mitre_tactic", "")
        if mitre_name and mitre_name != "Unknown":
            parts.append(mitre_name)

        mitre_id = event.get("mitre_technique", "")
        if mitre_id and mitre_id != "T0000":
            parts.append(mitre_id)

        source_ip = event.get("source_ip", "")
        if source_ip and not source_ip.startswith(("192.168.", "10.", "172.")):
            parts.append("external IP")

        bytes_t = float(event.get("bytes_transferred", 0) or 0)
        if bytes_t > 1_000_000:
            parts.append("large data transfer")
        elif bytes_t > 100_000:
            parts.append("significant data transfer")

        outcome = event.get("outcome", "")
        if outcome == "failure":
            parts.append("failed attempt")

        ueba = float(event.get("ueba_score", 0))
        if ueba > 70:
            parts.append("unusual user behavior high deviation")
        elif ueba > 40:
            parts.append("moderate behavioral deviation")

        raw_log = event.get("raw_log", "")
        if raw_log and len(raw_log) < 500:
            parts.append(raw_log[:200])

        return " ".join(parts) if parts else action or "unknown event"

    def _knn_search(self, query_vec: np.ndarray, k: int = TOP_K) -> List[Dict]:
        """
        KNN search against the patterns index.
        Uses ES dense_vector cosine similarity.
        Falls back to script_score if knn not supported.
        """
        try:
            # Try ES 8.x KNN search
            resp = self.es.search(
                index=PATTERNS_INDEX,
                body={
                    "knn": {
                        "field": "embedding",
                        "query_vector": query_vec.tolist(),
                        "k": k,
                        "num_candidates": max(k * 10, 50),
                    },
                    "_source": ["pattern_id", "title", "actor", "severity",
                                "mitre_ids", "tags", "source"],
                    "size": k,
                },
            )
            hits = resp["hits"]["hits"]
            return [
                {
                    **h["_source"],
                    "similarity": float(h.get("_score", 0)),
                }
                for h in hits
            ]
        except Exception:
            # Fallback: script_score cosine similarity
            return self._script_score_search(query_vec, k)

    def _script_score_search(self, query_vec: np.ndarray, k: int) -> List[Dict]:
        """Fallback cosine similarity search using script_score."""
        try:
            resp = self.es.search(
                index=PATTERNS_INDEX,
                body={
                    "query": {
                        "script_score": {
                            "query": {"match_all": {}},
                            "script": {
                                "source": "cosineSimilarity(params.query_vector, 'embedding') + 1.0",
                                "params": {"query_vector": query_vec.tolist()},
                            },
                        }
                    },
                    "_source": ["pattern_id", "title", "actor", "severity",
                                "mitre_ids", "tags", "source"],
                    "size": k,
                },
            )
            hits = resp["hits"]["hits"]
            return [
                {
                    **h["_source"],
                    # script_score adds 1.0 offset, subtract it back
                    "similarity": max(0.0, float(h.get("_score", 1.0)) - 1.0),
                }
                for h in hits
            ]
        except Exception as e:
            logger.debug(f"Script score search failed: {e}")
            return []

    def get_status(self) -> Dict:
        """Return RAAD engine status."""
        stats = self.kb_builder.get_stats()
        return {
            "ready":          self._ready,
            "max_boost":      MAX_BOOST,
            "boost_threshold": BOOST_THRESHOLD,
            "attribution_threshold": ATTRIBUTION_THRESHOLD,
            "top_k":          TOP_K,
            **stats,
        }
