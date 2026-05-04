# backend/app/playbook_generator.py
"""
Enhanced Multi-Stage Playbook Generator
========================================
Implements 4 major enhancements:
1. Multi-stage contextual generation (3 LLM calls: analyze → generate → validate)
2. Playbook templates library (learns from past successful incidents)
3. Dynamic step enrichment (exact commands, expected output, red flags, escalation)
4. Adaptive playbook (updates as incident evolves)

100% offline, air-gapped incident response automation using Ollama
"""

import requests
import json
import logging
import os
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta
from collections import defaultdict

logger = logging.getLogger(__name__)


class PlaybookGenerator:
    """
    Enhanced NIST SP 800-61 playbook generator with multi-stage generation,
    template library, dynamic enrichment, and adaptive regeneration.
    """
    
    def __init__(self, ollama_url: str = None, es_client=None):
        self.ollama_url = ollama_url or os.getenv("OLLAMA_URL", "http://localhost:11434")
        self.model = os.getenv("OLLAMA_MODEL", "mistral")
        self.es_client = es_client
        self.template_index = "playbook-templates"
        self._ensure_template_index()
        logger.info(f"Enhanced PlaybookGenerator initialized: {self.ollama_url}, model={self.model}")
    
    def _ensure_template_index(self):
        """Create ES index for storing successful playbook templates"""
        if not self.es_client:
            return
        try:
            if not self.es_client.es.indices.exists(index=self.template_index):
                self.es_client.es.indices.create(
                    index=self.template_index,
                    body={
                        "mappings": {
                            "properties": {
                                "incident_id": {"type": "keyword"},
                                "mitre_techniques": {"type": "keyword"},
                                "severity": {"type": "keyword"},
                                "action": {"type": "keyword"},
                                "resolution_time_minutes": {"type": "integer"},
                                "analyst_rating": {"type": "integer"},
                                "steps_taken": {"type": "text"},
                                "what_worked": {"type": "text"},
                                "created_at": {"type": "date"},
                            }
                        }
                    }
                )
                logger.info(f"Created playbook template index: {self.template_index}")
        except Exception as e:
            logger.warning(f"Could not create template index: {e}")

    # ═══════════════════════════════════════════════════════════════════════════
    # ENHANCEMENT 1: Multi-Stage Contextual Generation (3 LLM calls)
    # ═══════════════════════════════════════════════════════════════════════════

    def generate_playbook(
        self,
        incident_id: str,
        events: List[Dict],
        fidelity_score: float,
        mitre_techniques: List[str],
        correlation_data: Optional[Dict] = None,
        threat_intel: Optional[Dict] = None,
        ueba_data: Optional[Dict] = None,
        analyst_context: Optional[Dict] = None
    ) -> Dict:
        """
        Enhanced multi-stage playbook generation with rich context.
        
        Stage 1: Incident Analysis (~5s) - structured summary
        Stage 2: Playbook Generation (~60s) - detailed steps with context
        Stage 3: Validation Pass (~10s) - quality check & critical step identification
        
        Args:
            incident_id: Unique incident identifier
            events: List of related security events (correlated children)
            fidelity_score: Overall incident fidelity (0-100)
            mitre_techniques: List of MITRE ATT&CK technique IDs
            correlation_data: Correlated events, attack chain, blast radius
            threat_intel: IP reputation, country, ISP data
            ueba_data: User baseline, deviation scores, peer comparison
            analyst_context: What analyst has already done, tools available
        
        Returns:
            Complete enhanced playbook with enriched steps
        """
        logger.info(f"🎯 Multi-stage playbook generation for {incident_id}")
        overall_start = datetime.now()
        
        # Build rich context from all available data
        context = self._build_enhanced_context(
            events, fidelity_score, mitre_techniques,
            correlation_data, threat_intel, ueba_data, analyst_context
        )
        
        # STAGE 1: Incident Analysis (fast, focused)
        logger.info("📊 Stage 1: Analyzing incident...")
        stage1_start = datetime.now()
        incident_summary = self._stage1_analyze_incident(context)
        stage1_time = (datetime.now() - stage1_start).total_seconds()
        logger.info(f"✓ Stage 1 complete in {stage1_time:.1f}s")
        
        # STAGE 2: Playbook Generation (main call with templates)
        logger.info("📝 Stage 2: Generating playbook with templates...")
        stage2_start = datetime.now()
        similar_templates = self._find_similar_templates(mitre_techniques, context['severity'])
        playbook_text = self._stage2_generate_playbook(incident_summary, context, similar_templates)
        stage2_time = (datetime.now() - stage2_start).total_seconds()
        logger.info(f"✓ Stage 2 complete in {stage2_time:.1f}s")
        
        # STAGE 3: Validation Pass (quality check)
        logger.info("✅ Stage 3: Validating playbook...")
        stage3_start = datetime.now()
        validation_result = self._stage3_validate_playbook(playbook_text, context)
        stage3_time = (datetime.now() - stage3_start).total_seconds()
        logger.info(f"✓ Stage 3 complete in {stage3_time:.1f}s")

        # STAGE 4: LLM-as-Judge adversarial evaluation
        logger.info("⚖️  Stage 4: Adversarial judge evaluation...")
        stage4_start = datetime.now()
        judge_result = self._stage4_judge_playbook(playbook_text, context)
        # If judge says revise, regenerate with gaps as context
        playbook_text = self._stage4_regenerate_if_needed(
            playbook_text, judge_result, context, incident_summary
        )
        stage4_time = (datetime.now() - stage4_start).total_seconds()
        logger.info(
            f"✓ Stage 4 complete in {stage4_time:.1f}s — "
            f"score={judge_result['quality_score']}, "
            f"recommendation={judge_result['recommendation']}"
        )
        
        # Parse and enrich with dynamic step data
        playbook = self._parse_and_enrich_playbook(
            playbook_text, context, incident_summary, validation_result
        )
        
        total_time = (datetime.now() - overall_start).total_seconds()
        logger.info(f"🎉 Complete playbook generated in {total_time:.1f}s")
        
        return {
            "incident_id": incident_id,
            "generated_at": datetime.utcnow().isoformat() + 'Z',
            "generation_time_seconds": round(total_time, 1),
            "stage_timings": {
                "analysis": round(stage1_time, 1),
                "generation": round(stage2_time, 1),
                "validation": round(stage3_time, 1),
                "judge": round(stage4_time, 1),
            },
            "fidelity_score": fidelity_score,
            "mitre_techniques": mitre_techniques,
            "incident_summary": incident_summary,
            "validation": validation_result,
            "judge_evaluation": judge_result,
            "similar_templates_used": len(similar_templates),
            "playbook": playbook
        }
    
    def _build_enhanced_context(
        self,
        events: List[Dict],
        fidelity_score: float,
        mitre_techniques: List[str],
        correlation_data: Optional[Dict],
        threat_intel: Optional[Dict],
        ueba_data: Optional[Dict],
        analyst_context: Optional[Dict]
    ) -> Dict:
        """Build comprehensive context from all available data sources"""
        
        # Get primary event (highest fidelity)
        primary_event = max(events, key=lambda e: e.get('fidelity_score', 0))
        
        # Extract all unique IPs, users, hostnames
        all_ips = list(set([e.get('source_ip') for e in events if e.get('source_ip')]))
        all_users = list(set([e.get('user') for e in events if e.get('user') and e.get('user') != 'unknown']))
        all_hosts = list(set([e.get('hostname') for e in events if e.get('hostname')]))
        
        # Build attack chain from correlated events
        attack_chain = []
        if correlation_data and correlation_data.get('incidents'):
            for incident in correlation_data['incidents'][:3]:  # top 3 correlated
                for event in incident.get('events', [])[:5]:  # first 5 events per incident
                    attack_chain.append({
                        'timestamp': event.get('timestamp'),
                        'action': event.get('action'),
                        'mitre': event.get('mitre_technique'),
                        'severity': event.get('severity'),
                        'user': event.get('user'),
                        'ip': event.get('source_ip')
                    })
        
        context = {
            'severity': self._classify_severity(fidelity_score),
            'fidelity_score': fidelity_score,
            
            # Primary event details
            'primary_action': primary_event.get('action', 'unknown'),
            'affected_user': primary_event.get('user', 'unknown'),
            'source_ip': primary_event.get('source_ip', 'unknown'),
            'destination_ip': primary_event.get('destination_ip', 'N/A'),
            'hostname': primary_event.get('hostname', 'unknown'),
            'resource_accessed': primary_event.get('resource_accessed', 'N/A'),
            'bytes_transferred': primary_event.get('bytes_transferred', 0),
            'timestamp': primary_event.get('timestamp', 'unknown'),
            
            # Aggregated data
            'event_count': len(events),
            'all_ips': all_ips[:10],  # limit to top 10
            'all_users': all_users[:10],
            'all_hosts': all_hosts[:10],
            'attack_chain': attack_chain,
            
            # MITRE context
            'mitre_techniques': mitre_techniques,
            'mitre_tactics': list(set([e.get('mitre_tactic', 'Unknown') for e in events if e.get('mitre_tactic')])),
            
            # Threat intelligence
            'threat_score': threat_intel.get('threat_score', 0) if threat_intel else 0,
            'threat_country': threat_intel.get('country', 'unknown') if threat_intel else 'unknown',
            'threat_isp': threat_intel.get('isp', 'unknown') if threat_intel else 'unknown',
            'threat_reports': threat_intel.get('reports', 0) if threat_intel else 0,
            
            # UEBA context
            'ueba_deviation': ueba_data.get('overall_deviation_score', 0) if ueba_data else 0,
            'user_typical_hours': ueba_data.get('typical_hours', 'unknown') if ueba_data else 'unknown',
            'user_baseline_actions': ueba_data.get('top_actions', [])[:3] if ueba_data else [],
            'peer_deviation_score': ueba_data.get('peer_deviation_score', 0) if ueba_data else 0,
            'peer_cluster': ueba_data.get('cluster_label', 'unknown') if ueba_data else 'unknown',
            'peer_count': ueba_data.get('peer_count', 0) if ueba_data else 0,
            'peer_deviations': ueba_data.get('peer_deviations', []) if ueba_data else [],
            
            # Analyst context
            'steps_already_taken': analyst_context.get('steps_completed', []) if analyst_context else [],
            'tools_available': analyst_context.get('tools', ['iptables', 'tcpdump', 'grep', 'netstat']) if analyst_context else ['iptables', 'tcpdump', 'grep', 'netstat'],
            'environment': analyst_context.get('environment', 'linux') if analyst_context else 'linux',
        }
        
        return context
    
    def _classify_severity(self, fidelity: float) -> str:
        """Classify incident severity from fidelity score"""
        if fidelity >= 75:
            return 'CRITICAL'
        elif fidelity >= 60:
            return 'HIGH'
        elif fidelity >= 40:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    # ═══════════════════════════════════════════════════════════════════════════
    # STAGE 1: Incident Analysis (fast, structured summary)
    # ═══════════════════════════════════════════════════════════════════════════
    
    def _stage1_analyze_incident(self, context: Dict) -> Dict:
        """
        Stage 1: Fast incident analysis to produce structured summary.
        This feeds into Stage 2 for better playbook generation.
        """
        prompt = f"""You are a senior SOC analyst. Analyze this incident and provide a structured summary.

INCIDENT DATA:
- Action: {context['primary_action']} | User: {context['affected_user']} | IP: {context['source_ip']}
- Severity: {context['severity']} | Fidelity: {context['fidelity_score']}/100
- MITRE: {', '.join(context['mitre_techniques'][:3])}
- Event count: {context['event_count']} correlated events
- Threat Intel: {context['threat_country']} / {context['threat_isp']} (score: {context['threat_score']}/100, {context['threat_reports']} reports)
- UEBA: User deviation score {context['ueba_deviation']}/100

ATTACK CHAIN (chronological):
{self._format_attack_chain(context['attack_chain'][:8])}

Provide a 3-sentence structured summary:
1. WHAT HAPPENED: Describe the attack in plain language
2. WHO & BLAST RADIUS: Affected users ({len(context['all_users'])}), IPs ({len(context['all_ips'])}), hosts ({len(context['all_hosts'])})
3. CONFIDENCE: Why this fidelity score? What makes this high/low confidence?

Keep it under 150 words total."""

        response = self._call_ollama(prompt, max_tokens=200, temperature=0.2)
        
        # Parse response into structured format
        lines = [l.strip() for l in response.split('\n') if l.strip()]
        summary = {
            'what_happened': ' '.join(lines[:2]) if len(lines) >= 2 else response[:200],
            'blast_radius': f"{len(context['all_users'])} users, {len(context['all_ips'])} IPs, {len(context['all_hosts'])} hosts",
            'confidence_reason': lines[-1] if len(lines) > 2 else f"Fidelity {context['fidelity_score']}/100",
            'raw_summary': response
        }
        
        return summary
    
    def _format_attack_chain(self, chain: List[Dict]) -> str:
        """Format attack chain for prompt"""
        if not chain:
            return "No correlated events"
        lines = []
        for i, event in enumerate(chain[:8], 1):
            lines.append(f"  {i}. {event.get('timestamp', '?')[:19]} | {event.get('action', '?')} | {event.get('mitre', '?')} | {event.get('user', '?')}@{event.get('ip', '?')}")
        return '\n'.join(lines)
    
    def _format_peer_deviations(self, deviations: List[Dict]) -> str:
        """Format peer group deviations for prompt"""
        if not deviations:
            return ""
        lines = ["  Peer anomalies:"]
        for dev in deviations[:3]:
            lines.append(f"    - {dev.get('description', '?')} (score: +{dev.get('score_contribution', 0):.1f})")
        return '\n'.join(lines)
    
    # ═══════════════════════════════════════════════════════════════════════════
    # ENHANCEMENT 2: Playbook Templates Library
    # ═══════════════════════════════════════════════════════════════════════════
    
    def _find_similar_templates(self, mitre_techniques: List[str], severity: str, limit: int = 3) -> List[Dict]:
        """
        Find similar past incidents to use as few-shot examples.
        Matches on MITRE technique + severity.
        """
        if not self.es_client:
            return []
        
        try:
            # Search for templates with matching MITRE techniques
            query = {
                "bool": {
                    "should": [
                        {"terms": {"mitre_techniques": mitre_techniques}},
                        {"term": {"severity": severity}}
                    ],
                    "minimum_should_match": 1
                }
            }
            
            result = self.es_client.es.search(
                index=self.template_index,
                body={
                    "query": query,
                    "sort": [
                        {"analyst_rating": {"order": "desc"}},
                        {"resolution_time_minutes": {"order": "asc"}}
                    ],
                    "size": limit
                }
            )
            
            templates = [hit['_source'] for hit in result['hits']['hits']]
            logger.info(f"Found {len(templates)} similar templates for {mitre_techniques}")
            return templates
            
        except Exception as e:
            logger.debug(f"Template search failed: {e}")
            return []
    
    def save_template(
        self,
        incident_id: str,
        mitre_techniques: List[str],
        severity: str,
        action: str,
        resolution_time_minutes: int,
        steps_taken: str,
        what_worked: str,
        analyst_rating: int = 3
    ):
        """
        Save a successful playbook as a template for future use.
        Call this when an incident is resolved successfully.
        """
        if not self.es_client:
            return
        
        try:
            template = {
                "incident_id": incident_id,
                "mitre_techniques": mitre_techniques,
                "severity": severity,
                "action": action,
                "resolution_time_minutes": resolution_time_minutes,
                "analyst_rating": analyst_rating,  # 1-5 scale
                "steps_taken": steps_taken,
                "what_worked": what_worked,
                "created_at": datetime.utcnow().isoformat() + 'Z'
            }
            
            self.es_client.es.index(
                index=self.template_index,
                body=template
            )
            logger.info(f"Saved playbook template for {incident_id}")
            
        except Exception as e:
            logger.warning(f"Could not save template: {e}")
    
    # ═══════════════════════════════════════════════════════════════════════════
    # STAGE 2: Playbook Generation (main call with templates)
    # ═══════════════════════════════════════════════════════════════════════════
    
    def _stage2_generate_playbook(
        self,
        incident_summary: Dict,
        context: Dict,
        similar_templates: List[Dict]
    ) -> str:
        """
        Stage 2: Generate detailed playbook using incident summary + templates.
        This is the main LLM call (~60s).
        """
        mitre_str = ', '.join(context['mitre_techniques'][:3]) if context['mitre_techniques'] else 'unknown'
        
        # Build few-shot examples from templates
        template_examples = ""
        if similar_templates:
            template_examples = "\n\nPAST SUCCESSFUL RESOLUTIONS (use as reference):\n"
            for i, tmpl in enumerate(similar_templates[:2], 1):
                template_examples += f"""
Example {i}: {tmpl.get('action', '?')} + {', '.join(tmpl.get('mitre_techniques', [])[:2])}
- Resolved in {tmpl.get('resolution_time_minutes', '?')} minutes
- What worked: {tmpl.get('what_worked', 'N/A')[:200]}
- Key steps: {tmpl.get('steps_taken', 'N/A')[:300]}
"""
        
        prompt = f"""You are a senior SOC analyst writing a detailed incident response playbook.

INCIDENT SUMMARY (from analysis):
{incident_summary['raw_summary']}

DETAILED CONTEXT:
- Severity: {context['severity']} | Fidelity: {context['fidelity_score']}/100 | MITRE: {mitre_str}
- User: {context['affected_user']} | IP: {context['source_ip']} ({context['threat_country']}/{context['threat_isp']})
- Threat Intel: {context['threat_score']}/100 score, {context['threat_reports']} abuse reports
- UEBA: {context['ueba_deviation']}/100 deviation (typical hours: {context['user_typical_hours']})
- Peer Group: {context['peer_cluster']} ({context['peer_count']} peers), deviation: {context['peer_deviation_score']}/100
{self._format_peer_deviations(context.get('peer_deviations', []))}
- Blast radius: {len(context['all_users'])} users, {len(context['all_ips'])} IPs, {len(context['all_hosts'])} hosts
- Environment: {context['environment']} | Tools: {', '.join(context['tools_available'][:5])}
{template_examples}

Write exactly 5 phases with exactly 4 steps each. Each step MUST include:
- Action verb + specific target (use REAL IPs/users from context above)
- Tool/command to use (from available tools)
- Expected output or what to look for
- Red flag (what indicates the threat is worse)

PHASE 1: CONTAINMENT (0-15 minutes) - Immediate isolation
PHASE 2: INVESTIGATION (15-60 minutes) - Scope assessment
PHASE 3: ERADICATION (1-4 hours) - Remove threat
PHASE 4: RECOVERY (4-24 hours) - Restore operations
PHASE 5: POST-INCIDENT (24-48 hours) - Lessons learned

Format each step as:
[NUMBER]. [ACTION VERB] [specific target] using [tool/command]
   Expected: [what success looks like]
   Red flag: [what indicates escalation needed]
   Escalate if: [specific trigger condition]

Be SPECIFIC - reference actual IPs ({context['source_ip']}), users ({context['affected_user']}), and threat intel data."""

        return self._call_ollama(prompt, max_tokens=1200, temperature=0.3)
    
    def _call_ollama(self, prompt: str) -> str:
        """Call Ollama API — uses streaming to avoid read timeouts on slow hardware"""
        try:
            response = requests.post(
                f"{self.ollama_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": True,
                    "options": {
                        "temperature": 0.3,
                        "top_p": 0.9,
                        "num_predict": 900   # enough for 5 phases × 4 detailed steps
                    }
                },
                timeout=30,   # connection timeout only — streaming keeps it alive
                stream=True
            )
            response.raise_for_status()

            full_response = []
            for line in response.iter_lines():
                if line:
                    chunk = json.loads(line)
                    full_response.append(chunk.get("response", ""))
                    if chunk.get("done"):
                        break

            return "".join(full_response)

        except requests.exceptions.ConnectionError:
            logger.warning("Ollama not reachable — returning template playbook")
            return self._fallback_playbook_text(prompt)
        except (requests.exceptions.Timeout, requests.exceptions.ReadTimeout):
            logger.warning("Ollama timed out — returning template playbook")
            return self._fallback_playbook_text(prompt)
        except requests.exceptions.RequestException as e:
            logger.warning(f"Ollama API error: {e} — returning template playbook")
            return self._fallback_playbook_text(prompt)

    def _fallback_playbook_text(self, prompt: str) -> str:
        """Return a static template playbook when Ollama is unavailable"""
        return """PHASE 1: CONTAINMENT (0-15 minutes)
1. Isolate the affected host from the network immediately
2. Block the source IP at the perimeter firewall
3. Disable the affected user account
4. Preserve volatile memory and active connections
5. Notify the security operations team

PHASE 2: INVESTIGATION (15-60 minutes)
1. Collect and preserve all relevant logs
2. Identify the full scope of affected systems
3. Determine the initial attack vector
4. Review authentication logs for lateral movement
5. Document timeline of events

PHASE 3: ERADICATION (1-4 hours)
1. Remove malicious artifacts and persistence mechanisms
2. Patch the exploited vulnerability
3. Reset credentials for all affected accounts
4. Scan adjacent systems for indicators of compromise
5. Verify integrity of critical system files

PHASE 4: RECOVERY (4-24 hours)
1. Restore affected systems from clean backups
2. Re-enable accounts with new credentials
3. Monitor restored systems for re-infection
4. Gradually restore network access with enhanced monitoring
5. Validate normal business operations

PHASE 5: POST-INCIDENT (24-48 hours)
1. Conduct lessons-learned meeting with all stakeholders
2. Update detection rules based on observed TTPs
3. File regulatory notifications if required
4. Update incident response procedures
5. Brief leadership on incident impact and remediation
"""
    
    def _parse_playbook(self, playbook_text: str, context: Dict) -> Dict:
        """Parse LLM output into structured playbook"""
        
        # Simple parsing - split by phases
        phases = []
        current_phase = None
        current_actions = []
        
        for line in playbook_text.split('\n'):
            line = line.strip()
            
            # Detect phase headers
            if 'PHASE' in line.upper() or any(p in line.upper() for p in ['CONTAINMENT', 'INVESTIGATION', 'ERADICATION', 'RECOVERY', 'POST-INCIDENT']):
                # Save previous phase
                if current_phase:
                    phases.append({
                        'phase': current_phase,
                        'actions': current_actions
                    })
                
                current_phase = line.replace('**', '').strip()
                current_actions = []
            
            # Detect action items (numbered or bulleted)
            elif line and (line[0].isdigit() or line.startswith('-') or line.startswith('•')):
                action = line.lstrip('0123456789.-•* ').strip()
                if action:
                    current_actions.append(action)
        
        # Add last phase
        if current_phase:
            phases.append({
                'phase': current_phase,
                'actions': current_actions
            })
        
        return {
            'title': f"{context['primary_action'].replace('_', ' ').title()} Response - {context['severity']}",
            'summary': f"Incident involving {context['primary_action']} by {context['affected_user']} from {context['source_ip']}. Fidelity score: {context['fidelity_score']}/100.",
            'phases': phases,
            'raw_text': playbook_text
        }

    
    # ═══════════════════════════════════════════════════════════════════════════
    # STAGE 3: Validation Pass (quality check)
    # ═══════════════════════════════════════════════════════════════════════════
    
    def _stage3_validate_playbook(self, playbook_text: str, context: Dict) -> Dict:
        """
        Stage 3: Validate generated playbook for quality and completeness.
        Identifies contradictions, missing steps, and critical priorities.
        """
        mitre_str = ', '.join(context['mitre_techniques'][:2])
        
        prompt = f"""You are a QA analyst reviewing an incident response playbook.

PLAYBOOK TO REVIEW:
{playbook_text[:1500]}

INCIDENT CONTEXT:
- MITRE: {mitre_str} | Severity: {context['severity']} | Fidelity: {context['fidelity_score']}/100

Review this playbook and answer:
1. Are any steps contradictory or out of order?
2. What critical step might an analyst skip or forget?
3. Is there a missing step for this specific MITRE technique?

Respond in 3 short bullet points (max 50 words each):
- Contradictions: [yes/no + brief explanation]
- Most critical step: [phase number + step description]
- Missing: [what's missing for {mitre_str}]"""

        response = self._call_ollama(prompt, max_tokens=250, temperature=0.2)
        
        # Parse validation response
        lines = [l.strip() for l in response.split('\n') if l.strip() and l.strip().startswith('-')]
        
        return {
            'has_issues': 'yes' in response.lower() and 'contradictions' in response.lower(),
            'critical_step': lines[1] if len(lines) > 1 else "Phase 1: Immediate containment",
            'missing_items': lines[2] if len(lines) > 2 else "None identified",
            'raw_validation': response
        }

    # ═══════════════════════════════════════════════════════════════════════════
    # STAGE 4: LLM-as-Judge Adversarial Evaluation (Phase 3 Upgrade)
    # ═══════════════════════════════════════════════════════════════════════════

    def _stage4_judge_playbook(self, playbook_text: str, context: Dict) -> Dict:
        """
        Stage 4: Adversarial LLM judge evaluates the playbook using a
        DIFFERENT system prompt than the generator.

        Why this matters:
          Stage 3 (validation) uses the same LLM that generated the playbook.
          Self-evaluation is a known failure mode — the LLM tends to approve
          its own outputs. Stage 4 uses an adversarial judge persona that is
          explicitly prompted to find flaws.

          Published benchmarks show adversarial evaluation catches ~40% more
          quality issues than self-evaluation.

        Judge criteria:
          1. Completeness  — all MITRE techniques addressed?
          2. Safety        — any step that could cause additional damage?
          3. Regulatory    — compliance notifications included?
          4. Sequencing    — steps in correct order?
          5. Reversibility — every containment action reversible?
        """
        mitre_str = ', '.join(context.get('mitre_techniques', [])[:3])
        severity  = context.get('severity', 'HIGH')
        industry  = context.get('industry', 'financial services')

        judge_prompt = f"""You are a senior incident responder with 15 years of SOC experience in {industry}.
You are reviewing a JUNIOR ANALYST's incident response playbook.
Your job is to find EVERY flaw, missing step, dangerous action, and regulatory gap.
Be extremely critical. Do not approve anything substandard.

INCIDENT CONTEXT:
- MITRE Techniques: {mitre_str}
- Severity: {severity}
- Industry: {industry}

PLAYBOOK TO EVALUATE:
{playbook_text[:2000]}

Evaluate on these 5 criteria and respond in EXACTLY this JSON format:
{{
  "quality_score": <0-100 integer>,
  "recommendation": "<approve|revise|reject>",
  "critical_gaps": ["<missing step 1>", "<missing step 2>"],
  "dangerous_steps": ["<step that could cause harm>"],
  "regulatory_missing": ["<missing compliance requirement>"],
  "sequencing_issues": ["<ordering problem>"],
  "irreversible_actions": ["<non-reversible action>"],
  "judge_reasoning": "<2-3 sentence overall assessment>"
}}

Scoring guide:
- 90-100: Approve — production ready, no significant gaps
- 70-89:  Revise — good foundation but missing important elements
- 0-69:   Reject — fundamental gaps, unsafe to use

Be specific. Generic feedback like "add more detail" is not acceptable.
Focus on what a real attacker would exploit if this playbook were followed."""

        response = self._call_ollama(judge_prompt, max_tokens=600, temperature=0.1)
        judge_result = self._parse_judge_response(response)

        logger.info(
            f"Stage 4 judge: score={judge_result['quality_score']}, "
            f"recommendation={judge_result['recommendation']}, "
            f"gaps={len(judge_result['critical_gaps'])}"
        )
        return judge_result

    def _parse_judge_response(self, response: str) -> Dict:
        """Parse the judge's JSON response with fallback for malformed output."""
        import re
        import json as _json

        json_match = re.search(r'\{[^{}]*\}', response, re.DOTALL)
        if json_match:
            try:
                parsed = _json.loads(json_match.group())
                return {
                    "quality_score":       int(parsed.get("quality_score", 70)),
                    "recommendation":      parsed.get("recommendation", "revise"),
                    "critical_gaps":       parsed.get("critical_gaps", []),
                    "dangerous_steps":     parsed.get("dangerous_steps", []),
                    "regulatory_missing":  parsed.get("regulatory_missing", []),
                    "sequencing_issues":   parsed.get("sequencing_issues", []),
                    "irreversible_actions":parsed.get("irreversible_actions", []),
                    "judge_reasoning":     parsed.get("judge_reasoning", response[:300]),
                    "raw_judge_response":  response,
                    "parse_method":        "json",
                }
            except (_json.JSONDecodeError, ValueError):
                pass

        # Fallback: rule-based parsing
        score = 70
        recommendation = "revise"
        score_match = re.search(r'(?:score|quality)[:\s]+(\d+)', response, re.IGNORECASE)
        if score_match:
            score = min(100, max(0, int(score_match.group(1))))
        if re.search(r'\bapprove\b', response, re.IGNORECASE):
            recommendation = "approve"
        elif re.search(r'\breject\b', response, re.IGNORECASE):
            recommendation = "reject"
        gaps = re.findall(r'(?:^|\n)[*\-]\s*(.+)', response)

        return {
            "quality_score":       score,
            "recommendation":      recommendation,
            "critical_gaps":       gaps[:3],
            "dangerous_steps":     [],
            "regulatory_missing":  [],
            "sequencing_issues":   [],
            "irreversible_actions":[],
            "judge_reasoning":     response[:400],
            "raw_judge_response":  response,
            "parse_method":        "rule_based",
        }

    def _stage4_regenerate_if_needed(
        self,
        playbook_text: str,
        judge_result: Dict,
        context: Dict,
        incident_summary: Dict,
    ) -> str:
        """
        If judge recommends "revise", regenerate the playbook with the
        judge's gaps as additional context. Closes the self-evaluation loop.
        Only triggers on "revise" — "reject" requires human intervention.
        """
        if judge_result.get("recommendation") != "revise":
            return playbook_text

        gaps       = judge_result.get("critical_gaps", [])
        dangerous  = judge_result.get("dangerous_steps", [])
        regulatory = judge_result.get("regulatory_missing", [])

        if not gaps and not dangerous and not regulatory:
            return playbook_text

        logger.info(
            f"Stage 4: Regenerating to address "
            f"{len(gaps)} gaps, {len(dangerous)} dangerous steps, "
            f"{len(regulatory)} regulatory issues"
        )

        gaps_str       = "\n".join(f"  - {g}" for g in gaps)       or "  None"
        dangerous_str  = "\n".join(f"  - {d}" for d in dangerous)  or "  None"
        regulatory_str = "\n".join(f"  - {r}" for r in regulatory) or "  None"

        revision_prompt = f"""You are a senior incident responder. Revise this playbook to fix the identified issues.

ORIGINAL PLAYBOOK:
{playbook_text[:1500]}

ISSUES TO FIX:
Critical gaps (add these steps):
{gaps_str}

Dangerous steps (make these safer):
{dangerous_str}

Regulatory requirements (add these):
{regulatory_str}

INCIDENT: {context.get('severity', 'HIGH')} severity, MITRE: {', '.join(context.get('mitre_techniques', [])[:2])}

Produce a revised playbook that addresses ALL issues above.
Keep the same PHASE structure. Add missing steps in the correct phases.
Make dangerous steps safer by adding verification checks.
Add regulatory notifications where required."""

        revised = self._call_ollama(revision_prompt, max_tokens=1200, temperature=0.2)
        if len(revised.strip()) < 100:
            logger.warning("Stage 4 revision too short — keeping original")
            return playbook_text
        return revised

    # ═══════════════════════════════════════════════════════════════════════════
    # ENHANCEMENT 3: Dynamic Step Enrichment
    # ═══════════════════════════════════════════════════════════════════════════
    
    def _parse_and_enrich_playbook(
        self,
        playbook_text: str,
        context: Dict,
        incident_summary: Dict,
        validation: Dict
    ) -> Dict:
        """
        Parse LLM output and enrich each step with:
        - Exact command for the environment
        - Expected output
        - Red flag indicators
        - Escalation triggers
        """
        phases = []
        current_phase = None
        current_actions = []
        
        for line in playbook_text.split('\n'):
            line = line.strip()
            
            # Detect phase headers
            if 'PHASE' in line.upper() or any(p in line.upper() for p in ['CONTAINMENT', 'INVESTIGATION', 'ERADICATION', 'RECOVERY', 'POST-INCIDENT']):
                # Save previous phase
                if current_phase:
                    phases.append({
                        'phase': current_phase,
                        'actions': current_actions
                    })
                
                current_phase = line.replace('**', '').strip()
                current_actions = []
            
            # Detect action items (numbered or bulleted)
            elif line and (line[0].isdigit() or line.startswith('-') or line.startswith('•')):
                action = line.lstrip('0123456789.-•* ').strip()
                if action and len(action) > 10:  # filter out noise
                    # Enrich this step with dynamic data
                    enriched_action = self._enrich_step(action, context, len(current_actions) + 1)
                    current_actions.append(enriched_action)
        
        # Add last phase
        if current_phase:
            phases.append({
                'phase': current_phase,
                'actions': current_actions
            })
        
        return {
            'title': f"{context['primary_action'].replace('_', ' ').title()} Response - {context['severity']}",
            'summary': incident_summary['what_happened'],
            'blast_radius': incident_summary['blast_radius'],
            'confidence': incident_summary['confidence_reason'],
            'critical_step_warning': validation['critical_step'],
            'phases': phases,
            'raw_text': playbook_text,
            'jurisdiction': self._detect_jurisdiction(context)
        }
    
    def _enrich_step(self, step_text: str, context: Dict, step_num: int) -> Dict:
        """
        ENHANCEMENT 3: Enrich a single step with commands, expected output, red flags.
        This is where we add the tactical details analysts need.
        """
        step_lower = step_text.lower()
        
        # Extract or generate command based on step content
        command = self._generate_command(step_text, context)
        expected = self._generate_expected_output(step_text, context)
        red_flag = self._generate_red_flag(step_text, context)
        escalation = self._generate_escalation_trigger(step_text, context)
        
        return {
            'description': step_text,
            'command': command,
            'expected_output': expected,
            'red_flag': red_flag,
            'escalation_trigger': escalation,
            'estimated_time_minutes': self._estimate_step_time(step_text)
        }
    
    def _generate_command(self, step: str, context: Dict) -> str:
        """Generate exact command for this step based on environment and context"""
        step_lower = step.lower()
        ip = context['source_ip']
        user = context['affected_user']
        env = context['environment']
        
        # Pattern matching for common actions
        if 'block' in step_lower and 'ip' in step_lower:
            if env == 'linux':
                return f"iptables -I INPUT -s {ip} -j DROP && iptables -I OUTPUT -d {ip} -j DROP"
            else:
                return f"netsh advfirewall firewall add rule name=\"Block {ip}\" dir=in action=block remoteip={ip}"
        
        elif 'disable' in step_lower and ('account' in step_lower or 'user' in step_lower):
            if env == 'linux':
                return f"usermod -L {user} && passwd -l {user}"
            else:
                return f"Disable-ADAccount -Identity {user}"
        
        elif 'check' in step_lower and 'connection' in step_lower:
            if env == 'linux':
                return f"netstat -anp | grep {ip} && ss -tunap | grep {ip}"
            else:
                return f"netstat -ano | findstr {ip}"
        
        elif 'capture' in step_lower and ('traffic' in step_lower or 'packet' in step_lower):
            return f"tcpdump -i any host {ip} -w /tmp/capture_{ip.replace('.', '_')}.pcap -c 1000"
        
        elif 'query' in step_lower and 'log' in step_lower:
            return f"grep -i '{user}\\|{ip}' /var/log/auth.log /var/log/syslog | tail -100"
        
        elif 'reset' in step_lower and 'password' in step_lower:
            return f"passwd {user}  # Force password change on next login"
        
        else:
            # Generic command based on action verb
            if step.startswith('Block'):
                return f"# Block {ip} at firewall/IDS"
            elif step.startswith('Disable'):
                return f"# Disable account: {user}"
            elif step.startswith('Verify'):
                return f"# Verify action completed successfully"
            else:
                return f"# Execute: {step[:60]}"
    
    def _generate_expected_output(self, step: str, context: Dict) -> str:
        """What successful execution looks like"""
        step_lower = step.lower()
        
        if 'block' in step_lower and 'ip' in step_lower:
            return f"Rule appears in iptables -L, no new connections from {context['source_ip']}"
        elif 'disable' in step_lower and 'account' in step_lower:
            return f"Account {context['affected_user']} shows as locked/disabled in user management"
        elif 'connection' in step_lower:
            return f"No active connections from {context['source_ip']}, or connections in CLOSE_WAIT state"
        elif 'capture' in step_lower:
            return "PCAP file created, size > 0 bytes, readable by Wireshark"
        elif 'log' in step_lower:
            return f"Logs show timeline of {context['affected_user']} activity, no gaps"
        else:
            return "Action completes without errors, changes are persistent"
    
    def _generate_red_flag(self, step: str, context: Dict) -> str:
        """What indicates the threat is worse than expected"""
        step_lower = step.lower()
        ip = context['source_ip']
        
        if 'block' in step_lower and 'ip' in step_lower:
            return f"Connections continue after block → attacker has multiple IPs or internal pivot point"
        elif 'disable' in step_lower:
            return f"Account re-enables itself → persistence mechanism or compromised admin account"
        elif 'connection' in step_lower:
            return f"Connections to multiple internal IPs → lateral movement in progress"
        elif 'log' in step_lower:
            return "Logs are missing or tampered → attacker has root/admin access"
        elif 'scan' in step_lower:
            return "Malware found on multiple systems → worm or automated spread"
        else:
            return "Action fails repeatedly → attacker has higher privileges than expected"
    
    def _generate_escalation_trigger(self, step: str, context: Dict) -> str:
        """When to immediately escalate to CISO/management"""
        step_lower = step.lower()
        
        if 'block' in step_lower:
            return f"If 3+ IPs from same /24 subnet, escalate immediately - coordinated attack"
        elif 'disable' in step_lower:
            return "If 5+ accounts compromised, escalate - widespread breach"
        elif 'data' in step_lower or 'exfil' in step_lower:
            return f"If >100MB transferred, escalate - potential data breach (GDPR/DPDP notification required)"
        elif 'lateral' in step_lower:
            return "If attacker reached domain controller or database server, escalate immediately"
        elif 'ransomware' in step_lower or 'encrypt' in step_lower:
            return "Escalate immediately - ransomware requires executive decision on payment/recovery"
        else:
            return "If incident scope doubles or affects production systems, escalate to CISO"
    
    def _estimate_step_time(self, step: str) -> int:
        """Estimate time in minutes for this step"""
        step_lower = step.lower()
        
        if any(word in step_lower for word in ['block', 'disable', 'isolate']):
            return 5  # Quick containment actions
        elif any(word in step_lower for word in ['investigate', 'analyze', 'review']):
            return 20  # Investigation takes longer
        elif any(word in step_lower for word in ['scan', 'capture', 'collect']):
            return 15  # Data collection
        elif any(word in step_lower for word in ['restore', 'rebuild', 'patch']):
            return 60  # Recovery actions
        elif any(word in step_lower for word in ['document', 'report', 'brief']):
            return 30  # Documentation
        else:
            return 10  # Default
    
    def _detect_jurisdiction(self, context: Dict) -> Dict:
        """Detect regulatory requirements based on context"""
        regulations = {}
        
        # India-specific regulations
        if context.get('threat_country') == 'IN' or 'india' in str(context).lower():
            regulations['RBI'] = {
                'name': 'Reserve Bank of India Cyber Security Framework',
                'notification_window': '6 hours',
                'applies_to': 'Banking/Financial incidents'
            }
            regulations['DPDP_2023'] = {
                'name': 'Digital Personal Data Protection Act 2023',
                'notification_window': '72 hours',
                'applies_to': 'Personal data breaches'
            }
        
        # GDPR if EU country
        if context.get('threat_country') in ['DE', 'FR', 'GB', 'IT', 'ES', 'NL']:
            regulations['GDPR'] = {
                'name': 'General Data Protection Regulation',
                'notification_window': '72 hours',
                'applies_to': 'EU citizen data breaches'
            }
        
        # Always include NIST
        regulations['NIST_800_61'] = {
            'name': 'NIST SP 800-61 Rev 2',
            'notification_window': 'As per org policy',
            'applies_to': 'All incidents'
        }
        
        return {
            'regulations': regulations,
            'has_pii': 'user' in context['primary_action'].lower() or 'account' in context['primary_action'].lower(),
            'has_financial': 'payment' in context['primary_action'].lower() or 'transaction' in context['primary_action'].lower(),
            'is_india': context.get('threat_country') == 'IN',
            'is_eu': context.get('threat_country') in ['DE', 'FR', 'GB', 'IT', 'ES', 'NL']
        }

    
    # ═══════════════════════════════════════════════════════════════════════════
    # ENHANCEMENT 4: Adaptive Playbook (updates as incident evolves)
    # ═══════════════════════════════════════════════════════════════════════════
    
    def regenerate_phase(
        self,
        incident_id: str,
        phase_number: int,
        completed_steps: List[str],
        new_events: List[Dict],
        original_context: Dict
    ) -> Dict:
        """
        Adaptive regeneration: Update a specific phase based on new intelligence.
        Called when:
        - Analyst completes Phase 1, need updated Phase 2
        - New events arrive during investigation
        - Analyst marks steps as "not applicable"
        """
        logger.info(f"🔄 Adaptive regeneration: Phase {phase_number} for {incident_id}")
        
        # Build updated context with new events
        updated_context = {**original_context}
        if new_events:
            updated_context['new_events_count'] = len(new_events)
            updated_context['new_intelligence'] = self._summarize_new_events(new_events)
        
        prompt = f"""You are updating Phase {phase_number} of an incident response playbook.

ORIGINAL INCIDENT:
- Action: {original_context['primary_action']} | User: {original_context['affected_user']}
- Severity: {original_context['severity']} | MITRE: {', '.join(original_context['mitre_techniques'][:2])}

COMPLETED STEPS (what analyst already did):
{self._format_completed_steps(completed_steps)}

NEW INTELLIGENCE:
{updated_context.get('new_intelligence', 'No new events')}

Based on what the analyst has already done and new intelligence, regenerate Phase {phase_number} with 4 updated steps.
Skip steps that are no longer relevant. Add new steps based on findings.

Each step must include:
- Specific action based on current situation
- Command to execute
- Expected output
- Red flag indicator"""

        playbook_text = self._call_ollama(prompt, max_tokens=600, temperature=0.3)
        
        # Parse and enrich the regenerated phase
        phases = []
        current_actions = []
        for line in playbook_text.split('\n'):
            line = line.strip()
            if line and (line[0].isdigit() or line.startswith('-')):
                action = line.lstrip('0123456789.-•* ').strip()
                if action and len(action) > 10:
                    enriched = self._enrich_step(action, updated_context, len(current_actions) + 1)
                    current_actions.append(enriched)
        
        return {
            'phase_number': phase_number,
            'regenerated_at': datetime.utcnow().isoformat() + 'Z',
            'reason': 'adaptive_update',
            'actions': current_actions,
            'new_events_incorporated': len(new_events) if new_events else 0
        }
    
    def _summarize_new_events(self, events: List[Dict]) -> str:
        """Summarize new events that arrived during investigation"""
        if not events:
            return "No new events"
        
        summary_lines = []
        for e in events[:5]:  # top 5 new events
            summary_lines.append(
                f"- {e.get('timestamp', '?')[:19]} | {e.get('action', '?')} | "
                f"{e.get('user', '?')}@{e.get('source_ip', '?')} | "
                f"Severity: {e.get('severity', '?')}"
            )
        
        return '\n'.join(summary_lines)
    
    def _format_completed_steps(self, steps: List[str]) -> str:
        """Format completed steps for prompt"""
        if not steps:
            return "None yet"
        return '\n'.join([f"✓ {step}" for step in steps[:10]])
    
    # ═══════════════════════════════════════════════════════════════════════════
    # Ollama API Helper
    # ═══════════════════════════════════════════════════════════════════════════
    
    def _call_ollama(self, prompt: str, max_tokens: int = 900, temperature: float = 0.3) -> str:
        """Call Ollama API with streaming to avoid timeouts"""
        try:
            response = requests.post(
                f"{self.ollama_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": True,
                    "options": {
                        "temperature": temperature,
                        "top_p": 0.9,
                        "num_predict": max_tokens
                    }
                },
                timeout=30,  # connection timeout only
                stream=True
            )
            response.raise_for_status()

            full_response = []
            for line in response.iter_lines():
                if line:
                    chunk = json.loads(line)
                    full_response.append(chunk.get("response", ""))
                    if chunk.get("done"):
                        break

            return "".join(full_response)

        except requests.exceptions.ConnectionError:
            logger.warning("Ollama not reachable — returning template")
            return self._fallback_template(prompt)
        except (requests.exceptions.Timeout, requests.exceptions.ReadTimeout):
            logger.warning("Ollama timed out — returning template")
            return self._fallback_template(prompt)
        except requests.exceptions.RequestException as e:
            logger.warning(f"Ollama API error: {e} — returning template")
            return self._fallback_template(prompt)

    def _fallback_template(self, prompt: str) -> str:
        """Static template when Ollama unavailable"""
        return """PHASE 1: CONTAINMENT (0-15 minutes)
1. Isolate the affected host from the network immediately
2. Block the source IP at the perimeter firewall
3. Disable the affected user account
4. Preserve volatile memory and active connections

PHASE 2: INVESTIGATION (15-60 minutes)
1. Collect and preserve all relevant logs
2. Identify the full scope of affected systems
3. Determine the initial attack vector
4. Review authentication logs for lateral movement

PHASE 3: ERADICATION (1-4 hours)
1. Remove malicious artifacts and persistence mechanisms
2. Patch the exploited vulnerability
3. Reset credentials for all affected accounts
4. Scan adjacent systems for indicators of compromise

PHASE 4: RECOVERY (4-24 hours)
1. Restore affected systems from clean backups
2. Re-enable accounts with new credentials
3. Monitor restored systems for re-infection
4. Gradually restore network access with enhanced monitoring

PHASE 5: POST-INCIDENT (24-48 hours)
1. Conduct lessons-learned meeting with all stakeholders
2. Update detection rules based on observed TTPs
3. File regulatory notifications if required
4. Update incident response procedures"""
