# backend/app/playbook_generator.py
"""
NIST SP 800-61 Playbook Generator using Ollama (Mistral 7B)
100% offline, air-gapped incident response automation
"""

import requests
import json
import logging
from typing import Dict, List
from datetime import datetime

logger = logging.getLogger(__name__)


class PlaybookGenerator:
    """Generate NIST SP 800-61 compliant incident response playbooks using local LLM"""
    
    def __init__(self, ollama_url: str = None):
        import os
        self.ollama_url = ollama_url or os.getenv("OLLAMA_URL", "http://localhost:11434")
        self.model = os.getenv("OLLAMA_MODEL", "mistral")
        logger.info(f"PlaybookGenerator initialized with Ollama at {self.ollama_url}, model={self.model}")
    
    def generate_playbook(
        self,
        incident_id: str,
        events: List[Dict],
        fidelity_score: float,
        mitre_techniques: List[str]
    ) -> Dict:
        """
        Generate NIST SP 800-61 playbook for incident
        
        Args:
            incident_id: Unique incident identifier
            events: List of related security events
            fidelity_score: Overall incident fidelity (0-100)
            mitre_techniques: List of MITRE ATT&CK technique IDs
        
        Returns:
            Complete incident response playbook
        """
        logger.info(f"Generating playbook for incident {incident_id}")
        
        # Build context from events
        context = self._build_incident_context(events, fidelity_score, mitre_techniques)
        
        # Build NIST-compliant prompt
        prompt = self._build_nist_prompt(context)
        
        # Generate playbook using Ollama
        start_time = datetime.now()
        playbook_text = self._call_ollama(prompt)
        generation_time = (datetime.now() - start_time).total_seconds()
        
        # Parse into structured format
        playbook = self._parse_playbook(playbook_text, context)
        
        logger.info(f"Playbook generated in {generation_time:.1f}s")
        
        return {
            "incident_id": incident_id,
            "generated_at": datetime.utcnow().isoformat() + 'Z',
            "generation_time_seconds": round(generation_time, 1),
            "fidelity_score": fidelity_score,
            "mitre_techniques": mitre_techniques,
            "playbook": playbook
        }
    
    def _build_incident_context(
        self,
        events: List[Dict],
        fidelity_score: float,
        mitre_techniques: List[str]
    ) -> Dict:
        """Extract key context from incident events"""
        
        # Get primary event (highest fidelity)
        primary_event = max(events, key=lambda e: e.get('fidelity_score', 0))
        
        # Extract key details
        context = {
            'severity': self._classify_severity(fidelity_score),
            'primary_action': primary_event.get('action', 'unknown'),
            'affected_user': primary_event.get('user', 'unknown'),
            'source_ip': primary_event.get('source_ip', 'unknown'),
            'destination_ip': primary_event.get('destination_ip', 'N/A'),
            'hostname': primary_event.get('hostname', 'unknown'),
            'resource_accessed': primary_event.get('resource_accessed', 'N/A'),
            'bytes_transferred': primary_event.get('bytes_transferred', 0),
            'timestamp': primary_event.get('timestamp', 'unknown'),
            'mitre_techniques': mitre_techniques,
            'mitre_tactics': list(set([e.get('mitre_tactic', 'Unknown') for e in events])),
            'event_count': len(events),
            'fidelity_score': fidelity_score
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
    
    def _build_nist_prompt(self, context: Dict) -> str:
        """Build detailed NIST SP 800-61 prompt with analyst-friendly guidance"""
        mitre_str = ', '.join(context['mitre_techniques']) if context['mitre_techniques'] else 'unknown'
        user = context['affected_user']
        ip = context['source_ip']
        action = context['primary_action'].replace('_', ' ')
        host = context['hostname']
        sev = context['severity']
        fidelity = context['fidelity_score']

        return f"""You are a senior SOC analyst writing a step-by-step incident response playbook for a junior analyst with 6 months experience.
Be SPECIFIC, ACTIONABLE, and DETAILED. Include exact tool names, commands, and what output to look for.

INCIDENT DETAILS:
- Action: {action} | User: {user} | Source IP: {ip} | Hostname: {host}
- Severity: {sev} | Fidelity Score: {fidelity}/100 | MITRE: {mitre_str}

Write exactly 5 phases with exactly 4 numbered steps each.
Each step must follow this format: [Verb] [specific target] using [tool/command] — look for [expected result or red flag].

PHASE 1: CONTAINMENT (0-15 minutes)
PHASE 2: INVESTIGATION (15-60 minutes)
PHASE 3: ERADICATION (1-4 hours)
PHASE 4: RECOVERY (4-24 hours)
PHASE 5: POST-INCIDENT (24-48 hours)

Important rules:
- Reference the actual IP {ip} and user {user} in relevant steps
- Include specific commands (e.g. netstat, grep, Get-ADUser, tcpdump)
- Each step starts with an action verb (Block, Query, Disable, Capture, Verify, Notify)
- Add a brief "Why:" note after each step explaining the reasoning for a junior analyst
- Be specific about WHERE to look (which log file, which system, which tool)"""
    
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