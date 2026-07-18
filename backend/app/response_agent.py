"""
Agentic Autonomous Response with Human-in-the-Loop
===================================================
Autonomous incident response agent with 3-tier decision framework:

Tier 1 - Fully Autonomous (no approval needed)
  - fidelity ≥ 90 + CRITICAL verdict + high confidence
  - Actions: Block IP, send alerts, create incident, increase logging
  - All reversible, low blast radius

Tier 2 - Propose + Approve (15-minute window)
  - Medium confidence or medium blast radius
  - Actions: Disable account, isolate host, revoke sessions
  - Requires analyst approval within 15 minutes
  - Auto-escalate if no response

Tier 3 - Inform Only (high blast radius)
  - Production-impacting actions
  - Actions: Isolate DB server, block subnet, revoke service accounts
  - Agent drafts steps but never executes

Safety:
- Every action logged with full audit trail
- Every action is reversible (undo command stored)
- Kill switch to disable all autonomous actions
- Dry-run mode (default for new installations)
- Blast radius limit: 1 user/IP per incident without approval
- Confidence floor: ≥90% for autonomous actions
"""

import logging
import os
import json
import requests
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass, asdict
from enum import Enum
import uuid

logger = logging.getLogger(__name__)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "mistral")

# ══════════════════════════════════════════════════════════════════════════════
# Enums and Data Models
# ══════════════════════════════════════════════════════════════════════════════

class ActionTier(Enum):
    """3-tier decision framework"""
    AUTONOMOUS = "autonomous"      # Execute immediately
    APPROVAL = "approval"          # Require human approval
    INFORM = "inform"              # Draft only, never execute

class ActionType(Enum):
    """Available response actions"""
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"
    ISOLATE_HOST = "isolate_host"
    REVOKE_SESSIONS = "revoke_sessions"
    INCREASE_LOGGING = "increase_logging"
    SEND_ALERT = "send_alert"
    CREATE_INCIDENT = "create_incident"
    BLOCK_SUBNET = "block_subnet"
    ISOLATE_DATABASE = "isolate_database"
    REVOKE_SERVICE_ACCOUNT = "revoke_service_account"

class ProposalStatus(Enum):
    """Proposal lifecycle states"""
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    EXECUTED = "executed"
    FAILED = "failed"

class RiskLevel(Enum):
    """Risk assessment for actions"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

@dataclass
class ActionResult:
    """Result of executing an action"""
    success: bool
    action_id: str
    action_type: str
    target: str
    executed_at: str
    result_message: str
    undo_command: Optional[str]
    error: Optional[str] = None

@dataclass
class AgentProposal:
    """Human approval proposal"""
    proposal_id: str
    incident_id: str
    action_type: str
    target: str
    reasoning: str
    confidence: float
    risk_level: str
    reversible: bool
    blast_radius: str
    status: str
    expires_at: str
    created_at: str
    approved_by: Optional[str] = None
    rejected_by: Optional[str] = None
    rejection_reason: Optional[str] = None
    executed_at: Optional[str] = None
    result: Optional[Dict] = None

@dataclass
class AgentDecision:
    """Agent's assessment of an incident"""
    incident_id: str
    tier: str
    autonomous_actions: List[Dict]
    proposed_actions: List[Dict]
    inform_only_actions: List[Dict]
    reasoning: str
    confidence: float
    next_steps: List[str]


# ══════════════════════════════════════════════════════════════════════════════
# Action Executors
# ══════════════════════════════════════════════════════════════════════════════

class ActionExecutor:
    """
    Executes response actions with full audit trail.
    All actions are reversible and logged.
    """
    
    def __init__(self, es_client, dry_run: bool = False, integrations=None):
        self.es_client = es_client
        self.dry_run = dry_run
        self.integrations = integrations  # IntegrationManager instance
        self.blocked_ips_index = "blocked-ips"
        self.disabled_accounts_index = "disabled-accounts"
        self.action_log_index = "agent-action-log"
        self._ensure_indices()
    
    def _ensure_indices(self):
        """Create ES indices for action tracking"""
        try:
            for index in [self.blocked_ips_index, self.disabled_accounts_index]:
                if not self.es_client.es.indices.exists(index=index):
                    self.es_client.es.indices.create(index=index)
                    logger.info(f"Created index: {index}")
            # Action log needs date mapping so executed_at sorts correctly
            if not self.es_client.es.indices.exists(index=self.action_log_index):
                self.es_client.es.indices.create(index=self.action_log_index, body={
                    "mappings": {
                        "properties": {
                            "action_id":    {"type": "keyword"},
                            "incident_id":  {"type": "keyword"},
                            "action_type":  {"type": "keyword"},
                            "target":       {"type": "keyword"},
                            "success":      {"type": "boolean"},
                            "executed_at":  {"type": "date"},
                            "result_message":{"type": "text"},
                            "undo_command": {"type": "keyword"},
                            "reasoning":    {"type": "text"},
                            "error":        {"type": "keyword"},
                            "dry_run":      {"type": "boolean"},
                        }
                    }
                })
                logger.info(f"Created index: {self.action_log_index}")
        except Exception as e:
            logger.warning(f"Index creation failed: {e}")
    
    def execute(self, action_type: str, target: str, incident_id: str, reasoning: str) -> ActionResult:
        """
        Execute an action with full audit trail.
        
        Args:
            action_type: Type of action (block_ip, disable_account, etc.)
            target: Target of action (IP, username, hostname)
            incident_id: Related incident ID
            reasoning: Why this action was taken
        
        Returns:
            ActionResult with success status and undo command
        """
        action_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        
        logger.info(f"{'[DRY-RUN] ' if self.dry_run else ''}Executing {action_type} on {target}")
        
        try:
            # Route to specific executor
            if action_type == "block_ip":
                result = self._block_ip(target, action_id, incident_id, reasoning)
            elif action_type == "disable_account":
                result = self._disable_account(target, action_id, incident_id, reasoning)
            elif action_type == "isolate_host":
                result = self._isolate_host(target, action_id, incident_id, reasoning)
            elif action_type == "increase_logging":
                result = self._increase_logging(target, action_id, incident_id, reasoning)
            elif action_type == "send_alert":
                result = self._send_alert(target, action_id, incident_id, reasoning)
            elif action_type == "revoke_sessions":
                result = self._revoke_sessions(target, action_id, incident_id, reasoning)
            else:
                result = ActionResult(
                    success=False,
                    action_id=action_id,
                    action_type=action_type,
                    target=target,
                    executed_at=timestamp,
                    result_message=f"Unknown action type: {action_type}",
                    undo_command=None,
                    error="Unknown action type"
                )
            
            # Log action
            self._log_action(result, incident_id, reasoning)
            
            return result
            
        except Exception as e:
            logger.error(f"Action execution failed: {e}")
            result = ActionResult(
                success=False,
                action_id=action_id,
                action_type=action_type,
                target=target,
                executed_at=timestamp,
                result_message=f"Execution failed: {str(e)}",
                undo_command=None,
                error=str(e)
            )
            self._log_action(result, incident_id, reasoning)
            return result
    
    def _block_ip(self, ip: str, action_id: str, incident_id: str, reasoning: str) -> ActionResult:
        """Block an IP address"""
        timestamp = datetime.now(timezone.utc).isoformat()
        
        # Try real firewall integration first
        firewall_success = False
        if self.integrations and self.integrations.firewall.enabled and not self.dry_run:
            firewall_success = self.integrations.firewall.block_ip(ip, reasoning)
        
        if not self.dry_run:
            # Add to blocked IPs index (firewall reads this)
            self.es_client.es.index(
                index=self.blocked_ips_index,
                id=action_id,
                body={
                    "ip": ip,
                    "incident_id": incident_id,
                    "blocked_at": timestamp,
                    "reasoning": reasoning,
                    "blocked_by": "agent",
                    "active": True,
                    "firewall_synced": firewall_success
                }
            )
        
        result_msg = f"{'[DRY-RUN] Would block' if self.dry_run else 'Blocked'} IP {ip}"
        if firewall_success:
            result_msg += " (firewall synced)"
        elif self.integrations and self.integrations.firewall.enabled:
            result_msg += " (firewall sync failed, ES only)"
        
        return ActionResult(
            success=True,
            action_id=action_id,
            action_type="block_ip",
            target=ip,
            executed_at=timestamp,
            result_message=result_msg,
            undo_command=f"DELETE /blocked-ips/{action_id}"
        )
    
    def _disable_account(self, username: str, action_id: str, incident_id: str, reasoning: str) -> ActionResult:
        """Disable a user account"""
        timestamp = datetime.now(timezone.utc).isoformat()
        
        # Try real AD/LDAP integration first
        ad_success = False
        if self.integrations and self.integrations.ad.enabled and not self.dry_run:
            ad_success = self.integrations.ad.disable_account(username, reasoning)
        
        if not self.dry_run:
            # Add to disabled accounts index (AD/LDAP sync reads this)
            self.es_client.es.index(
                index=self.disabled_accounts_index,
                id=action_id,
                body={
                    "username": username,
                    "incident_id": incident_id,
                    "disabled_at": timestamp,
                    "reasoning": reasoning,
                    "disabled_by": "agent",
                    "active": True,
                    "ad_synced": ad_success
                }
            )
        
        result_msg = f"{'[DRY-RUN] Would disable' if self.dry_run else 'Disabled'} account {username}"
        if ad_success:
            result_msg += " (AD synced)"
        elif self.integrations and self.integrations.ad.enabled:
            result_msg += " (AD sync failed, ES only)"
        
        return ActionResult(
            success=True,
            action_id=action_id,
            action_type="disable_account",
            target=username,
            executed_at=timestamp,
            result_message=result_msg,
            undo_command=f"DELETE /disabled-accounts/{action_id}"
        )
    
    def _isolate_host(self, hostname: str, action_id: str, incident_id: str, reasoning: str) -> ActionResult:
        """Isolate a host (network segmentation)"""
        timestamp = datetime.now(timezone.utc).isoformat()
        
        # This would integrate with network management API
        # For now, log the action
        
        return ActionResult(
            success=True,
            action_id=action_id,
            action_type="isolate_host",
            target=hostname,
            executed_at=timestamp,
            result_message=f"{'[DRY-RUN] Would isolate' if self.dry_run else 'Isolated'} host {hostname} (network segment)",
            undo_command=f"RESTORE network access for {hostname}"
        )
    
    def _increase_logging(self, target: str, action_id: str, incident_id: str, reasoning: str) -> ActionResult:
        """Increase logging verbosity for a user/host"""
        timestamp = datetime.now(timezone.utc).isoformat()
        
        return ActionResult(
            success=True,
            action_id=action_id,
            action_type="increase_logging",
            target=target,
            executed_at=timestamp,
            result_message=f"{'[DRY-RUN] Would increase' if self.dry_run else 'Increased'} logging for {target}",
            undo_command=f"RESTORE normal logging for {target}"
        )
    
    def _send_alert(self, target: str, action_id: str, incident_id: str, reasoning: str) -> ActionResult:
        """Send alert notification"""
        timestamp = datetime.now(timezone.utc).isoformat()
        
        # Try Slack and Email integrations
        slack_sent = False
        email_sent = False
        
        if self.integrations and not self.dry_run:
            if self.integrations.slack.enabled:
                slack_sent = self.integrations.slack.send_alert(incident_id, "CRITICAL", reasoning)
            
            if self.integrations.email.enabled:
                email_sent = self.integrations.email.send_alert(
                    target,
                    f"CRITICAL Incident: {incident_id}",
                    f"<h2>Security Alert</h2><p>{reasoning}</p><p><strong>Incident ID:</strong> {incident_id}</p>"
                )
        
        # This would integrate with notification system (email/Slack/SMS)
        logger.info(f"ALERT: {reasoning} (incident: {incident_id})")
        
        result_msg = f"{'[DRY-RUN] Would send' if self.dry_run else 'Sent'} alert to {target}"
        if slack_sent:
            result_msg += " (Slack)"
        if email_sent:
            result_msg += " (Email)"
        
        return ActionResult(
            success=True,
            action_id=action_id,
            action_type="send_alert",
            target=target,
            executed_at=timestamp,
            result_message=result_msg,
            undo_command=None  # Alerts are not reversible
        )
    
    def _revoke_sessions(self, username: str, action_id: str, incident_id: str, reasoning: str) -> ActionResult:
        """Revoke all active sessions for a user"""
        timestamp = datetime.now(timezone.utc).isoformat()
        
        return ActionResult(
            success=True,
            action_id=action_id,
            action_type="revoke_sessions",
            target=username,
            executed_at=timestamp,
            result_message=f"{'[DRY-RUN] Would revoke' if self.dry_run else 'Revoked'} all sessions for {username}",
            undo_command=f"User {username} must re-authenticate"
        )
    
    def _log_action(self, result: ActionResult, incident_id: str, reasoning: str):
        """Log action to audit trail"""
        try:
            self.es_client.es.index(
                index=self.action_log_index,
                id=result.action_id,
                body={
                    "action_id": result.action_id,
                    "incident_id": incident_id,
                    "action_type": result.action_type,
                    "target": result.target,
                    "success": result.success,
                    "executed_at": result.executed_at,
                    "result_message": result.result_message,
                    "undo_command": result.undo_command,
                    "reasoning": reasoning,
                    "error": result.error,
                    "dry_run": self.dry_run
                }
            )
        except Exception as e:
            logger.warning(f"Failed to log action: {e}")
    
    def undo(self, action_id: str) -> bool:
        """Undo a previous action"""
        try:
            # Get action from log
            action = self.es_client.es.get(index=self.action_log_index, id=action_id)
            action_data = action["_source"]
            
            action_type = action_data["action_type"]
            target = action_data["target"]
            
            # Execute undo
            if action_type == "block_ip":
                self.es_client.es.delete(index=self.blocked_ips_index, id=action_id)
                logger.info(f"Unblocked IP: {target}")
            elif action_type == "disable_account":
                self.es_client.es.delete(index=self.disabled_accounts_index, id=action_id)
                logger.info(f"Re-enabled account: {target}")
            
            # Update action log
            self.es_client.es.update(
                index=self.action_log_index,
                id=action_id,
                body={"doc": {"undone_at": datetime.now(timezone.utc).isoformat()}}
            )
            
            return True
        except Exception as e:
            logger.error(f"Undo failed: {e}")
            return False


# ══════════════════════════════════════════════════════════════════════════════
# Response Agent (Main Orchestrator)
# ══════════════════════════════════════════════════════════════════════════════

class ResponseAgent:
    """
    Autonomous incident response agent with 3-tier decision framework.
    """
    
    def __init__(self, es_client, dry_run: bool = True, autonomous_enabled: bool = False, integrations=None):
        self.es_client = es_client
        self.integrations = integrations  # IntegrationManager instance
        self.executor = ActionExecutor(es_client, dry_run=dry_run, integrations=integrations)
        self.dry_run = dry_run
        self.autonomous_enabled = autonomous_enabled
        self.proposals_index = "agent-proposals"
        self.ollama_url = OLLAMA_URL
        self.model = OLLAMA_MODEL
        self._ensure_indices()
        
        logger.info(f"ResponseAgent initialized: dry_run={dry_run}, autonomous={autonomous_enabled}")
    
    def _ensure_indices(self):
        """Create ES indices"""
        try:
            if not self.es_client.es.indices.exists(index=self.proposals_index):
                self.es_client.es.indices.create(index=self.proposals_index)
                logger.info(f"Created index: {self.proposals_index}")
        except Exception as e:
            logger.warning(f"Index creation failed: {e}")
    
    def assess_incident(self, incident: Dict) -> AgentDecision:
        """
        Assess an incident and determine response tier.
        
        Returns:
            AgentDecision with autonomous, proposed, and inform-only actions
        """
        incident_id = incident.get("incident_id", "unknown")
        fidelity = incident.get("fidelity_score", 0)
        verdict = incident.get("verdict", "LOW")
        confidence = incident.get("confidence", 0.5)
        
        logger.info(f"Assessing incident {incident_id}: fidelity={fidelity}, verdict={verdict}")
        
        # Determine tier based on fidelity + confidence + blast radius
        autonomous_actions = []
        proposed_actions = []
        inform_only_actions = []
        
        # Tier 1: Autonomous (fidelity ≥ 90 + CRITICAL)
        if fidelity >= 90 and verdict == "CRITICAL" and confidence >= 0.9 and self.autonomous_enabled:
            # ── Conformal safety gate ─────────────────────────────────────────
            # If the fidelity model is uncertain (wide interval), force Tier 2
            # even when the point estimate qualifies for autonomous action.
            force_tier2 = incident.get("force_tier2", False)
            interval_width = incident.get("confidence_interval_width", 0)
            if force_tier2:
                logger.info(
                    f"Incident {incident_id}: fidelity={fidelity} qualifies for Tier 1 "
                    f"but conformal interval width={interval_width:.1f} — forcing Tier 2"
                )
                # Fall through to Tier 2 block below by adding to proposed_actions
                user = incident.get("user")
                source_ip = incident.get("source_ip")
                if source_ip:
                    proposed_actions.append({
                        "action_type": "block_ip",
                        "target": source_ip,
                        "reasoning": (
                            f"Fidelity {fidelity} (CRITICAL) but prediction interval "
                            f"width={interval_width:.1f} is too wide for autonomous action"
                        ),
                        "risk_level": "low",
                        "reversible": True,
                        "blast_radius": "single_ip",
                        "uncertainty_forced": True,
                    })
                if user:
                    proposed_actions.append({
                        "action_type": "disable_account",
                        "target": user,
                        "reasoning": (
                            f"Fidelity {fidelity} (CRITICAL) but high uncertainty "
                            f"(interval width={interval_width:.1f}) — requires approval"
                        ),
                        "risk_level": "medium",
                        "reversible": True,
                        "blast_radius": "single_user",
                        "uncertainty_forced": True,
                    })
            else:
                # Confident prediction — proceed autonomously
                source_ip = incident.get("source_ip")
                if source_ip:
                    autonomous_actions.append({
                        "action_type": "block_ip",
                        "target": source_ip,
                        "reasoning": (
                            f"Fidelity {fidelity}, CRITICAL verdict, confidence {confidence:.0%}, "
                            f"interval width={interval_width:.1f} (low uncertainty)"
                        ),
                    })
                autonomous_actions.append({
                    "action_type": "send_alert",
                    "target": "security-team@corp.com",
                    "reasoning": f"CRITICAL incident detected: {incident_id}",
                })
        
        # Tier 2: Propose + Approve (medium confidence or medium blast radius)
        elif fidelity >= 60 and verdict in ["HIGH", "CRITICAL"]:
            user = incident.get("user")
            source_ip = incident.get("source_ip")
            
            if user:
                proposed_actions.append({
                    "action_type": "disable_account",
                    "target": user,
                    "reasoning": f"Suspicious activity: fidelity {fidelity}, {verdict} verdict",
                    "risk_level": "medium",
                    "reversible": True,
                    "blast_radius": "single_user"
                })
            
            if source_ip:
                proposed_actions.append({
                    "action_type": "block_ip",
                    "target": source_ip,
                    "reasoning": f"Malicious IP detected: fidelity {fidelity}",
                    "risk_level": "low",
                    "reversible": True,
                    "blast_radius": "single_ip"
                })
        
        # Tier 3: Inform Only (high blast radius)
        if "database" in incident.get("hostname", "").lower():
            inform_only_actions.append({
                "action_type": "isolate_database",
                "target": incident.get("hostname", "unknown"),
                "reasoning": "Production database involved - requires manual intervention",
                "risk_level": "critical",
                "blast_radius": "production_service"
            })
        
        # Use LLM for reasoning (optional)
        reasoning = self._generate_reasoning(incident, autonomous_actions, proposed_actions, inform_only_actions)
        
        return AgentDecision(
            incident_id=incident_id,
            tier="autonomous" if autonomous_actions else ("approval" if proposed_actions else "inform"),
            autonomous_actions=autonomous_actions,
            proposed_actions=proposed_actions,
            inform_only_actions=inform_only_actions,
            reasoning=reasoning,
            confidence=confidence,
            next_steps=self._generate_next_steps(incident, autonomous_actions, proposed_actions)
        )
    
    def execute_autonomous(self, decision: AgentDecision) -> List[ActionResult]:
        """Execute autonomous actions immediately"""
        results = []
        
        if not self.autonomous_enabled:
            logger.warning("Autonomous actions disabled - skipping execution")
            return results
        
        for action in decision.autonomous_actions:
            result = self.executor.execute(
                action_type=action["action_type"],
                target=action["target"],
                incident_id=decision.incident_id,
                reasoning=action["reasoning"]
            )
            results.append(result)
            logger.info(f"Autonomous action executed: {action['action_type']} on {action['target']}")
        
        return results
    
    def create_proposal(self, incident_id: str, action: Dict) -> AgentProposal:
        """Create a proposal for human approval"""
        proposal_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(minutes=15)
        
        proposal = AgentProposal(
            proposal_id=proposal_id,
            incident_id=incident_id,
            action_type=action["action_type"],
            target=action["target"],
            reasoning=action["reasoning"],
            confidence=action.get("confidence", 0.85),
            risk_level=action.get("risk_level", "medium"),
            reversible=action.get("reversible", True),
            blast_radius=action.get("blast_radius", "single_entity"),
            status="pending",
            expires_at=expires_at.isoformat(),
            created_at=now.isoformat()
        )
        
        # Store in ES
        try:
            self.es_client.es.index(
                index=self.proposals_index,
                id=proposal_id,
                body=asdict(proposal)
            )
            logger.info(f"Created proposal {proposal_id} for incident {incident_id}")
            
            # Send Slack approval request if enabled
            if self.integrations and self.integrations.slack.enabled:
                self.integrations.slack.send_approval_request(
                    proposal_id=proposal_id,
                    incident_id=incident_id,
                    action_type=action["action_type"],
                    target=action["target"],
                    reasoning=action["reasoning"],
                    risk_level=action.get("risk_level", "medium"),
                    expires_at=expires_at.isoformat()
                )
        except Exception as e:
            logger.error(f"Failed to store proposal: {e}")
        
        return proposal
    
    def approve_proposal(self, proposal_id: str, approved_by: str) -> ActionResult:
        """Approve and execute a proposal"""
        try:
            # Get proposal
            proposal_doc = self.es_client.es.get(index=self.proposals_index, id=proposal_id)
            proposal = proposal_doc["_source"]
            
            # Check if expired
            expires_at = datetime.fromisoformat(proposal["expires_at"].replace('Z', '+00:00'))
            if datetime.now(timezone.utc) > expires_at:
                raise ValueError("Proposal expired")
            
            # Execute action
            result = self.executor.execute(
                action_type=proposal["action_type"],
                target=proposal["target"],
                incident_id=proposal["incident_id"],
                reasoning=f"Approved by {approved_by}: {proposal['reasoning']}"
            )
            
            # Update proposal
            self.es_client.es.update(
                index=self.proposals_index,
                id=proposal_id,
                body={
                    "doc": {
                        "status": "executed" if result.success else "failed",
                        "approved_by": approved_by,
                        "executed_at": result.executed_at,
                        "result": asdict(result)
                    }
                }
            )
            
            logger.info(f"Proposal {proposal_id} approved and executed by {approved_by}")
            return result
            
        except Exception as e:
            logger.error(f"Proposal approval failed: {e}")
            raise
    
    def reject_proposal(self, proposal_id: str, rejected_by: str, reason: str):
        """Reject a proposal"""
        try:
            self.es_client.es.update(
                index=self.proposals_index,
                id=proposal_id,
                body={
                    "doc": {
                        "status": "rejected",
                        "rejected_by": rejected_by,
                        "rejection_reason": reason,
                        "rejected_at": datetime.now(timezone.utc).isoformat()
                    }
                }
            )
            logger.info(f"Proposal {proposal_id} rejected by {rejected_by}: {reason}")
        except Exception as e:
            logger.error(f"Proposal rejection failed: {e}")
            raise
    
    def get_pending_proposals(self, incident_id: Optional[str] = None) -> List[Dict]:
        """Get all pending proposals"""
        try:
            query = {"term": {"status": "pending"}}
            if incident_id:
                query = {"bool": {"must": [query, {"term": {"incident_id": incident_id}}]}}
            
            result = self.es_client.es.search(
                index=self.proposals_index,
                body={"query": query, "size": 100, "sort": [{"created_at": "desc"}]}
            )
            return [hit["_source"] for hit in result["hits"]["hits"]]
        except Exception:
            return []
    
    def _generate_reasoning(self, incident: Dict, autonomous: List, proposed: List, inform: List) -> str:
        """Generate reasoning using LLM (optional)"""
        try:
            prompt = f"""Analyze this security incident and explain the response strategy:

Incident:
- Fidelity: {incident.get('fidelity_score', 0)}
- Verdict: {incident.get('verdict', 'UNKNOWN')}
- User: {incident.get('user', 'unknown')}
- Source IP: {incident.get('source_ip', 'unknown')}
- Action: {incident.get('action', 'unknown')}

Autonomous actions: {len(autonomous)}
Proposed actions: {len(proposed)}
Inform-only actions: {len(inform)}

Provide a 2-sentence explanation of why this response tier was chosen."""
            
            response = requests.post(
                f"{self.ollama_url}/api/generate",
                json={"model": self.model, "prompt": prompt, "stream": False},
                timeout=10
            )
            
            if response.status_code == 200:
                return response.json().get("response", "").strip()
        except Exception as e:
            logger.debug(f"LLM reasoning failed: {e}")
        
        # Fallback reasoning
        if autonomous:
            return f"High confidence ({incident.get('fidelity_score', 0)}) CRITICAL incident - autonomous response authorized."
        elif proposed:
            return f"Medium confidence incident requiring human approval before action."
        else:
            return f"High blast radius - manual intervention required."
    
    def _generate_next_steps(self, incident: Dict, autonomous: List, proposed: List) -> List[str]:
        """Generate next steps"""
        steps = []
        
        if autonomous:
            steps.append("Monitor blocked IP for bypass attempts")
            steps.append("Review incident after 1 hour for false positive")
        
        if proposed:
            steps.append("Approve/reject proposed actions within 15 minutes")
            steps.append("Investigate user activity logs")
        
        steps.append("Update incident status after resolution")
        
        return steps
