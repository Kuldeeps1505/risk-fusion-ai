"""
Real-World Integrations for Autonomous Response
================================================
Integrations with external systems:
- Slack: Notifications and approval workflows
- Firewall: Block/unblock IPs
- AD/LDAP: Disable/enable accounts
- Email: Alert notifications

All integrations are optional and gracefully degrade if not configured.
"""

import logging
import os
import requests
from typing import Dict, Optional
from datetime import datetime

logger = logging.getLogger(__name__)

# ══════════════════════════════════════════════════════════════════════════════
# Slack Integration
# ══════════════════════════════════════════════════════════════════════════════

class SlackIntegration:
    """
    Send notifications and approval requests to Slack.
    
    Setup:
    1. Create Slack app: https://api.slack.com/apps
    2. Add "Incoming Webhooks" and "Interactive Components"
    3. Set SLACK_WEBHOOK_URL environment variable
    """
    
    def __init__(self):
        self.webhook_url = os.getenv("SLACK_WEBHOOK_URL")
        self.enabled = bool(self.webhook_url)
        
        if self.enabled:
            logger.info("Slack integration enabled")
        else:
            logger.warning("Slack integration disabled (SLACK_WEBHOOK_URL not set)")
    
    def send_alert(self, incident_id: str, severity: str, message: str) -> bool:
        """Send alert notification to Slack"""
        if not self.enabled:
            logger.debug(f"[DRY-RUN] Would send Slack alert: {message}")
            return False
        
        try:
            color = {
                "CRITICAL": "#dc2626",
                "HIGH": "#ea580c",
                "MEDIUM": "#f59e0b",
                "LOW": "#10b981"
            }.get(severity, "#6b7280")
            
            payload = {
                "attachments": [{
                    "color": color,
                    "title": f"🚨 {severity} Incident Detected",
                    "text": message,
                    "fields": [
                        {"title": "Incident ID", "value": incident_id, "short": True},
                        {"title": "Severity", "value": severity, "short": True}
                    ],
                    "footer": "RiskFusion AI",
                    "ts": int(datetime.now().timestamp())
                }]
            }
            
            response = requests.post(self.webhook_url, json=payload, timeout=5)
            response.raise_for_status()
            
            logger.info(f"Slack alert sent for incident {incident_id}")
            return True
            
        except Exception as e:
            logger.error(f"Slack alert failed: {e}")
            return False
    
    def send_approval_request(
        self,
        proposal_id: str,
        incident_id: str,
        action_type: str,
        target: str,
        reasoning: str,
        risk_level: str,
        expires_at: str
    ) -> bool:
        """Send approval request to Slack with interactive buttons"""
        if not self.enabled:
            logger.debug(f"[DRY-RUN] Would send Slack approval request for {proposal_id}")
            return False
        
        try:
            color = {
                "critical": "#dc2626",
                "high": "#ea580c",
                "medium": "#f59e0b",
                "low": "#10b981"
            }.get(risk_level.lower(), "#6b7280")
            
            payload = {
                "attachments": [{
                    "color": color,
                    "title": "⏳ Agent Action Requires Approval",
                    "text": f"*Action:* {action_type.replace('_', ' ').title()}\n*Target:* `{target}`\n*Reasoning:* {reasoning}",
                    "fields": [
                        {"title": "Incident ID", "value": incident_id, "short": True},
                        {"title": "Risk Level", "value": risk_level.upper(), "short": True},
                        {"title": "Expires", "value": expires_at, "short": True},
                        {"title": "Proposal ID", "value": proposal_id, "short": True}
                    ],
                    "actions": [
                        {
                            "type": "button",
                            "text": "✓ Approve",
                            "style": "primary",
                            "value": f"approve:{proposal_id}"
                        },
                        {
                            "type": "button",
                            "text": "✗ Reject",
                            "style": "danger",
                            "value": f"reject:{proposal_id}"
                        }
                    ],
                    "footer": "RiskFusion AI · Respond within 15 minutes",
                    "ts": int(datetime.now().timestamp())
                }]
            }
            
            response = requests.post(self.webhook_url, json=payload, timeout=5)
            response.raise_for_status()
            
            logger.info(f"Slack approval request sent for proposal {proposal_id}")
            return True
            
        except Exception as e:
            logger.error(f"Slack approval request failed: {e}")
            return False


# ══════════════════════════════════════════════════════════════════════════════
# Firewall Integration
# ══════════════════════════════════════════════════════════════════════════════

class FirewallIntegration:
    """
    Block/unblock IPs in firewall.
    
    Supports:
    - Palo Alto Networks
    - Cisco ASA
    - Fortinet FortiGate
    - Generic REST API
    
    Setup:
    Set environment variables:
    - FIREWALL_TYPE: paloalto|cisco|fortinet|generic
    - FIREWALL_API_URL: https://firewall.example.com/api
    - FIREWALL_API_KEY: your-api-key
    """
    
    def __init__(self):
        self.firewall_type = os.getenv("FIREWALL_TYPE", "generic")
        self.api_url = os.getenv("FIREWALL_API_URL")
        self.api_key = os.getenv("FIREWALL_API_KEY")
        self.enabled = bool(self.api_url and self.api_key)
        
        if self.enabled:
            logger.info(f"Firewall integration enabled ({self.firewall_type})")
        else:
            logger.warning("Firewall integration disabled (FIREWALL_API_URL or FIREWALL_API_KEY not set)")
    
    def block_ip(self, ip: str, reason: str) -> bool:
        """Block an IP address in the firewall"""
        if not self.enabled:
            logger.info(f"[DRY-RUN] Would block IP {ip} in firewall: {reason}")
            return True  # Simulate success in dry-run
        
        try:
            if self.firewall_type == "paloalto":
                return self._block_ip_paloalto(ip, reason)
            elif self.firewall_type == "cisco":
                return self._block_ip_cisco(ip, reason)
            elif self.firewall_type == "fortinet":
                return self._block_ip_fortinet(ip, reason)
            else:
                return self._block_ip_generic(ip, reason)
        except Exception as e:
            logger.error(f"Firewall block failed: {e}")
            return False
    
    def unblock_ip(self, ip: str) -> bool:
        """Unblock an IP address in the firewall"""
        if not self.enabled:
            logger.info(f"[DRY-RUN] Would unblock IP {ip} in firewall")
            return True
        
        try:
            if self.firewall_type == "paloalto":
                return self._unblock_ip_paloalto(ip)
            elif self.firewall_type == "cisco":
                return self._unblock_ip_cisco(ip)
            elif self.firewall_type == "fortinet":
                return self._unblock_ip_fortinet(ip)
            else:
                return self._unblock_ip_generic(ip)
        except Exception as e:
            logger.error(f"Firewall unblock failed: {e}")
            return False
    
    def _block_ip_paloalto(self, ip: str, reason: str) -> bool:
        """Block IP in Palo Alto Networks firewall"""
        # Example API call (adjust for your Palo Alto version)
        headers = {"X-PAN-KEY": self.api_key}
        data = {
            "type": "config",
            "action": "set",
            "xpath": f"/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address/entry[@name='blocked-{ip}']",
            "element": f"<ip-netmask>{ip}/32</ip-netmask><description>{reason}</description>"
        }
        
        response = requests.post(f"{self.api_url}/api/", params=data, headers=headers, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Blocked IP {ip} in Palo Alto firewall")
        return True
    
    def _block_ip_cisco(self, ip: str, reason: str) -> bool:
        """Block IP in Cisco ASA firewall"""
        # Example API call (adjust for your Cisco version)
        headers = {"X-Auth-Token": self.api_key, "Content-Type": "application/json"}
        data = {
            "kind": "object#NetworkObjGroup",
            "name": f"blocked-{ip}",
            "members": [{"kind": "IPv4Address", "value": ip}],
            "description": reason
        }
        
        response = requests.post(f"{self.api_url}/api/objects/networkobjectgroups", json=data, headers=headers, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Blocked IP {ip} in Cisco ASA firewall")
        return True
    
    def _block_ip_fortinet(self, ip: str, reason: str) -> bool:
        """Block IP in Fortinet FortiGate firewall"""
        # Example API call (adjust for your FortiGate version)
        headers = {"Authorization": f"Bearer {self.api_key}"}
        data = {
            "name": f"blocked-{ip}",
            "type": "ipmask",
            "subnet": f"{ip}/32",
            "comment": reason
        }
        
        response = requests.post(f"{self.api_url}/api/v2/cmdb/firewall/address", json=data, headers=headers, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Blocked IP {ip} in FortiGate firewall")
        return True
    
    def _block_ip_generic(self, ip: str, reason: str) -> bool:
        """Block IP using generic REST API"""
        headers = {"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"}
        data = {"ip": ip, "action": "block", "reason": reason}
        
        response = requests.post(f"{self.api_url}/block", json=data, headers=headers, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Blocked IP {ip} in firewall (generic API)")
        return True
    
    def _unblock_ip_paloalto(self, ip: str) -> bool:
        """Unblock IP in Palo Alto Networks firewall"""
        headers = {"X-PAN-KEY": self.api_key}
        data = {
            "type": "config",
            "action": "delete",
            "xpath": f"/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/address/entry[@name='blocked-{ip}']"
        }
        
        response = requests.post(f"{self.api_url}/api/", params=data, headers=headers, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Unblocked IP {ip} in Palo Alto firewall")
        return True
    
    def _unblock_ip_cisco(self, ip: str) -> bool:
        """Unblock IP in Cisco ASA firewall"""
        headers = {"X-Auth-Token": self.api_key}
        response = requests.delete(f"{self.api_url}/api/objects/networkobjectgroups/blocked-{ip}", headers=headers, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Unblocked IP {ip} in Cisco ASA firewall")
        return True
    
    def _unblock_ip_fortinet(self, ip: str) -> bool:
        """Unblock IP in Fortinet FortiGate firewall"""
        headers = {"Authorization": f"Bearer {self.api_key}"}
        response = requests.delete(f"{self.api_url}/api/v2/cmdb/firewall/address/blocked-{ip}", headers=headers, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Unblocked IP {ip} in FortiGate firewall")
        return True
    
    def _unblock_ip_generic(self, ip: str) -> bool:
        """Unblock IP using generic REST API"""
        headers = {"Authorization": f"Bearer {self.api_key}"}
        response = requests.delete(f"{self.api_url}/block/{ip}", headers=headers, timeout=10)
        response.raise_for_status()
        
        logger.info(f"Unblocked IP {ip} in firewall (generic API)")
        return True


# ══════════════════════════════════════════════════════════════════════════════
# AD/LDAP Integration
# ══════════════════════════════════════════════════════════════════════════════

class ADIntegration:
    """
    Disable/enable user accounts in Active Directory or LDAP.
    
    Setup:
    Set environment variables:
    - AD_SERVER: ldap://ad.example.com
    - AD_BIND_DN: CN=admin,DC=example,DC=com
    - AD_BIND_PASSWORD: your-password
    - AD_BASE_DN: DC=example,DC=com
    """
    
    def __init__(self):
        self.server = os.getenv("AD_SERVER")
        self.bind_dn = os.getenv("AD_BIND_DN")
        self.bind_password = os.getenv("AD_BIND_PASSWORD")
        self.base_dn = os.getenv("AD_BASE_DN")
        self.enabled = bool(self.server and self.bind_dn and self.bind_password and self.base_dn)
        
        if self.enabled:
            logger.info("AD/LDAP integration enabled")
        else:
            logger.warning("AD/LDAP integration disabled (AD_* environment variables not set)")
    
    def disable_account(self, username: str, reason: str) -> bool:
        """Disable a user account in AD/LDAP"""
        if not self.enabled:
            logger.info(f"[DRY-RUN] Would disable AD account {username}: {reason}")
            return True
        
        try:
            # This requires python-ldap package
            # pip install python-ldap
            import ldap
            
            conn = ldap.initialize(self.server)
            conn.simple_bind_s(self.bind_dn, self.bind_password)
            
            # Search for user
            search_filter = f"(sAMAccountName={username})"
            result = conn.search_s(self.base_dn, ldap.SCOPE_SUBTREE, search_filter, ['distinguishedName'])
            
            if not result:
                logger.warning(f"User {username} not found in AD")
                return False
            
            user_dn = result[0][0]
            
            # Disable account (set userAccountControl to 514 = disabled)
            mod_attrs = [(ldap.MOD_REPLACE, 'userAccountControl', [b'514'])]
            conn.modify_s(user_dn, mod_attrs)
            
            conn.unbind_s()
            
            logger.info(f"Disabled AD account {username}")
            return True
            
        except ImportError:
            logger.error("python-ldap not installed. Run: pip install python-ldap")
            return False
        except Exception as e:
            logger.error(f"AD account disable failed: {e}")
            return False
    
    def enable_account(self, username: str) -> bool:
        """Enable a user account in AD/LDAP"""
        if not self.enabled:
            logger.info(f"[DRY-RUN] Would enable AD account {username}")
            return True
        
        try:
            import ldap
            
            conn = ldap.initialize(self.server)
            conn.simple_bind_s(self.bind_dn, self.bind_password)
            
            search_filter = f"(sAMAccountName={username})"
            result = conn.search_s(self.base_dn, ldap.SCOPE_SUBTREE, search_filter, ['distinguishedName'])
            
            if not result:
                logger.warning(f"User {username} not found in AD")
                return False
            
            user_dn = result[0][0]
            
            # Enable account (set userAccountControl to 512 = enabled)
            mod_attrs = [(ldap.MOD_REPLACE, 'userAccountControl', [b'512'])]
            conn.modify_s(user_dn, mod_attrs)
            
            conn.unbind_s()
            
            logger.info(f"Enabled AD account {username}")
            return True
            
        except ImportError:
            logger.error("python-ldap not installed. Run: pip install python-ldap")
            return False
        except Exception as e:
            logger.error(f"AD account enable failed: {e}")
            return False


# ══════════════════════════════════════════════════════════════════════════════
# Email Integration
# ══════════════════════════════════════════════════════════════════════════════

class EmailIntegration:
    """
    Send email notifications.
    
    Setup:
    Set environment variables:
    - SMTP_SERVER: smtp.gmail.com
    - SMTP_PORT: 587
    - SMTP_USERNAME: your-email@example.com
    - SMTP_PASSWORD: your-password
    - SMTP_FROM: RiskFusion AI <noreply@example.com>
    """
    
    def __init__(self):
        self.server = os.getenv("SMTP_SERVER")
        self.port = int(os.getenv("SMTP_PORT", "587"))
        self.username = os.getenv("SMTP_USERNAME")
        self.password = os.getenv("SMTP_PASSWORD")
        self.from_addr = os.getenv("SMTP_FROM", "RiskFusion AI <noreply@example.com>")
        self.enabled = bool(self.server and self.username and self.password)
        
        if self.enabled:
            logger.info("Email integration enabled")
        else:
            logger.warning("Email integration disabled (SMTP_* environment variables not set)")
    
    def send_alert(self, to_addr: str, subject: str, body: str) -> bool:
        """Send email alert"""
        if not self.enabled:
            logger.info(f"[DRY-RUN] Would send email to {to_addr}: {subject}")
            return True
        
        try:
            import smtplib
            from email.mime.text import MIMEText
            from email.mime.multipart import MIMEMultipart
            
            msg = MIMEMultipart()
            msg['From'] = self.from_addr
            msg['To'] = to_addr
            msg['Subject'] = subject
            
            msg.attach(MIMEText(body, 'html'))
            
            with smtplib.SMTP(self.server, self.port) as server:
                server.starttls()
                server.login(self.username, self.password)
                server.send_message(msg)
            
            logger.info(f"Email sent to {to_addr}")
            return True
            
        except Exception as e:
            logger.error(f"Email send failed: {e}")
            return False


# ══════════════════════════════════════════════════════════════════════════════
# Integration Manager
# ══════════════════════════════════════════════════════════════════════════════

class IntegrationManager:
    """
    Centralized manager for all integrations.
    Provides a unified interface for the Response Agent.
    """
    
    def __init__(self):
        self.slack = SlackIntegration()
        self.firewall = FirewallIntegration()
        self.ad = ADIntegration()
        self.email = EmailIntegration()
        
        logger.info("Integration Manager initialized")
    
    def get_status(self) -> Dict[str, bool]:
        """Get status of all integrations"""
        return {
            "slack": self.slack.enabled,
            "firewall": self.firewall.enabled,
            "ad_ldap": self.ad.enabled,
            "email": self.email.enabled
        }
