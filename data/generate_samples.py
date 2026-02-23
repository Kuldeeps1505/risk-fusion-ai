# data/generate_samples.py
"""
Realistic banking security log generator
Generates normal activity + embedded attack scenarios
"""

import random
import json
import csv
from datetime import datetime, timedelta
from typing import List, Dict
import sys
from pathlib import Path

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))


class BankingLogGenerator:
    """Generate realistic banking security event logs"""
    
    # User profiles
    USERS = {
        # Normal employees
        "alice.johnson": {"role": "branch_manager", "risk": "low"},
        "bob.smith": {"role": "teller", "risk": "low"},
        "charlie.davis": {"role": "loan_officer", "risk": "low"},
        "david.wilson": {"role": "compliance_analyst", "risk": "low"},
        "eve.martinez": {"role": "customer_service", "risk": "low"},
        "frank.anderson": {"role": "operations", "risk": "low"},
        "grace.taylor": {"role": "IT_support", "risk": "medium"},
        
        # Privileged accounts
        "admin": {"role": "system_admin", "risk": "high"},
        "db_admin": {"role": "database_admin", "risk": "high"},
        "svc_batch": {"role": "service_account", "risk": "medium"},
        "audit_user": {"role": "auditor", "risk": "low"},
    }
    
    # Network topology
    INTERNAL_IPS = [
        "192.168.1.10", "192.168.1.11", "192.168.1.12",
        "192.168.1.20", "192.168.1.21",
        "10.0.0.5", "10.0.0.6", "10.0.1.10", "10.0.1.11"
    ]
    
    # Known attacker IPs (for realism)
    ATTACKER_IPS = [
        "45.33.32.156",      # Singapore
        "185.220.101.23",    # Tor exit node
        "198.51.100.42",     # US datacenter
        "203.0.113.55",      # Suspicious host
        "91.193.180.140",    # Eastern Europe
        "103.21.45.89"       # Residential proxy
    ]
    
    # Actions and their normal frequency
    NORMAL_ACTIONS = {
        "login": 0.30,
        "logout": 0.25,
        "view_account": 0.15,
        "query_db": 0.10,
        "file_access": 0.10,
        "api_call": 0.05,
        "report_generation": 0.05
    }
    
    SUSPICIOUS_ACTIONS = [
        "failed_login",
        "after_hours_login",
        "privilege_escalation",
        "lateral_movement",
        "data_export",
        "bulk_query",
        "unauthorized_access"
    ]
    
    # Banking resources
    RESOURCES = [
        "/database/customer_accounts",
        "/database/customer_pii",
        "/database/transactions",
        "/database/credit_cards",
        "/api/v1/account_balance",
        "/api/v1/transfer_funds",
        "/api/v1/customer_info",
        "/reports/daily_transactions.pdf",
        "/reports/audit_trail.xlsx",
        "/admin/user_management",
        "/admin/security_settings",
        "/home/finance/accounts.xlsx",
        "/home/finance/sensitive_data.csv",
        "/logs/application.log"
    ]
    
    def __init__(self, base_time: datetime = None):
        """
        Initialize generator
        
        Args:
            base_time: Reference time for event generation (defaults to now)
        """
        self.base_time = base_time or datetime.now()
        self.event_id_counter = 1
    
    def _get_business_hours_timestamp(self, days_back: int = 0) -> datetime:
        """Generate timestamp during business hours (9 AM - 6 PM, Mon-Fri)"""
        day_offset = random.randint(0, days_back)
        base = self.base_time - timedelta(days=day_offset)
        
        # Adjust to weekday
        while base.weekday() >= 5:  # Saturday=5, Sunday=6
            base -= timedelta(days=1)
        
        # Business hours: 9 AM to 6 PM
        hour = random.randint(9, 17)
        minute = random.randint(0, 59)
        
        return base.replace(hour=hour, minute=minute, second=random.randint(0, 59))
    
    def _get_after_hours_timestamp(self, days_back: int = 0) -> datetime:
        """Generate timestamp outside business hours"""
        day_offset = random.randint(0, days_back)
        base = self.base_time - timedelta(days=day_offset)
        
        # After hours: 10 PM to 5 AM, or weekends
        if random.random() > 0.5:
            # Late night
            hour = random.randint(22, 23) if random.random() > 0.5 else random.randint(0, 5)
        else:
            # Weekend
            while base.weekday() < 5:
                base += timedelta(days=1)
            hour = random.randint(0, 23)
        
        minute = random.randint(0, 59)
        return base.replace(hour=hour, minute=minute, second=random.randint(0, 59))
    
    def generate_normal_event(self) -> Dict:
        """Generate a benign banking activity event"""
        user = random.choice(list(self.USERS.keys())[:7])  # Regular employees only
        action = random.choices(
            list(self.NORMAL_ACTIONS.keys()),
            weights=list(self.NORMAL_ACTIONS.values())
        )[0]
        
        return {
            "timestamp": self._get_business_hours_timestamp(days_back=30).isoformat(),
            "source_type": random.choice(["SIEM", "EDR", "application"]),
            "severity": random.choices(
                ["LOW", "MEDIUM"],
                weights=[0.7, 0.3]
            )[0],
            "action": action,
            "outcome": "success",
            "user": user,
            "source_ip": random.choice(self.INTERNAL_IPS),
            "destination_ip": random.choice(self.INTERNAL_IPS) if random.random() > 0.5 else None,
            "hostname": f"workstation-{random.randint(1, 50):02d}",
            "resource_accessed": random.choice(self.RESOURCES) if action in ["file_access", "query_db"] else None,
            "bytes_transferred": random.randint(1000, 100000) if action in ["file_access", "data_export"] else None,
            "duration_ms": random.randint(100, 5000),
            "raw_log": f"Normal {action} activity for user {user}"
        }
    
    def generate_credential_stuffing_attack(self) -> List[Dict]:
        """
        Attack Scenario 1: Credential Stuffing → Lateral Movement → Data Exfiltration
        
        Timeline: ~60 minutes
        Stages:
        1. Multiple failed login attempts (brute force)
        2. Successful compromise
        3. Lateral movement to database server
        4. Privilege escalation
        5. Bulk data extraction
        """
        attacker_ip = random.choice(self.ATTACKER_IPS)
        target_user = random.choice(["admin", "db_admin"])
        start_time = self._get_after_hours_timestamp(days_back=7)
        
        events = []
        
        # Stage 1: Failed login attempts (5-15 attempts over 20 minutes)
        num_attempts = random.randint(5, 15)
        for i in range(num_attempts):
            events.append({
                "timestamp": (start_time + timedelta(minutes=i*2)).isoformat(),
                "source_type": "SIEM",
                "severity": "HIGH",
                "action": "failed_login",
                "outcome": "failure",
                "user": target_user,
                "source_ip": attacker_ip,
                "hostname": "auth-server-01",
                "raw_log": f"Failed password attempt {i+1} for {target_user} from {attacker_ip}"
            })
        
        # Stage 2: Successful breach
        breach_time = start_time + timedelta(minutes=num_attempts*2 + 5)
        events.append({
            "timestamp": breach_time.isoformat(),
            "source_type": "SIEM",
            "severity": "CRITICAL",
            "action": "login",
            "outcome": "success",
            "user": target_user,
            "source_ip": attacker_ip,
            "hostname": "auth-server-01",
            "raw_log": f"Successful login for {target_user} from {attacker_ip} after multiple failures"
        })
        
        # Stage 3: Lateral movement
        lateral_time = breach_time + timedelta(minutes=5)
        events.append({
            "timestamp": lateral_time.isoformat(),
            "source_type": "EDR",
            "severity": "CRITICAL",
            "action": "lateral_movement",
            "outcome": "success",
            "user": target_user,
            "source_ip": attacker_ip,
            "destination_ip": self.INTERNAL_IPS[0],
            "hostname": "db-server-01",
            "raw_log": f"SMB connection from {attacker_ip} to internal database server"
        })
        
        # Stage 4: Privilege escalation
        priv_esc_time = lateral_time + timedelta(minutes=3)
        events.append({
            "timestamp": priv_esc_time.isoformat(),
            "source_type": "EDR",
            "severity": "CRITICAL",
            "action": "privilege_escalation",
            "outcome": "success",
            "user": target_user,
            "hostname": "db-server-01",
            "raw_log": f"{target_user} escalated to SYSTEM privileges on db-server-01"
        })
        
        # Stage 5: Bulk data queries
        query_time = priv_esc_time + timedelta(minutes=2)
        for i in range(random.randint(20, 50)):
            events.append({
                "timestamp": (query_time + timedelta(seconds=i*10)).isoformat(),
                "source_type": "database",
                "severity": "HIGH",
                "action": "bulk_query",
                "outcome": "success",
                "user": target_user,
                "resource_accessed": "/database/customer_pii",
                "raw_log": f"SELECT * FROM customers LIMIT 1000 OFFSET {i*1000}"
            })
        
        # Stage 6: Data exfiltration
        exfil_time = query_time + timedelta(minutes=15)
        events.append({
            "timestamp": exfil_time.isoformat(),
            "source_type": "network",
            "severity": "CRITICAL",
            "action": "data_export",
            "outcome": "success",
            "user": target_user,
            "source_ip": self.INTERNAL_IPS[0],
            "destination_ip": attacker_ip,
            "resource_accessed": "/database/customer_pii",
            "bytes_transferred": random.randint(500000000, 1000000000),  # 500MB - 1GB
            "raw_log": f"Large data transfer to external IP {attacker_ip}"
        })
        
        return events
    
    def generate_insider_threat_scenario(self) -> List[Dict]:
        """
        Attack Scenario 2: Insider Threat - After-hours data theft
        
        Timeline: ~3 hours
        Stages:
        1. After-hours login from unusual location
        2. Extensive database queries
        3. File downloads to removable media
        """
        insider = random.choice(["bob.smith", "eve.martinez", "grace.taylor"])
        start_time = self._get_after_hours_timestamp(days_back=3)
        
        events = []
        
        # Stage 1: Suspicious after-hours login
        events.append({
            "timestamp": start_time.isoformat(),
            "source_type": "SIEM",
            "severity": "HIGH",
            "action": "after_hours_login",
            "outcome": "success",
            "user": insider,
            "source_ip": random.choice(["103.21.45.89", "198.51.100.42"]),  # Home/VPN
            "hostname": f"workstation-{random.randint(1, 50):02d}",
            "raw_log": f"After-hours login at {start_time.hour}:{start_time.minute:02d} for {insider}"
        })
        
        # Stage 2: Unusual database access pattern
        query_start = start_time + timedelta(minutes=10)
        for i in range(random.randint(100, 200)):
            events.append({
                "timestamp": (query_start + timedelta(seconds=i*5)).isoformat(),
                "source_type": "database",
                "severity": "MEDIUM",
                "action": "query_db",
                "outcome": "success",
                "user": insider,
                "resource_accessed": random.choice([
                    "/database/customer_pii",
                    "/database/customer_accounts",
                    "/database/transactions"
                ]),
                "raw_log": f"Database query by {insider} - record {i}"
            })
        
        # Stage 3: File downloads
        download_time = query_start + timedelta(minutes=45)
        for i in range(random.randint(10, 20)):
            events.append({
                "timestamp": (download_time + timedelta(minutes=i*2)).isoformat(),
                "source_type": "EDR",
                "severity": "HIGH",
                "action": "file_access",
                "outcome": "success",
                "user": insider,
                "resource_accessed": f"/reports/sensitive_export_{i}.xlsx",
                "bytes_transferred": random.randint(10000000, 50000000),  # 10-50MB
                "raw_log": f"{insider} copied file to removable media"
            })
        
        return events
    
    def generate_account_takeover_scenario(self) -> List[Dict]:
        """
        Attack Scenario 3: Phishing → Account Takeover → Unauthorized Transfers
        
        Timeline: 24 hours
        Stages:
        1. Login from new location (phishing victim clicks link)
        2. Unusual transaction patterns
        3. Privilege abuse
        """
        victim = random.choice(["alice.johnson", "charlie.davis"])
        attacker_ip = random.choice(self.ATTACKER_IPS)
        start_time = self._get_business_hours_timestamp(days_back=1)
        
        events = []
        
        # Stage 1: Phishing success - login from attacker's location
        events.append({
            "timestamp": start_time.isoformat(),
            "source_type": "SIEM",
            "severity": "HIGH",
            "action": "login",
            "outcome": "success",
            "user": victim,
            "source_ip": attacker_ip,
            "hostname": "web-portal-01",
            "raw_log": f"Login from new geographic location for {victim}: {attacker_ip}"
        })
        
        # Stage 2: Reconnaissance - viewing multiple accounts
        recon_time = start_time + timedelta(minutes=5)
        for i in range(random.randint(30, 60)):
            events.append({
                "timestamp": (recon_time + timedelta(seconds=i*3)).isoformat(),
                "source_type": "application",
                "severity": "MEDIUM",
                "action": "view_account",
                "outcome": "success",
                "user": victim,
                "source_ip": attacker_ip,
                "resource_accessed": f"/api/v1/account/{random.randint(100000, 999999)}",
                "raw_log": f"{victim} viewing account details rapidly"
            })
        
        # Stage 3: Unauthorized API calls
        api_time = recon_time + timedelta(minutes=20)
        for i in range(random.randint(5, 15)):
            events.append({
                "timestamp": (api_time + timedelta(minutes=i*2)).isoformat(),
                "source_type": "application",
                "severity": "CRITICAL",
                "action": "api_call",
                "outcome": "success",
                "user": victim,
                "source_ip": attacker_ip,
                "resource_accessed": "/api/v1/transfer_funds",
                "bytes_transferred": random.randint(1000, 10000),
                "raw_log": f"Fund transfer API called by {victim} from suspicious IP"
            })
        
        return events
    
    def generate_dataset(
        self,
        total_events: int = 1000,
        num_credential_stuffing: int = 2,
        num_insider_threats: int = 2,
        num_account_takeovers: int = 1
    ) -> List[Dict]:
        """
        Generate complete dataset with normal activity + attack scenarios
        
        Args:
            total_events: Total number of events to generate
            num_credential_stuffing: Number of credential stuffing attacks
            num_insider_threats: Number of insider threat scenarios
            num_account_takeovers: Number of account takeover scenarios
            
        Returns:
            List of event dictionaries
        """
        print(f"Generating dataset with {total_events} total events...")
        events = []
        
        # Add attack scenarios
        print(f"  Adding {num_credential_stuffing} credential stuffing attacks...")
        for _ in range(num_credential_stuffing):
            events.extend(self.generate_credential_stuffing_attack())
        
        print(f"  Adding {num_insider_threats} insider threat scenarios...")
        for _ in range(num_insider_threats):
            events.extend(self.generate_insider_threat_scenario())
        
        print(f"  Adding {num_account_takeovers} account takeover scenarios...")
        for _ in range(num_account_takeovers):
            events.extend(self.generate_account_takeover_scenario())
        
        attack_events = len(events)
        print(f"  Generated {attack_events} attack-related events")
        
        # Fill rest with normal events
        print(f"  Generating {total_events - attack_events} normal events...")
        while len(events) < total_events:
            events.append(self.generate_normal_event())
        
        # Shuffle so attacks are distributed throughout
        random.shuffle(events)
        
        print(f"✅ Dataset generation complete: {len(events)} events")
        return events


def main():
    """Generate sample datasets in multiple formats"""
    
    print("=" * 60)
    print("CyberSentinel AI - Banking Log Generator")
    print("=" * 60)
    print()
    
    # Create output directory if needed
    output_dir = Path(__file__).parent / "sample_logs"
    output_dir.mkdir(exist_ok=True)
    
    # Initialize generator
    generator = BankingLogGenerator()
    
    # Generate main dataset (1000 events)
    print("\n📊 Generating main dataset (1000 events)...")
    logs = generator.generate_dataset(
        total_events=1000,
        num_credential_stuffing=2,
        num_insider_threats=2,
        num_account_takeovers=1
    )
    
    # Save as JSON
    json_path = output_dir / "banking_logs_1000.json"
    with open(json_path, "w") as f:
        json.dump(logs, f, indent=2)
    print(f"✅ Saved JSON: {json_path}")
    
    # Save as CSV
    csv_path = output_dir / "banking_logs_1000.csv"
    if logs:
        with open(csv_path, "w", newline='') as f:
            # Get all possible fields
            fieldnames = list(logs[0].keys())
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(logs)
        print(f"✅ Saved CSV: {csv_path}")
    
    # Generate smaller test dataset (100 events)
    print("\n📊 Generating test dataset (100 events)...")
    test_logs = generator.generate_dataset(
        total_events=100,
        num_credential_stuffing=1,
        num_insider_threats=1,
        num_account_takeovers=0
    )
    
    test_json_path = output_dir / "banking_logs_100.json"
    with open(test_json_path, "w") as f:
        json.dump(test_logs, f, indent=2)
    print(f"✅ Saved test JSON: {test_json_path}")
    
    # Generate statistics
    print("\n📈 Dataset Statistics:")
    print("-" * 60)
    
    severity_counts = {}
    action_counts = {}
    user_counts = {}
    
    for log in logs:
        # Count severities
        severity = log.get('severity', 'UNKNOWN')
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        # Count actions
        action = log.get('action', 'unknown')
        action_counts[action] = action_counts.get(action, 0) + 1
        
        # Count users
        user = log.get('user', 'unknown')
        user_counts[user] = user_counts.get(user, 0) + 1
    
    print(f"Total events: {len(logs)}")
    print(f"\nSeverity distribution:")
    for severity, count in sorted(severity_counts.items()):
        print(f"  {severity}: {count} ({count/len(logs)*100:.1f}%)")
    
    print(f"\nTop 10 actions:")
    for action, count in sorted(action_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
        print(f"  {action}: {count}")
    
    print(f"\nUsers involved: {len(user_counts)}")
    print(f"Top users by activity:")
    for user, count in sorted(user_counts.items(), key=lambda x: x[1], reverse=True)[:5]:
        print(f"  {user}: {count} events")
    
    # Identify suspicious patterns
    high_severity = [l for l in logs if l.get('severity') in ['HIGH', 'CRITICAL']]
    print(f"\n⚠️  High-severity events: {len(high_severity)} ({len(high_severity)/len(logs)*100:.1f}%)")
    
    print("\nSample high-severity event:")
    if high_severity:
        sample = high_severity[0]
        print(f"  User: {sample.get('user')}")
        print(f"  Action: {sample.get('action')}")
        print(f"  Severity: {sample.get('severity')}")
        print(f"  Source IP: {sample.get('source_ip')}")
        print(f"  Timestamp: {sample.get('timestamp')}")
    
    print("\n" + "=" * 60)
    print("✅ Data generation complete!")
    print("=" * 60)
    print(f"\nGenerated files:")
    print(f"  • {json_path} (1000 events)")
    print(f"  • {csv_path} (1000 events)")
    print(f"  • {test_json_path} (100 events)")
    print(f"\nNext step: Ingest to CyberSentinel API")
    print(f"  curl -X POST http://localhost:8000/ingest -F 'file=@{json_path}'")
    print()


if __name__ == "__main__":
    main()