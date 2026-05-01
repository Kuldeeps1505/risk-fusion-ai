"""
Mock AWS CloudTrail Event Generator
====================================
Generates realistic CloudTrail events for testing Kafka pipeline.

Event Types:
- Normal activity (80%)
- Failed authentication (10%)
- Privilege escalation (5%)
- Data exfiltration (3%)
- Security group changes (2%)
"""

import random
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List

# Realistic AWS usernames
USERS = [
    "alice.admin", "bob.developer", "carol.analyst", "dave.devops",
    "eve.attacker", "frank.finance", "grace.security", "henry.hr"
]

# AWS services and actions
AWS_ACTIONS = {
    "normal": [
        ("ec2.amazonaws.com", "DescribeInstances"),
        ("ec2.amazonaws.com", "DescribeSecurityGroups"),
        ("s3.amazonaws.com", "ListBuckets"),
        ("s3.amazonaws.com", "GetObject"),
        ("lambda.amazonaws.com", "ListFunctions"),
        ("rds.amazonaws.com", "DescribeDBInstances"),
        ("iam.amazonaws.com", "GetUser"),
        ("cloudwatch.amazonaws.com", "GetMetricStatistics"),
    ],
    "suspicious": [
        ("iam.amazonaws.com", "CreateAccessKey"),
        ("iam.amazonaws.com", "PutUserPolicy"),
        ("iam.amazonaws.com", "AttachUserPolicy"),
        ("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress"),
        ("s3.amazonaws.com", "GetObject"),  # Bulk download
        ("ec2.amazonaws.com", "RunInstances"),
        ("rds.amazonaws.com", "ModifyDBInstance"),
    ],
    "critical": [
        ("iam.amazonaws.com", "CreateUser"),
        ("iam.amazonaws.com", "DeleteUser"),
        ("ec2.amazonaws.com", "TerminateInstances"),
        ("s3.amazonaws.com", "DeleteBucket"),
        ("rds.amazonaws.com", "DeleteDBInstance"),
    ]
}

# Source IPs
INTERNAL_IPS = ["10.0.1.{}", "192.168.1.{}"]
EXTERNAL_IPS = ["203.0.113.{}", "198.51.100.{}", "103.21.45.{}"]

# AWS Regions
REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"]

# User agents
USER_AGENTS = [
    "aws-cli/2.13.0 Python/3.11.4 Windows/10",
    "aws-cli/2.13.0 Python/3.11.4 Linux/5.15.0",
    "Boto3/1.28.0 Python/3.11.4",
    "aws-sdk-java/2.20.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AWS Console"
]


class CloudTrailGenerator:
    """Generate realistic AWS CloudTrail events"""
    
    def __init__(self):
        self.event_count = 0
    
    def generate_event(self, event_type: str = "normal") -> Dict:
        """
        Generate a single CloudTrail event.
        
        Args:
            event_type: normal, suspicious, critical, failed_auth
        
        Returns:
            CloudTrail event dict
        """
        self.event_count += 1
        
        if event_type == "failed_auth":
            return self._generate_failed_auth()
        elif event_type == "suspicious":
            return self._generate_suspicious_event()
        elif event_type == "critical":
            return self._generate_critical_event()
        else:
            return self._generate_normal_event()
    
    def generate_batch(self, count: int = 100) -> List[Dict]:
        """
        Generate a batch of events with realistic distribution.
        
        Distribution:
        - 80% normal
        - 10% failed auth
        - 7% suspicious
        - 3% critical
        """
        events = []
        
        for _ in range(count):
            rand = random.random()
            
            if rand < 0.80:
                event_type = "normal"
            elif rand < 0.90:
                event_type = "failed_auth"
            elif rand < 0.97:
                event_type = "suspicious"
            else:
                event_type = "critical"
            
            events.append(self.generate_event(event_type))
        
        return events
    
    def _generate_normal_event(self) -> Dict:
        """Generate normal AWS activity"""
        service, action = random.choice(AWS_ACTIONS["normal"])
        user = random.choice([u for u in USERS if u != "eve.attacker"])
        
        return self._build_event(
            service=service,
            action=action,
            user=user,
            source_ip=self._random_internal_ip(),
            error_code=None,
            severity="LOW"
        )
    
    def _generate_failed_auth(self) -> Dict:
        """Generate failed authentication attempt"""
        user = random.choice(USERS)
        
        # Attacker has more failures
        if user == "eve.attacker":
            error_code = "AccessDenied"
        else:
            error_code = random.choice(["AccessDenied", "InvalidClientTokenId"])
        
        return self._build_event(
            service="iam.amazonaws.com",
            action=random.choice(["GetUser", "ListUsers", "AssumeRole"]),
            user=user,
            source_ip=self._random_external_ip() if user == "eve.attacker" else self._random_internal_ip(),
            error_code=error_code,
            severity="HIGH"
        )
    
    def _generate_suspicious_event(self) -> Dict:
        """Generate suspicious activity"""
        service, action = random.choice(AWS_ACTIONS["suspicious"])
        
        # Suspicious users
        user = random.choice(["eve.attacker", "bob.developer", "dave.devops"])
        
        return self._build_event(
            service=service,
            action=action,
            user=user,
            source_ip=self._random_external_ip() if user == "eve.attacker" else self._random_internal_ip(),
            error_code=None,
            severity="MEDIUM"
        )
    
    def _generate_critical_event(self) -> Dict:
        """Generate critical/dangerous activity"""
        service, action = random.choice(AWS_ACTIONS["critical"])
        
        return self._build_event(
            service=service,
            action=action,
            user="eve.attacker",
            source_ip=self._random_external_ip(),
            error_code=None,
            severity="CRITICAL"
        )
    
    def _build_event(
        self,
        service: str,
        action: str,
        user: str,
        source_ip: str,
        error_code: str,
        severity: str
    ) -> Dict:
        """Build CloudTrail event structure"""
        timestamp = datetime.now(timezone.utc) - timedelta(seconds=random.randint(0, 300))
        
        event = {
            "eventVersion": "1.08",
            "eventID": str(uuid.uuid4()),
            "eventTime": timestamp.isoformat(),
            "eventType": "AwsApiCall",
            "eventName": action,
            "eventSource": service,
            "awsRegion": random.choice(REGIONS),
            "sourceIPAddress": source_ip,
            "userAgent": random.choice(USER_AGENTS),
            "userIdentity": {
                "type": "IAMUser",
                "principalId": f"AIDA{random.randint(100000000000, 999999999999)}",
                "arn": f"arn:aws:iam::123456789012:user/{user}",
                "accountId": "123456789012",
                "userName": user
            },
            "requestParameters": self._generate_request_params(action),
            "responseElements": self._generate_response_elements(action, error_code),
            "readOnly": action.startswith("Describe") or action.startswith("List") or action.startswith("Get"),
            "resources": [],
            "recipientAccountId": "123456789012"
        }
        
        # Add error if present
        if error_code:
            event["errorCode"] = error_code
            event["errorMessage"] = self._get_error_message(error_code)
        
        # Add RiskFusion metadata (for easier processing)
        event["_riskfusion"] = {
            "severity": severity,
            "event_type": "cloudtrail",
            "generated": True
        }
        
        return event
    
    def _generate_request_params(self, action: str) -> Dict:
        """Generate realistic request parameters"""
        if action == "CreateAccessKey":
            return {"userName": random.choice(USERS)}
        elif action == "AuthorizeSecurityGroupIngress":
            return {
                "groupId": f"sg-{random.randint(10000000, 99999999)}",
                "ipPermissions": [{
                    "fromPort": 22,
                    "toPort": 22,
                    "ipProtocol": "tcp",
                    "ipRanges": [{"cidrIp": "0.0.0.0/0"}]
                }]
            }
        elif action == "GetObject":
            return {
                "bucketName": "company-sensitive-data",
                "key": f"confidential/file-{random.randint(1, 1000)}.csv"
            }
        else:
            return {}
    
    def _generate_response_elements(self, action: str, error_code: str) -> Dict:
        """Generate realistic response elements"""
        if error_code:
            return None
        
        if action == "CreateAccessKey":
            return {
                "accessKey": {
                    "accessKeyId": f"AKIA{random.randint(1000000000000000, 9999999999999999)}",
                    "status": "Active",
                    "createDate": datetime.now(timezone.utc).isoformat()
                }
            }
        elif action == "RunInstances":
            return {
                "instancesSet": [{
                    "instanceId": f"i-{random.randint(100000000000, 999999999999)}",
                    "instanceType": "t2.micro"
                }]
            }
        else:
            return {}
    
    def _get_error_message(self, error_code: str) -> str:
        """Get error message for error code"""
        messages = {
            "AccessDenied": "User is not authorized to perform this action",
            "InvalidClientTokenId": "The security token included in the request is invalid",
            "UnauthorizedOperation": "You are not authorized to perform this operation"
        }
        return messages.get(error_code, "An error occurred")
    
    def _random_internal_ip(self) -> str:
        """Generate random internal IP"""
        template = random.choice(INTERNAL_IPS)
        return template.format(random.randint(10, 250))
    
    def _random_external_ip(self) -> str:
        """Generate random external IP"""
        template = random.choice(EXTERNAL_IPS)
        return template.format(random.randint(10, 250))


# ══════════════════════════════════════════════════════════════════════════════
# Attack Scenario Generator
# ══════════════════════════════════════════════════════════════════════════════

class AttackScenarioGenerator:
    """Generate realistic attack scenarios"""
    
    def __init__(self):
        self.generator = CloudTrailGenerator()
    
    def generate_brute_force_attack(self, duration_minutes: int = 10) -> List[Dict]:
        """
        Generate brute force attack scenario.
        Multiple failed login attempts from external IP.
        """
        events = []
        attacker_ip = "103.21.45.89"
        
        for i in range(duration_minutes * 6):  # 6 attempts per minute
            event = self.generator._build_event(
                service="iam.amazonaws.com",
                action="GetUser",
                user="admin",
                source_ip=attacker_ip,
                error_code="AccessDenied",
                severity="HIGH"
            )
            events.append(event)
        
        return events
    
    def generate_privilege_escalation(self) -> List[Dict]:
        """
        Generate privilege escalation scenario.
        Attacker creates access key, attaches admin policy, creates new user.
        """
        events = []
        attacker = "eve.attacker"
        attacker_ip = "103.21.45.89"
        
        # Step 1: Create access key
        events.append(self.generator._build_event(
            service="iam.amazonaws.com",
            action="CreateAccessKey",
            user=attacker,
            source_ip=attacker_ip,
            error_code=None,
            severity="CRITICAL"
        ))
        
        # Step 2: Attach admin policy
        events.append(self.generator._build_event(
            service="iam.amazonaws.com",
            action="AttachUserPolicy",
            user=attacker,
            source_ip=attacker_ip,
            error_code=None,
            severity="CRITICAL"
        ))
        
        # Step 3: Create backdoor user
        events.append(self.generator._build_event(
            service="iam.amazonaws.com",
            action="CreateUser",
            user=attacker,
            source_ip=attacker_ip,
            error_code=None,
            severity="CRITICAL"
        ))
        
        return events
    
    def generate_data_exfiltration(self, file_count: int = 50) -> List[Dict]:
        """
        Generate data exfiltration scenario.
        Bulk download of sensitive files from S3.
        """
        events = []
        attacker = "eve.attacker"
        attacker_ip = "103.21.45.89"
        
        for i in range(file_count):
            event = self.generator._build_event(
                service="s3.amazonaws.com",
                action="GetObject",
                user=attacker,
                source_ip=attacker_ip,
                error_code=None,
                severity="MEDIUM"
            )
            events.append(event)
        
        return events
