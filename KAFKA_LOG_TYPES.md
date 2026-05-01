# Kafka Streaming - Log Types

## What Logs is Kafka Streaming?

Kafka is currently streaming **Mock AWS CloudTrail Logs** - realistic AWS API activity logs that simulate real-world cloud infrastructure events.

---

## Log Format: AWS CloudTrail JSON

Each event follows the official AWS CloudTrail schema:

```json
{
  "eventVersion": "1.08",
  "eventID": "f943241a-2468-4c9c-bf0a-9c1786878edd",
  "eventTime": "2026-05-01T17:03:57.722584+00:00",
  "eventType": "AwsApiCall",
  "eventName": "GetUser",
  "eventSource": "iam.amazonaws.com",
  "awsRegion": "us-west-2",
  "sourceIPAddress": "103.21.45.89",
  "userAgent": "aws-cli/2.13.0 Python/3.11.4 Linux/5.15.0",
  "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA775598673025",
    "arn": "arn:aws:iam::123456789012:user/admin",
    "accountId": "123456789012",
    "userName": "admin"
  },
  "requestParameters": {},
  "responseElements": null,
  "readOnly": true,
  "resources": [],
  "recipientAccountId": "123456789012",
  "errorCode": "AccessDenied",
  "errorMessage": "User is not authorized to perform this action",
  "_riskfusion": {
    "severity": "HIGH",
    "event_type": "cloudtrail",
    "generated": true
  }
}
```

---

## AWS Services Covered

The generator simulates activity across **8 AWS services**:

### 1. **IAM (Identity & Access Management)**
- `GetUser` - Retrieve user information
- `CreateAccessKey` - Create new access keys (suspicious)
- `PutUserPolicy` - Attach inline policies (privilege escalation)
- `AttachUserPolicy` - Attach managed policies (privilege escalation)
- `CreateUser` - Create new IAM users (critical)
- `DeleteUser` - Delete IAM users (critical)

### 2. **EC2 (Elastic Compute Cloud)**
- `DescribeInstances` - List EC2 instances
- `DescribeSecurityGroups` - List security groups
- `AuthorizeSecurityGroupIngress` - Open firewall ports (suspicious)
- `RunInstances` - Launch new instances (suspicious)
- `TerminateInstances` - Terminate instances (critical)

### 3. **S3 (Simple Storage Service)**
- `ListBuckets` - List S3 buckets
- `GetObject` - Download files (normal or data exfiltration)
- `PutObject` - Upload files
- `DeleteBucket` - Delete buckets (critical)

### 4. **Lambda (Serverless Functions)**
- `ListFunctions` - List Lambda functions
- `InvokeFunction` - Execute functions

### 5. **RDS (Relational Database Service)**
- `DescribeDBInstances` - List databases
- `ModifyDBInstance` - Modify database config (suspicious)
- `DeleteDBInstance` - Delete databases (critical)

### 6. **CloudWatch (Monitoring)**
- `GetMetricStatistics` - Retrieve metrics
- `PutMetricData` - Send custom metrics

### 7. **DynamoDB (NoSQL Database)**
- `Scan` - Full table scans (data exfiltration)
- `Query` - Query items

### 8. **Secrets Manager**
- `GetSecretValue` - Retrieve secrets (suspicious)

---

## Event Types & Distribution

The generator creates 4 types of events with realistic distribution:

### 1. **Normal Activity (80%)**
- Routine AWS operations
- Internal IP addresses (10.0.1.x, 192.168.1.x)
- No errors
- Severity: LOW

**Examples:**
- `DescribeInstances` - Checking EC2 status
- `ListBuckets` - Viewing S3 buckets
- `GetMetricStatistics` - Monitoring dashboards

### 2. **Failed Authentication (10%)**
- Access denied errors
- Invalid credentials
- Unauthorized actions
- Severity: HIGH

**Examples:**
- `GetUser` with `AccessDenied` error
- `DescribeInstances` with `UnauthorizedOperation`

### 3. **Suspicious Activity (7%)**
- Privilege escalation attempts
- Security group modifications
- Bulk data access
- Severity: MEDIUM-HIGH

**Examples:**
- `CreateAccessKey` - Creating new API keys
- `AuthorizeSecurityGroupIngress` - Opening ports
- `GetObject` (bulk) - Mass file downloads

### 4. **Critical Activity (3%)**
- Destructive operations
- User/resource deletion
- High-impact changes
- Severity: CRITICAL

**Examples:**
- `DeleteUser` - Removing IAM users
- `TerminateInstances` - Shutting down servers
- `DeleteDBInstance` - Destroying databases

---

## Simulated Users

The generator simulates 8 different user personas:

| User | Role | Behavior |
|------|------|----------|
| `alice.admin` | Administrator | Normal admin tasks |
| `bob.developer` | Developer | Code deployments, Lambda |
| `carol.analyst` | Data Analyst | S3, DynamoDB queries |
| `dave.devops` | DevOps Engineer | EC2, monitoring |
| `eve.attacker` | **Attacker** | **Malicious activity** |
| `frank.finance` | Finance | Read-only access |
| `grace.security` | Security Analyst | IAM, CloudWatch |
| `henry.hr` | HR | Limited access |

**Note:** `eve.attacker` generates most of the suspicious/critical events for testing detection.

---

## Attack Scenarios

The producer can inject specific attack patterns:

### 1. **Brute Force Attack** (`--attack-type brute_force`)
- 30 failed login attempts
- Same IP address (103.21.45.89)
- Multiple `AccessDenied` errors
- Targets: `admin`, `root`, `administrator`

**Example:**
```bash
python -m app.kafka_producer --mode attack --attack-type brute_force
```

### 2. **Privilege Escalation** (`--attack-type privilege_escalation`)
- Create access keys
- Attach admin policies
- Modify user permissions
- Targets: `eve.attacker` escalating to admin

**Example:**
```bash
python -m app.kafka_producer --mode attack --attack-type privilege_escalation
```

### 3. **Data Exfiltration** (`--attack-type data_exfiltration`)
- 30 bulk S3 downloads
- Large file transfers
- DynamoDB full table scans
- External IP addresses

**Example:**
```bash
python -m app.kafka_producer --mode attack --attack-type data_exfiltration
```

### 4. **Lateral Movement** (`--attack-type lateral_movement`)
- Security group changes
- New EC2 instances
- Cross-account access
- Network reconnaissance

**Example:**
```bash
python -m app.kafka_producer --mode attack --attack-type lateral_movement
```

---

## Why CloudTrail Logs?

CloudTrail logs are ideal for security monitoring because they:

1. **Comprehensive Coverage**: Every AWS API call is logged
2. **Real-World Relevance**: Used by every AWS customer
3. **Rich Context**: User, IP, region, service, action, outcome
4. **Attack Detection**: Common target for threat actors
5. **Compliance**: Required for SOC 2, PCI-DSS, HIPAA

---

## Future: Real CloudTrail Integration

Currently using **mock data** for cost-free testing. To integrate real AWS CloudTrail:

### Option 1: S3 → Kafka (Batch)
```
AWS CloudTrail → S3 Bucket → Lambda → Kafka
```

### Option 2: CloudWatch Logs → Kafka (Real-time)
```
AWS CloudTrail → CloudWatch Logs → Kinesis Firehose → Kafka
```

### Option 3: EventBridge → Kafka (Event-driven)
```
AWS CloudTrail → EventBridge → Lambda → Kafka
```

---

## Can We Stream Other Log Types?

**Yes!** The Kafka pipeline can stream any log format. Just modify the producer:

### Banking Logs (Already Available)
```bash
python -m app.kafka_producer --mode batch --file data/sample_logs/banking_logs_1000.json
```

### Custom Logs
1. Create a new generator (e.g., `nginx_generator.py`, `firewall_generator.py`)
2. Produce to Kafka topic
3. Consumer normalizes to RiskFusion format
4. Detection pipeline runs automatically

**Supported Formats:**
- JSON (preferred)
- CSV (with parser)
- Syslog (with parser)
- CEF (Common Event Format)
- LEEF (Log Event Extended Format)

---

## Summary

**Current Logs:** Mock AWS CloudTrail (8 services, 4 event types, 8 users)  
**Format:** JSON (AWS CloudTrail schema)  
**Volume:** Configurable (1-1000+ events/sec)  
**Attack Scenarios:** 4 types (brute force, privilege escalation, data exfiltration, lateral movement)  
**Purpose:** Cost-free testing of real-time threat detection pipeline

The mock CloudTrail logs are **realistic enough** to demonstrate production-grade detection capabilities while remaining **completely free** to generate and test! 🎯
