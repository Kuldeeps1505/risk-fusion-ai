# Kafka Streaming Pipeline - Quick Start Guide

## Overview

This guide shows you how to set up the complete Kafka-based streaming pipeline for RiskFusion AI.

```
Mock CloudTrail → Kafka Producer → Kafka Topic → Kafka Consumer → Detection → Alerts
```

**Benefits:**
- ✅ **Cost-free** (self-hosted, no AWS charges)
- ✅ **Real-time** (sub-second latency)
- ✅ **Scalable** (handles millions of events)
- ✅ **Big Data** (industry-standard streaming platform)

---

## Prerequisites

- Docker & Docker Compose
- Python 3.11+
- 4GB RAM minimum

---

## Step 1: Start Kafka Cluster

```bash
# Start Kafka + Zookeeper + Kafka UI
cd risk-fusion-ai-mvp
docker-compose -f docker-compose-kafka.yml up -d

# Verify Kafka is running
docker ps
```

**Services:**
- Kafka Broker: `localhost:9092`
- Zookeeper: `localhost:2181`
- Kafka UI: `http://localhost:8080` (optional monitoring)

---

## Step 2: Create Kafka Topic

```bash
# Create 'riskfusion-events' topic
docker exec -it kafka kafka-topics --create \
  --bootstrap-server localhost:9092 \
  --topic riskfusion-events \
  --partitions 3 \
  --replication-factor 1

# Verify topic created
docker exec -it kafka kafka-topics --list \
  --bootstrap-server localhost:9092
```

---

## Step 3: Install Python Dependencies

```bash
cd backend
pip install -r requirements.txt
```

---

## Step 4: Start Kafka Consumer (Detection Pipeline)

```bash
# Terminal 1: Start consumer
cd backend
python -m app.kafka_consumer

# Output:
# 🔄 Starting Kafka consumer...
#    Bootstrap servers: localhost:9092
#    Topic: riskfusion-events
#    Group ID: riskfusion-detection
#    Batch size: 100
#
# Press Ctrl+C to stop
```

**What it does:**
1. Consumes events from Kafka
2. Normalizes CloudTrail → RiskFusion format
3. Indexes to Elasticsearch
4. Runs detection (anomaly, UEBA, fidelity)
5. Triggers autonomous response for CRITICAL events

---

## Step 5: Start Kafka Producer (Event Generator)

### Option A: Continuous Stream (Realistic)

```bash
# Terminal 2: Stream 10 events/sec
cd backend
python -m app.kafka_producer --mode stream --rate 10

# Output:
# 🔄 Streaming 10 events/sec...
# INFO - Streamed 100 events (10.1 events/sec)
# INFO - Streamed 200 events (10.0 events/sec)
```

### Option B: Batch Mode (Quick Test)

```bash
# Send 100 events at once
python -m app.kafka_producer --mode batch --count 100

# Output:
# ✅ Sent 100/100 events to Kafka
```

### Option C: Inject Attack Scenario

```bash
# Inject brute force attack
python -m app.kafka_producer --mode attack --attack-type brute_force

# Inject privilege escalation
python -m app.kafka_producer --mode attack --attack-type privilege_escalation

# Inject data exfiltration
python -m app.kafka_producer --mode attack --attack-type data_exfiltration

# Output:
# ⚠️  Injecting brute_force attack scenario...
# ✅ Attack scenario injected
```

---

## Step 6: Monitor the Pipeline

### Kafka UI (Visual Monitoring)
```
http://localhost:8080
```

**What you can see:**
- Topics and partitions
- Consumer groups and lag
- Message throughput
- Event payloads

### Consumer Logs
```bash
# Watch consumer processing
tail -f consumer.log

# Output:
# INFO - Received 100 events from Kafka
# INFO - Processed batch: 100 events, 23 high-fidelity, 5 critical
# INFO - Autonomous response executed: 2 actions
# INFO - Stats: consumed=500, indexed=500, detected=115, incidents=12
```

### Elasticsearch
```bash
# Check indexed events
curl http://localhost:9200/security-events/_count

# Check incidents
curl http://localhost:9200/incidents/_count

# Check agent actions
curl http://localhost:9200/agent-action-log/_count
```

### Frontend Dashboard
```
http://localhost:5173
```

**What you can see:**
- Real-time event stream
- Detection statistics
- Incidents dashboard
- Agent status panel

---

## Complete Example: End-to-End Test

```bash
# 1. Start Kafka
docker-compose -f docker-compose-kafka.yml up -d

# 2. Create topic
docker exec -it kafka kafka-topics --create \
  --bootstrap-server localhost:9092 \
  --topic riskfusion-events \
  --partitions 3 \
  --replication-factor 1

# 3. Start Elasticsearch
docker-compose up -d elasticsearch

# 4. Start backend API
cd backend
python -m uvicorn app.main:app --reload &

# 5. Start consumer (Terminal 1)
python -m app.kafka_consumer &

# 6. Start producer (Terminal 2)
python -m app.kafka_producer --mode stream --rate 10 --duration 60

# 7. Inject attack (Terminal 3)
sleep 10
python -m app.kafka_producer --mode attack --attack-type brute_force

# 8. Watch results
curl http://localhost:8000/detect/critical?limit=10
curl http://localhost:8000/agent/actions?limit=10
```

---

## Event Flow Example

### 1. Producer Generates Event
```json
{
  "eventID": "abc-123",
  "eventTime": "2026-05-01T15:30:00Z",
  "eventName": "CreateAccessKey",
  "eventSource": "iam.amazonaws.com",
  "userIdentity": {
    "userName": "eve.attacker"
  },
  "sourceIPAddress": "103.21.45.89",
  "_riskfusion": {
    "severity": "CRITICAL"
  }
}
```

### 2. Kafka Stores Event
- Topic: `riskfusion-events`
- Partition: 2 (based on username hash)
- Offset: 12345

### 3. Consumer Processes Event
```json
{
  "event_id": "abc-123",
  "timestamp": "2026-05-01T15:30:00Z",
  "source_type": "AWS_CLOUDTRAIL",
  "severity": "CRITICAL",
  "action": "privilege_escalation",
  "user": "eve.attacker",
  "source_ip": "103.21.45.89",
  "fidelity_score": 92.3,
  "verdict": "CRITICAL"
}
```

### 4. Detection Engine Enriches
- Anomaly score: 0.89
- UEBA score: 95/100
- MITRE technique: T1098 (Account Manipulation)
- Fidelity: 92.3 → CRITICAL

### 5. Autonomous Response Triggers
```json
{
  "action_type": "block_ip",
  "target": "103.21.45.89",
  "reasoning": "CRITICAL privilege escalation detected",
  "executed_at": "2026-05-01T15:30:05Z",
  "success": true
}
```

### 6. Alert Sent
- Slack: "🚨 CRITICAL Incident Detected"
- Email: Security team notified
- Frontend: Real-time update

---

## Performance Tuning

### Producer Tuning
```bash
# High throughput (1000 events/sec)
python -m app.kafka_producer --mode stream --rate 1000

# Batch compression (reduce network)
# Edit kafka_producer.py:
# compression_type='gzip'
```

### Consumer Tuning
```bash
# Larger batch size (better throughput)
python -m app.kafka_consumer --batch-size 500

# Multiple consumers (parallel processing)
python -m app.kafka_consumer --group-id riskfusion-detection &
python -m app.kafka_consumer --group-id riskfusion-detection &
python -m app.kafka_consumer --group-id riskfusion-detection &
```

### Kafka Tuning
```yaml
# docker-compose-kafka.yml
environment:
  KAFKA_NUM_PARTITIONS: 6  # More partitions = more parallelism
  KAFKA_LOG_RETENTION_HOURS: 336  # 14 days retention
  KAFKA_COMPRESSION_TYPE: gzip  # Reduce storage
```

---

## Troubleshooting

### Kafka not starting
```bash
# Check logs
docker logs kafka

# Restart
docker-compose -f docker-compose-kafka.yml restart
```

### Consumer lag
```bash
# Check consumer group lag
docker exec -it kafka kafka-consumer-groups \
  --bootstrap-server localhost:9092 \
  --describe \
  --group riskfusion-detection

# Output shows LAG column
```

### Events not appearing
```bash
# Check topic has messages
docker exec -it kafka kafka-console-consumer \
  --bootstrap-server localhost:9092 \
  --topic riskfusion-events \
  --from-beginning \
  --max-messages 10
```

---

## Production Deployment

### Systemd Service (Consumer)
```bash
# /etc/systemd/system/riskfusion-consumer.service
[Unit]
Description=RiskFusion Kafka Consumer
After=network.target kafka.service

[Service]
Type=simple
User=riskfusion
WorkingDirectory=/opt/riskfusion/backend
ExecStart=/usr/bin/python3 -m app.kafka_consumer
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable riskfusion-consumer
sudo systemctl start riskfusion-consumer
sudo systemctl status riskfusion-consumer
```

### Systemd Service (Producer)
```bash
# /etc/systemd/system/riskfusion-producer.service
[Unit]
Description=RiskFusion Kafka Producer
After=network.target kafka.service

[Service]
Type=simple
User=riskfusion
WorkingDirectory=/opt/riskfusion/backend
ExecStart=/usr/bin/python3 -m app.kafka_producer --mode stream --rate 10
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

---

## Cost Comparison

| Solution | Monthly Cost | Setup Time | Scalability |
|----------|--------------|------------|-------------|
| **Kafka (Self-hosted)** | **$0** | 1 hour | Excellent |
| AWS Kinesis | $52 | 2 hours | Excellent |
| AWS MSK (Managed Kafka) | $150 | 1 hour | Excellent |
| Direct S3 polling | $20 | 30 min | Poor |

**Winner: Self-hosted Kafka** ✅

---

## Next Steps

1. ✅ **Basic Setup** - Follow this guide
2. ⏳ **Real AWS Integration** - Connect to actual CloudTrail
3. ⏳ **Multi-Region** - Deploy Kafka cluster across regions
4. ⏳ **Kafka Connect** - Add connectors for other data sources
5. ⏳ **Kafka Streams** - Add real-time aggregations

---

## Summary

You now have a **production-ready, cost-free, real-time streaming pipeline** that:

✅ Generates realistic CloudTrail events  
✅ Streams through Kafka (industry standard)  
✅ Processes with RiskFusion detection engine  
✅ Triggers autonomous response  
✅ Scales to millions of events  
✅ Costs $0 (self-hosted)  

**Perfect for:**
- Learning big data streaming
- Portfolio projects
- MVP/POC demonstrations
- Small-medium deployments

**Ready to scale to:**
- AWS MSK (managed Kafka)
- Multi-region clusters
- Petabyte-scale data
