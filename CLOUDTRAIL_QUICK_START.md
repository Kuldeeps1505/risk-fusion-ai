# CloudTrail Streaming — Quick Start Guide

Get RiskFusion AI monitoring AWS CloudTrail logs in **under 5 minutes**.

---

## 1-Minute AWS Setup

### Step 1: Enable CloudTrail (AWS Console)

1. Go to **CloudTrail** → **Trails** → **Create Trail**
2. Name: `cloudtrail`
3. S3 Bucket: Create new → `YOUR-ORG-cloudtrail-logs`
4. Click **Create**

### Step 2: Create SQS Queue (AWS Console)

1. Go to **SQS** → **Create Queue**
2. Name: `cloudtrail-queue`
3. Click **Create Queue**
4. Copy the **Queue URL**

### Step 3: Enable S3 → SQS Notifications (AWS Console)

1. Go to **S3** → Your CloudTrail bucket
2. **Properties** → **Event Notifications** → **Create Event Notification**
3. Name: `to-sqs`
4. Events: **All object create events**
5. Destination: SQS Queue → `cloudtrail-queue`
6. Click **Save**

### Step 4: Create IAM User (AWS Console)

1. Go to **IAM** → **Users** → **Create User**
2. Name: `riskfusion-consumer`
3. **Security Credentials** → **Create Access Key**
4. Copy Access Key & Secret

---

## 4-Minute Local Setup

### Step 1: Clone & Configure

```bash
# Navigate to project
cd risk-fusion-ai-mvp

# Copy environment template
cp .env.example .env

# Edit .env with your AWS values
nano .env
# Fill in:
#   AWS_ACCESS_KEY_ID
#   AWS_SECRET_ACCESS_KEY
#   SQS_QUEUE_URL
#   S3_BUCKET
```

### Step 2: Start Services

```bash
# Start Elasticsearch, Kafka, API
docker-compose up -d

# Wait 30 seconds for services to start
sleep 30

# Verify health
curl http://localhost:8000/health
```

### Step 3: Start Consumer

```bash
# Method A: Docker (if included in compose)
docker-compose up cloudtrail-consumer &

# Method B: Direct Python
python -m app.cloudtrail_sqs_consumer \
  --queue-url "$SQS_QUEUE_URL" \
  --s3-bucket "$S3_BUCKET" \
  --kafka-servers localhost:9092
```

---

## Verify It's Working

```bash
# Check consumer status
curl http://localhost:8000/streaming/status | jq

# Trigger a test event in AWS
aws s3 ls s3://YOUR-BUCKET  # or any AWS action

# Check events arriving in Kafka (within 1-2 min)
docker exec kafka kafka-console-consumer \
  --topic riskfusion-events \
  --bootstrap-server localhost:9092 \
  --from-beginning \
  --max-messages 1

# Check detection results
curl http://localhost:8000/detect/stats | jq
```

You should see:
- ✅ Consumer polling SQS
- ✅ Events extracted from CloudTrail
- ✅ Events flowing to Kafka
- ✅ Events indexed in Elasticsearch
- ✅ Detection scores assigned

---

## What's Happening?

### Event Flow

```
AWS Account → CloudTrail logs S3
    ↓
S3 → SQS notification
    ↓
Consumer polls SQS → downloads gzipped logs from S3
    ↓
Normalizes CloudTrail fields → sends to Kafka
    ↓
Kafka consumer (already running) → detects anomalies
    ↓
Results in Elasticsearch
```

### Fields Extracted from CloudTrail

Each CloudTrail event is normalized to:

```json
{
  "timestamp": "2024-08-18T14:35:22Z",
  "principal_id": "AIDAI23HXD2O5EXAMPLE",
  "action": "ConsoleLogin",
  "source_ip": "203.0.113.45",
  "resource": "arn:aws:iam::123456789012:user/admin",
  "success": true,
  "bytes_transferred": 0,
  "event_source": "signin.amazonaws.com",
  "aws_region": "us-east-1",
  "event_id": "1-5f3a1b2c-3d4e5f6g7h8i9j0k1l2m3n4",
  "account_id": "123456789012",
  "user_type": "IAMUser",
  "user_agent": "Mozilla/5.0 ...",
  "error_code": null,
  "error_message": null
}
```

This is then run through the **7-layer ML detection pipeline**:

1. **Feature extraction** (16 features)
2. **Anomaly detection** (IForest + ECOD)
3. **UEBA baseline** (behavioral deviation)
4. **MITRE mapping** (TF-IDF + SecBERT)
5. **RAAD retrieval** (known attack patterns)
6. **XGBoost fidelity** (ensemble refiner)
7. **Conformal uncertainty** (prediction confidence)

---

## Monitoring Endpoints

All endpoints live at `http://localhost:8000`:

| Endpoint | Purpose |
|----------|---------|
| `/streaming/status` | Consumer health & throughput |
| `/streaming/stats` | Detailed error breakdown |
| `/streaming/health` | AWS & Kafka connectivity |
| `/streaming/start` | Start polling (manual) |
| `/streaming/stop` | Stop polling (manual) |
| `/detect/stats` | Detection results |
| `/detect/critical` | Critical incidents |
| `/events` | Query all events |

---

## Troubleshooting

### Consumer not starting?

```bash
# Check .env variables are set
echo $SQS_QUEUE_URL
echo $S3_BUCKET

# Check Kafka is running
docker ps | grep kafka

# Check AWS credentials
aws sts get-caller-identity
```

### No events arriving?

```bash
# Check CloudTrail logs exist in S3
aws s3 ls s3://$S3_BUCKET/AWSLogs/ --recursive

# Check SQS queue has messages
aws sqs receive-message --queue-url $SQS_QUEUE_URL | jq

# Check Kafka topic
docker exec kafka kafka-topics --list --bootstrap-server localhost:9092
```

### Detection not running?

```bash
# Check API is healthy
curl http://localhost:8000/health

# Check Elasticsearch has events
curl http://localhost:9200/riskfusion-events/_count

# Check detector is loaded
curl http://localhost:8000/detect/stats
```

---

## Next Steps

1. **Add threat intelligence**: Set `ABUSEIPDB_API_KEY` in `.env`
2. **Enable auto-response**: Set `SLACK_WEBHOOK_URL`, `FIREWALL_API_*`
3. **View dashboard**: Open `http://localhost:3000` (frontend)
4. **Read full setup**: See [AWS_CLOUDTRAIL_SETUP.md](./AWS_CLOUDTRAIL_SETUP.md)
5. **Scale to production**: See [AWS_DEPLOYMENT.md](./AWS_DEPLOYMENT.md)

---

## Performance Expectations

| Metric | Value |
|--------|-------|
| **Warm-up time** | 1-2 min (1000 events) |
| **Throughput** | 10-50 events/sec (with 1 consumer) |
| **Latency** | CloudTrail → Detection: 2-5 seconds |
| **Queue lag** | Typically 0-5 messages |
| **Detection accuracy** | 85-95% (depends on ML training) |

---

## Success Criteria

✅ SQS queue receiving S3 notifications
✅ Consumer polling without errors
✅ Events flowing to Kafka topic `riskfusion-events`
✅ Elasticsearch `/riskfusion-events` index has documents
✅ Detection pipeline assigning fidelity scores
✅ `/streaming/status` shows `available: true` & positive throughput

You're ready to monitor AWS!

---

For detailed AWS IAM/VPC setup and production deployment, see:
- [AWS_CLOUDTRAIL_SETUP.md](./AWS_CLOUDTRAIL_SETUP.md) — full step-by-step
- [AWS_DEPLOYMENT.md](./AWS_DEPLOYMENT.md) — production architecture
- [STREAMING_ML_INIT_GUIDE.md](./STREAMING_ML_INIT_GUIDE.md) — ML pipeline dynamics
