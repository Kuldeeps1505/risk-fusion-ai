# AWS CloudTrail Streaming Setup Guide

This guide walks through setting up **dynamic log streaming** from AWS CloudTrail → SQS → Kafka → RiskFusion AI detection pipeline.

## Architecture

```
AWS CloudTrail
    ↓
S3 bucket: company-cloudtrail/
    ↓
S3 → SQS (event notification)
    ↓
SQS Queue: cloudtrail-queue
    ↓
CloudTrailSQSConsumer (EC2 or Lambda)
    ↓
Kafka Topic: riskfusion-events
    ↓
Kafka Consumer (detection pipeline)
    ↓
Elasticsearch
    ↓
ML Detection + Agents
```

---

## Step 1: Enable AWS CloudTrail

### 1.1 Enable CloudTrail in AWS Console

1. Go to **AWS Console** → **CloudTrail** (or search for it)
2. Click **Trails** in the left sidebar
3. Click **Create Trail**
4. Fill in:
   - **Trail Name**: `company-cloudtrail` (or your choice)
   - **S3 Bucket**: Create a new bucket or use existing
     - Bucket name: `company-cloudtrail-logs` (must be globally unique)
     - Create the bucket if it doesn't exist
   - **Log File Validation**: Enable (for audit integrity)
   - **Include Global Events**: Enable (captures IAM, S3, etc.)
   - **Is Multi-region Trail**: Disable (unless you want all regions)

5. Click **Create**

### 1.2 Verify S3 Bucket

The S3 bucket now contains:
```
s3://company-cloudtrail-logs/
    AWSLogs/
        {account-id}/
            CloudTrail/
                {region}/
                    {year}/{month}/{day}/
                        {account-id}_CloudTrail_{region}_...log.json.gz
```

---

## Step 2: Set Up S3 → SQS Notifications

### 2.1 Create SQS Queue

1. Go to **AWS Console** → **SQS**
2. Click **Create Queue**
3. Fill in:
   - **Queue Name**: `cloudtrail-queue`
   - **Queue Type**: Standard (not FIFO)
   - **Visibility Timeout**: 300 seconds (match `SQS_VISIBILITY_TIMEOUT` in .env)
   - **Message Retention Period**: 1 day
   - **Receive Wait Time**: 20 seconds (long polling)

4. Click **Create Queue**
5. Copy the **Queue URL** (looks like `https://sqs.us-east-1.amazonaws.com/123456789012/cloudtrail-queue`)

### 2.2 Create SQS Queue Policy

1. Select the queue you just created
2. Go to **Access Policy** tab
3. Replace the policy with:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Service": "s3.amazonaws.com"
      },
      "Action": "sqs:SendMessage",
      "Resource": "arn:aws:sqs:us-east-1:123456789012:cloudtrail-queue",
      "Condition": {
        "ArnEquals": {
          "aws:SourceArn": "arn:aws:s3:::company-cloudtrail-logs"
        }
      }
    }
  ]
}
```

Replace:
- `us-east-1` with your region
- `123456789012` with your AWS account ID
- `company-cloudtrail-logs` with your S3 bucket name

### 2.3 Enable S3 → SQS Event Notifications

1. Go to **AWS Console** → **S3** → Select your CloudTrail bucket
2. Go to **Properties** → **Event Notifications**
3. Click **Create Event Notification**
4. Fill in:
   - **Event Name**: `cloudtrail-to-sqs`
   - **Events**: Check **All object create events** or **s3:ObjectCreated:Put**
   - **Destination**: SQS Queue
   - **Queue**: Select your `cloudtrail-queue`
   - **Filter** (optional): Prefix: `AWSLogs/` (only CloudTrail logs)

5. Click **Save**

---

## Step 3: Create IAM User for Consumer

The consumer needs permissions to:
- Poll SQS queue
- Download from S3 bucket
- Send to Kafka (if Kafka requires auth)

### 3.1 Create IAM User

1. Go to **AWS Console** → **IAM** → **Users**
2. Click **Create User**
3. Fill in:
   - **Username**: `riskfusion-consumer`
   - **Access Type**: Programmatic access
   - **Set Permissions**: Choose **Attach Policies Directly**

### 3.2 Attach Inline Policy

Create an inline policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sqs:ReceiveMessage",
        "sqs:DeleteMessage",
        "sqs:GetQueueAttributes"
      ],
      "Resource": "arn:aws:sqs:us-east-1:123456789012:cloudtrail-queue"
    },
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": "arn:aws:s3:::company-cloudtrail-logs/*"
    }
  ]
}
```

### 3.3 Generate Access Keys

1. Go to the user's **Security Credentials** tab
2. Click **Create Access Key**
3. Choose **Application running outside AWS**
4. Copy:
   - **Access Key ID** → `AWS_ACCESS_KEY_ID` in `.env`
   - **Secret Access Key** → `AWS_SECRET_ACCESS_KEY` in `.env`

---

## Step 4: Configure RiskFusion AI

### 4.1 Update .env

Copy `.env.example` to `.env` and fill in:

```bash
# AWS
AWS_REGION=us-east-1
SQS_QUEUE_URL=https://sqs.us-east-1.amazonaws.com/123456789012/cloudtrail-queue
S3_BUCKET=company-cloudtrail-logs

# Credentials (if not using IAM role)
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

# Kafka
KAFKA_BOOTSTRAP_SERVERS=kafka:9092

# Elasticsearch
ELASTICSEARCH_HOST=elasticsearch
ELASTICSEARCH_PORT=9200
```

### 4.2 (Local Testing) Update docker-compose.yml

If running locally with Docker:

```yaml
version: '3.8'

services:
  zookeeper:
    image: confluentinc/cp-zookeeper:7.5.0
    environment:
      ZOOKEEPER_CLIENT_PORT: 2181

  kafka:
    image: confluentinc/cp-kafka:7.5.0
    depends_on:
      - zookeeper
    ports:
      - "9092:9092"
    environment:
      KAFKA_BROKER_ID: 1
      KAFKA_ZOOKEEPER_CONNECT: zookeeper:2181
      KAFKA_ADVERTISED_LISTENERS: PLAINTEXT://kafka:29092,PLAINTEXT_HOST://kafka:9092
      KAFKA_LISTENER_SECURITY_PROTOCOL_MAP: PLAINTEXT:PLAINTEXT,PLAINTEXT_HOST:PLAINTEXT
      KAFKA_INTER_BROKER_LISTENER_NAME: PLAINTEXT
      KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR: 1

  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.10.0
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - "ES_JAVA_OPTS=-Xms512m -Xmx512m"
    ports:
      - "9200:9200"

  api:
    build: ./backend
    ports:
      - "8000:8000"
    depends_on:
      - elasticsearch
      - kafka
    environment:
      ELASTICSEARCH_HOST: elasticsearch
      KAFKA_BOOTSTRAP_SERVERS: kafka:9092
      # AWS credentials (comment out if using IAM role)
      AWS_ACCESS_KEY_ID: ${AWS_ACCESS_KEY_ID}
      AWS_SECRET_ACCESS_KEY: ${AWS_SECRET_ACCESS_KEY}
      AWS_REGION: us-east-1
      SQS_QUEUE_URL: ${SQS_QUEUE_URL}
      S3_BUCKET: ${S3_BUCKET}
```

---

## Step 5: Run the Consumer

### Option A: Run Standalone (EC2, On-Prem)

```bash
# Install dependencies
pip install -r requirements.txt

# Start the consumer
python -m app.cloudtrail_sqs_consumer \
  --queue-url "https://sqs.us-east-1.amazonaws.com/123456789012/cloudtrail-queue" \
  --s3-bucket company-cloudtrail-logs \
  --kafka-servers kafka:9092 \
  --poll-interval 5
```

### Option B: Run in Docker

```bash
docker-compose up -d
```

### Option C: Run as Lambda Function (recommended for AWS)

See [LAMBDA_DEPLOYMENT.md](./LAMBDA_DEPLOYMENT.md) for serverless setup.

---

## Step 6: Monitor Streaming

### Check Consumer Status

```bash
curl http://localhost:8000/streaming/status
```

Expected response:
```json
{
  "available": true,
  "consumer_type": "CloudTrail SQS",
  "sqs_queue_url": "https://sqs.us-east-1...",
  "s3_bucket": "company-cloudtrail-logs",
  "kafka_topic": "riskfusion-events",
  
  "total_messages_polled": 5,
  "total_events_extracted": 125,
  "total_events_sent_to_kafka": 125,
  "events_per_second": 2.5,
  
  "queue_lag": 0,
  "queue_lag_status": "healthy",
  
  "warm_up_percent": 12.5,
  "warm_up_complete": false,
  
  "failed_messages": 0,
  "sqs_errors": 0,
  "s3_errors": 0,
  "kafka_errors": 0,
  
  "last_event_time": "2024-08-18T14:35:22Z"
}
```

### Check Detailed Statistics

```bash
curl http://localhost:8000/streaming/stats
```

### Check Health Diagnostics

```bash
curl http://localhost:8000/streaming/health
```

### Monitor Events in Real-Time

```bash
# Check events in Elasticsearch
curl http://localhost:9200/riskfusion-events/_count

# Watch detection scores
curl http://localhost:8000/detect/stats
```

---

## Step 7: Verify Data Flow

### 1. Trigger a CloudTrail Event

From AWS Console, perform any action:
- Login to AWS Console (ConsoleLogin event)
- Create an S3 bucket (CreateBucket event)
- Modify an IAM policy (PutUserPolicy event)

### 2. Check SQS Queue

```bash
# AWS CLI
aws sqs get-queue-attributes \
  --queue-url "https://sqs.us-east-1.amazonaws.com/123456789012/cloudtrail-queue" \
  --attribute-names ApproximateNumberOfMessages
```

You should see messages arrive within 1-2 minutes.

### 3. Check Kafka Topic

```bash
# Connect to Kafka container
docker exec kafka kafka-console-consumer \
  --topic riskfusion-events \
  --bootstrap-server localhost:9092 \
  --from-beginning \
  --max-messages 5
```

You should see normalized CloudTrail events as JSON.

### 4. Check Elasticsearch

```bash
# Get event count
curl http://localhost:9200/riskfusion-events/_count

# Get latest events
curl "http://localhost:9200/riskfusion-events/_search?size=5&sort=timestamp:desc" | jq '.hits.hits[]._ source'
```

### 5. Check Detection Results

```bash
curl http://localhost:8000/detect/stats
```

You should see events with:
- `anomaly_score`: 0-100
- `ueba_score`: 0-100
- `fidelity_score`: 0-100
- `verdict`: CRITICAL/HIGH/MEDIUM/LOW/SUPPRESS
- `mitre_technique`: T1234, etc.

---

## Troubleshooting

### Problem: "No messages in SQS queue"

1. **Check CloudTrail is enabled**:
   ```bash
   aws cloudtrail describe-trails
   ```

2. **Check S3 bucket has CloudTrail logs**:
   ```bash
   aws s3 ls s3://company-cloudtrail-logs/AWSLogs/ --recursive
   ```

3. **Check event notifications are configured**:
   ```bash
   aws s3api get-bucket-notification-configuration \
     --bucket company-cloudtrail-logs
   ```

### Problem: Consumer logs show "SQS receive error"

1. **Check IAM permissions**:
   - User must have `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `s3:GetObject`

2. **Check queue URL is correct**:
   ```bash
   aws sqs get-queue-url --queue-name cloudtrail-queue
   ```

3. **Check AWS credentials**:
   ```bash
   aws sts get-caller-identity
   ```

### Problem: "S3 download error: NoSuchKey"

1. **Check S3 bucket name** matches your CloudTrail setting
2. **Check IAM user has `s3:GetObject`** permission
3. **Check object actually exists**:
   ```bash
   aws s3 ls s3://company-cloudtrail-logs/AWSLogs/{account-id}/CloudTrail/
   ```

### Problem: Events not reaching Elasticsearch

1. **Check Kafka producer** is connected:
   ```bash
   # Consumer logs should show "Kafka producer initialized"
   ```

2. **Check Kafka broker** is reachable:
   ```bash
   docker exec kafka kafka-broker-api-versions --bootstrap-server localhost:9092
   ```

3. **Check detection pipeline** is running:
   ```bash
   curl http://localhost:8000/health
   ```

---

## Performance Tuning

### For High-Volume CloudTrail

CloudTrail can generate 1000s of events per hour. Tune the consumer:

```bash
# In .env
SQS_MAX_MESSAGES=10           # Pull up to 10 messages at a time
SQS_WAIT_TIME=20              # Wait 20s if queue is empty
SQS_VISIBILITY_TIMEOUT=300    # Give consumer 5 mins to process
```

### Scale Horizontally

Run multiple consumer instances with **different consumer groups**:

```bash
# Instance 1
python -m app.cloudtrail_sqs_consumer --queue-url ... &

# Instance 2
python -m app.cloudtrail_sqs_consumer --queue-url ... &
```

SQS distributes messages across consumers automatically.

### Kafka Performance

Increase Kafka broker resources:

```yaml
# docker-compose.yml
kafka:
  environment:
    KAFKA_LOG_SEGMENT_BYTES: 1073741824  # 1GB segments
    KAFKA_LOG_RETENTION_HOURS: 168       # Keep 7 days
    KAFKA_NUM_PARTITIONS: 3              # Partition for parallelism
```

---

## Next Steps

1. **Route real CloudTrail logs**:
   - Modify `.env` with your real SQS queue & S3 bucket
   - Restart the consumer

2. **Enable threat intelligence**:
   - Set `ABUSEIPDB_API_KEY` in `.env` for IP reputation

3. **Configure response agent**:
   - Add `SLACK_WEBHOOK_URL` for notifications
   - Set `FIREWALL_API_*` for auto-blocking

4. **Monitor in dashboard**:
   - Open `http://localhost:3000` (frontend)
   - Check `/streaming/status` endpoint

---

## References

- [AWS CloudTrail User Guide](https://docs.aws.amazon.com/awscloudtrail/)
- [AWS SQS Developer Guide](https://docs.aws.amazon.com/sqs/)
- [S3 Event Notifications](https://docs.aws.amazon.com/AmazonS3/latest/userguide/EventNotifications.html)
- [Apache Kafka Documentation](https://kafka.apache.org/documentation/)
