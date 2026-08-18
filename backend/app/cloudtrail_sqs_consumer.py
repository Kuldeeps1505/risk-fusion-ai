"""
CloudTrail SQS Consumer
=======================
Polls AWS SQS for CloudTrail S3 event notifications.
Downloads gzipped CloudTrail logs from S3.
Streams events to Kafka for detection pipeline.

Setup:
  1. Enable CloudTrail in AWS Console
  2. Route logs to S3 bucket (e.g., s3://company-cloudtrail/)
  3. Enable S3 → SQS notifications
  4. Set environment variables (see .env.example)
  5. Run: python -m app.cloudtrail_sqs_consumer

Metrics:
  - Messages polled from SQS
  - Events extracted from CloudTrail logs
  - Events sent to Kafka
  - Errors + retries
  - Lag (messages in SQS queue)
"""

import json
import gzip
import logging
import os
import time
from typing import Dict, List, Optional
from datetime import datetime, timezone

import boto3
from kafka import KafkaProducer
from kafka.errors import KafkaError

logger = logging.getLogger(__name__)

# ── Configuration ──────────────────────────────────────────────────────────

AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
SQS_QUEUE_URL = os.getenv("SQS_QUEUE_URL", "")
S3_BUCKET = os.getenv("S3_BUCKET", "")

KAFKA_BOOTSTRAP_SERVERS = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092").split(",")
KAFKA_TOPIC = "riskfusion-events"

# SQS polling
SQS_MAX_MESSAGES = int(os.getenv("SQS_MAX_MESSAGES", "10"))
SQS_WAIT_TIME = int(os.getenv("SQS_WAIT_TIME", "20"))  # Long polling
SQS_VISIBILITY_TIMEOUT = int(os.getenv("SQS_VISIBILITY_TIMEOUT", "300"))

# Retry logic
MAX_RETRIES = 3
RETRY_BACKOFF = 2  # exponential backoff


# ── CloudTrail SQS → S3 → Kafka Consumer ──────────────────────────────────

class CloudTrailSQSConsumer:
    """
    Consumes CloudTrail logs from SQS, downloads from S3, streams to Kafka.
    
    Flow:
      1. Poll SQS queue for messages
      2. Each message contains S3 bucket + key for CloudTrail log
      3. Download from S3 (gzipped JSON)
      4. Parse CloudTrail events
      5. Normalize to RiskFusion schema
      6. Send to Kafka
      7. Delete message from SQS (only if successful)
    """

    def __init__(
        self,
        sqs_queue_url: str = SQS_QUEUE_URL,
        s3_bucket: str = S3_BUCKET,
        aws_region: str = AWS_REGION,
        kafka_servers: List[str] = None,
    ):
        if not sqs_queue_url or not s3_bucket:
            raise ValueError(
                "Missing AWS config. Set SQS_QUEUE_URL and S3_BUCKET in .env"
            )

        self.sqs_queue_url = sqs_queue_url
        self.s3_bucket = s3_bucket
        self.aws_region = aws_region

        # Initialize AWS clients
        try:
            self.sqs = boto3.client("sqs", region_name=aws_region)
            self.s3 = boto3.client("s3", region_name=aws_region)
            logger.info(f"AWS clients initialized (region: {aws_region})")
        except Exception as e:
            logger.error(f"Failed to initialize AWS clients: {e}")
            raise

        # Initialize Kafka producer
        self.kafka_producer = KafkaProducer(
            bootstrap_servers=kafka_servers or KAFKA_BOOTSTRAP_SERVERS,
            value_serializer=lambda v: json.dumps(v).encode("utf-8"),
            acks="all",  # Wait for all replicas
            retries=3,
            retry_backoff_ms=100,
        )
        logger.info(f"Kafka producer initialized (servers: {kafka_servers or KAFKA_BOOTSTRAP_SERVERS})")

        # Statistics
        self.stats = {
            "total_messages_polled": 0,
            "total_events_extracted": 0,
            "total_events_sent_to_kafka": 0,
            "failed_messages": 0,
            "sqs_errors": 0,
            "s3_errors": 0,
            "kafka_errors": 0,
            "messages_deleted_from_sqs": 0,
            "last_message_time": None,
            "last_event_time": None,
        }

        self.running = True
        logger.info("CloudTrailSQSConsumer initialized")

    def consume(self, poll_interval: int = 5):
        """
        Main polling loop. Continuously polls SQS for new CloudTrail logs.

        Args:
            poll_interval: Seconds between polls (if queue empty)
        """
        logger.info(f"Starting CloudTrail SQS consumer (polling {self.sqs_queue_url})")
        logger.info(f"S3 bucket: {self.s3_bucket}, Kafka topic: {KAFKA_TOPIC}")

        try:
            while self.running:
                try:
                    self._poll_sqs_once()
                    time.sleep(0.1)  # Short delay to avoid tight loop
                except KeyboardInterrupt:
                    logger.info("Shutdown signal received")
                    self.running = False
                except Exception as e:
                    logger.error(f"Unexpected error in poll loop: {e}", exc_info=True)
                    self.stats["sqs_errors"] += 1
                    time.sleep(poll_interval)

        finally:
            self.close()

    def _poll_sqs_once(self):
        """Poll SQS once (may return 0-10 messages)"""
        try:
            response = self.sqs.receive_message(
                QueueUrl=self.sqs_queue_url,
                MaxNumberOfMessages=SQS_MAX_MESSAGES,
                WaitTimeSeconds=SQS_WAIT_TIME,
                VisibilityTimeout=SQS_VISIBILITY_TIMEOUT,
            )

            messages = response.get("Messages", [])
            if not messages:
                return  # Queue empty

            self.stats["total_messages_polled"] += len(messages)
            logger.info(f"Received {len(messages)} message(s) from SQS")

            for message in messages:
                self._process_sqs_message(message)

        except self.sqs.exceptions.QueueDoesNotExist:
            logger.error(f"SQS queue does not exist: {self.sqs_queue_url}")
            self.stats["sqs_errors"] += 1
        except Exception as e:
            logger.error(f"SQS receive error: {e}")
            self.stats["sqs_errors"] += 1

    def _process_sqs_message(self, message: Dict):
        """
        Process one SQS message.
        
        SQS message body is SNS notification containing S3 event:
        {
            "Records": [{
                "s3": {
                    "bucket": {"name": "company-cloudtrail"},
                    "object": {"key": "AWSLogs/123456789012/CloudTrail/...log.json.gz"}
                }
            }]
        }
        """
        receipt_handle = message["ReceiptHandle"]

        try:
            # Parse SQS message body (it's a JSON string)
            body = json.loads(message["Body"])

            # Handle SNS wrapper (if using SNS → SQS)
            if "Message" in body:
                body = json.loads(body["Message"])

            # Extract S3 details
            if "Records" not in body:
                logger.warning(f"Unexpected message format: {body.keys()}")
                self._delete_sqs_message(receipt_handle)
                return

            for record in body["Records"]:
                if "s3" not in record:
                    continue

                s3_info = record["s3"]
                bucket = s3_info["bucket"]["name"]
                key = s3_info["object"]["key"]

                logger.info(f"Processing S3 object: s3://{bucket}/{key}")

                # Download and process CloudTrail log
                self._download_and_process_cloudtrail(bucket, key)

            # Only delete after all records processed successfully
            self._delete_sqs_message(receipt_handle)
            self.stats["messages_deleted_from_sqs"] += 1

        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse SQS message: {e}")
            self.stats["failed_messages"] += 1
            self._delete_sqs_message(receipt_handle)  # Don't retry malformed messages
        except Exception as e:
            logger.error(f"Error processing SQS message: {e}", exc_info=True)
            self.stats["failed_messages"] += 1
            # Don't delete — let visibility timeout expire and retry

    def _download_and_process_cloudtrail(self, bucket: str, key: str):
        """Download CloudTrail log from S3 and stream events to Kafka."""
        try:
            # Download from S3
            logger.debug(f"Downloading s3://{bucket}/{key}")
            response = self.s3.get_object(Bucket=bucket, Key=key)

            # CloudTrail logs are gzipped JSON
            with gzip.GzipFile(fileobj=response["Body"]) as gzipfile:
                cloudtrail_log = json.loads(gzipfile.read().decode("utf-8"))

            # Extract and process events
            events = cloudtrail_log.get("Records", [])
            logger.info(f"Extracted {len(events)} events from {key}")

            for event in events:
                self._process_cloudtrail_event(event)

            self.stats["total_events_extracted"] += len(events)

        except self.s3.exceptions.NoSuchKey:
            logger.error(f"S3 object not found: s3://{bucket}/{key}")
            self.stats["s3_errors"] += 1
        except self.s3.exceptions.NoSuchBucket:
            logger.error(f"S3 bucket not found: {bucket}")
            self.stats["s3_errors"] += 1
        except Exception as e:
            logger.error(f"S3 download error: {e}", exc_info=True)
            self.stats["s3_errors"] += 1

    def _process_cloudtrail_event(self, event: Dict):
        """
        Normalize CloudTrail event and send to Kafka.

        CloudTrail event format:
        {
            "eventVersion": "1.08",
            "userIdentity": {...},
            "eventTime": "2024-08-18T14:30:22Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.50",
            "requestParameters": {...},
            "responseElements": {...}
        }
        """
        try:
            # Extract and normalize key fields
            normalized = self._normalize_cloudtrail_event(event)

            # Send to Kafka
            future = self.kafka_producer.send(
                KAFKA_TOPIC,
                value=normalized,
            )

            # Wait for send to complete (with timeout)
            record_metadata = future.get(timeout=10)

            self.stats["total_events_sent_to_kafka"] += 1
            self.stats["last_event_time"] = datetime.now(timezone.utc).isoformat()

            logger.debug(
                f"Event sent to Kafka (partition: {record_metadata.partition}, "
                f"offset: {record_metadata.offset})"
            )

        except KafkaError as e:
            logger.error(f"Kafka send error: {e}")
            self.stats["kafka_errors"] += 1
        except Exception as e:
            logger.error(f"Error processing CloudTrail event: {e}", exc_info=True)

    def _normalize_cloudtrail_event(self, event: Dict) -> Dict:
        """
        Convert CloudTrail event to RiskFusion schema.

        RiskFusion schema:
        {
            "timestamp": "2024-08-18T14:30:22Z",
            "principal_id": "alice@company.com",
            "action": "GetObject",
            "source_ip": "203.0.113.50",
            "resource": "s3://bucket/key",
            "bytes_transferred": 1024,
            "success": True,
            "event_source": "cloudtrail",
            ... other fields
        }
        """
        # Extract user identity
        user_identity = event.get("userIdentity", {})
        principal_id = user_identity.get("principalId")
        if not principal_id:
            principal_id = user_identity.get("userName", "unknown")

        # Check if event was successful
        success = "errorCode" not in event

        # Extract resource information
        request_params = event.get("requestParameters", {})
        response_elements = event.get("responseElements", {})

        resource = None
        bytes_transferred = 0

        # Try to infer resource from event type
        event_name = event.get("eventName", "")
        event_source = event.get("eventSource", "")

        if event_source == "s3.amazonaws.com":
            bucket = request_params.get("bucketName") or event.get("requestParameters", {}).get("bucketName")
            key = request_params.get("key")
            if bucket and key:
                resource = f"s3://{bucket}/{key}"
            elif bucket:
                resource = f"s3://{bucket}/"

            # Try to extract bytes from response
            if "x-amz-version-id" in response_elements:
                # Some S3 operations include size info
                pass

        elif event_source == "iam.amazonaws.com":
            resource = f"iam:{event_name}"

        elif event_source == "ec2.amazonaws.com":
            resource = f"ec2:{event_name}"

        else:
            resource = f"{event_source}:{event_name}"

        # Build normalized event
        normalized = {
            # Core fields
            "timestamp": event.get("eventTime"),
            "principal_id": principal_id,
            "action": event.get("eventName"),
            "source_ip": event.get("sourceIPAddress"),
            "resource": resource,
            "bytes_transferred": bytes_transferred,
            "success": success,
            
            # CloudTrail specific
            "event_source": event_source,
            "aws_region": event.get("awsRegion"),
            "event_id": event.get("eventID"),
            "event_name": event.get("eventName"),
            
            # User/Account info
            "account_id": user_identity.get("accountId"),
            "user_type": user_identity.get("type"),
            "user_agent": event.get("userAgent"),
            
            # Error info (if present)
            "error_code": event.get("errorCode"),
            "error_message": event.get("errorMessage"),
            
            # Full event (for debugging)
            "_raw_cloudtrail": event,
        }

        return normalized

    def _delete_sqs_message(self, receipt_handle: str):
        """Delete message from SQS queue."""
        try:
            self.sqs.delete_message(
                QueueUrl=self.sqs_queue_url,
                ReceiptHandle=receipt_handle,
            )
        except Exception as e:
            logger.error(f"Failed to delete SQS message: {e}")

    def get_queue_lag(self) -> Optional[int]:
        """Get approximate number of messages in SQS queue."""
        try:
            response = self.sqs.get_queue_attributes(
                QueueUrl=self.sqs_queue_url,
                AttributeNames=["ApproximateNumberOfMessages"],
            )
            return int(response["Attributes"]["ApproximateNumberOfMessages"])
        except Exception as e:
            logger.debug(f"Could not get queue lag: {e}")
            return None

    def get_stats(self) -> Dict:
        """Return current statistics."""
        lag = self.get_queue_lag()
        return {
            **self.stats,
            "queue_lag": lag,
            "events_per_second": (
                self.stats["total_events_sent_to_kafka"] /
                (time.time() - self.start_time)
                if hasattr(self, "start_time")
                else None
            ),
        }

    def close(self):
        """Cleanup: flush Kafka, close clients."""
        logger.info("Closing CloudTrail SQS consumer...")
        try:
            self.kafka_producer.flush()
            self.kafka_producer.close()
        except Exception as e:
            logger.error(f"Error closing Kafka producer: {e}")

        logger.info(f"Final stats: {self.get_stats()}")


# ── CLI Entry Point ────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    import sys

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    parser = argparse.ArgumentParser(description="CloudTrail SQS Consumer")
    parser.add_argument(
        "--queue-url",
        default=SQS_QUEUE_URL,
        help="SQS queue URL (or set SQS_QUEUE_URL env var)",
    )
    parser.add_argument(
        "--s3-bucket",
        default=S3_BUCKET,
        help="S3 bucket for CloudTrail logs (or set S3_BUCKET env var)",
    )
    parser.add_argument(
        "--kafka-servers",
        default=",".join(KAFKA_BOOTSTRAP_SERVERS),
        help="Kafka bootstrap servers (comma-separated)",
    )
    parser.add_argument(
        "--poll-interval",
        type=int,
        default=5,
        help="Seconds between polls (if queue empty)",
    )

    args = parser.parse_args()

    if not args.queue_url or not args.s3_bucket:
        logger.error("Missing required config: --queue-url and --s3-bucket")
        parser.print_help()
        sys.exit(1)

    try:
        consumer = CloudTrailSQSConsumer(
            sqs_queue_url=args.queue_url,
            s3_bucket=args.s3_bucket,
            kafka_servers=args.kafka_servers.split(","),
        )
        consumer.start_time = time.time()
        consumer.consume(poll_interval=args.poll_interval)
    except Exception as e:
        logger.error(f"Fatal error: {e}", exc_info=True)
        sys.exit(1)
