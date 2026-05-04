"""
Kafka Consumer for RiskFusion Detection Pipeline
=================================================
Consumes CloudTrail events from Kafka and feeds into detection engine.
"""

import json
import logging
import signal
import sys
from typing import Dict, List
from kafka import KafkaConsumer
from kafka.errors import KafkaError

from app.elasticsearch_client import ESClient
from app.detection import SimpleDetector
from app.ueba_engine import UebaEngine

logger = logging.getLogger(__name__)


class RiskFusionKafkaConsumer:
    """
    Kafka consumer for RiskFusion detection pipeline.
    Consumes events from 'riskfusion-events' topic and processes them.
    """
    
    def __init__(
        self,
        bootstrap_servers: str = 'localhost:9092',
        group_id: str = 'riskfusion-detection',
        es_client: ESClient = None,
        detector: SimpleDetector = None
    ):
        self.bootstrap_servers = bootstrap_servers
        self.group_id = group_id
        self.topic = 'riskfusion-events'
        
        # Initialize Kafka consumer
        self.consumer = KafkaConsumer(
            self.topic,
            bootstrap_servers=[bootstrap_servers],
            group_id=group_id,
            value_deserializer=lambda m: json.loads(m.decode('utf-8')),
            key_deserializer=lambda k: k.decode('utf-8') if k else None,
            auto_offset_reset='latest',  # Start from latest (or 'earliest' for all)
            enable_auto_commit=True,
            auto_commit_interval_ms=5000,
            max_poll_records=100  # Batch size
        )
        
        # Initialize detection components
        self.es_client = es_client or ESClient()
        
        if detector:
            self.detector = detector
        else:
            ueba_engine = UebaEngine(self.es_client)
            self.detector = SimpleDetector(ueba_engine=ueba_engine)
        
        # Statistics
        self.stats = {
            'total_consumed': 0,
            'total_indexed': 0,
            'total_detected': 0,
            'incidents_created': 0
        }

        # ── Step 5: Concept drift detector ───────────────────────────────────
        try:
            from app.drift_detector import DriftDetector
            self._drift_detector = DriftDetector(es_client=self.es_client)

            # Register callback: on drift → trigger conformal refit + log
            def _on_drift(signals, status):
                logger.warning(
                    f"Concept drift detected on signals: {signals}. "
                    f"Total drifts: {status['total_drifts']}. "
                    f"Recommend retraining the fidelity model."
                )
                # Trigger conformal refit if detector has enough data
                conformal = getattr(self.detector, "_conformal_scorer", None)
                if conformal:
                    conformal.fit_or_update(force=False)

            self._drift_detector.on_drift(_on_drift)
            logger.info("Concept drift detector initialized (ADWIN)")
        except Exception as _drift_err:
            self._drift_detector = None
            logger.debug(f"Drift detector unavailable: {_drift_err}")
        
        # Graceful shutdown
        self.running = True
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
        logger.info(f"Kafka consumer initialized: {bootstrap_servers}, topic={self.topic}, group={group_id}")
    
    def _signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        logger.info("Shutdown signal received, stopping consumer...")
        self.running = False
    
    def consume(self, batch_size: int = 100):
        """
        Consume events from Kafka in real-time.
        Runs in infinite loop until interrupted.
        
        Args:
            batch_size: Number of events to process in each batch
        """
        logger.info("Starting Kafka consumer...")
        
        batch = []
        
        try:
            for message in self.consumer:
                if not self.running:
                    break
                
                # Parse CloudTrail event
                cloudtrail_event = message.value
                
                # Normalize to RiskFusion format
                normalized_event = self._normalize_cloudtrail_event(cloudtrail_event)
                
                batch.append(normalized_event)
                self.stats['total_consumed'] += 1
                
                # Process batch when full
                if len(batch) >= batch_size:
                    self._process_batch(batch)
                    batch = []
                
                # Log progress every 100 events
                if self.stats['total_consumed'] % 100 == 0:
                    self._log_stats()
        
        except KafkaError as e:
            logger.error(f"Kafka consumer error: {e}")
        finally:
            # Process remaining events
            if batch:
                self._process_batch(batch)
            
            self._log_stats()
            self.close()
    
    def _normalize_cloudtrail_event(self, ct_event: Dict) -> Dict:
        """
        Convert CloudTrail event to RiskFusion format.
        
        Args:
            ct_event: Raw CloudTrail event
        
        Returns:
            Normalized event dict
        """
        # Extract user info
        user_identity = ct_event.get('userIdentity', {})
        user = user_identity.get('userName', 'unknown')
        
        # Classify severity
        severity = ct_event.get('_riskfusion', {}).get('severity', 'MEDIUM')
        if ct_event.get('errorCode'):
            severity = 'HIGH'
        
        # Map CloudTrail action to RiskFusion action
        action = self._map_action(ct_event['eventName'], ct_event.get('errorCode'))
        
        # Build normalized event
        normalized = {
            'event_id': ct_event['eventID'],
            'timestamp': ct_event['eventTime'],
            'source_type': 'AWS_CLOUDTRAIL',
            'severity': severity,
            'action': action,
            'outcome': 'failure' if ct_event.get('errorCode') else 'success',
            'user': user,
            'source_ip': ct_event.get('sourceIPAddress', 'unknown'),
            'user_agent': ct_event.get('userAgent', 'unknown'),
            'hostname': ct_event.get('awsRegion', 'unknown'),
            'destination_ip': 'aws-api',
            'bytes_transferred': 0,
            'raw_log': json.dumps(ct_event),
            
            # CloudTrail-specific fields
            'aws_region': ct_event.get('awsRegion'),
            'aws_service': ct_event.get('eventSource', '').split('.')[0],
            'aws_action': ct_event['eventName'],
            'aws_error_code': ct_event.get('errorCode'),
            'aws_error_message': ct_event.get('errorMessage'),
            'aws_read_only': ct_event.get('readOnly', False),
            'aws_user_arn': user_identity.get('arn'),
            'aws_account_id': user_identity.get('accountId')
        }
        
        return normalized
    
    def _map_action(self, event_name: str, error_code: str) -> str:
        """
        Map CloudTrail eventName to RiskFusion action.
        
        Args:
            event_name: CloudTrail eventName (e.g., "CreateAccessKey")
            error_code: Error code if failed
        
        Returns:
            RiskFusion action string
        """
        if error_code in ['AccessDenied', 'UnauthorizedOperation']:
            return 'failed_login'
        
        # Map common actions
        action_map = {
            'CreateAccessKey': 'privilege_escalation',
            'PutUserPolicy': 'privilege_escalation',
            'AttachUserPolicy': 'privilege_escalation',
            'CreateUser': 'privilege_escalation',
            'DeleteUser': 'privilege_escalation',
            'AuthorizeSecurityGroupIngress': 'unauthorized_access',
            'GetObject': 'file_access',
            'PutObject': 'file_access',
            'DeleteBucket': 'data_export',
            'RunInstances': 'lateral_movement',
            'TerminateInstances': 'lateral_movement',
        }
        
        return action_map.get(event_name, event_name.lower())
    
    def _process_batch(self, events: List[Dict]):
        """
        Process a batch of events through detection pipeline.
        
        Steps:
        1. Index to Elasticsearch
        2. Run detection (anomaly, UEBA, fidelity)
        3. Update ES with enriched data
        4. Trigger autonomous response if needed
        """
        try:
            # Step 1: Index raw events
            indexed = self.es_client.bulk_index(events)
            self.stats['total_indexed'] += indexed
            
            # Step 2: Run detection
            enriched_events = self.detector.enrich_events(events)
            
            # Step 3: Update ES with enriched data
            self.es_client.bulk_index(enriched_events)
            
            # Step 4: Count high-fidelity events
            high_fidelity = [e for e in enriched_events if e.get('fidelity_score', 0) >= 60]
            self.stats['total_detected'] += len(high_fidelity)

            # ── Step 5: Concept drift detection ──────────────────────────────
            if self._drift_detector is not None:
                try:
                    drift_result = self._drift_detector.update_batch(enriched_events)
                    if drift_result["drift_detected"]:
                        logger.warning(
                            f"DRIFT: signals={drift_result['drifted_signals']} "
                            f"after {drift_result['events_processed']} events — "
                            f"retraining recommended"
                        )
                        self.stats['drift_events'] = self.stats.get('drift_events', 0) + 1
                except Exception as _drift_err:
                    logger.debug(f"Drift update failed: {_drift_err}")
            
            # Step 5: Trigger autonomous response for CRITICAL events
            critical_events = [e for e in enriched_events if e.get('verdict') == 'CRITICAL']
            if critical_events:
                self._trigger_autonomous_response(critical_events)
            
            logger.info(
                f"Processed batch: {len(events)} events, "
                f"{len(high_fidelity)} high-fidelity, "
                f"{len(critical_events)} critical"
            )
            
        except Exception as e:
            logger.error(f"Batch processing failed: {e}")
    
    def _trigger_autonomous_response(self, critical_events: List[Dict]):
        """
        Trigger autonomous response for critical events.
        
        Args:
            critical_events: List of CRITICAL verdict events
        """
        try:
            # Import here to avoid circular dependency
            from app.response_agent import ResponseAgent
            from app.integrations import IntegrationManager
            
            # Initialize response agent (if not already done)
            if not hasattr(self, 'response_agent'):
                integrations = IntegrationManager()
                self.response_agent = ResponseAgent(
                    self.es_client,
                    dry_run=False,  # Real actions
                    autonomous_enabled=True,  # Enable autonomous response
                    integrations=integrations
                )
            
            # Assess and respond to each critical event
            for event in critical_events:
                # Create incident dict
                incident = {
                    'incident_id': event['event_id'],
                    'fidelity_score': event.get('fidelity_score', 0),
                    'verdict': event.get('verdict', 'UNKNOWN'),
                    'confidence': 0.95,  # High confidence for CRITICAL
                    'user': event.get('user'),
                    'source_ip': event.get('source_ip'),
                    'action': event.get('action'),
                    'hostname': event.get('hostname')
                }
                
                # Assess incident
                decision = self.response_agent.assess_incident(incident)
                
                # Execute autonomous actions
                if decision.autonomous_actions:
                    results = self.response_agent.execute_autonomous(decision)
                    logger.info(f"Autonomous response executed: {len(results)} actions")
                    self.stats['incidents_created'] += 1
                
                # Create proposals for approval
                for action in decision.proposed_actions:
                    self.response_agent.create_proposal(incident['incident_id'], action)
                    logger.info(f"Created proposal for {action['action_type']}")
        
        except Exception as e:
            logger.error(f"Autonomous response failed: {e}")
    
    def _log_stats(self):
        """Log consumer statistics"""
        logger.info(
            f"Stats: consumed={self.stats['total_consumed']}, "
            f"indexed={self.stats['total_indexed']}, "
            f"detected={self.stats['total_detected']}, "
            f"incidents={self.stats['incidents_created']}"
        )
    
    def close(self):
        """Close Kafka consumer"""
        self.consumer.close()
        logger.info("Kafka consumer closed")


# ══════════════════════════════════════════════════════════════════════════════
# CLI Interface
# ══════════════════════════════════════════════════════════════════════════════

def main():
    """CLI for running Kafka consumer"""
    import argparse
    
    parser = argparse.ArgumentParser(description='RiskFusion Kafka Consumer')
    parser.add_argument('--bootstrap-servers', default='localhost:9092', help='Kafka bootstrap servers')
    parser.add_argument('--group-id', default='riskfusion-detection', help='Consumer group ID')
    parser.add_argument('--batch-size', type=int, default=100, help='Batch size for processing')
    
    args = parser.parse_args()
    
    # Initialize consumer
    consumer = RiskFusionKafkaConsumer(
        bootstrap_servers=args.bootstrap_servers,
        group_id=args.group_id
    )
    
    print(f"Starting Kafka consumer...")
    print(f"   Bootstrap servers: {args.bootstrap_servers}")
    print(f"   Topic: riskfusion-events")
    print(f"   Group ID: {args.group_id}")
    print(f"   Batch size: {args.batch_size}")
    print(f"\nPress Ctrl+C to stop\n")
    
    # Start consuming
    consumer.consume(batch_size=args.batch_size)


if __name__ == '__main__':
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    main()
