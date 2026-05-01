"""
Kafka Producer for CloudTrail Events
=====================================
Publishes mock CloudTrail events to Kafka topic.
"""

import json
import logging
import time
from typing import List, Dict
from kafka import KafkaProducer
from kafka.errors import KafkaError

from app.cloudtrail_generator import CloudTrailGenerator, AttackScenarioGenerator

logger = logging.getLogger(__name__)


class CloudTrailKafkaProducer:
    """
    Kafka producer for CloudTrail events.
    Publishes events to 'riskfusion-events' topic.
    """
    
    def __init__(self, bootstrap_servers: str = 'localhost:9092'):
        self.bootstrap_servers = bootstrap_servers
        self.topic = 'riskfusion-events'
        
        # Initialize Kafka producer
        self.producer = KafkaProducer(
            bootstrap_servers=[bootstrap_servers],
            value_serializer=lambda v: json.dumps(v).encode('utf-8'),
            key_serializer=lambda k: k.encode('utf-8') if k else None,
            acks='all',  # Wait for all replicas
            retries=3,
            max_in_flight_requests_per_connection=1  # Ensure ordering
        )
        
        # Initialize generators
        self.generator = CloudTrailGenerator()
        self.attack_generator = AttackScenarioGenerator()
        
        logger.info(f"Kafka producer initialized: {bootstrap_servers}, topic={self.topic}")
    
    def send_event(self, event: Dict) -> bool:
        """
        Send a single event to Kafka.
        
        Args:
            event: CloudTrail event dict
        
        Returns:
            True if sent successfully
        """
        try:
            # Use username as partition key (ensures ordering per user)
            key = event['userIdentity']['userName']
            
            # Send to Kafka
            future = self.producer.send(self.topic, key=key, value=event)
            
            # Wait for confirmation (blocking)
            record_metadata = future.get(timeout=10)
            
            logger.debug(
                f"Sent event {event['eventID'][:8]} to partition {record_metadata.partition} "
                f"at offset {record_metadata.offset}"
            )
            
            return True
            
        except KafkaError as e:
            logger.error(f"Kafka send failed: {e}")
            return False
    
    def send_batch(self, events: List[Dict]) -> int:
        """
        Send a batch of events to Kafka.
        
        Returns:
            Number of events sent successfully
        """
        sent_count = 0
        
        for event in events:
            if self.send_event(event):
                sent_count += 1
        
        # Flush to ensure all messages are sent
        self.producer.flush()
        
        logger.info(f"Sent {sent_count}/{len(events)} events to Kafka")
        return sent_count
    
    def stream_continuous(self, events_per_second: int = 10, duration_seconds: int = None):
        """
        Stream events continuously at specified rate.
        
        Args:
            events_per_second: Rate of event generation
            duration_seconds: Duration to stream (None = infinite)
        """
        logger.info(f"Starting continuous stream: {events_per_second} events/sec")
        
        start_time = time.time()
        event_count = 0
        
        try:
            while True:
                # Check duration
                if duration_seconds and (time.time() - start_time) > duration_seconds:
                    break
                
                # Generate and send event
                event = self.generator.generate_event()
                self.send_event(event)
                event_count += 1
                
                # Rate limiting
                time.sleep(1.0 / events_per_second)
                
                # Log progress every 100 events
                if event_count % 100 == 0:
                    elapsed = time.time() - start_time
                    rate = event_count / elapsed
                    logger.info(f"Streamed {event_count} events ({rate:.1f} events/sec)")
        
        except KeyboardInterrupt:
            logger.info("Stream interrupted by user")
        finally:
            elapsed = time.time() - start_time
            logger.info(f"Stream complete: {event_count} events in {elapsed:.1f}s")
            self.close()
    
    def inject_attack_scenario(self, scenario_type: str = "brute_force"):
        """
        Inject a specific attack scenario into the stream.
        
        Args:
            scenario_type: brute_force, privilege_escalation, data_exfiltration
        """
        logger.info(f"Injecting attack scenario: {scenario_type}")
        
        if scenario_type == "brute_force":
            events = self.attack_generator.generate_brute_force_attack(duration_minutes=5)
        elif scenario_type == "privilege_escalation":
            events = self.attack_generator.generate_privilege_escalation()
        elif scenario_type == "data_exfiltration":
            events = self.attack_generator.generate_data_exfiltration(file_count=30)
        else:
            logger.error(f"Unknown scenario type: {scenario_type}")
            return
        
        # Send events with realistic timing
        for event in events:
            self.send_event(event)
            time.sleep(0.5)  # 500ms between events
        
        logger.info(f"Injected {len(events)} events for {scenario_type} scenario")
    
    def close(self):
        """Close Kafka producer"""
        self.producer.close()
        logger.info("Kafka producer closed")


# ══════════════════════════════════════════════════════════════════════════════
# CLI Interface
# ══════════════════════════════════════════════════════════════════════════════

def main():
    """CLI for running Kafka producer"""
    import argparse
    
    parser = argparse.ArgumentParser(description='CloudTrail Kafka Producer')
    parser.add_argument('--bootstrap-servers', default='localhost:9092', help='Kafka bootstrap servers')
    parser.add_argument('--mode', choices=['batch', 'stream', 'attack'], default='stream', help='Operation mode')
    parser.add_argument('--count', type=int, default=100, help='Number of events (batch mode)')
    parser.add_argument('--rate', type=int, default=10, help='Events per second (stream mode)')
    parser.add_argument('--duration', type=int, help='Duration in seconds (stream mode)')
    parser.add_argument('--attack-type', choices=['brute_force', 'privilege_escalation', 'data_exfiltration'], 
                        default='brute_force', help='Attack scenario type')
    
    args = parser.parse_args()
    
    # Initialize producer
    producer = CloudTrailKafkaProducer(bootstrap_servers=args.bootstrap_servers)
    
    try:
        if args.mode == 'batch':
            # Generate and send batch
            generator = CloudTrailGenerator()
            events = generator.generate_batch(count=args.count)
            sent = producer.send_batch(events)
            print(f"✅ Sent {sent}/{args.count} events to Kafka")
        
        elif args.mode == 'stream':
            # Continuous streaming
            print(f"🔄 Streaming {args.rate} events/sec...")
            producer.stream_continuous(
                events_per_second=args.rate,
                duration_seconds=args.duration
            )
        
        elif args.mode == 'attack':
            # Inject attack scenario
            print(f"⚠️  Injecting {args.attack_type} attack scenario...")
            producer.inject_attack_scenario(scenario_type=args.attack_type)
            print(f"✅ Attack scenario injected")
    
    finally:
        producer.close()


if __name__ == '__main__':
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    main()
