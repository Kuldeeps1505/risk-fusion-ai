## Kafka Architecture in RiskFusion AI

---

## Text Flow Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         KAFKA STREAMING PIPELINE                            │
└─────────────────────────────────────────────────────────────────────────────┘

╔══════════════════════╗
║   DATA SOURCES       ║
║                      ║
║  ┌────────────────┐  ║
║  │ CloudTrail     │  ║
║  │ Generator      │  ║
║  │                │  ║
║  │ 8 AWS services │  ║
║  │ 8 user personas│  ║
║  │ 4 event types  │  ║
║  │ 4 attack modes │  ║
║  └───────┬────────┘  ║
╚══════════╪═══════════╝
           │
           │ generates Dict events
           ▼
╔══════════════════════════════════════════════╗
║              KAFKA PRODUCER                  ║
║         (kafka_producer.py)                  ║
║                                              ║
║  3 MODES:                                    ║
║  ┌──────────────────────────────────────┐    ║
║  │ MODE 1: batch                        │    ║
║  │  --file banking_logs.json            │    ║
║  │  Reads file → sends all at once      │    ║
║  ├──────────────────────────────────────┤    ║
║  │ MODE 2: stream                       │    ║
║  │  --rate 50 --duration 60             │    ║
║  │  Sends 50 events/sec continuously    │    ║
║  ├──────────────────────────────────────┤    ║
║  │ MODE 3: attack                       │    ║
║  │  --attack-type brute_force           │    ║
║  │  Injects specific attack scenario    │    ║
║  └──────────────────────────────────────┘    ║
║                                              ║
║  Key config:                                 ║
║  bootstrap_servers = localhost:9092          ║
║  partition_key = username  ← IMPORTANT       ║
║  value = json.dumps(event).encode()          ║
╚══════════════════════╪═══════════════════════╝
                       │
                       │ JSON bytes
                       │ key=username bytes
                       ▼
╔══════════════════════════════════════════════════════════════════════╗
║                    APACHE KAFKA BROKER                               ║
║              (docker: confluentinc/cp-kafka:7.5.0)                  ║
║              port: 9092                                             ║
║                                                                      ║
║   TOPIC: riskfusion-events                                          ║
║   ┌────────────────────────────────────────────────────────────┐    ║
║   │                                                            │    ║
║   │  PARTITION 0        PARTITION 1        PARTITION 2         │    ║
║   │  ┌──────────┐       ┌──────────┐       ┌──────────┐       │    ║
║   │  │ alice    │       │ bob      │       │ eve      │       │    ║
║   │  │ frank    │       │ carol    │       │ grace    │       │    ║
║   │  │ henry    │       │ dave     │       │ (others) │       │    ║
║   │  │          │       │          │       │          │       │    ║
║   │  │ offset 0 │       │ offset 0 │       │ offset 0 │       │    ║
║   │  │ offset 1 │       │ offset 1 │       │ offset 1 │       │    ║
║   │  │ offset 2 │       │ offset 2 │       │ offset 2 │       │    ║
║   │  │   ...    │       │   ...    │       │   ...    │       │    ║
║   │  └──────────┘       └──────────┘       └──────────┘       │    ║
║   │                                                            │    ║
║   │  WHY 3 PARTITIONS?                                        │    ║
║   │  Same user → same partition → ordered events per user     │    ║
║   │  UEBA needs to see user events in time order              │    ║
║   └────────────────────────────────────────────────────────────┘    ║
║                                                                      ║
║   Retention: default 7 days                                         ║
║   Replication: 1 (single broker)                                    ║
╚═════════════════════════╪════════════════════════════════════════════╝
                          │
                          │ poll(max_records=100)
                          │ every batch = up to 100 events
                          ▼
╔══════════════════════════════════════════════════════════════════════╗
║                    KAFKA CONSUMER                                    ║
║              (kafka_consumer.py)                                     ║
║                                                                      ║
║   group_id = "riskfusion-detection"                                  ║
║   auto_offset_reset = 'latest'  ← only new events                   ║
║   enable_auto_commit = True (every 5s)                               ║
║                                                                      ║
║   STEP 1: Receive batch                                              ║
║   ┌─────────────────────────────────────────────┐                   ║
║   │ for message in self.consumer:               │                   ║
║   │     event = message.value  (already parsed) │                   ║
║   │     batch.append(normalize(event))          │                   ║
║   │     if len(batch) >= 100:                   │                   ║
║   │         _process_batch(batch)               │                   ║
║   │         batch = []                          │                   ║
║   └─────────────────────────────────────────────┘                   ║
║                                                                      ║
║   STEP 2: Normalize CloudTrail → RiskFusion format                  ║
║   ┌─────────────────────────────────────────────┐                   ║
║   │ _normalize_cloudtrail_event(ct_event)        │                   ║
║   │                                              │                   ║
║   │ eventName + errorCode → action               │                   ║
║   │   AccessDenied → "failed_login"              │                   ║
║   │   CreateAccessKey → "privilege_escalation"   │                   ║
║   │   GetObject → "file_access"                  │                   ║
║   │                                              │                   ║
║   │ errorCode present → severity = "HIGH"        │                   ║
║   │ _riskfusion.severity → from generator        │                   ║
║   └─────────────────────────────────────────────┘                   ║
╚═════════════════════════╪════════════════════════════════════════════╝
                          │
                          │ List[NormalizedEvent Dict]
                          ▼
╔══════════════════════════════════════════════════════════════════════╗
║                    _process_batch()                                  ║
║                                                                      ║
║   STEP 1: Bulk index raw events → Elasticsearch                     ║
║   ┌──────────────────────────────────────┐                          ║
║   │ es_client.bulk_index(events)          │                          ║
║   │ → risk-fusion-events index            │                          ║
║   └──────────────────────────────────────┘                          ║
║                          │                                           ║
║                          ▼                                           ║
║   STEP 2: Full Detection Pipeline                                    ║
║   ┌──────────────────────────────────────┐                          ║
║   │ detector.enrich_events(events)        │                          ║
║   │                                       │                          ║
║   │  1. extract_features() → 16 features  │                          ║
║   │  2. IForest + ECOD → anomaly_score    │                          ║
║   │  3. ueba_engine → ueba_score          │                          ║
║   │  4. SecBERT → mitre_technique         │                          ║
║   │  5. calculate_fidelity() → score      │                          ║
║   │  6. conformal → ci_low/high/force_t2  │                          ║
║   │  7. raad_engine → signature_boost     │                          ║
║   └──────────────────────────────────────┘                          ║
║                          │                                           ║
║                          ▼                                           ║
║   STEP 3: Update ES with enriched data                               ║
║   ┌──────────────────────────────────────┐                          ║
║   │ es_client.bulk_index(enriched_events) │                          ║
║   │ → same documents, now with scores     │                          ║
║   └──────────────────────────────────────┘                          ║
║                          │                                           ║
║                          ▼                                           ║
║   STEP 4: ADWIN Drift Detection                                      ║
║   ┌──────────────────────────────────────┐                          ║
║   │ drift_detector.update_batch(enriched) │                          ║
║   │                                       │                          ║
║   │ Monitors 3 signals per batch:         │                          ║
║   │  • fidelity_score distribution        │                          ║
║   │  • anomaly_score distribution         │                          ║
║   │  • high_fidelity_rate (% >= 60)       │                          ║
║   │                                       │                          ║
║   │ If drift detected:                    │                          ║
║   │  → log WARNING                        │                          ║
║   │  → trigger conformal refit            │                          ║
║   │  → store in drift-events ES index     │                          ║
║   └──────────────────────────────────────┘                          ║
║                          │                                           ║
║                          ▼                                           ║
║   STEP 5: Autonomous Response (CRITICAL events only)                 ║
║   ┌──────────────────────────────────────┐                          ║
║   │ critical = [e for e in enriched      │                          ║
║   │             if e['verdict']=='CRITICAL']                         ║
║   │                                       │                          ║
║   │ if critical:                          │                          ║
║   │   response_agent.assess_incident()    │                          ║
║   │     → Tier 1: execute (if enabled)   │                          ║
║   │     → Tier 2: create_proposal()      │                          ║
║   └──────────────────────────────────────┘                          ║
╚══════════════════════════════════════════════════════════════════════╝
                          │
                          ▼
╔══════════════════════════════════════════════════════════════════════╗
║                    OUTPUTS                                           ║
║                                                                      ║
║  ┌────────────────┐  ┌────────────────┐  ┌─────────────────────┐   ║
║  │ Elasticsearch   │  │ Agent Proposals│  │ Drift Events        │   ║
║  │                 │  │                │  │                      │   ║
║  │ risk-fusion-    │  │ agent-proposals│  │ drift-events index   │   ║
║  │ events index    │  │ index          │  │ (if drift detected)  │   ║
║  │                 │  │                │  │                      │   ║
║  │ +anomaly_score  │  │ 15-min timer   │  │                      │   ║
║  │ +ueba_score     │  │ awaiting       │  │                      │   ║
║  │ +fidelity_score │  │ analyst        │  │                      │   ║
║  │ +verdict        │  │ approval       │  │                      │   ║
║  │ +signature_boost│  │                │  │                      │   ║
║  └────────────────┘  └────────────────┘  └─────────────────────┘   ║
║                                                                      ║
║                              │                                       ║
║                              │ WebSocket (3s polling)                ║
║                              ▼                                       ║
║                    ┌─────────────────┐                              ║
║                    │ React Frontend  │                              ║
║                    │ Dashboard /     │                              ║
║                    │ Incidents pages │                              ║
║                    └─────────────────┘                              ║
╚══════════════════════════════════════════════════════════════════════╝

╔══════════════════════════════════════════════════════════════════════╗
║                  SUPPORTING SERVICES                                 ║
║                                                                      ║
║  ┌─────────────────────┐      ┌───────────────────────────────────┐ ║
║  │   ZOOKEEPER          │      │          KAFKA UI                  │ ║
║  │   port: 2181         │      │   (Provectus UI)                   │ ║
║  │                      │      │   port: 8080                       │ ║
║  │ Manages broker       │      │                                    │ ║
║  │ metadata, elections  │      │ View: topics, partitions,          │ ║
║  │                      │      │ consumer groups, lag,              │ ║
║  │ Kafka talks to       │      │ message browser,                   │ ║
║  │ Zookeeper for        │      │ throughput charts                  │ ║
║  │ cluster coordination │      │                                    │ ║
║  └─────────────────────┘      └───────────────────────────────────┘ ║
╚══════════════════════════════════════════════════════════════════════╝
```

---

## Key Design Decisions Explained

### Why partition by username?

```
username → hash → partition number
alice.admin → hash → partition 0
eve.attacker → hash → partition 2

Within partition 2, eve.attacker's events are:
  offset 0: failed_login  (3:00am)
  offset 1: login         (3:01am)
  offset 2: data_export   (3:14am)

Kafka guarantees ORDER within a partition.
UEBA needs to see events in time order to build baseline correctly.
If events were spread across partitions randomly, ordering would be lost.
```

### Why `auto_offset_reset='latest'`?

```
Consumer starts → only reads NEW messages
Does NOT re-process old events from before consumer started

Why? If consumer was down for 2 hours and comes back up,
we don't want to re-detect 2 hours of old events
(would create duplicate incidents, duplicate proposals)

Trade-off: Events produced while consumer was down are LOST
Fix for production: use 'earliest' + idempotent processing
```

### Why batch size = 100?

```python
max_poll_records=100  # Kafka config
# Process in batches of 100:
# - IForest/ECOD need at least ~50 samples to be meaningful
# - Bulk ES indexing is efficient at 100+ documents
# - Too large (1000) → high latency, too small (10) → inefficient
```

### Commit Strategy

```
auto_commit = True every 5 seconds

Timeline:
  t=0:  Consumer reads offset 100-199 (100 events)
  t=3:  Consumer processes batch → enriched → indexed to ES
  t=5:  AUTO-COMMIT → offset 199 saved to Kafka
  
If consumer crashes at t=4 (after processing, before commit):
  Restart → reads from offset 100 again
  Same events processed twice
  ES: event_id is document _id → second write overwrites first (safe)
  This makes the pipeline effectively idempotent
```

---

## Kafka Config Summary

```python
# Producer (kafka_producer.py)
KafkaProducer(
    bootstrap_servers=['localhost:9092'],
    key_serializer=str.encode,
    value_serializer=lambda v: json.dumps(v).encode('utf-8'),
    acks='all',        # wait for all replicas (1 broker = same as acks=1)
    retries=3,
)

# Consumer (kafka_consumer.py)
KafkaConsumer(
    'riskfusion-events',
    bootstrap_servers=['localhost:9092'],
    group_id='riskfusion-detection',
    value_deserializer=lambda m: json.loads(m.decode('utf-8')),
    key_deserializer=lambda k: k.decode('utf-8') if k else None,
    auto_offset_reset='latest',
    enable_auto_commit=True,
    auto_commit_interval_ms=5000,
    max_poll_records=100,
)
```

---

## What Each Attack Scenario Injects

```
brute_force        → 30 events: failed_login from same IP (103.21.45.89)
                     All AccessDenied errors on GetUser

privilege_escalation → 3 events: CreateAccessKey, PutUserPolicy, AttachUserPolicy
                       IAM actions indicating privilege escalation

data_exfiltration  → 30 events: GetObject (S3 bulk downloads)
                     Large file access from external IP

lateral_movement   → few events: RunInstances, AuthorizeSecurityGroupIngress
                     Infrastructure changes suggesting pivot
```

---

## How to Demo Kafka to Your Teacher

```bash
# Terminal 1: Start consumer
cd risk-fusion-ai-mvp/backend
python -m app.kafka_consumer

# Terminal 2: Inject brute force attack
python -m app.kafka_producer --mode attack --attack-type brute_force

# Terminal 3: Watch Kafka UI
# Open http://localhost:8080
# Topics → riskfusion-events → Messages tab
# You'll see events appearing in real time

# Meanwhile watch Terminal 1:
# "Processed batch: 30 events, 28 high-fidelity, 0 critical"
# This shows the full pipeline running in real time
```

**Kafka UI at `http://localhost:8080` is the most visual way to show it** — teacher can see topics, partitions, consumer groups, message throughput, and individual message content live.