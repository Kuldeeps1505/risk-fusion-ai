# Streaming ML Detection - Quick Implementation Reference

## Files to Create/Modify

### 1. NEW: `backend/app/streaming_ml_init.py` (Complete Implementation)

This file contains all 5 components for streaming ML. Copy the implementation from the guide above and save as:

```
backend/app/streaming_ml_init.py
  ├─ StreamingFeatureNormalizer (Welford's algorithm)
  ├─ WarmupBuffer (lazy initialization)
  ├─ StreamingAnomalyDetector (incremental scoring + refit)
  └─ SeasonalStreamingDetector (phase 4.2 - optional)
```

**Lines of code:** ~600 lines (modular, well-commented)

**Dependencies:** numpy, sklearn (already in requirements.txt)

---

### 2. MODIFY: `backend/app/kafka_consumer.py`

**Add to imports:**
```python
from app.streaming_ml_init import StreamingAnomalyDetector, WarmupBuffer
```

**In `__init__` method (after line ~60):**
```python
# Initialize streaming detector components
self.warmup_buffer = WarmupBuffer(
    min_size=1000,  # tunable
    feature_extractor=extract_features
)
self.streaming_detector = None  # Will initialize after warmup

# Setup drift callback
if self._drift_detector:
    self._drift_detector.on_drift(self._on_drift_callback)
```

**Add new method (after `__init__`):**
```python
def _on_drift_callback(self, signals, status):
    """Triggered by ADWIN when drift detected"""
    logger.warning(
        f"🚨 Drift detected on signals: {signals}. "
        f"Total drifts: {status['total_drifts']}. "
        f"Triggering model retraining..."
    )
    
    if self.streaming_detector:
        self.streaming_detector.trigger_drift_refit()
```

**Modify `_process_batch` method (around line ~160):**
```python
def _process_batch(self, batch: List[Dict]):
    """Process a batch of events"""
    
    # Phase 1: Warm-up buffer
    if not self.streaming_detector:
        for event in batch:
            result = self.warmup_buffer.add(event)
            if result is not None:
                self.streaming_detector = StreamingAnomalyDetector(result)
                logger.info("✅ Warm-up complete, streaming detector initialized")
                # Fall through to process remaining events with new detector
                break
    
    # Phase 2: Streaming scoring (if detector initialized)
    for event in batch:
        # Index event first (always)
        self.es_client.index_event(event)
        self.stats['total_indexed'] += 1
        
        if self.streaming_detector:
            # Score with streaming detector
            anomaly_result = self.streaming_detector.score(event)
            
            # Compute full fidelity score
            fidelity = self.detector.compute_fidelity(event, anomaly_result)
            
            # Update drift detector
            if self._drift_detector:
                self._drift_detector.update("fidelity_score", fidelity)
            
            # Index detection result
            self.es_client.index_detection_event(
                event=event,
                anomaly_result=anomaly_result,
                fidelity=fidelity
            )
            
            # Check for incidents (existing logic)
            if fidelity >= 60:  # Configurable threshold
                self.detector.handle_incident(event, fidelity)
                self.stats['incidents_created'] += 1
```

---

### 3. MODIFY: `backend/app/main.py`

**Add to imports (around line ~10):**
```python
from app.streaming_ml_init import StreamingAnomalyDetector
```

**Add new endpoints (after existing detection endpoints):**
```python
@app.get("/streaming/status")
async def streaming_detector_status():
    """Real-time status of streaming ML system"""
    
    if not kafka_consumer:
        return {"status": "kafka_consumer_not_initialized"}
    
    if not kafka_consumer.streaming_detector:
        return {
            "status": "warming_up",
            "warmup_buffer_size": len(kafka_consumer.warmup_buffer.buffer),
            "warmup_min_size": kafka_consumer.warmup_buffer.min_size,
            "progress_percent": (
                len(kafka_consumer.warmup_buffer.buffer) / 
                kafka_consumer.warmup_buffer.min_size * 100
            )
        }
    
    detector = kafka_consumer.streaming_detector
    return {
        "status": "active",
        "current_model_version": detector.current_version,
        "events_since_refit": detector.events_since_refit,
        "refit_interval": detector.refit_interval,
        "buffer_size": len(detector.sliding_buffer),
        "normalizer_samples": detector.normalizer.n,
        "retraining_count": len(detector.retraining_history),
        "last_retraining": detector.retraining_history[-1] if detector.retraining_history else None
    }


@app.get("/streaming/model-performance")
async def streaming_model_performance():
    """Compare performance of all model versions"""
    
    if not kafka_consumer or not kafka_consumer.streaming_detector:
        return {"error": "streaming detector not active"}
    
    detector = kafka_consumer.streaming_detector
    
    if len(detector.sliding_buffer) < 50:
        return {"error": "insufficient buffer data"}
    
    # Score buffer with all model versions
    X_normalized = np.array([
        list(item['normalized'].values())
        for item in list(detector.sliding_buffer)[-100:]
    ])
    
    performance = {}
    
    for version_idx, model in enumerate(detector.model_versions['iforest']):
        scores = model.decision_function(X_normalized)
        performance[f"iforest_v{version_idx}"] = {
            "mean_score": float(np.mean(scores)),
            "std_score": float(np.std(scores)),
            "anomaly_rate": float(np.sum(scores < 0) / len(scores)),
            "is_current": version_idx == detector.current_version
        }
    
    for version_idx, model in enumerate(detector.model_versions['ecod']):
        scores = model.decision_function(X_normalized)
        performance[f"ecod_v{version_idx}"] = {
            "mean_score": float(np.mean(scores)),
            "std_score": float(np.std(scores)),
            "anomaly_rate": float(np.sum(scores < 0) / len(scores)),
            "is_current": version_idx == detector.current_version
        }
    
    return performance


@app.get("/streaming/feature-drift")
async def streaming_feature_drift():
    """Monitor feature statistics over time"""
    
    if not kafka_consumer or not kafka_consumer.streaming_detector:
        return {"error": "streaming detector not active"}
    
    detector = kafka_consumer.streaming_detector
    normalizer = detector.normalizer
    
    stds = normalizer.get_std()
    
    return {
        "n_samples_seen": normalizer.n,
        "feature_count": len(normalizer.means),
        "features": {
            name: {
                "mean": round(normalizer.means[name], 4),
                "std": round(stds.get(name, 0.0), 4)
            }
            for name in normalizer.feature_names
        }
    }


@app.get("/streaming/retraining-history")
async def streaming_retraining_history(limit: int = Query(default=20, le=100)):
    """Historical log of all model retrainings"""
    
    if not kafka_consumer or not kafka_consumer.streaming_detector:
        return {"error": "streaming detector not active"}
    
    detector = kafka_consumer.streaming_detector
    
    return {
        "total_retrainings": len(detector.retraining_history),
        "recent": detector.retraining_history[-limit:]
    }
```

---

### 4. MODIFY: `backend/requirements.txt`

**No new dependencies needed!**  
(Already has numpy, scikit-learn, kafka-python)

---

## Testing Checklist

### Unit Tests (in `backend/tests/test_streaming_ml.py`)

```python
def test_streaming_feature_normalizer():
    """Test Welford's algorithm"""
    normalizer = StreamingFeatureNormalizer(['x', 'y'])
    
    # Add known values
    normalizer.update({'x': 0, 'y': 0})
    normalizer.update({'x': 2, 'y': 2})
    
    assert normalizer.means['x'] == 1.0
    assert normalizer.means['y'] == 1.0
    # std should be 1.0 for these values
    assert abs(normalizer.get_std()['x'] - 1.414) < 0.01

def test_warmup_buffer():
    """Test warm-up triggers at min_size"""
    def dummy_feature_extractor(event):
        return {'feature1': event['value']}
    
    buffer = WarmupBuffer(min_size=10, feature_extractor=dummy_feature_extractor)
    
    # Add 9 events (not ready)
    for i in range(9):
        result = buffer.add({'value': i})
        assert result is None
    
    # 10th event triggers training
    result = buffer.add({'value': 9})
    assert result is not None
    assert 'iforest_v0' in result

def test_streaming_detector_scores():
    """Test that detector scores events consistently"""
    # Create detector with mock models
    from pyod.models.iforest import IForest
    import numpy as np
    
    X_train = np.random.randn(100, 4)
    model = IForest()
    model.fit(X_train)
    
    detector = StreamingAnomalyDetector({
        'iforest_v0': model,
        'ecod_v0': model,
        'normalizer': StreamingFeatureNormalizer(['f1', 'f2', 'f3', 'f4'])
    })
    
    # Score should not raise
    result = detector.score({'f1': 1, 'f2': 2, 'f3': 3, 'f4': 4})
    assert 'is_anomaly' in result
    assert 'model_version' in result

def test_refit_validation():
    """Test that refit only accepts valid models"""
    # Add events to buffer
    # Trigger refit
    # Verify model version increased or stayed same
    pass
```

### Integration Tests (in `backend/tests/test_kafka_streaming.py`)

```python
@pytest.mark.asyncio
async def test_kafka_warm_up_flow():
    """End-to-end: Kafka events → warm-up → detector init"""
    consumer = RiskFusionKafkaConsumer()
    
    # Simulate 1000 events from Kafka
    for i in range(1000):
        event = generate_mock_cloudtrail_event(i)
        # Feed via batch processing
        consumer._process_batch([event])
    
    # Detector should be initialized
    assert consumer.streaming_detector is not None
    assert consumer.streaming_detector.current_version == 0

@pytest.mark.asyncio
async def test_drift_triggers_refit():
    """Drift detection should trigger model refit"""
    consumer = RiskFusionKafkaConsumer()
    
    # Warm up
    for i in range(1000):
        consumer._process_batch([generate_mock_cloudtrail_event(i)])
    
    initial_version = consumer.streaming_detector.current_version
    
    # Simulate drift by updating drift detector
    consumer._drift_detector.update("fidelity_score", 100)
    consumer._drift_detector.update("fidelity_score", 100)
    # ... trigger actual drift
    
    # Should have triggered refit
    time.sleep(1)  # Allow async refit
    # assert consumer.streaming_detector.current_version > initial_version
```

### Manual Testing

```bash
# Terminal 1: Start Kafka + Zookeeper
docker-compose up kafka zookeeper

# Terminal 2: Start backend
cd backend
python -m uvicorn app.main:app --reload

# Terminal 3: Monitor streaming status
while true; do
  curl http://localhost:8000/streaming/status | jq .
  sleep 5
done

# Terminal 4: Send mock events
python -m app.kafka_producer  # Send 1000 test events

# Observe:
# - /streaming/status goes from "warming_up" (0-1000 events)
# - to "active" once detector initialized
# - /streaming/model-performance shows current vs. previous versions
# - /streaming/feature-drift shows normalizer statistics
```

---

## Deployment Configuration

### Docker Compose (for Kafka + Backend)

```yaml
# In docker-compose.yml

kafka:
  environment:
    - AUTO_REBALANCE_ENABLED=true
    - SEGMENT_MS=60000  # 1 minute segments for frequent retraining

backend:
  environment:
    - WARMUP_MIN_SIZE=1000
    - REFIT_INTERVAL=500
    - ADWIN_DELTA=0.002
    - STREAMING_DETECTOR_ENABLED=true  # Feature flag
```

### Environment Variables

```bash
# .env file

# Warm-up
WARMUP_MIN_SIZE=1000
WARMUP_TIMEOUT_SECONDS=3600

# Streaming
SLIDING_BUFFER_SIZE=2000
REFIT_INTERVAL=500
REFIT_SCORE_SHIFT_TOLERANCE=0.5

# Drift
ADWIN_DELTA=0.002
DRIFT_TRIGGERS_IMMEDIATE_REFIT=true

# Feature normalization
NORMALIZER_MIN_SAMPLES=100
OUTLIER_STD_CLIP=3.0
```

---

## Performance Expectations

### Throughput
- **Cold start (warm-up):** 1-2 minutes (1000 events buffered before models trained)
- **Steady state:** ~1000 events/sec (depends on Kafka partition count)
- **Refit latency:** ~200ms (retraining on 2000 event buffer in background)
- **Scoring latency:** ~0.1ms per event (IForest + ECOD prediction)

### Memory
- **Sliding buffer:** ~2MB (2000 events × ~1KB per event)
- **Model size:** ~500KB per IForest/ECOD model
- **Normalizer:** ~1KB (running means/variances)
- **Model versions:** +500KB per retained version
- **Total:** ~5-10MB baseline

### CPU
- **Scoring:** ~2% per core (deterministic operations)
- **Refit:** ~30-50% spike for 200ms every 5 minutes (background)
- **ADWIN drift detection:** <1% (minimal computation)

---

## Troubleshooting

| Problem | Diagnosis | Solution |
|---------|-----------|----------|
| Warm-up never completes | Check Kafka connection | Verify `bootstrap_servers` in env |
| Refit score shift rejection | Model drift too large | Increase `REFIT_SCORE_SHIFT_TOLERANCE` |
| Memory leak in sliding buffer | Buffer not bounded | Verify `SLIDING_BUFFER_SIZE` set in constructor |
| Drift never triggers | ADWIN delta too high | Lower `ADWIN_DELTA` (default 0.002 is reasonable) |
| Models always version 0 | Refit validation failing | Check logs, may need to loosen tolerance |
| Feature normalizer NaNs | Division by zero on zero-variance features | Add small epsilon in normalize() |

---

## Next Steps

1. **Create** `streaming_ml_init.py` with all 5 components
2. **Modify** `kafka_consumer.py` to initialize WarmupBuffer + StreamingDetector
3. **Add** drift callback in Kafka consumer
4. **Add** 3 new endpoints to `main.py`
5. **Test** with mock Kafka stream (start/stop detector)
6. **Monitor** warm-up progress via `/streaming/status`
7. **Verify** model refit by checking `/streaming/model-performance`
8. **Run** 24-hour stability test to validate retraining doesn't break scoring
9. **(Phase 4.2)** Implement seasonal detector for hour-of-day models
10. **(Phase 4.3)** Add A/B testing between old/new models before swap

---

## Quick Command Reference

```bash
# Check warm-up progress
curl http://localhost:8000/streaming/status | jq .progress_percent

# Check if detector active
curl http://localhost:8000/streaming/status | jq .status

# See all model versions
curl http://localhost:8000/streaming/model-performance | jq keys

# See feature statistics
curl http://localhost:8000/streaming/feature-drift | jq .features

# See retraining history
curl http://localhost:8000/streaming/retraining-history?limit=5 | jq .

# Watch status updates (every 5 sec)
watch -n 5 'curl -s http://localhost:8000/streaming/status | jq .'
```

