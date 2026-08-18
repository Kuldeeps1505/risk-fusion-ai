# Streaming ML Detection Initialization Guide

## The Problem: Why Current Detection Is "Not Dynamic"

### Current Static Approach
```
Startup:
  1. Load IForest model from disk (trained on past data)
  2. Load ECOD model from disk
  3. IForest.contamination = 0.05 (fixed)
  4. ECOD parameters locked
  5. Feature means/stds loaded from pickle

During Runtime:
  - Incoming events scored with static models
  - ADWIN detects drift but doesn't trigger retraining
  - Models never adapt to new patterns
  - Concept drift causes accuracy degradation

Problem:
  - Attackers learn your thresholds over time
  - Your model silently degrades as attack patterns shift
  - Drift detection warns but can't fix it automatically
```

### The Goal: Dynamic Streaming ML
```
Startup:
  1. Initialize empty/minimal models
  2. Start collecting a warm-up buffer (e.g., 1000 events)
  3. Train initial models on warm-up data
  4. Transition to incremental learning

During Runtime:
  - Stream events into sliding buffer
  - Incrementally update model statistics
  - ADWIN detects drift → triggers mini-batch retraining
  - Models continuously adapt to new patterns
  - Keep rolling history for seasonal adjustment
```

---

## Architecture: Streaming ML Pipeline

```
┌─────────────────────────────────────────────────────────────┐
│                    Kafka Event Stream                         │
└────────────────────────┬────────────────────────────────────┘
                         │
                         ▼
          ┌──────────────────────────────┐
          │  Streaming Feature Extractor  │
          │  (online normalization)       │
          └────────────┬───────────────────┘
                       │
          ┌────────────┴────────────────────────┐
          │                                      │
          ▼                                      ▼
    ┌──────────────┐                    ┌────────────────┐
    │ Warm-up      │                    │ Drift Detector │
    │ Buffer       │                    │ (ADWIN x3)     │
    │ (1000 items) │                    └────────┬────────┘
    └──────┬───────┘                             │
           │ (enough data?)                      │ (drift?)
           ▼                                      ▼
    ┌──────────────────────────────┐   ┌─────────────────────┐
    │ Initial Model Training        │   │ Trigger Retraining  │
    │ (IForest + ECOD batch fit)    │   │ (mini-batch update) │
    └──────┬───────────────────────┘   └──────────┬──────────┘
           │                                      │
           ▼                                      ▼
    ┌──────────────────────────────────────────────────────┐
    │         Incremental Learning Loop                     │
    │  ┌──────────────────────────────────────────────┐    │
    │  │ 1. Maintain sliding window (last N events)  │    │
    │  │ 2. Update feature statistics (mean, std)    │    │
    │  │ 3. Online anomaly scoring                   │    │
    │  │ 4. Periodic refit (every K events)         │    │
    │  │ 5. Model versioning + validation           │    │
    │  │ 6. Swap to new model if better             │    │
    │  └──────────────────────────────────────────────┘    │
    └───────────────────┬─────────────────────────────────┘
                        │
                        ▼
          ┌──────────────────────────┐
          │  Anomaly Scores          │
          │  (dynamic, adaptive)     │
          └──────────────────────────┘
```

---

## Implementation Plan: 5 Components

### 1. Streaming Feature Normalizer (Online Standardization)

**Problem:** IForest/ECOD expect normalized features. Currently using precomputed mean/std. With streaming data, these change over time.

**Solution:** Welford's online algorithm for mean/variance
```python
class StreamingFeatureNormalizer:
    """
    Online standardization without storing all history.
    Uses Welford's algorithm: O(1) space, O(1) per update.
    """
    
    def __init__(self, feature_names: List[str]):
        self.feature_names = feature_names
        self.n = 0
        self.means = {}
        self.M2 = {}  # Running sum of squared differences
        
        for feat in feature_names:
            self.means[feat] = 0.0
            self.M2[feat] = 0.0
    
    def update(self, feature_dict: Dict[str, float]):
        """Update statistics with one sample (O(1) operation)"""
        self.n += 1
        
        for feat, value in feature_dict.items():
            delta = value - self.means[feat]
            self.means[feat] += delta / self.n
            self.M2[feat] += delta * (value - self.means[feat])
    
    def get_std(self) -> Dict[str, float]:
        """Compute rolling std dev"""
        if self.n < 2:
            return {feat: 1.0 for feat in self.feature_names}
        
        return {
            feat: (self.M2[feat] / (self.n - 1)) ** 0.5 
            for feat in self.feature_names
        }
    
    def normalize(self, feature_dict: Dict[str, float]) -> Dict[str, float]:
        """Standardize using current mean/std"""
        stds = self.get_std()
        return {
            feat: (feature_dict[feat] - self.means[feat]) / (stds[feat] + 1e-10)
            for feat in self.feature_names
        }
    
    def get_state(self) -> Dict:
        return {
            "n_samples": self.n,
            "means": self.means,
            "stds": self.get_std()
        }
```

**Usage:**
```python
normalizer = StreamingFeatureNormalizer(
    feature_names=['failed_logins', 'unusual_hours', 'data_volume', ...]
)

for event in kafka_stream:
    features = extract_features(event)
    normalizer.update(features)
    normalized = normalizer.normalize(features)
    detector.score(normalized)
```

---

### 2. Warm-up Buffer & Initial Model Training

**Problem:** Models need enough data to initialize. Don't want to score against untrained models.

**Solution:** Buffering + lazy initialization
```python
class WarmupBuffer:
    """
    Accumulate events until enough data for initial model training.
    Then switch to streaming updates.
    """
    
    def __init__(self, min_size: int = 1000, feature_extractor=None):
        self.min_size = min_size
        self.buffer = []
        self.is_warm = False
        self.feature_extractor = feature_extractor
        self.normalizer = None
    
    def add(self, event: Dict):
        """Buffer an event. Returns None if still warming up."""
        if self.is_warm:
            # Already trained, pass through
            return event
        
        self.buffer.append(event)
        
        if len(self.buffer) >= self.min_size:
            self.is_warm = True
            logger.info(f"Warm-up complete. Training initial models...")
            return self._train_initial_models()
        
        return None
    
    def _train_initial_models(self) -> Dict:
        """
        Train IForest + ECOD on warm-up buffer.
        Initialize normalizer.
        Return: model_versions dict
        """
        features_list = [self.feature_extractor(e) for e in self.buffer]
        X = np.array(features_list)
        
        # Initialize feature normalizer
        self.normalizer = StreamingFeatureNormalizer(
            feature_names=self.feature_extractor.feature_names
        )
        for feat_dict in features_list:
            self.normalizer.update(feat_dict)
        
        # Normalize features
        X_normalized = np.array([
            list(self.normalizer.normalize({
                name: X[i, j] 
                for j, name in enumerate(self.feature_extractor.feature_names)
            }).values())
            for i in range(len(X))
        ])
        
        # Train models
        iforest = IForest(contamination=0.05, random_state=42)
        iforest.fit(X_normalized)
        
        ecod = ECOD(contamination=0.05)
        ecod.fit(X_normalized)
        
        logger.info("Initial models trained on warm-up buffer")
        
        return {
            "iforest_v0": iforest,
            "ecod_v0": ecod,
            "normalizer": self.normalizer,
            "init_timestamp": datetime.utcnow().isoformat()
        }

# Usage:
warmup = WarmupBuffer(min_size=1000, feature_extractor=extract_features)

for event in kafka_consumer:
    result = warmup.add(event)
    if result is not None:
        models = result
        detector = StreamingAnomalyDetector(models)
        break
```

---

### 3. Streaming Anomaly Detector (Incremental Updates)

**Problem:** IForest/ECOD can't naturally do online updates. We need to periodically retrain on a sliding window.

**Solution:** Sliding buffer + periodic refit
```python
class StreamingAnomalyDetector:
    """
    Maintains models incrementally.
    - Scores events with current models
    - Updates feature statistics continuously
    - Refits models every K events
    - Keeps model versions for rollback
    """
    
    def __init__(self, initial_models: Dict, refit_interval: int = 500):
        self.iforest = initial_models['iforest_v0']
        self.ecod = initial_models['ecod_v0']
        self.normalizer = initial_models['normalizer']
        
        self.refit_interval = refit_interval
        self.events_since_refit = 0
        
        # Sliding window for periodic retraining
        self.sliding_buffer = deque(maxlen=2000)  # Keep 2000 recent events
        
        # Model versioning
        self.model_versions = {
            "iforest": [self.iforest],
            "ecod": [self.ecod]
        }
        self.current_version = 0
        
        # Performance tracking
        self.drift_events = []  # Events where drift was detected
        self.retraining_history = []
    
    def score(self, event: Dict) -> Dict:
        """
        Score a single event with current models.
        Update normalizer.
        Trigger refit if needed.
        """
        # Extract and normalize features
        features = extract_features(event)
        self.normalizer.update(features)  # Update rolling statistics
        normalized = self.normalizer.normalize(features)
        X = np.array([list(normalized.values())])
        
        # Score with current models
        iforest_score = self.iforest.decision_function(X)[0]
        ecod_score = self.ecod.decision_function(X)[0]
        
        # Anomaly = True if either model flags as outlier
        is_anomaly = (iforest_score < 0) or (ecod_score < 0)
        
        # Buffer this event
        self.sliding_buffer.append({
            "features": features,
            "normalized": normalized,
            "iforest_score": float(iforest_score),
            "ecod_score": float(ecod_score),
            "is_anomaly": is_anomaly,
            "timestamp": datetime.utcnow().isoformat()
        })
        
        self.events_since_refit += 1
        
        # Check if refit needed
        if self.events_since_refit >= self.refit_interval:
            self._trigger_refit("periodic")
            self.events_since_refit = 0
        
        return {
            "iforest_score": float(iforest_score),
            "ecod_score": float(ecod_score),
            "is_anomaly": is_anomaly,
            "model_version": self.current_version,
            "normalizer_n_samples": self.normalizer.n
        }
    
    def trigger_drift_refit(self):
        """Called by ADWIN when drift detected"""
        self._trigger_refit("drift_detected")
    
    def _trigger_refit(self, reason: str):
        """
        Retrain models on sliding buffer.
        Keep old model, validate new one first.
        """
        if len(self.sliding_buffer) < 100:
            logger.warning(f"Buffer too small for refit ({len(self.sliding_buffer)})")
            return
        
        logger.info(f"Triggering model refit (reason: {reason}, buffer_size: {len(self.sliding_buffer)})")
        
        # Extract features from buffer
        X_normalized = np.array([
            list(item['normalized'].values())
            for item in self.sliding_buffer
        ])
        
        # Train new models
        try:
            iforest_new = IForest(contamination=0.05, random_state=42)
            iforest_new.fit(X_normalized)
            
            ecod_new = ECOD(contamination=0.05)
            ecod_new.fit(X_normalized)
            
            # Validate: new model should score the buffer reasonably
            old_mean_score = np.mean([item['iforest_score'] for item in self.sliding_buffer])
            new_scores = iforest_new.decision_function(X_normalized)
            new_mean_score = np.mean(new_scores)
            
            # Sanity check: mean score shouldn't shift wildly
            if abs(new_mean_score - old_mean_score) < old_mean_score * 0.5:  # 50% tolerance
                # Accept new model
                self.iforest = iforest_new
                self.ecod = ecod_new
                self.current_version += 1
                
                self.model_versions['iforest'].append(iforest_new)
                self.model_versions['ecod'].append(ecod_new)
                
                self.retraining_history.append({
                    "timestamp": datetime.utcnow().isoformat(),
                    "reason": reason,
                    "version": self.current_version,
                    "buffer_size": len(self.sliding_buffer),
                    "old_mean_score": float(old_mean_score),
                    "new_mean_score": float(new_mean_score)
                })
                
                logger.info(f"✅ Model refit successful. New version: {self.current_version}")
            else:
                logger.warning(f"❌ Model validation failed. Score shift too large.")
        
        except Exception as e:
            logger.error(f"Refit error: {e}")
    
    def get_state(self) -> Dict:
        return {
            "current_model_version": self.current_version,
            "events_since_refit": self.events_since_refit,
            "buffer_size": len(self.sliding_buffer),
            "normalizer_state": self.normalizer.get_state(),
            "retraining_count": len(self.retraining_history),
            "latest_retraining": self.retraining_history[-1] if self.retraining_history else None
        }
```

---

### 4. Integration with Drift Detector (ADWIN Callback)

**Current:** ADWIN detects drift but only logs  
**New:** Drift triggers model retraining

```python
# In kafka_consumer.py

class RiskFusionKafkaConsumer:
    def __init__(self, ...):
        # ... existing code ...
        
        # Initialize streaming detector
        from app.streaming_ml_init import StreamingAnomalyDetector, WarmupBuffer
        
        self.warmup_buffer = WarmupBuffer(min_size=1000, feature_extractor=extract_features)
        self.streaming_detector = None  # Will initialize after warmup
        
        # Setup drift detector callback
        if self._drift_detector:
            self._drift_detector.on_drift(self._on_drift_callback)
    
    def _on_drift_callback(self, signals, status):
        """Triggered by ADWIN when drift detected"""
        logger.warning(
            f"🚨 Drift detected on signals: {signals}. "
            f"Total drifts: {status['total_drifts']}. "
            f"Triggering model retraining..."
        )
        
        if self.streaming_detector:
            self.streaming_detector.trigger_drift_refit()
    
    def _process_batch(self, batch):
        """Process a batch of events"""
        
        # Phase 1: Warm-up
        if not self.streaming_detector:
            for event in batch:
                result = self.warmup_buffer.add(event)
                if result is not None:
                    self.streaming_detector = StreamingAnomalyDetector(result)
                    logger.info("✅ Warm-up complete, streaming detector initialized")
                    break
        
        # Phase 2: Streaming scoring
        if self.streaming_detector:
            for event in batch:
                # Score event
                anomaly_result = self.streaming_detector.score(event)
                
                # Update drift detector
                fidelity = self.detector.compute_fidelity(event, anomaly_result)
                self._drift_detector.update("fidelity_score", fidelity)
                
                # Index event
                self.es_client.index_detection_event(event, anomaly_result, fidelity)
```

---

### 5. Monitoring & Observability Endpoints

```python
# In main.py

@app.get("/streaming/status")
async def streaming_detector_status():
    """Real-time status of streaming ML system"""
    if not kafka_consumer.streaming_detector:
        return {"status": "warming_up", "buffer_size": len(kafka_consumer.warmup_buffer.buffer)}
    
    return {
        "status": "active",
        "detector_state": kafka_consumer.streaming_detector.get_state(),
        "normalizer_state": kafka_consumer.streaming_detector.normalizer.get_state(),
        "retraining_history": kafka_consumer.streaming_detector.retraining_history[-10:],  # Last 10
        "model_versions": {
            "iforest": len(kafka_consumer.streaming_detector.model_versions['iforest']),
            "ecod": len(kafka_consumer.streaming_detector.model_versions['ecod'])
        }
    }

@app.get("/streaming/model-performance")
async def model_performance():
    """Track model performance over time"""
    detector = kafka_consumer.streaming_detector
    
    if not detector:
        return {"error": "detector not initialized"}
    
    # Score the last 100 events in buffer with old and new models
    recent_events = list(detector.sliding_buffer)[-100:]
    
    X_normalized = np.array([
        list(item['normalized'].values())
        for item in recent_events
    ])
    
    performance = {}
    
    for version_idx, model in enumerate(detector.model_versions['iforest']):
        scores = model.decision_function(X_normalized)
        performance[f"iforest_v{version_idx}"] = {
            "mean_score": float(np.mean(scores)),
            "std_score": float(np.std(scores)),
            "anomaly_rate": float(np.mean(scores < 0))
        }
    
    return performance

@app.get("/streaming/feature-drift")
async def feature_drift():
    """Monitor feature statistics over time"""
    detector = kafka_consumer.streaming_detector
    
    if not detector:
        return {"error": "detector not initialized"}
    
    return {
        "current_means": detector.normalizer.means,
        "current_stds": dict(zip(
            detector.normalizer.feature_names,
            detector.normalizer.get_std().values()
        )),
        "n_samples_seen": detector.normalizer.n
    }
```

---

## Integration Checklist

- [ ] Create `backend/app/streaming_ml_init.py` with all 5 components
- [ ] Update `kafka_consumer.py` to use `StreamingAnomalyDetector` + `WarmupBuffer`
- [ ] Wire ADWIN drift callback to `trigger_drift_refit()`
- [ ] Add `/streaming/status` endpoint to `main.py`
- [ ] Add `/streaming/model-performance` endpoint
- [ ] Add `/streaming/feature-drift` endpoint
- [ ] Update `detection.py` to use `streaming_detector` when available
- [ ] Test warm-up buffer with mock Kafka stream
- [ ] Validate model versions are swapped correctly
- [ ] Monitor retraining metrics over 24-48 hours

---

## Benefits: Before vs. After

### Before (Static)
```
Startup:
  ├─ Load IForest from disk
  ├─ Load ECOD from disk
  └─ Feature stats: frozen at startup

Runtime (24 hours later):
  ├─ Event 1: Score with original models
  ├─ Event 2: Score with original models
  ├─ ADWIN: "Drift detected!"
  ├─ (but model unchanged)
  └─ Event 3: Still using outdated model ❌
```

### After (Streaming)
```
Startup:
  ├─ Collect 1000 events in buffer
  └─ Train initial models

Runtime (continuous):
  ├─ Event 1: Score, update normalizer, buffer event
  ├─ Event 2: Score, update normalizer, buffer event
  ├─ ...
  ├─ Event 500: Score → Trigger periodic refit
  │   └─ Retrain IForest + ECOD on recent 2000 events
  │   └─ Validate new model
  │   └─ Swap if better
  ├─ ADWIN: "Drift detected!"
  │   └─ Immediately trigger extra refit
  └─ Event 501: Score with updated model ✅
```

---

## Tunable Parameters

```python
# Warm-up
WARMUP_MIN_SIZE = 1000          # Events before initial training
WARMUP_TIMEOUT = 3600           # Seconds before forcing training

# Streaming
SLIDING_BUFFER_SIZE = 2000      # Events to keep for retraining
REFIT_INTERVAL = 500            # Retrain every N events
REFIT_SCORE_SHIFT_TOLERANCE = 0.5  # Allow 50% score mean shift

# Drift
ADWIN_DELTA = 0.002             # Drift sensitivity
DRIFT_TRIGGERS_IMMEDIATE_REFIT = True

# Feature normalization
NORMALIZER_MIN_SAMPLES = 100    # Before computing valid std dev
OUTLIER_STD_CLIP = 3.0          # Clip at 3-sigma (optional)
```

---

## Advanced: Seasonal Adjustment (Phase 4.2)

```python
class SeasonalStreamingDetector(StreamingAnomalyDetector):
    """
    Extends streaming detector with per-hour-of-day models.
    
    Idea: Attack patterns vary by time of day (e.g., less activity at 2am)
    Solution: Train separate models for each hour, use time-of-day routing
    
    Benefit: Reduces false positives from benign time-based variation
    """
    
    def __init__(self, initial_models, refit_interval=500):
        super().__init__(initial_models, refit_interval)
        
        # One detector per hour (0-23)
        self.hourly_detectors = {}
        for hour in range(24):
            self.hourly_detectors[hour] = {
                "buffer": deque(maxlen=2000),
                "iforest": None,
                "ecod": None
            }
    
    def score(self, event: Dict) -> Dict:
        """Score and route to hour-of-day model"""
        hour = datetime.fromisoformat(event['timestamp']).hour
        
        # Global score
        global_result = super().score(event)
        
        # Hour-specific score (if model trained)
        if self.hourly_detectors[hour]['iforest']:
            X = np.array([list(self.normalizer.normalize(
                extract_features(event)
            ).values())])
            
            hourly_iforest_score = self.hourly_detectors[hour]['iforest'].decision_function(X)[0]
            hourly_ecod_score = self.hourly_detectors[hour]['ecod'].decision_function(X)[0]
            
            global_result['hourly_scores'] = {
                'iforest': float(hourly_iforest_score),
                'ecod': float(hourly_ecod_score)
            }
        
        # Buffer for hour-specific retraining
        self.hourly_detectors[hour]['buffer'].append(event)
        
        # Retrain if enough events for this hour
        if len(self.hourly_detectors[hour]['buffer']) >= 500:
            self._retrain_hour_model(hour)
        
        return global_result
```

---

## FAQ

**Q: Why not use river or other online ML libraries?**  
A: River has dependency conflicts with sklearn/numpy versions. Hand-rolled Welford + periodic refit is simpler, faster, and avoids version hell.

**Q: How often should we retrain?**  
A: Every 500-1000 events (~5-10 minutes at normal traffic) or on drift detection. Adjust based on your event rate.

**Q: What if retraining fails?**  
A: Keep using old model, log error, retry next interval. Models are never swapped unless validation passes.

**Q: How do we handle seasonal patterns?**  
A: Phase 4.2: train hour-of-day specific models. Route events based on timestamp hour.

**Q: Can we A/B test old vs. new model?**  
A: Yes! Run both in parallel, log scores separately, compare ROC curves on a labeled test set before swapping.

