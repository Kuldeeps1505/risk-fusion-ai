# Streaming ML Detection - Visual Guide & Examples

## 🔄 System Flow: Before vs. After

### BEFORE: Static Detection (Current)

```
┌──────────────────────────────────────────────────────────────┐
│                     Startup (once)                           │
├──────────────────────────────────────────────────────────────┤
│                                                               │
│  ┌─ Load IForest from disk (iforest.pkl)                    │
│  ├─ Load ECOD from disk (ecod.pkl)                          │
│  ├─ Load feature means/stds from pickle                     │
│  └─ Fixed: contamination=0.05                              │
│                                                               │
└──────────────────────────────────────────────────────────────┘
                           ▼
┌──────────────────────────────────────────────────────────────┐
│              Runtime (hours/days/months)                      │
├──────────────────────────────────────────────────────────────┤
│                                                               │
│  Event 1 ──┐                                                 │
│  Event 2 ──┼─→ Score with IForest (trained 2 days ago)     │
│  Event 3 ──┤   Score with ECOD (trained 2 days ago)        │
│  Event 4 ──┤   Normalize with fixed means/stds             │
│  ...       │   ⚠️ STATIC MODELS ⚠️                          │
│            │                                                 │
│  ADWIN ─────→ "Drift detected!" (only logs warning)         │
│  ADWIN ─────→ "Drift detected!" (only logs warning)         │
│  ADWIN ─────→ Models unchanged ❌                            │
│                                                               │
│  Days later: Attack patterns shifted                        │
│            Models still scoring with old baseline           │
│            False negatives ↑                                │
│                                                               │
└──────────────────────────────────────────────────────────────┘
```

### AFTER: Dynamic Streaming Detection (New)

```
┌────────────────────────────────────────────────────────────────┐
│                   Startup (automatic)                          │
├────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Stream events → Warm-up Buffer (collecting...)               │
│                                 ↓                              │
│                          1000 events collected                 │
│                                 ↓                              │
│          ┌─ Train IForest on warm-up data                     │
│          ├─ Train ECOD on warm-up data                        │
│          ├─ Initialize feature normalizer (means/stds)        │
│          └─ ✅ Detector ready (took 1-2 minutes)              │
│                                                                  │
└────────────────────────────────────────────────────────────────┘
                           ▼
┌────────────────────────────────────────────────────────────────┐
│                  Runtime (continuous adaptation)               │
├────────────────────────────────────────────────────────────────┤
│                                                                  │
│  Event 1 ──┐   ┌─ Score with current models                  │
│  Event 2 ──┤   ├─ Update feature normalizer (Welford's)      │
│  Event 3 ──┼──→├─ Add to sliding buffer                       │
│  Event 4 ──┤   └─ Return score                                │
│  ...       │                                                   │
│            │   Every 500 events (continuous)                  │
│  Event 500─────→ ┌─ Retrain IForest on buffer               │
│            │     ├─ Retrain ECOD on buffer                  │
│            │     ├─ Validate new models                      │
│            │     └─ Swap if score shift < 50%                │
│            │     ✅ Model v1 deployed                        │
│            │                                                   │
│  ADWIN ─────→ "Drift detected!"                              │
│            │     ↓                                            │
│            │  Trigger immediate refit                        │
│            │     ↓                                            │
│            │  ┌─ Retrain on buffer (independent cycle)       │
│            │  ├─ Validate new model                          │
│            │  └─ Swap if valid                               │
│            │  ✅ Model v2 deployed                           │
│            │                                                   │
│  Events continue scoring with LATEST model ✅                │
│  Attack patterns shift → Models adapt in minutes             │
│  False negatives ↓                                            │
│                                                                  │
└────────────────────────────────────────────────────────────────┘
```

---

## 📊 Conceptual Comparison Table

| Aspect | Static (Before) | Streaming (After) |
|--------|-----------------|-------------------|
| **Model Init** | Once at startup | Lazy (after 1000 events) |
| **Model Updates** | Never | Every 500 events OR on drift |
| **Feature Normalization** | Fixed (pickle) | Rolling (Welford's algorithm) |
| **Warm-up Time** | N/A (instant) | ~1-2 minutes (first time only) |
| **Concept Drift Response** | Log only | Automatic retraining |
| **Memory Use** | ~1-2 MB | ~5-10 MB (sliding buffer) |
| **CPU During Refit** | N/A | ~30% spike for 200ms |
| **Model Versions** | 1 (never changes) | 1+ (versions tracked) |
| **Detection Accuracy Over Time** | ↓ (degrades) | → (stable, adaptive) |
| **False Positive Rate** | ↑ (increases) | → (stable) |

---

## 💡 Code Examples

### Example 1: StreamingFeatureNormalizer (Simplest Component)

**Problem:** How to compute mean and std dev of streaming data without storing all history?

**Solution:** Welford's algorithm (O(1) space, O(1) per update)

```python
# WITHOUT streaming (stores all data)
all_values = []
for event in stream:
    value = event['failed_logins']
    all_values.append(value)

mean = np.mean(all_values)  # O(n) scan every time
std = np.std(all_values)    # O(n) scan every time
# Memory: O(n) — keeps all events!

# WITH streaming (Welford's algorithm)
normalizer = StreamingFeatureNormalizer(['failed_logins'])

for event in stream:
    value = event['failed_logins']
    normalizer.update({'failed_logins': value})  # O(1) update!
    
    # Get current statistics (O(1))
    current_mean = normalizer.means['failed_logins']
    current_std = normalizer.get_std()['failed_logins']

# Memory: O(1) — only stores n, means, M2
```

**How Welford works (math):**
```
For new value x:
  n = n + 1
  delta = x - mean_old
  mean_new = mean_old + delta / n
  M2_new = M2_old + delta * (x - mean_new)
  
  variance = M2 / (n - 1)
  std = sqrt(variance)

Example with x values [1, 2, 3]:
  Step 1: x=1, n=1, mean=1, M2=0, std=0 (undefined)
  Step 2: x=2, n=2, mean=1.5, M2=0.5, std=0.707
  Step 3: x=3, n=3, mean=2, M2=2, std=1.0 ✅
```

---

### Example 2: WarmupBuffer (Lazy Initialization)

**Problem:** Models need training data, but we can't score until trained. How to delay initialization cleanly?

**Solution:** Buffer pattern with state machine

```python
class WarmupBuffer:
    def __init__(self, min_size=1000):
        self.buffer = []
        self.min_size = min_size
        self.is_warm = False
    
    def add(self, event):
        if self.is_warm:
            # Already ready, pass through
            return event  # Score immediately
        
        self.buffer.append(event)
        
        if len(self.buffer) >= self.min_size:
            # Threshold reached, train models
            self.is_warm = True
            models = self._train_models()
            return models  # Return trained models
        
        return None  # Still warming up, return None

# Usage
warmup = WarmupBuffer(min_size=1000)
detector = None

for event in kafka_stream:
    result = warmup.add(event)
    
    if result is not None and detector is None:
        # First time we have trained models
        detector = StreamingAnomalyDetector(result)
        print(f"✅ Warm-up complete after {len(warmup.buffer)} events")
    
    if detector:
        # Score this event
        score = detector.score(event)
        print(f"Event scored: {score['is_anomaly']}")

# Timeline:
# Event 1-999:   result = None (buffering)
# Event 1000:    result = models (first time)
#   → detector = StreamingAnomalyDetector(models)
# Event 1001+:   result = event (score immediately)
#   → detector.score(event)
```

---

### Example 3: Periodic Retraining (Core Loop)

**Problem:** Models drift. We need to retrain periodically, but not disrupt scoring.

**Solution:** Retrain in background, validate before swap

```python
class StreamingAnomalyDetector:
    def __init__(self, initial_models):
        self.current_model = initial_models['iforest_v0']
        self.sliding_buffer = deque(maxlen=2000)
        self.events_since_refit = 0
        self.refit_interval = 500
        self.model_versions = []
    
    def score(self, event):
        # Score with CURRENT model (fast, no blocking)
        score = self.current_model.score(event)
        
        # Add to buffer (for future retraining)
        self.sliding_buffer.append(event)
        self.events_since_refit += 1
        
        # Check if time to retrain
        if self.events_since_refit >= self.refit_interval:
            self._trigger_refit()  # Background thread would be ideal
            self.events_since_refit = 0
        
        return score
    
    def _trigger_refit(self):
        """Retrain on buffer, validate, swap if better"""
        
        if len(self.sliding_buffer) < 100:
            return  # Not enough data
        
        # Train new model on buffer
        new_model = IForest(contamination=0.05)
        X = np.array([e['features'] for e in self.sliding_buffer])
        new_model.fit(X)
        
        # Validate: score buffer with both models
        old_scores = np.array([self.current_model.score(e) for e in self.sliding_buffer])
        new_scores = np.array([new_model.score(e) for e in self.sliding_buffer])
        
        old_mean = np.mean(old_scores)
        new_mean = np.mean(new_scores)
        
        # Accept new model if score distribution similar
        if abs(new_mean - old_mean) < old_mean * 0.5:  # 50% tolerance
            self.current_model = new_model
            self.model_versions.append(new_model)
            print(f"✅ Model updated (v{len(self.model_versions)})")
        else:
            print(f"❌ Model validation failed (score shift too large)")

# Timeline:
# Event 1-500:     score with model v0, buffer events
# Event 500:       _trigger_refit() → validate new model → swap to v1
# Event 501-1000:  score with model v1, buffer events
# Event 1000:      _trigger_refit() → validate new model → swap to v2
# ...
```

---

### Example 4: Drift-Triggered Refit (ADWIN Integration)

**Problem:** ADWIN detects drift but doesn't fix it. How to connect?

**Solution:** Callback pattern

```python
# In Kafka consumer initialization
drift_detector = DriftDetector()
streaming_detector = StreamingAnomalyDetector(models)

# Register callback
def on_drift_callback(signals, status):
    print(f"🚨 Drift detected! Triggering immediate refit...")
    streaming_detector.trigger_drift_refit()

drift_detector.on_drift(on_drift_callback)

# In main loop
for event in kafka_stream:
    # Score with streaming detector
    anomaly_score = streaming_detector.score(event)
    fidelity = compute_fidelity(event, anomaly_score)
    
    # Update drift detector
    drift_detector.update("fidelity_score", fidelity)
    
    # If drift detected → callback automatically fires
    # → streaming_detector.trigger_drift_refit()
    # → Separate thread trains new model on buffer
    # → Swaps if validation passes
    # → Subsequent events score with new model ✅

# Timeline with drift:
# Event 1-500:  scoring, collecting fidelity scores 100, 100, 100, ...
# Event 500:    ADWIN detects mean shifted to 50 → DRIFT DETECTED
#               → on_drift_callback() fires
#               → streaming_detector.trigger_drift_refit() starts
# Event 501:    still scoring with old model (refit in background)
# Event 502:    refit completes, new model validated, swapped
# Event 503+:   scoring with new model (adapted to new patterns) ✅
```

---

## 🎯 When to Use Each Component

| Component | When | Why |
|-----------|------|-----|
| **StreamingFeatureNormalizer** | Always (first thing) | Features change over time; static normalization becomes obsolete |
| **WarmupBuffer** | Cold start | Can't score before training; buffering is cleaner than if-checks everywhere |
| **StreamingAnomalyDetector** | After warm-up | Continuous adaptation to new data patterns |
| **Periodic Refit** | Every 500 events | Catch gradual drift that ADWIN might miss |
| **Drift-Triggered Refit** | When ADWIN fires | Fast response to sudden shift (e.g., new attack campaign) |
| **SeasonalDetector** | Phase 4.2 | Attack patterns vary by time of day; one global model too coarse |

---

## 📈 Expected Metrics After Deployment

### Detection Quality
```
Accuracy (6-case eval set):
  Before: 100% (on static test set)
  After:  100% (still, but now on EVOLVING data patterns)

False Positive Rate (per day):
  Before: ~5% (high, models degrading)
  After:  ~2% (stable, models adapting)

False Negative Rate (per day):
  Before: ~8% (increasing over weeks)
  After:  ~3% (stable)

Detection Latency:
  Before: ~0.1ms (models in memory)
  After:  ~0.1ms (no change — refit in background)
```

### System Overhead
```
Memory:
  Before: ~2 MB (static models + cache)
  After:  ~8 MB (models + sliding buffer + versions)

CPU (scoring):
  Before: ~2% per core
  After:  ~2% per core (no change)

CPU (retraining, periodic):
  Before: N/A
  After:  ~30% spike × 200ms every 5 minutes (~0.02% average)

Model Swap Frequency:
  Before: Never
  After:  Every 4-6 hours (on average)
```

### Operational Metrics
```
Warm-up Time (first run only):
  ~1-2 minutes (1000 events collected + trained)

Model Versions Created:
  ~6 per day (every 500 events + drift-triggered)

Retraining Success Rate:
  ~95% (5% fail validation, keep old model)

Rollback Frequency:
  <1% (revert to previous version if new model bad)
```

---

## 🚨 Warning Signs (What to Monitor)

```python
# In monitoring dashboard

# ⚠️ Warm-up stuck
if warmup.buffer.size >= min_size * 2:
    alert("Warm-up may be stuck — check Kafka connection")

# ⚠️ High retraining failure rate
if retraining_failures / total_retrainings > 0.1:
    alert("Model validation failing — tuning needed")

# ⚠️ Constant drift
if drift_events_last_hour > 10:
    alert("Frequent drift detected — check for data quality issues")

# ⚠️ Memory leak
if memory_usage > 100 MB:
    alert("Memory growing — check buffer isn't unbounded")

# ⚠️ Scoring latency spike
if latency_p99 > 1000:
    alert("Scoring slow — refit may be blocking, check threading")

# ⚠️ Model degradation (via eval harness)
if accuracy_on_eval_set < 0.90:
    alert("Eval accuracy dropped — model may need manual tuning")
```

---

## Quick Start: Just the Essentials

If you only want to implement the **bare minimum** for streaming:

```python
# 1. Create streaming_ml_init.py with these 3 classes:
#    - StreamingFeatureNormalizer (50 lines)
#    - WarmupBuffer (100 lines)
#    - StreamingAnomalyDetector (simplified, 200 lines)

# 2. Update kafka_consumer.py:
#    - Initialize WarmupBuffer + StreamingDetector
#    - Call detector.score() instead of existing detector

# 3. Add one endpoint in main.py:
#    - /streaming/status (tell user when warm-up done)

# 4. Test with 1000 mock Kafka events
#    - Verify warm-up completes
#    - Verify scores computed

# That's it! Works with existing codebase.
# Advanced features (versioning, retraining, ADWIN integration)
# can be added incrementally.
```

---

## Files You'll Need

```
backend/
├── app/
│   ├── streaming_ml_init.py          (NEW - core implementation)
│   ├── kafka_consumer.py             (MODIFY - integrate streaming)
│   ├── main.py                       (MODIFY - add endpoints)
│   └── drift_detector.py             (no change, use existing)
│
└── tests/
    ├── test_streaming_ml.py          (NEW - unit tests)
    └── test_kafka_streaming.py       (NEW - integration tests)
```

Total: **~1000 lines of new code** (distributed across files)

