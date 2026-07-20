# RiskFusion AI — Performance Benchmarks

> **Measured, not estimated.** Every number here came from `backend/benchmarks/bench_pipeline.py`
> and is reproducible with one command. Where a number is *not* measured, this doc says so.

Reproduce:
```bash
cd backend
python -m benchmarks.bench_pipeline                      # default sweep
python -m benchmarks.bench_pipeline --sizes 25000 --repeats 3 --json
```

---

## 1. What was measured

The **CPU-bound detection path** — the ceiling of the system:

```
feature extraction (16 features) → IForest.fit+score → ECOD.fit+score
                                 → UEBA + MITRE + fidelity scoring → enriched events
```

Elasticsearch and Kafka were **excluded deliberately**: they are I/O and scale
horizontally by adding shards/partitions/consumers. The ensemble refit and the
per-event scoring loop are the costs you cannot shard away, so that's where the
real ceiling lives.

### Test environment
| Item | Value |
|---|---|
| Platform | Windows 10 (10.0.26200), single node |
| Python | 3.11.9 |
| Services | **None** — no Elasticsearch, Kafka, or Ollama I/O |
| Data | Synthetic events, 200 distinct users, 25% external IPs, 10 action types |
| Fidelity path | **Formula fallback** (xgboost not installed in this venv) |
| MITRE path | **TF-IDF fallback** (sentence-transformers not installed) |

> Both fallbacks are the **default runtime state** of the system (see
> `INTERVIEW_GUIDE.md` §2), so this measures the path that actually runs.

---

## 2. Results — throughput vs. batch size

| Batch size | Throughput (events/s) | Per-event (ms) | p50 (s) | p99 (s) | Ensemble % of total |
|---:|---:|---:|---:|---:|---:|
| 500 | 343 | 2.912 | 1.297 | 1.839 | 36.7% |
| 1,000 | 555 | 1.801 | 1.700 | 2.022 | 11.9% |
| 2,500 | 1,049 | 0.954 | 2.370 | 2.416 | 10.2% |
| 5,000 | 1,272 | 0.786 | 3.955 | 4.002 | 8.1% |
| 10,000 | 1,418 | 0.705 | 6.784 | 7.320 | 9.3% |
| **25,000** | **1,693** ← peak | **0.591** | 14.716 | 14.812 | 6.0% |
| 50,000 | 1,671 | 0.598 | 29.004 | 30.834 | 5.6% |

### The headline number
> **~1,700 events/sec sustained**, single-node, in-process, at batch size 25,000
> (0.59 ms per event end-to-end through scoring).

### The knee
Throughput **saturates at ~25K batch**. Going to 50K returns *no* gain (1,671 vs
1,693 — slightly worse). That's the point of diminishing returns: past 25K you
pay linearly more latency (14.7s → 29.0s per batch) for zero throughput.

**Operating recommendation:** batch at **10K–25K**. Below 2.5K you lose >35% of
peak throughput to model-refit overhead; above 25K you only add latency.

---

## 3. The interesting finding — the bottleneck is *not* the ML

The obvious assumption is that IForest + ECOD dominate. **They don't.**

| Batch size | Ensemble fit+score | Everything else |
|---:|---:|---:|
| 500 | 36.7% | 63.3% |
| 5,000 | 8.1% | 91.9% |
| 25,000 | **6.0%** | **94.0%** |

At production batch sizes the ensemble is **~6% of total time**. The other ~94%
is the **per-event Python loop** in `enrich_events()` — UEBA scoring, MITRE
lookup, and fidelity calculation executed once per event, in interpreted Python.

**Why the ensemble share falls as batch grows:** `detect_anomalies()` calls
`iforest.fit(X)` and `ecod.fit(X)` on *every* batch. That fit is a fixed-ish cost
amortized across the batch — which is exactly why throughput climbs 343 → 1,693
events/s as batch size grows. The refit is real, but it is not the ceiling.

### The actionable conclusion
The optimization with the highest return is **vectorizing the per-event scoring
loop** (NumPy/pandas column operations instead of a Python `for` over events),
not tuning the ML models. That is a measured, diagnosed conclusion — not a guess.

---

## 4. Honest caveats (state these whenever quoting the number)

1. **Single node, in-process.** No Elasticsearch bulk-indexing or Kafka I/O in
   the measured path. End-to-end throughput with ES writes **will be lower** —
   that benchmark is not yet run.
2. **Fallback paths.** Ran with the formula fidelity + TF-IDF MITRE path (the
   default runtime). With SecBERT/XGBoost enabled, expect **lower** throughput —
   transformer inference is far more expensive than TF-IDF.
3. **Synthetic data**, uniform action mix, 200 users. Real logs with higher
   cardinality would shift UEBA baseline-lookup cost.
4. **Not a durability test.** These are repeated batch runs (2–3 repeats), not a
   multi-hour soak. "Sustained" here means "stable across repeats," not "verified
   over hours."
5. **Latency is per-batch, not per-event end-to-end.** The p99 column is batch
   wall-clock. A true streaming p99 (event enters Kafka → scored → indexed)
   requires the full stack running.

---

## 4b. Model bootstrap — XGBoost fidelity + conformal prediction

Reproduce: `python -m benchmarks.bootstrap_models --n 1500`

Both subsystems were implemented but **never actually running** (XGBoost needs
≥100 buffered events, conformal needs ≥50 calibration samples + a trained
model). This harness trains them on **ground-truth labels** and evaluates on a
**held-out 30% split**.

### Held-out detection quality (1,500 events, 21% attack rate, threshold 60)

| Scorer | Precision | Recall | F1 | **ROC-AUC** |
|---|---:|---:|---:|---:|
| Formula (weighted heuristic) | 0.923 | 0.126 | 0.222 | **0.8045** |
| **XGBoost (ground-truth labels)** | **0.963** | **0.832** | **0.893** | **0.9732** |

**Read this carefully:** the formula has *high precision but 12.6% recall* — at
threshold 60 it simply misses most attacks. Training on real labels lifts
recall 0.126 → 0.832 and ROC-AUC 0.80 → 0.97 at the same threshold.

### Conformal prediction

| Metric | Value |
|---|---|
| Method actually used | `conformal` (not the heuristic fallback) |
| Calibration samples | 1,050 |
| Mean interval width | 22.79 |
| **Empirical coverage** | **90.2%** (target 90%) |

The 90% conformal guarantee now holds empirically — the strongest single
validation in this repo.

### Two bugs this exposed (both fixed)

1. **Label leakage in the first draft of the benchmark (my bug).** Defining
   attacks purely by action type leaked the label through `mitre_weight`,
   producing a meaningless ROC-AUC of **1.000**. Fixed by having both classes
   draw from the same action pool, so the signal is *context* (hour + external
   IP + volume), not action identity. **A perfect score is a bug report, not a
   result.**
2. **Conformal calibrated against the wrong target (a real product bug).**
   `fit_or_update` built `y` from `_formula_fidelity` while the wrapped model
   was trained on `_label_fidelity`, and `cv=5` made MAPIE *refit* the estimator
   on those formula labels. The interval described a different quantity than the
   score it wrapped — it did not even contain its own point estimate
   (score 90.00, interval [58.62, 69.34]) and empirical coverage was **2.0%**.
   Since `force_tier2` (the autonomous-response gate) keys off interval width,
   this silently mis-gated the safety tier. Fixed by matching the label priority
   and using `cv="prefit"` to calibrate the already-trained model.
   Coverage: **2.0% → 90.2%**. Guarded by `tests/test_conformal_calibration.py`.

### Caveats
- Synthetic data with a **known generative process**; real logs are harder.
  Treat 0.97 AUC as "the pipeline learns the signal I planted," not a claim
  about real-world SOC accuracy.
- Labels are ground truth because we generated them. In production these come
  from analyst feedback (`feedback_engine`), which is slower and noisier.

---

## 4c. End-to-end streaming: Kafka → detection → Elasticsearch

Reproduce (needs both services up):
```bash
docker compose up -d elasticsearch
docker compose -f docker-compose-kafka.yml up -d
python -m benchmarks.bench_streaming --rates 50 75 100 --duration 45 --batch-size 300
```

This is the **real "can it keep up?" test**: produce at a fixed rate, consume
with the actual detection pipeline, bulk index to ES, and sample **consumer
lag** every second. A flat lag slope means the rate is sustainable; a rising
slope means the pipeline is falling behind.

### Saturation ladder (45s per rung, batch 300, ES indexing on)

| Target rate | Produced | Consumed | Done % | Lag slope /s | Peak lag | p99 latency | Verdict |
|---:|---:|---:|---:|---:|---:|---:|:--|
| **50/s** | 2,249 | 2,249 | **100.0%** | 0.8 (flat) | 144 | 2.5 s | ✅ **sustainable** |
| 75/s | 3,011 | 2,823 | 93.8% | 9.1 (rising) | 1,988 | 47.7 s | ❌ falling behind |
| 100/s | 4,499 | 3,701 | 82.3% | 34.8 (rising) | 1,565 | 22.4 s | ❌ falling behind |

### The headline number
> **~50 events/sec sustained end-to-end** (Kafka → detection → ES) on a single
> laptop with all services co-located. The knee is between **50 and 75/s**.

### The gap that matters: 1,700/s → 50/s (~34×)

In-process scoring alone (§2) sustains ~1,700 events/sec. Adding Kafka
consumption, JSON deserialization, ES bulk indexing, and co-locating the broker
+ ES + producer + consumer on one machine costs **~34× throughput**. That gap —
not the ML — is where the engineering work is.

### Architectural finding: small batches collapse streaming throughput

The first version of this harness scored **each poll batch** as it arrived and
managed only **13.5 events/sec** at a 100/s target. Cause: `enrich_events()`
refits IForest + ECOD on **every call**, so the refit is a fixed per-call cost.
Streaming delivers small batches (tens of events), so the refit dominated.

Buffering to ~300–500 events before scoring raised throughput ~4×. This is the
same amortization curve as §2 (343 events/s at batch 500 → 1,693 at batch
25,000), now confirmed in the streaming path.

**Consequence for deployment:** a naive per-message consumer is pathologically
slow. The consumer *must* batch — and the real fix is to stop refitting per
batch (fit once, `predict` per batch), which would decouple throughput from
batch size entirely.

### Caveats
- **Everything on one laptop**: Kafka broker, Zookeeper, Elasticsearch, producer
  and consumer all compete for the same cores. A deployed system separates these.
- **Producer and consumer share one Python process** (threads), so the GIL adds
  contention that a real deployment would not have.
- **45-second rungs.** Long enough to be stable here (earlier 25s runs were
  noisy and non-monotonic), but not a multi-hour soak.
- **Single partition consumer, single consumer instance.** Horizontal scaling
  across a consumer group is untested — that's the obvious next measurement.
- p99 latency at overload is dominated by queueing, not processing.

---

## 4d. Manual file ingest (`POST /ingest`)

Measured against a live API (`uvicorn app.main:app`) with Elasticsearch up,
uploading JSON log files via multipart POST.

| Events | File size | Time | Events/sec | Indexed |
|---:|---:|---:|---:|---:|
| 100 | 0.02 MB | 0.18 s | ~570 | 100 ✅ |
| 1,000 | 0.24 MB | 0.28 s | ~3,570 | 1,000 ✅ |
| 5,000 | 1.22 MB | 1.87 s | ~2,670 | 5,000 ✅ |
| 10,000 | 2.44 MB | 2.70–3.07 s | ~3,300 | 10,000 ✅ |
| 25,000 | 6.13 MB | 8.05 s | ~3,105 | 25,000 ✅ |
| 50,000 | 12.27 MB | 16.57 s | ~3,017 | 50,000 ✅ |
| **100,000** | **24 MB** | **26.52 s** | **~3,770** | 100,000 ✅ |

### The headline
> **Manual ingest sustains ~3,000–3,800 events/sec.** A 100,000-event / 24 MB
> file ingests in **~26 seconds** with no failures. No hard size limit was hit.

*(First call in a fresh process costs ~6 s of cold start — engine init and ES
index creation. One 1,000-event run took 8.85 s; three repeats came in at
0.28–0.43 s, so that was a one-off ES/GC hiccup, not a real characteristic.)*

### Why ingest (3,000/s) is ~60× faster than streaming (50/s)

Because **`/ingest` does not score anything.** It only:
`parse → entity resolution → deception check → ES bulk index`.

Detection is a **separate step** (`POST /detect/run`). The streaming benchmark
(§4c) includes `enrich_events` — the ML scoring — in the loop. So:

> Ingest is I/O-bound and fast. **Detection is the bottleneck of this system**,
> confirmed independently by §2 (94% of scoring time is the per-event loop),
> §4c (34× drop when scoring is in the streaming path), and §4d (60× faster when
> scoring is removed entirely).

Three separate benchmarks, same conclusion.

### ⚠️ Deployment gotcha: the nginx 1 MB default

`nginx.conf` sets **no `client_max_body_size`**, so nginx's default of **1 MB**
applies. Served through the frontend proxy (`docker-compose.yml`), any upload
over ~1 MB gets **HTTP 413** — and **5,000 events is already 1.22 MB**.

The benchmarks above went **directly to uvicorn**, bypassing nginx, which is why
they succeeded. Fix before deploying:

```nginx
location /api/ {
    client_max_body_size 64M;   # add this
    proxy_read_timeout 300s;    # 100k events takes ~27s
    ...
}
```

### Memory caveat
`ingest_logs()` does `content = await file.read()` — the **entire file is loaded
into memory**, then parsed into Python objects (several times the file size in
RAM). 100K events is fine; a multi-million-event file would risk OOM. Streaming
parse would be the fix if large uploads matter.

---

## 5. Not yet measured (be honest about these)

- ~~End-to-end streaming throughput~~ → **measured, §4c (~50 events/sec)**
- ~~Consumer lag under sustained produce rate~~ → **measured, §4c**
- ~~Detection accuracy (precision/recall)~~ → **measured, §4b (ROC-AUC 0.97)**
- **Multi-consumer horizontal scaling** — does 3 consumers in a group give ~3×?
  This is the most valuable remaining measurement, and the one that would
  justify any claim about scaling.
- **Fit-once vs refit-per-batch** — quantify the win from hoisting the model fit
  out of `enrich_events` (§4c predicts this is large).
- MTTD (mean time to detect) on a staged multi-stage attack
- Agentic layer latency under load (currently ~0.3 ms/incident, deterministic path)
- Throughput with SecBERT enabled (expected materially lower than TF-IDF)

---

## 6. What you can honestly claim

✅ **Safe to say:**
> "Benchmarked the detection pipeline at **~1,700 events/sec sustained on a single
> node** (0.59 ms/event), identified the saturation point at a 25K batch, and
> traced the bottleneck to the **per-event Python scoring loop (94% of runtime)**
> rather than the ML ensemble (6%) — making loop vectorization the highest-return
> optimization."

❌ **Do not say:** "handles 10K logs" (that's a batch-size config, not a
throughput measurement), or any end-to-end number until the Kafka+ES benchmark
is actually run.
