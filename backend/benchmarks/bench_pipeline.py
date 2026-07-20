"""
RiskFusion detection-pipeline benchmark
=======================================
Measures the CPU-bound scoring path — the part that actually sets the ceiling:

    feature extraction (16 features)  ->  IForest.fit+score  ->  ECOD.fit+score
                                      ->  fidelity scoring   ->  enriched events

Elasticsearch and Kafka are I/O and scale horizontally; the ensemble refit is
the per-batch cost you cannot avoid, so this is where the real number lives.

What it reports
---------------
* sustained throughput (events/sec) per batch size
* per-stage breakdown (where the time actually goes)
* p50 / p95 / p99 batch latency across repeats
* the batch-size curve, which exposes the model-refit amortization

Run:
    python -m benchmarks.bench_pipeline                    # default sweep
    python -m benchmarks.bench_pipeline --sizes 1000 5000 20000 --repeats 5
    python -m benchmarks.bench_pipeline --json             # machine-readable

No Elasticsearch / Kafka / Ollama required.
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import statistics
import sys
import time
from typing import Any, Dict, List

# Make `app` importable when run from backend/
sys.path.insert(0, ".")

from app.detection import SimpleDetector  # noqa: E402

ACTIONS = ["login", "failed_login", "data_export", "lateral_movement",
           "privilege_escalation", "bulk_query", "file_access", "query_db",
           "after_hours_login", "unauthorized_access"]
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SOURCES = ["SIEM", "EDR", "firewall", "network"]


def make_events(n: int, seed: int = 42) -> List[Dict[str, Any]]:
    """Synthetic events matching the ingest schema (realistic cardinality)."""
    rnd = random.Random(seed)
    users = [f"user{i:03d}" for i in range(200)]
    events = []
    for i in range(n):
        external = rnd.random() < 0.25
        ip = (f"{rnd.randint(11,220)}.{rnd.randint(0,255)}.{rnd.randint(0,255)}.{rnd.randint(1,254)}"
              if external else f"192.168.{rnd.randint(0,20)}.{rnd.randint(1,254)}")
        hour = rnd.choice([9, 10, 11, 14, 15, 16, 2, 3, 23])
        events.append({
            "event_id": f"evt-{i}",
            "timestamp": f"2026-05-{rnd.randint(1,28):02d}T{hour:02d}:{rnd.randint(0,59):02d}:00Z",
            "user": rnd.choice(users),
            "action": rnd.choice(ACTIONS),
            "severity": rnd.choice(SEVERITIES),
            "source_ip": ip,
            "destination_ip": f"10.0.{rnd.randint(0,10)}.{rnd.randint(1,254)}",
            "hostname": f"host-{rnd.randint(1,50)}",
            "source_type": rnd.choice(SOURCES),
            "bytes_transferred": rnd.randint(0, 5_000_000),
            "raw_log": "synthetic benchmark event",
        })
    return events


def _pct(values: List[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[k]


def bench_size(n: int, repeats: int) -> Dict[str, Any]:
    """Benchmark one batch size, `repeats` times, reporting stage breakdown."""
    events = make_events(n)
    detector = SimpleDetector()

    full_times, feat_times, anom_times = [], [], []

    for _ in range(repeats):
        # stage: feature extraction
        t0 = time.perf_counter()
        detector.extract_features(events)
        feat_times.append(time.perf_counter() - t0)

        # stage: ensemble fit + score (this is the refit cost)
        t0 = time.perf_counter()
        detector.detect_anomalies(events)
        anom_times.append(time.perf_counter() - t0)

        # full pipeline (extraction + ensemble + UEBA + MITRE + fidelity)
        t0 = time.perf_counter()
        detector.enrich_events([dict(e) for e in events])
        full_times.append(time.perf_counter() - t0)

    mean_full = statistics.mean(full_times)
    return {
        "batch_size": n,
        "repeats": repeats,
        "throughput_eps": round(n / mean_full, 1),
        "full_mean_s": round(mean_full, 4),
        "full_p50_s": round(_pct(full_times, 50), 4),
        "full_p95_s": round(_pct(full_times, 95), 4),
        "full_p99_s": round(_pct(full_times, 99), 4),
        "per_event_ms": round(mean_full / n * 1000, 4),
        "stage_feature_extract_s": round(statistics.mean(feat_times), 4),
        "stage_ensemble_fit_score_s": round(statistics.mean(anom_times), 4),
        "stage_other_s": round(max(0.0, mean_full - statistics.mean(anom_times)), 4),
        "ensemble_pct_of_total": round(
            100.0 * statistics.mean(anom_times) / mean_full, 1) if mean_full else 0.0,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="RiskFusion detection pipeline benchmark")
    ap.add_argument("--sizes", type=int, nargs="+",
                    default=[500, 1000, 2500, 5000, 10000, 25000])
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    env = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "processor": platform.processor() or "unknown",
        "note": "single-node, in-process scoring; no Elasticsearch/Kafka I/O",
    }

    results = []
    if not args.json:
        print("\n=== RiskFusion Detection Pipeline Benchmark ===")
        print(f"{env['platform']}  |  Python {env['python']}")
        print(f"{'batch':>7} {'events/s':>10} {'per-evt ms':>11} {'p50 s':>8} {'p99 s':>8} {'ensemble%':>10}")
        print("-" * 60)

    for n in args.sizes:
        r = bench_size(n, args.repeats)
        results.append(r)
        if not args.json:
            print(f"{r['batch_size']:>7} {r['throughput_eps']:>10.1f} {r['per_event_ms']:>11.3f} "
                  f"{r['full_p50_s']:>8.3f} {r['full_p99_s']:>8.3f} {r['ensemble_pct_of_total']:>9.1f}%")

    best = max(results, key=lambda r: r["throughput_eps"])
    out = {"environment": env, "results": results,
           "peak_throughput_eps": best["throughput_eps"],
           "peak_at_batch_size": best["batch_size"]}

    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print("-" * 60)
        print(f"PEAK: {best['throughput_eps']:.0f} events/sec at batch size {best['batch_size']}")
        print(f"Bottleneck: ensemble fit+score = {best['ensemble_pct_of_total']:.0f}% of total time")
        print("NOTE: single-node, in-process (no ES/Kafka I/O). State this when quoting.\n")


if __name__ == "__main__":
    main()
