"""
End-to-end streaming benchmark: Kafka -> detection -> Elasticsearch
===================================================================
The real "can it keep up?" test. `bench_pipeline.py` measured in-process
scoring with no I/O; this measures the **deployed shape**: events produced to
Kafka at a fixed rate, consumed by the actual detection pipeline, and bulk
indexed into Elasticsearch.

Method (the standard saturation ladder)
---------------------------------------
For each target rate (100, 250, 500, 1000 ... events/sec):
  1. Produce at that fixed rate for `--duration` seconds.
  2. Consume in batches, run `SimpleDetector.enrich_events`, bulk index to ES.
  3. Sample **consumer lag** (produced - consumed) once per second.
  4. Fit a slope to the lag samples.
       flat slope  -> the rate is sustainable
       rising slope-> the pipeline is falling behind; you passed the knee

The last sustainable rate is the number worth quoting.

Run (requires ES + Kafka up):
    docker compose up -d elasticsearch
    docker compose -f docker-compose-kafka.yml up -d

    python -m benchmarks.bench_streaming
    python -m benchmarks.bench_streaming --rates 100 250 500 --duration 45
    python -m benchmarks.bench_streaming --json
"""

from __future__ import annotations

import argparse
import json
import logging
import platform
import random
import statistics
import sys
import threading
import time
from typing import Any, Dict, List

sys.path.insert(0, ".")

import warnings  # noqa: E402
warnings.filterwarnings("ignore")

from kafka import KafkaConsumer, KafkaProducer, TopicPartition  # noqa: E402

from app.detection import SimpleDetector  # noqa: E402

logger = logging.getLogger(__name__)

TOPIC = "riskfusion-events"
BOOTSTRAP = "localhost:9092"
ES_INDEX = "risk-fusion-bench"

ACTIONS = ["login", "failed_login", "data_export", "lateral_movement",
           "privilege_escalation", "bulk_query", "file_access", "query_db"]


def make_event(i: int, rnd: random.Random) -> Dict[str, Any]:
    external = rnd.random() < 0.25
    ip = (f"{rnd.randint(11,220)}.{rnd.randint(0,255)}.{rnd.randint(0,255)}.{rnd.randint(1,254)}"
          if external else f"192.168.{rnd.randint(0,20)}.{rnd.randint(1,254)}")
    return {
        "event_id": f"bench-{i}",
        "timestamp": f"2026-05-{rnd.randint(1,28):02d}T{rnd.choice([2,9,14,23]):02d}:{rnd.randint(0,59):02d}:00Z",
        "user": f"user{rnd.randint(0,200):03d}",
        "action": rnd.choice(ACTIONS),
        "severity": rnd.choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
        "source_ip": ip,
        "hostname": f"host-{rnd.randint(1,50)}",
        "source_type": rnd.choice(["SIEM", "EDR", "firewall"]),
        "bytes_transferred": rnd.randint(0, 5_000_000),
        "raw_log": "streaming benchmark event",
        "_produced_at": time.time(),
    }


class Producer(threading.Thread):
    """Produces at a fixed rate using a paced sleep loop."""

    def __init__(self, rate: int, duration: float, start_id: int):
        super().__init__(daemon=True)
        self.rate = rate
        self.duration = duration
        self.start_id = start_id
        self.sent = 0
        self._stop_flag = threading.Event()

    def run(self) -> None:
        rnd = random.Random(self.start_id)
        p = KafkaProducer(
            bootstrap_servers=BOOTSTRAP,
            value_serializer=lambda v: json.dumps(v).encode(),
            key_serializer=lambda k: k.encode() if k else None,
            acks=1, linger_ms=5, batch_size=64 * 1024,
        )
        interval = 1.0 / self.rate
        t0 = time.perf_counter()
        i = self.start_id
        while not self._stop_flag.is_set():
            elapsed = time.perf_counter() - t0
            if elapsed >= self.duration:
                break
            # pace: how many should have been sent by now
            target = int(elapsed * self.rate)
            while self.sent < target and not self._stop_flag.is_set():
                ev = make_event(i, rnd)
                p.send(TOPIC, key=ev["user"], value=ev)
                self.sent += 1
                i += 1
            time.sleep(min(interval, 0.002))
        p.flush(timeout=30)
        p.close(timeout=10)

    def stop(self) -> None:
        self._stop_flag.set()


def _linreg_slope(xs: List[float], ys: List[float]) -> float:
    """Least-squares slope of lag over time (events/sec of lag growth)."""
    n = len(xs)
    if n < 2:
        return 0.0
    mx, my = statistics.mean(xs), statistics.mean(ys)
    denom = sum((x - mx) ** 2 for x in xs)
    if denom == 0:
        return 0.0
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / denom


def run_step(rate: int, duration: float, batch_size: int, es_client,
             detector: SimpleDetector, start_id: int,
             index_to_es: bool = True) -> Dict[str, Any]:
    """One rung of the saturation ladder."""
    group = f"bench-{rate}-{start_id}"
    consumer = KafkaConsumer(
        TOPIC,
        bootstrap_servers=BOOTSTRAP,
        group_id=group,
        auto_offset_reset="latest",   # only measure what THIS step produces
        enable_auto_commit=True,
        value_deserializer=lambda b: json.loads(b.decode()),
        max_poll_records=batch_size,
        consumer_timeout_ms=1000,
    )
    # Force partition assignment before producing so 'latest' is anchored.
    consumer.poll(timeout_ms=3000)
    consumer.seek_to_end()

    prod = Producer(rate, duration, start_id)
    prod.start()

    consumed = 0
    latencies: List[float] = []
    lag_samples: List[tuple] = []          # (t, lag)
    t0 = time.perf_counter()
    next_sample = t0 + 1.0
    deadline = t0 + duration + 20.0        # drain window after producer stops

    # IMPORTANT: accumulate before scoring.
    # `enrich_events` refits IForest+ECOD on every call, so that cost is fixed
    # per call and amortized over the batch. Scoring each small poll batch
    # (~tens of events) makes the refit dominate and throughput collapses.
    # A real consumer buffers up to `batch_size` (or `max_wait_s`) first.
    pending: List[Dict[str, Any]] = []
    max_wait_s = 2.0
    last_flush = time.perf_counter()

    def flush(force: bool = False) -> int:
        nonlocal pending, last_flush
        if not pending:
            return 0
        if not force and len(pending) < batch_size and \
                (time.perf_counter() - last_flush) < max_wait_s:
            return 0
        events = pending
        pending = []
        last_flush = time.perf_counter()

        now = time.time()
        for e in events:
            if "_produced_at" in e:
                latencies.append((now - e["_produced_at"]) * 1000.0)
        detector.enrich_events(events)              # the real scoring pipeline
        if index_to_es:
            try:
                body = []
                for e in events:
                    body.append({"index": {"_index": ES_INDEX}})
                    body.append({k: v for k, v in e.items() if k != "_produced_at"})
                es_client.es.bulk(operations=body, refresh=False)
            except Exception as ex:
                logger.debug("bulk index failed: %s", ex)
        return len(events)

    while time.perf_counter() < deadline:
        batch = consumer.poll(timeout_ms=200, max_records=batch_size)
        for _tp, msgs in batch.items():
            for m in msgs:
                pending.append(m.value)

        producer_done = not prod.is_alive()
        consumed += flush(force=producer_done and bool(pending))

        now_p = time.perf_counter()
        if now_p >= next_sample:
            lag_samples.append((now_p - t0, max(0, prod.sent - consumed)))
            next_sample += 1.0

        if not prod.is_alive() and consumed >= prod.sent:
            break

    prod.stop()
    prod.join(timeout=10)
    consumer.close()

    elapsed = time.perf_counter() - t0

    # Slope MUST be measured during the producing phase only. Including the
    # drain period (after the producer stops, when lag falls to zero) cancels
    # out real growth and makes an overloaded rate look sustainable.
    prod_samples = [(t, float(l)) for t, l in lag_samples if t <= duration]
    xs = [t for t, _ in prod_samples]
    ys = [l for _, l in prod_samples]
    slope = _linreg_slope(xs, ys)
    all_ys = [float(l) for _, l in lag_samples]
    peak_lag = max(all_ys) if all_ys else 0.0
    final_lag = all_ys[-1] if all_ys else 0.0

    # Sustainable requires ALL of:
    #   (a) lag not trending up while producing,
    #   (b) the consumer actually drained ~everything produced,
    #   (c) peak backlog stayed bounded (< ~2s of production).
    completion = (consumed / prod.sent) if prod.sent else 0.0
    sustainable = (
        slope < max(5.0, 0.05 * rate)
        and completion >= 0.98
        and peak_lag <= max(2.0 * rate, 200)
    )

    return {
        "target_rate": rate,
        "produced": prod.sent,
        "consumed": consumed,
        "completion_pct": round(100.0 * completion, 1),
        "elapsed_s": round(elapsed, 1),
        "achieved_consume_rate": round(consumed / elapsed, 1) if elapsed else 0.0,
        "lag_slope_per_s": round(slope, 1),
        "peak_lag": int(peak_lag),
        "final_lag": int(final_lag),
        "sustainable": bool(sustainable),
        "latency_p50_ms": round(statistics.median(latencies), 1) if latencies else None,
        "latency_p95_ms": round(sorted(latencies)[int(0.95 * (len(latencies) - 1))], 1) if latencies else None,
        "latency_p99_ms": round(sorted(latencies)[int(0.99 * (len(latencies) - 1))], 1) if latencies else None,
    }


def main() -> None:
    logging.basicConfig(level=logging.WARNING, format="%(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--rates", type=int, nargs="+", default=[100, 250, 500, 1000])
    ap.add_argument("--duration", type=float, default=40.0, help="seconds per rung")
    ap.add_argument("--batch-size", type=int, default=500)
    ap.add_argument("--no-es", action="store_true", help="skip ES indexing (isolate Kafka+scoring)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    from app.elasticsearch_client import ESClient
    es = ESClient()
    detector = SimpleDetector()

    env = {
        "platform": platform.platform(),
        "python": platform.python_version(),
        "topic": TOPIC,
        "batch_size": args.batch_size,
        "duration_per_step_s": args.duration,
        "es_indexing": not args.no_es,
        "note": "producer+consumer in one process (threads); single-node ES & Kafka",
    }

    if not args.json:
        print("\n=== End-to-end streaming benchmark (Kafka -> detection -> ES) ===")
        print(f"{env['platform']} | batch={args.batch_size} | {args.duration:.0f}s per step "
              f"| ES indexing={'on' if not args.no_es else 'off'}")
        print(f"{'rate':>6} {'produced':>9} {'consumed':>9} {'done%':>7} "
              f"{'lag slope':>10} {'peak lag':>9} {'p99 ms':>9} {'ok':>4}")
        print("-" * 74)

    results = []
    start_id = 0
    for rate in args.rates:
        r = run_step(rate, args.duration, args.batch_size, es, detector, start_id,
                     index_to_es=not args.no_es)
        results.append(r)
        start_id += r["produced"] + 1000
        if not args.json:
            print(f"{r['target_rate']:>6} {r['produced']:>9} {r['consumed']:>9} "
                  f"{r['completion_pct']:>7.1f} {r['lag_slope_per_s']:>10.1f} "
                  f"{r['peak_lag']:>9} {str(r['latency_p99_ms']):>9} "
                  f"{'OK' if r['sustainable'] else 'LAG':>4}")

    sustained = [r for r in results if r["sustainable"]]
    best = max((r["target_rate"] for r in sustained), default=0)
    out = {"environment": env, "results": results, "max_sustained_rate": best}

    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print("-" * 74)
        print(f"MAX SUSTAINED RATE: {best} events/sec "
              f"(lag flat at this rate; grows above it)")
        print("NOTE: single-node ES+Kafka on one laptop, producer & consumer in-process.\n")


if __name__ == "__main__":
    main()
