"""
Bootstrap + evaluate the XGBoost fidelity model and conformal predictor
======================================================================
Turns two "implemented but never actually running" subsystems into genuinely
trained ones, and — critically — **measures whether they help**.

Why this exists
---------------
By default both degrade to fallbacks:
  * XGBoost fidelity needs >=100 buffered events (else the weighted formula)
  * Conformal prediction needs a trained model + >=50 calibration samples
    (else a heuristic interval)

And the buffer's default label is the *formula's own output* — a weak self-label
that can only teach the model to imitate the heuristic. This harness therefore
trains on **ground-truth labels** (we generate the data, so we know which events
are attacks) and evaluates on a **held-out split**.

What it reports
---------------
  * whether the XGBoost model and conformal predictor actually trained
  * label quality (ground-truth vs weak self-labels)
  * detection quality on held-out data: precision / recall / F1 / ROC-AUC,
    comparing the FORMULA baseline against the XGBoost model
  * conformal behaviour: method actually used, mean interval width, and
    **empirical coverage** (does the 90% interval really contain the truth?)

Run:
    python -m benchmarks.bootstrap_models
    python -m benchmarks.bootstrap_models --n 1200 --json
"""

from __future__ import annotations

import argparse
import json
import logging
import random
import sys
import warnings
from typing import Any, Dict, List, Tuple

warnings.filterwarnings("ignore")
sys.path.insert(0, ".")

import numpy as np  # noqa: E402

from app.detection import SimpleDetector  # noqa: E402

# Ground-truth fidelity target BANDS used as strong labels.
# Ranges (not two constants) mirror how `feedback_engine` labels analyst
# feedback (TP -> 80-100, FP -> 0-25). Constant targets would give the
# regressor zero residual spread and collapse the conformal interval to width 0.
ATTACK_TARGET_RANGE = (80.0, 100.0)
BENIGN_TARGET_RANGE = (0.0, 25.0)
ATTACK_TARGET = 90.0    # midpoint, used for coverage checks
BENIGN_TARGET = 12.5

BENIGN_ACTIONS = ["login", "query_db", "file_access", "logout", "report_view"]
ATTACK_ACTIONS = ["failed_login", "privilege_escalation", "lateral_movement",
                  "data_export", "bulk_query"]


def make_labeled_dataset(n: int, attack_ratio: float = 0.2,
                         seed: int = 7) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """
    Generate events where we KNOW the true class.

    IMPORTANT — avoiding label leakage:
    An earlier version defined attacks purely by action type. Because
    `mitre_weight` is derived from the action, the label leaked straight into a
    feature and the model scored a meaningless ROC-AUC of 1.000.

    Here both classes draw from the SAME action pool, just with different
    probabilities (attacks favour risky actions, benign users occasionally
    perform them too). The real signal is therefore *context* — off-hours +
    external IP + large transfer + risky action combined — which is the actual
    detection problem, and is deliberately not linearly separable.
    """
    rnd = random.Random(seed)
    events: List[Dict[str, Any]] = []
    truth: Dict[str, int] = {}

    def pick_action(risky_prob: float) -> str:
        return (rnd.choice(ATTACK_ACTIONS) if rnd.random() < risky_prob
                else rnd.choice(BENIGN_ACTIONS))

    for i in range(n):
        is_attack = rnd.random() < attack_ratio
        eid = f"evt-{i}"

        if is_attack:
            # Attacks favour risky actions (60%) but are NOT defined by them.
            # 25% are "stealthy": internal IP, business hours, small transfer.
            stealthy = rnd.random() < 0.25
            action = pick_action(0.60)
            hour = rnd.choice([9, 14, 16]) if stealthy else rnd.choice([1, 2, 3, 23])
            ip = (f"192.168.{rnd.randint(0,20)}.{rnd.randint(1,254)}" if stealthy
                  else f"{rnd.randint(45,220)}.{rnd.randint(0,255)}.{rnd.randint(0,255)}.{rnd.randint(1,254)}")
            severity = rnd.choice(["MEDIUM", "HIGH", "CRITICAL"])
            nbytes = rnd.randint(5_000, 200_000) if stealthy else rnd.randint(500_000, 50_000_000)
        else:
            # Benign users still perform risky-looking actions 20% of the time,
            # and 15% of benign traffic is off-hours/external (false-positive bait).
            odd = rnd.random() < 0.15
            action = pick_action(0.20)
            hour = rnd.choice([2, 22]) if odd else rnd.choice([9, 10, 11, 13, 14, 15, 16, 17])
            ip = (f"{rnd.randint(45,220)}.{rnd.randint(0,255)}.{rnd.randint(0,255)}.{rnd.randint(1,254)}"
                  if odd else f"192.168.{rnd.randint(0,20)}.{rnd.randint(1,254)}")
            severity = rnd.choice(["LOW", "LOW", "MEDIUM", "HIGH"])
            nbytes = rnd.randint(0, 400_000)

        events.append({
            "event_id": eid,
            "timestamp": f"2026-05-{rnd.randint(1,28):02d}T{hour:02d}:{rnd.randint(0,59):02d}:00Z",
            "user": f"user{rnd.randint(0,80):03d}",
            "action": action,
            "severity": severity,
            "source_ip": ip,
            "destination_ip": f"10.0.{rnd.randint(0,10)}.{rnd.randint(1,254)}",
            "hostname": f"host-{rnd.randint(1,40)}",
            "source_type": rnd.choice(["SIEM", "EDR", "firewall"]),
            "bytes_transferred": nbytes,
            "raw_log": "bootstrap synthetic event",
        })
        truth[eid] = int(is_attack)

    return events, truth


# ── metrics ────────────────────────────────────────────────────────────────
def binary_metrics(scores: List[float], labels: List[int], threshold: float) -> Dict[str, float]:
    tp = sum(1 for s, y in zip(scores, labels) if s >= threshold and y == 1)
    fp = sum(1 for s, y in zip(scores, labels) if s >= threshold and y == 0)
    fn = sum(1 for s, y in zip(scores, labels) if s < threshold and y == 1)
    tn = sum(1 for s, y in zip(scores, labels) if s < threshold and y == 0)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"precision": round(precision, 3), "recall": round(recall, 3),
            "f1": round(f1, 3), "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def roc_auc(scores: List[float], labels: List[int]) -> float:
    """Rank-based AUC (no sklearn dependency needed)."""
    pos = [s for s, y in zip(scores, labels) if y == 1]
    neg = [s for s, y in zip(scores, labels) if y == 0]
    if not pos or not neg:
        return 0.0
    order = sorted(range(len(scores)), key=lambda i: scores[i])
    ranks = [0.0] * len(scores)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    sum_pos = sum(r for r, y in zip(ranks, labels) if y == 1)
    n_pos, n_neg = len(pos), len(neg)
    return round((sum_pos - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg), 4)


# ── main flow ──────────────────────────────────────────────────────────────
def run(n: int = 1000, verbose: bool = True) -> Dict[str, Any]:
    events, truth = make_labeled_dataset(n)
    split = int(len(events) * 0.7)
    train_events, test_events = events[:split], events[split:]

    det = SimpleDetector()

    # ── 1. score the TRAIN split (fills the XGB buffer with formula labels) ──
    det.enrich_events([dict(e) for e in train_events])

    # ── 2. upgrade the buffer's weak self-labels to GROUND-TRUTH labels ──────
    upgraded = 0
    lbl_rnd = random.Random(11)
    for row in det._xgb_training_buffer:
        y = truth.get(row.get("event_id"))
        if y is not None:
            lo, hi = ATTACK_TARGET_RANGE if y == 1 else BENIGN_TARGET_RANGE
            row["_label_fidelity"] = lbl_rnd.uniform(lo, hi)
            upgraded += 1

    # ── 3. train XGBoost on the strong labels ───────────────────────────────
    det._train_xgb_if_ready()
    xgb_trained = det._xgb_model is not None
    label_quality = getattr(det, "_label_quality", {})

    # ── 4. fit the conformal predictor ──────────────────────────────────────
    conformal = getattr(det, "_conformal_scorer", None)
    conformal_fitted = False
    if conformal is not None and xgb_trained:
        try:
            conformal_fitted = bool(conformal.fit_or_update(force=True))
        except Exception as e:
            logging.getLogger(__name__).warning("conformal fit failed: %s", e)

    # ── 5. evaluate on the HELD-OUT split ───────────────────────────────────
    scored = det.enrich_events([dict(e) for e in test_events])
    y_true = [truth[e["event_id"]] for e in scored]

    xgb_scores = [float(e.get("fidelity_score", 0)) for e in scored]

    # formula baseline: recompute without the model
    formula_scores: List[float] = []
    for e in scored:
        mitre = det.get_mitre_info(e.get("action", ""))
        src = float(e.get("source_reliability", 0.9) or 0.9)
        val = det.calculate_fidelity(
            float(e.get("anomaly_score", 0)), float(e.get("ueba_score", 0)),
            float(mitre.get("weight", 0.5)), src,
        )
        formula_scores.append(float(val[0] if isinstance(val, (tuple, list)) else val))

    threshold = 60.0
    result: Dict[str, Any] = {
        "dataset": {"total": n, "train": len(train_events), "test": len(test_events),
                    "attack_rate": round(sum(truth.values()) / len(truth), 3)},
        "bootstrap": {
            "xgb_trained": xgb_trained,
            "labels_upgraded_to_ground_truth": upgraded,
            "label_quality": label_quality,
            "conformal_fitted": conformal_fitted,
        },
        "held_out_eval": {
            "threshold": threshold,
            "formula": {**binary_metrics(formula_scores, y_true, threshold),
                        "roc_auc": roc_auc(formula_scores, y_true)},
            "xgboost": {**binary_metrics(xgb_scores, y_true, threshold),
                        "roc_auc": roc_auc(xgb_scores, y_true)},
        },
    }

    # ── 6. conformal behaviour + empirical coverage ─────────────────────────
    if conformal is not None:
        widths, covered, methods = [], 0, {}
        target = {1: ATTACK_TARGET, 0: BENIGN_TARGET}
        for e, y in zip(scored, y_true):
            try:
                r = conformal.score(e)
            except Exception:
                continue
            widths.append(r.interval_width)
            methods[r.method] = methods.get(r.method, 0) + 1
            if r.interval_low <= target[y] <= r.interval_high:
                covered += 1
        if widths:
            result["conformal"] = {
                "methods_used": methods,
                "mean_interval_width": round(float(np.mean(widths)), 2),
                "empirical_coverage": round(covered / len(widths), 3),
                "target_coverage": 0.90,
                "calibration_size": getattr(conformal, "_calibration_size", 0),
            }

    if verbose:
        _print(result)
    return result


def _print(r: Dict[str, Any]) -> None:
    b, h = r["bootstrap"], r["held_out_eval"]
    print("\n=== Bootstrap: XGBoost fidelity + Conformal ===")
    print(f"dataset            : {r['dataset']['total']} events "
          f"({r['dataset']['train']} train / {r['dataset']['test']} test), "
          f"attack rate {r['dataset']['attack_rate']:.0%}")
    print(f"XGBoost trained    : {b['xgb_trained']}")
    print(f"  label quality    : {b['label_quality']}")
    print(f"Conformal fitted   : {b['conformal_fitted']}")
    print(f"\n--- Held-out detection quality (threshold {h['threshold']:.0f}) ---")
    print(f"{'':10s} {'precision':>10s} {'recall':>8s} {'f1':>7s} {'ROC-AUC':>9s}")
    for name in ("formula", "xgboost"):
        m = h[name]
        print(f"{name:10s} {m['precision']:>10.3f} {m['recall']:>8.3f} "
              f"{m['f1']:>7.3f} {m['roc_auc']:>9.4f}")
    if "conformal" in r:
        c = r["conformal"]
        print(f"\n--- Conformal ---")
        print(f"methods used       : {c['methods_used']}")
        print(f"mean interval width: {c['mean_interval_width']}")
        print(f"empirical coverage : {c['empirical_coverage']:.1%} "
              f"(target {c['target_coverage']:.0%}, calibration n={c['calibration_size']})")
    print()


def main() -> None:
    logging.basicConfig(level=logging.WARNING, format="%(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    res = run(args.n, verbose=not args.json)
    if args.json:
        print(json.dumps(res, indent=2, default=str))


if __name__ == "__main__":
    main()
