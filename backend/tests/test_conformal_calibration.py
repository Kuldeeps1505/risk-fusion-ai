"""
Regression tests for conformal fidelity calibration.

Guards a real bug that shipped: `ConformalFidelityScorer.fit_or_update` built
its calibration target from `_formula_fidelity` while the wrapped XGBoost model
was trained on `_label_fidelity`. The interval then described a *different*
quantity than the score it wrapped — it failed to bracket its own point
estimate, and empirical coverage collapsed to ~2% against a 90% target.

Because `force_tier2` (which gates autonomous response) keys off the interval
width, this silently mis-gated the safety tier. These tests keep it fixed.
"""

import random

import pytest

pytest.importorskip("xgboost", reason="XGBoost required for conformal calibration")
pytest.importorskip("mapie", reason="MAPIE required for conformal calibration")

from benchmarks.bootstrap_models import (  # noqa: E402
    make_labeled_dataset,
    ATTACK_TARGET_RANGE,
    BENIGN_TARGET_RANGE,
)
from app.detection import SimpleDetector  # noqa: E402


@pytest.fixture(scope="module")
def bootstrapped():
    """Train XGBoost on ground-truth labels and fit the conformal predictor."""
    events, truth = make_labeled_dataset(700, seed=5)
    split = 500
    det = SimpleDetector()
    det.enrich_events([dict(e) for e in events[:split]])

    rnd = random.Random(3)
    for row in det._xgb_training_buffer:
        y = truth.get(row.get("event_id"))
        if y is not None:
            lo, hi = ATTACK_TARGET_RANGE if y == 1 else BENIGN_TARGET_RANGE
            row["_label_fidelity"] = rnd.uniform(lo, hi)

    det._train_xgb_if_ready()
    # Capture label quality HERE: scoring the test split below calls
    # enrich_events, which appends unlabeled rows and re-trains, diluting the
    # ratio. That re-train is expected behaviour, not a bug.
    label_quality = dict(getattr(det, "_label_quality", {}))

    scorer = det._conformal_scorer
    assert det._xgb_model is not None, "XGBoost must train with >=100 buffered samples"
    assert scorer is not None and scorer.fit_or_update(force=True), "conformal must fit"

    scored = det.enrich_events([dict(e) for e in events[split:]])
    return det, scorer, scored, truth, label_quality


def test_xgboost_trains_on_strong_labels(bootstrapped):
    *_, label_quality = bootstrapped
    assert label_quality.get("strong_labels", 0) > 0, (
        "ground-truth labels must be used when present"
    )
    assert label_quality["strong_ratio"] == pytest.approx(1.0), (
        "at train time every buffered row carried a ground-truth label"
    )


def test_interval_brackets_its_own_point_estimate(bootstrapped):
    """The core invariant the original bug violated."""
    _, scorer, scored, _, _ = bootstrapped
    violations = []
    for e in scored[:150]:
        r = scorer.score(e)
        if r.method != "conformal":
            continue
        if not (r.interval_low <= r.fidelity_score <= r.interval_high):
            violations.append((r.fidelity_score, r.interval_low, r.interval_high))
    assert not violations, (
        f"{len(violations)} interval(s) did not contain their point estimate; "
        f"first: {violations[:3]}"
    )


def test_empirical_coverage_near_target(bootstrapped):
    """A 90% conformal interval should cover the truth ~90% of the time."""
    _, scorer, scored, truth, _ = bootstrapped
    mid = {1: sum(ATTACK_TARGET_RANGE) / 2, 0: sum(BENIGN_TARGET_RANGE) / 2}
    covered = total = 0
    for e in scored:
        r = scorer.score(e)
        if r.method != "conformal":
            continue
        total += 1
        if r.interval_low <= mid[truth[e["event_id"]]] <= r.interval_high:
            covered += 1
    assert total > 0, "conformal method should be in use after fitting"
    coverage = covered / total
    # Generous band: the guarantee is asymptotic and the label is a band midpoint.
    assert coverage >= 0.70, f"empirical coverage {coverage:.1%} far below 90% target"


def test_intervals_are_not_degenerate(bootstrapped):
    """Constant labels collapse residuals to zero-width intervals."""
    _, scorer, scored, _, _ = bootstrapped
    widths = [scorer.score(e).interval_width for e in scored[:100]]
    assert max(widths) > 1.0, "intervals collapsed to ~zero width"


if __name__ == "__main__":
    import sys
    sys.exit(pytest.main([__file__, "-v"]))
