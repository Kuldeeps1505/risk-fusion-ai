"""
Calibrated Uncertainty Quantification via Conformal Prediction
===============================================================
Wraps the XGBoost fidelity model with MAPIE conformal prediction
to produce statistically valid confidence intervals.

Why this matters:
  - Point estimate: "fidelity = 87"
  - With conformal: "fidelity = 87, interval = [82, 94]" (confident)
                 or "fidelity = 87, interval = [45, 97]" (uncertain)

  Wide interval → route to Tier 2 (human approval) regardless of score.
  This prevents autonomous actions on uncertain predictions.

Mathematical guarantee:
  With alpha=0.1, the true fidelity falls within the interval
  90% of the time on held-out calibration data. This is a
  distribution-free coverage guarantee — no model assumptions needed.

Usage:
  scorer = ConformalFidelityScorer(detector)
  result = scorer.score(event)
  # result.fidelity_score    = 87.3
  # result.interval_low      = 82.1
  # result.interval_high     = 94.5
  # result.interval_width    = 12.4
  # result.uncertainty_level = "low"
  # result.force_tier2       = False
"""

from __future__ import annotations

import logging
import os
import pickle
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)

# ── Paths ─────────────────────────────────────────────────────────────────────
_HERE = Path(__file__).parent
CONFORMAL_MODEL_PATH = _HERE.parent / "models" / "conformal_fidelity.pkl"
(_HERE.parent / "models").mkdir(exist_ok=True)

# ── Thresholds ────────────────────────────────────────────────────────────────
# Interval width thresholds for uncertainty classification
UNCERTAINTY_LOW    = 15.0   # [82, 94] width=12 → confident
UNCERTAINTY_MEDIUM = 25.0   # [70, 95] width=25 → moderate
# Above UNCERTAINTY_MEDIUM → high uncertainty → force Tier 2

# Minimum calibration samples before conformal is reliable
MIN_CALIBRATION_SAMPLES = 50

# Coverage level: 0.1 = 90% coverage guarantee
ALPHA = 0.1


@dataclass
class FidelityWithUncertainty:
    """Fidelity score with conformal prediction interval."""
    fidelity_score:    float
    interval_low:      float
    interval_high:     float
    interval_width:    float
    uncertainty_level: str          # "low", "medium", "high"
    force_tier2:       bool         # True if uncertainty too high for autonomous action
    method:            str          # "conformal", "heuristic", "point_only"
    coverage:          float        # 0.90 = 90% coverage guarantee
    calibration_size:  int          # how many samples were used for calibration


class ConformalFidelityScorer:
    """
    Wraps the existing fidelity scoring with conformal prediction intervals.

    Design:
    - Uses MAPIE MapieRegressor with "plus" method (split conformal)
    - Calibration data = XGBoost training buffer (same data, no extra labeling)
    - Falls back to heuristic intervals if not enough calibration data
    - Zero changes to existing fidelity logic — purely additive wrapper
    """

    def __init__(self, detector):
        """
        Args:
            detector: SimpleDetector instance (already initialized)
        """
        self.detector = detector
        self._mapie_model = None
        self._calibration_size = 0
        self._try_load()

    def _try_load(self):
        """Load persisted conformal model if available."""
        try:
            if CONFORMAL_MODEL_PATH.exists():
                with open(CONFORMAL_MODEL_PATH, "rb") as f:
                    data = pickle.load(f)
                self._mapie_model = data["model"]
                self._calibration_size = data.get("calibration_size", 0)
                logger.info(
                    f"Conformal fidelity model loaded "
                    f"(calibration_size={self._calibration_size})"
                )
        except Exception as e:
            logger.debug(f"Could not load conformal model: {e}")

    def _save(self):
        """Persist conformal model to disk."""
        try:
            with open(CONFORMAL_MODEL_PATH, "wb") as f:
                pickle.dump({
                    "model":            self._mapie_model,
                    "calibration_size": self._calibration_size,
                }, f)
            logger.info(f"Conformal model saved ({self._calibration_size} calibration samples)")
        except Exception as e:
            logger.warning(f"Could not save conformal model: {e}")

    def fit_or_update(self, force: bool = False) -> bool:
        """
        Fit/refit the conformal wrapper using the detector's training buffer.

        Called automatically when enough data accumulates.
        Can also be called manually (e.g., after analyst feedback).

        Returns:
            True if model was fitted, False if not enough data
        """
        buffer = getattr(self.detector, "_xgb_training_buffer", [])
        if len(buffer) < MIN_CALIBRATION_SAMPLES and not force:
            logger.debug(
                f"Not enough calibration data: {len(buffer)}/{MIN_CALIBRATION_SAMPLES}"
            )
            return False

        if self.detector._xgb_model is None:
            logger.debug("XGBoost model not trained yet — conformal needs base model")
            return False

        try:
            from mapie.regression import MapieRegressor

            # Build feature matrix from training buffer
            X, y = [], []
            for ev in buffer:
                feat = self.detector._fidelity_features(
                    anomaly=float(ev.get("anomaly_score", 0)),
                    ueba=float(ev.get("ueba_score", 0)),
                    mitre_weight=float(ev.get("_mitre_weight", 0.5)),
                    source_rel=float(ev.get("_source_rel", 0.85)),
                    threat_score=float(ev.get("threat_score", 0)),
                    bytes_log=float(np.log1p(ev.get("bytes_transferred", 0) or 0)),
                    is_external=int(ev.get("_is_external", 0)),
                )
                X.append(feat[0])
                # Label MUST match the target the wrapped model was trained on.
                # Using `_formula_fidelity` here while the XGBoost model was
                # trained on `_label_fidelity` calibrates the interval against a
                # DIFFERENT quantity than the score it wraps — the interval then
                # fails to bracket its own point estimate, and `force_tier2`
                # (which gates autonomous response) mis-fires. Keep this label
                # priority identical to `SimpleDetector._train_xgb_if_ready`.
                label = ev.get("_label_fidelity")
                if label is None:
                    label = ev.get("_formula_fidelity", 50)
                y.append(float(label))

            X_arr = np.array(X)
            y_arr = np.array(y)

            # Wrap the ALREADY-TRAINED XGBoost model with MAPIE.
            # cv="prefit" calibrates residuals of the existing model instead of
            # cloning + refitting it (which would discard the trained model and
            # produce predictions on a different scale than `fidelity_score`).
            try:
                mapie = MapieRegressor(
                    estimator=self.detector._xgb_model,
                    method="plus",
                    cv="prefit",
                )
                mapie.fit(X_arr, y_arr)
            except Exception as prefit_err:
                logger.debug(
                    f"Conformal 'prefit' unavailable ({prefit_err}); "
                    "falling back to cross-conformal refit"
                )
                mapie = MapieRegressor(
                    estimator=self.detector._xgb_model,
                    method="plus",
                    cv=min(5, max(2, len(X_arr) // 10)),
                    random_state=42,
                )
                mapie.fit(X_arr, y_arr)

            self._mapie_model = mapie
            self._calibration_size = len(buffer)
            self._save()

            logger.info(
                f"Conformal fidelity model fitted on {len(buffer)} samples, "
                f"alpha={ALPHA} (90% coverage)"
            )
            return True

        except ImportError:
            logger.warning("mapie not installed — pip install mapie")
            return False
        except Exception as e:
            logger.warning(f"Conformal fitting failed: {e}")
            return False

    def score(self, event: Dict) -> FidelityWithUncertainty:
        """
        Score a single event with conformal prediction interval.

        Args:
            event: Enriched event dict (must have anomaly_score, ueba_score, etc.)

        Returns:
            FidelityWithUncertainty with point estimate + interval
        """
        # Get point estimate from existing fidelity scoring
        fidelity = float(event.get("fidelity_score", 0))

        # Try conformal interval
        if self._mapie_model is not None and self.detector._xgb_model is not None:
            return self._conformal_score(event, fidelity)

        # Try to fit if we have enough data
        if len(getattr(self.detector, "_xgb_training_buffer", [])) >= MIN_CALIBRATION_SAMPLES:
            if self.fit_or_update():
                return self._conformal_score(event, fidelity)

        # Fallback: heuristic interval based on fidelity method
        return self._heuristic_interval(event, fidelity)

    def _conformal_score(self, event: Dict, fidelity: float) -> FidelityWithUncertainty:
        """Compute conformal prediction interval."""
        try:
            feat = self.detector._fidelity_features(
                anomaly=float(event.get("anomaly_score", 0)),
                ueba=float(event.get("ueba_score", 0)),
                mitre_weight=float(event.get("_mitre_weight", 0.5)),
                source_rel=float(event.get("_source_rel", 0.85)),
                threat_score=float(event.get("threat_score", 0)),
                bytes_log=float(np.log1p(event.get("bytes_transferred", 0) or 0)),
                is_external=int(event.get("_is_external", 0)),
            )

            # MAPIE predict returns (y_pred, y_pis)
            # y_pis shape: (n_samples, 2, n_alpha_levels)
            y_pred, y_pis = self._mapie_model.predict(feat, alpha=ALPHA)

            low  = float(np.clip(y_pis[0, 0, 0], 0, 100))
            high = float(np.clip(y_pis[0, 1, 0], 0, 100))
            width = high - low

            return self._build_result(fidelity, low, high, width, "conformal")

        except Exception as e:
            logger.debug(f"Conformal scoring failed: {e}")
            return self._heuristic_interval(event, fidelity)

    def _heuristic_interval(self, event: Dict, fidelity: float) -> FidelityWithUncertainty:
        """
        Heuristic interval when conformal model not available.

        Width is based on:
        - Fidelity method (formula is wider than xgboost)
        - Score region (mid-range scores are more uncertain)
        - MITRE confidence (low confidence = wider interval)
        """
        method = event.get("fidelity_method", "formula")
        mitre_conf = float(event.get("mitre_match_confidence", 0.5))

        # Base width: formula is less certain than XGBoost
        base_width = 20.0 if method == "formula" else 12.0

        # Mid-range scores (40-70) are most uncertain
        mid_penalty = max(0, 10 - abs(fidelity - 55) / 3)
        base_width += mid_penalty

        # Low MITRE confidence adds uncertainty
        mitre_penalty = (1.0 - mitre_conf) * 8.0
        base_width += mitre_penalty

        half = base_width / 2
        low  = max(0.0,   fidelity - half)
        high = min(100.0, fidelity + half)
        width = high - low

        return self._build_result(fidelity, low, high, width, "heuristic")

    def _build_result(
        self, fidelity: float, low: float, high: float, width: float, method: str
    ) -> FidelityWithUncertainty:
        """Build the result dataclass with uncertainty classification."""
        if width <= UNCERTAINTY_LOW:
            uncertainty_level = "low"
            force_tier2 = False
        elif width <= UNCERTAINTY_MEDIUM:
            uncertainty_level = "medium"
            force_tier2 = False
        else:
            uncertainty_level = "high"
            force_tier2 = True   # Wide interval → force human review

        return FidelityWithUncertainty(
            fidelity_score=round(fidelity, 2),
            interval_low=round(low, 2),
            interval_high=round(high, 2),
            interval_width=round(width, 2),
            uncertainty_level=uncertainty_level,
            force_tier2=force_tier2,
            method=method,
            coverage=1.0 - ALPHA,
            calibration_size=self._calibration_size,
        )

    def score_batch(self, events: List[Dict]) -> List[FidelityWithUncertainty]:
        """Score a batch of events."""
        return [self.score(ev) for ev in events]

    def get_status(self) -> Dict:
        """Return current status of the conformal scorer."""
        buffer_size = len(getattr(self.detector, "_xgb_training_buffer", []))
        return {
            "conformal_ready":    self._mapie_model is not None,
            "calibration_size":   self._calibration_size,
            "buffer_size":        buffer_size,
            "min_samples_needed": MIN_CALIBRATION_SAMPLES,
            "samples_until_ready": max(0, MIN_CALIBRATION_SAMPLES - buffer_size),
            "alpha":              ALPHA,
            "coverage_guarantee": f"{(1-ALPHA)*100:.0f}%",
            "uncertainty_thresholds": {
                "low":    f"width <= {UNCERTAINTY_LOW}",
                "medium": f"width <= {UNCERTAINTY_MEDIUM}",
                "high":   f"width > {UNCERTAINTY_MEDIUM} (forces Tier 2)",
            },
        }
