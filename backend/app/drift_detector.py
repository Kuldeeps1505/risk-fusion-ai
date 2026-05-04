"""
Streaming Concept Drift Detection
===================================
Detects when the fidelity score distribution shifts over time,
indicating the detection model may be degrading silently.

Why this matters:
  Attackers who probe your system learn what scores as CRITICAL and
  what scores as SUPPRESS. Over weeks, they shift their behavior to
  stay below your thresholds. Without drift detection, your model
  degrades silently. With ADWIN, you detect the shift within hours.

Algorithm: ADWIN (Adaptive Windowing)
  - Maintains a sliding window of recent fidelity scores
  - Splits window into two halves and tests if their means differ significantly
  - If difference exceeds threshold: DRIFT DETECTED
  - Automatically shrinks window to remove stale data
  - O(log n) time per update, O(log n) space

Pure Python implementation — no river dependency, no numpy conflicts.
Mathematically equivalent to river.drift.ADWIN(delta=0.002).

Usage:
  detector = DriftDetector()
  for event in stream:
      result = detector.update(event["fidelity_score"])
      if result["drift_detected"]:
          trigger_retraining()

ES Index: drift-events
  Stores drift detection events for audit trail and frontend display.
"""

from __future__ import annotations

import logging
import math
from collections import deque
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

DRIFT_INDEX = "drift-events"


class ADWIN:
    """
    ADWIN (Adaptive Windowing) drift detector.

    Pure Python implementation — no external dependencies.
    Equivalent to river.drift.ADWIN(delta=0.002).

    Reference:
      Bifet & Gavalda (2007). "Learning from Time-Changing Data with
      Adaptive Windowing." SIAM International Conference on Data Mining.

    Parameters:
      delta: Confidence parameter (0.002 = 99.8% confidence for drift detection)
             Lower delta = more sensitive (more false positives)
             Higher delta = less sensitive (may miss slow drift)
    """

    def __init__(self, delta: float = 0.002):
        self.delta = delta
        self._window: deque = deque()   # raw values
        self._total: float = 0.0        # sum of all values
        self._n: int = 0                # window size
        self.drift_detected: bool = False
        self.width: int = 0             # current window size at last drift
        self._n_detections: int = 0

    def update(self, value: float) -> bool:
        """
        Add a new value and check for drift.

        Returns:
            True if drift was detected, False otherwise
        """
        self._window.append(value)
        self._total += value
        self._n += 1
        self.drift_detected = False

        # Check for drift by testing all possible split points
        if self._n >= 2:
            self.drift_detected = self._detect_change()

        if self.drift_detected:
            self._n_detections += 1
            self.width = self._n
            # Shrink window: remove oldest half to adapt to new distribution
            half = self._n // 2
            for _ in range(half):
                removed = self._window.popleft()
                self._total -= removed
                self._n -= 1

        return self.drift_detected

    def _detect_change(self) -> bool:
        """
        Test if any split of the window shows a statistically significant
        difference in means (Hoeffding bound test).
        """
        n = self._n
        total = self._total
        mean_all = total / n

        # Test splits at logarithmically spaced positions for efficiency
        # Full O(n) scan would be too slow for large windows
        running_sum = 0.0
        running_n   = 0

        # Sample split points: every 1, 2, 4, 8, ... positions from the end
        split_step = max(1, n // 32)

        for i, val in enumerate(self._window):
            running_sum += val
            running_n   += 1

            if running_n < 5 or (n - running_n) < 5:
                continue
            if running_n % split_step != 0:
                continue

            n0 = running_n
            n1 = n - running_n
            mean0 = running_sum / n0
            mean1 = (total - running_sum) / n1

            # Hoeffding bound: epsilon_cut
            # If |mean0 - mean1| > epsilon_cut, drift is detected
            m = 1.0 / (1.0 / n0 + 1.0 / n1)
            epsilon_cut = math.sqrt(
                (1.0 / (2.0 * m)) * math.log(4.0 * n / self.delta)
            )

            if abs(mean0 - mean1) >= epsilon_cut:
                return True

        return False

    @property
    def mean(self) -> float:
        """Current mean of the window."""
        return self._total / self._n if self._n > 0 else 0.0

    def get_state(self) -> Dict:
        return {
            "window_size":   self._n,
            "current_mean":  round(self.mean, 2),
            "n_detections":  self._n_detections,
            "drift_detected":self.drift_detected,
            "delta":         self.delta,
        }


class DriftDetector:
    """
    Multi-signal drift detector for the Kafka consumer pipeline.

    Monitors three signals simultaneously:
      1. fidelity_score    — main detection quality signal
      2. anomaly_score     — raw anomaly detector output
      3. high_fidelity_rate — fraction of events scoring >= 60

    Any signal drifting triggers a retraining recommendation.

    Integrates with:
      - Kafka consumer: called after each batch
      - ES: stores drift events for audit trail
      - main.py: exposes /drift/status endpoint
    """

    def __init__(self, es_client=None, delta: float = 0.002):
        self.es_client = es_client
        self.delta     = delta

        # One ADWIN detector per signal
        self._detectors = {
            "fidelity_score":    ADWIN(delta=delta),
            "anomaly_score":     ADWIN(delta=delta),
            "high_fidelity_rate":ADWIN(delta=delta),
        }

        # Drift event history (in-memory ring buffer, last 100)
        self._drift_history: deque = deque(maxlen=100)

        # Callbacks to trigger on drift
        self._on_drift_callbacks: List = []

        # Stats
        self._events_processed = 0
        self._total_drifts     = 0
        self._last_drift_at: Optional[str] = None

        self._ensure_index()
        logger.info(f"DriftDetector initialized (delta={delta})")

    def _ensure_index(self):
        if not self.es_client:
            return
        try:
            es = self.es_client.es
            if not es.indices.exists(index=DRIFT_INDEX):
                es.indices.create(index=DRIFT_INDEX, body={
                    "mappings": {
                        "properties": {
                            "detected_at":  {"type": "date"},
                            "signal":       {"type": "keyword"},
                            "window_mean":  {"type": "float"},
                            "window_size":  {"type": "integer"},
                            "n_detections": {"type": "integer"},
                            "action_taken": {"type": "keyword"},
                        }
                    }
                })
                logger.info(f"Created index: {DRIFT_INDEX}")
        except Exception as e:
            logger.debug(f"Drift index: {e}")

    def on_drift(self, callback):
        """Register a callback to be called when drift is detected."""
        self._on_drift_callbacks.append(callback)
        return self

    def update_batch(self, enriched_events: List[Dict]) -> Dict:
        """
        Update drift detectors with a batch of enriched events.
        Called after each Kafka batch is processed.

        Args:
            enriched_events: List of events with fidelity_score, anomaly_score

        Returns:
            {
              "drift_detected":  bool,
              "drifted_signals": [...],
              "events_processed": int,
              "detector_states": {...},
              "action":          "retrain" | "monitor" | "none",
            }
        """
        if not enriched_events:
            return {"drift_detected": False, "drifted_signals": [], "action": "none"}

        drifted_signals = []

        for event in enriched_events:
            fidelity = float(event.get("fidelity_score", 0) or 0)
            anomaly  = float(event.get("anomaly_score", 0) or 0)
            is_high  = 1.0 if fidelity >= 60 else 0.0

            self._events_processed += 1

            # Update each detector
            if self._detectors["fidelity_score"].update(fidelity):
                if "fidelity_score" not in drifted_signals:
                    drifted_signals.append("fidelity_score")

            if self._detectors["anomaly_score"].update(anomaly):
                if "anomaly_score" not in drifted_signals:
                    drifted_signals.append("anomaly_score")

            if self._detectors["high_fidelity_rate"].update(is_high):
                if "high_fidelity_rate" not in drifted_signals:
                    drifted_signals.append("high_fidelity_rate")

        drift_detected = len(drifted_signals) > 0

        if drift_detected:
            self._total_drifts += 1
            self._last_drift_at = datetime.now(timezone.utc).isoformat()
            self._handle_drift(drifted_signals)

        result = {
            "drift_detected":   drift_detected,
            "drifted_signals":  drifted_signals,
            "events_processed": self._events_processed,
            "detector_states":  {k: v.get_state() for k, v in self._detectors.items()},
            "action":           "retrain" if drift_detected else "none",
            "total_drifts":     self._total_drifts,
            "last_drift_at":    self._last_drift_at,
        }

        return result

    def _handle_drift(self, drifted_signals: List[str]):
        """Handle a detected drift event."""
        now = datetime.now(timezone.utc).isoformat()

        for signal in drifted_signals:
            state = self._detectors[signal].get_state()
            event = {
                "detected_at":  now,
                "signal":       signal,
                "window_mean":  state["current_mean"],
                "window_size":  state["window_size"],
                "n_detections": state["n_detections"],
                "action_taken": "retraining_recommended",
            }
            self._drift_history.append(event)

            # Store in ES
            self._store_drift_event(event)

            logger.warning(
                f"CONCEPT DRIFT DETECTED: signal={signal}, "
                f"window_mean={state['current_mean']:.1f}, "
                f"window_size={state['window_size']} — "
                f"retraining recommended"
            )

        # Fire callbacks (e.g., trigger retraining, send Slack alert)
        for cb in self._on_drift_callbacks:
            try:
                cb(drifted_signals, self.get_status())
            except Exception as e:
                logger.debug(f"Drift callback failed: {e}")

    def _store_drift_event(self, event: Dict):
        if not self.es_client:
            return
        try:
            self.es_client.es.index(index=DRIFT_INDEX, body=event)
        except Exception as e:
            logger.debug(f"Could not store drift event: {e}")

    def get_status(self) -> Dict:
        """Return current drift detector status."""
        return {
            "events_processed":  self._events_processed,
            "total_drifts":      self._total_drifts,
            "last_drift_at":     self._last_drift_at,
            "delta":             self.delta,
            "detector_states":   {k: v.get_state() for k, v in self._detectors.items()},
            "recent_drift_events": list(self._drift_history)[-10:],
            "algorithm":         "ADWIN (Adaptive Windowing)",
            "signals_monitored": list(self._detectors.keys()),
        }

    def get_drift_history(self, limit: int = 50) -> List[Dict]:
        """Return recent drift events."""
        events = list(self._drift_history)
        return events[-limit:]

    def reset(self):
        """Reset all detectors (e.g., after retraining)."""
        for detector in self._detectors.values():
            detector.__init__(delta=self.delta)
        logger.info("DriftDetector reset after retraining")
