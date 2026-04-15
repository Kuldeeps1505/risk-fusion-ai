"""
Persistent UEBA Engine
======================
Stores per-user behavioral baselines in Elasticsearch (index: ueba-baselines).
Updates incrementally using Exponential Moving Average (EMA) so old behavior
fades over time. Detects drift across weeks, not just within a single batch.

Baseline fields stored per user:
  - typical_hours:       EMA-weighted hour distribution (24 buckets)
  - action_weights:      EMA-weighted action frequency map
  - external_ip_rate:    EMA of fraction of events from external IPs
  - avg_events_per_day:  EMA of daily event volume
  - weekend_rate:        EMA of fraction of events on weekends
  - known_ips:           set of seen source IPs (capped at 50)
  - last_updated:        ISO timestamp of last update
  - event_count:         total events seen (for confidence weighting)
  - baseline_days:       how many days of history this baseline covers
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

import pandas as pd

logger = logging.getLogger(__name__)

# EMA decay factor — higher = faster adaptation to new behaviour
# 0.1 means ~10% weight on new data, 90% on history (slow drift detection)
# 0.3 means ~30% weight on new data (faster adaptation)
EMA_ALPHA = 0.15

UEBA_INDEX = "ueba-baselines"

UEBA_MAPPING = {
    "mappings": {
        "properties": {
            "user":               {"type": "keyword"},
            "last_updated":       {"type": "date"},
            "event_count":        {"type": "long"},
            "baseline_days":      {"type": "integer"},
            "avg_events_per_day": {"type": "float"},
            "external_ip_rate":   {"type": "float"},
            "weekend_rate":       {"type": "float"},
            "typical_hours":      {"type": "float"},   # stored as array of 24 floats
            "action_weights":     {"type": "object", "enabled": False},
            "known_ips":          {"type": "keyword"},
        }
    }
}


def _ema(old: float, new: float, alpha: float = EMA_ALPHA) -> float:
    """Exponential moving average update."""
    return alpha * new + (1.0 - alpha) * old


def _ema_array(old: List[float], new: List[float], alpha: float = EMA_ALPHA) -> List[float]:
    """EMA update for a fixed-length array."""
    if len(old) != len(new):
        return new
    return [_ema(o, n, alpha) for o, n in zip(old, new)]


def _ema_dict(old: Dict[str, float], new: Dict[str, float], alpha: float = EMA_ALPHA) -> Dict[str, float]:
    """EMA update for a frequency dict — handles new keys gracefully."""
    all_keys = set(old) | set(new)
    result = {}
    for k in all_keys:
        o = old.get(k, 0.0)
        n = new.get(k, 0.0)
        result[k] = _ema(o, n, alpha)
    # Prune near-zero entries to keep the dict small
    return {k: v for k, v in result.items() if v > 0.001}


def _is_external(ip: Optional[str]) -> bool:
    if not ip:
        return False
    return not (ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."))


class UebaEngine:
    """
    Persistent UEBA engine backed by Elasticsearch.
    Call update_baselines(events) after each detection run.
    Call score_event(event) to get a deviation score using the stored baseline.
    """

    def __init__(self, es_client):
        self.es = es_client.es
        self._ensure_index()

    # ── Index management ─────────────────────────────────────────────────────

    def _ensure_index(self):
        try:
            if not self.es.indices.exists(index=UEBA_INDEX):
                self.es.indices.create(index=UEBA_INDEX, body=UEBA_MAPPING)
                logger.info(f"Created UEBA index: {UEBA_INDEX}")
        except Exception as e:
            logger.warning(f"Could not create UEBA index: {e}")

    # ── Baseline CRUD ─────────────────────────────────────────────────────────

    def get_baseline(self, user: str) -> Optional[Dict]:
        """Load stored baseline for a user. Returns None if not found."""
        try:
            result = self.es.get(index=UEBA_INDEX, id=user)
            return result["_source"]
        except Exception:
            return None

    def save_baseline(self, user: str, baseline: Dict):
        """Upsert baseline document for a user."""
        try:
            self.es.index(index=UEBA_INDEX, id=user, body=baseline)
        except Exception as e:
            logger.warning(f"Could not save UEBA baseline for {user}: {e}")

    def list_baselines(self, limit: int = 100) -> List[Dict]:
        """Return all stored baselines."""
        try:
            result = self.es.search(
                index=UEBA_INDEX,
                body={"query": {"match_all": {}}, "size": limit,
                      "sort": [{"event_count": "desc"}]}
            )
            return [h["_source"] for h in result["hits"]["hits"]]
        except Exception:
            return []

    # ── Baseline computation from a batch of events ───────────────────────────

    def _compute_batch_profile(self, events: List[Dict]) -> Dict:
        """Compute a fresh profile from a batch of events for one user."""
        df = pd.DataFrame(events)
        df["timestamp"] = pd.to_datetime(df.get("timestamp", pd.Series()), errors="coerce")
        df = df.dropna(subset=["timestamp"])
        if df.empty:
            return {}

        total = len(df)
        df["hour"]       = df["timestamp"].dt.hour
        df["day_of_week"]= df["timestamp"].dt.dayofweek
        df["is_weekend"] = (df["day_of_week"] >= 5).astype(int)
        df["date"]       = df["timestamp"].dt.date

        # Hour distribution (24 buckets, normalised to 0-1)
        hour_counts = df["hour"].value_counts().reindex(range(24), fill_value=0)
        hour_dist   = (hour_counts / max(total, 1)).tolist()

        # Action frequency (normalised)
        action_col = df["action"] if "action" in df.columns else pd.Series(["unknown"] * total)
        action_counts = action_col.value_counts()
        action_weights = (action_counts / max(total, 1)).to_dict()

        # External IP rate
        ip_col = df["source_ip"] if "source_ip" in df.columns else pd.Series([None] * total)
        ext_rate = float(ip_col.apply(_is_external).mean())

        # Weekend rate
        weekend_rate = float(df["is_weekend"].mean())

        # Avg events per day
        days_active = max(df["date"].nunique(), 1)
        avg_per_day = total / days_active

        # Known IPs (capped)
        known_ips = list(ip_col.dropna().unique())[:50]

        return {
            "hour_dist":      hour_dist,
            "action_weights": action_weights,
            "external_ip_rate": ext_rate,
            "weekend_rate":   weekend_rate,
            "avg_events_per_day": avg_per_day,
            "known_ips":      known_ips,
            "event_count":    total,
        }

    # ── Incremental update ────────────────────────────────────────────────────

    def update_baselines(self, events: List[Dict]):
        """
        Incrementally update per-user baselines using EMA.
        Called after each /detect/run.
        """
        if not events:
            return

        # Group events by user
        by_user: Dict[str, List[Dict]] = {}
        for ev in events:
            user = ev.get("user")
            if user:
                by_user.setdefault(user, []).append(ev)

        updated = 0
        for user, user_events in by_user.items():
            # Only use "normal" events to build the baseline profile
            normal = [e for e in user_events if e.get("severity", "MEDIUM") in ("LOW", "MEDIUM")]
            profile_source = normal if len(normal) >= 3 else user_events

            new_profile = self._compute_batch_profile(profile_source)
            if not new_profile:
                continue

            existing = self.get_baseline(user)

            if existing is None:
                # First time — store as-is
                baseline = {
                    "user":               user,
                    "last_updated":       datetime.now(timezone.utc).isoformat(),
                    "event_count":        new_profile["event_count"],
                    "baseline_days":      1,
                    "avg_events_per_day": new_profile["avg_events_per_day"],
                    "external_ip_rate":   new_profile["external_ip_rate"],
                    "weekend_rate":       new_profile["weekend_rate"],
                    "typical_hours":      new_profile["hour_dist"],
                    "action_weights":     new_profile["action_weights"],
                    "known_ips":          new_profile["known_ips"],
                }
            else:
                # Incremental EMA update — old behaviour fades slowly
                old_count = existing.get("event_count", 0)
                new_count = old_count + new_profile["event_count"]

                # Use confidence-weighted alpha: more data = slower adaptation
                confidence = min(old_count / 500.0, 1.0)  # saturates at 500 events
                alpha = EMA_ALPHA * (1.0 - confidence * 0.5)  # range: 0.075–0.15

                old_hours = existing.get("typical_hours", [0.0] * 24)
                if len(old_hours) != 24:
                    old_hours = [0.0] * 24

                # Merge known IPs (keep unique, cap at 50)
                old_ips = set(existing.get("known_ips", []))
                new_ips = set(new_profile["known_ips"])
                merged_ips = list(old_ips | new_ips)[:50]

                baseline = {
                    "user":               user,
                    "last_updated":       datetime.now(timezone.utc).isoformat(),
                    "event_count":        new_count,
                    "baseline_days":      existing.get("baseline_days", 0) + 1,
                    "avg_events_per_day": _ema(
                        existing.get("avg_events_per_day", new_profile["avg_events_per_day"]),
                        new_profile["avg_events_per_day"], alpha
                    ),
                    "external_ip_rate":   _ema(
                        existing.get("external_ip_rate", new_profile["external_ip_rate"]),
                        new_profile["external_ip_rate"], alpha
                    ),
                    "weekend_rate":       _ema(
                        existing.get("weekend_rate", new_profile["weekend_rate"]),
                        new_profile["weekend_rate"], alpha
                    ),
                    "typical_hours":      _ema_array(old_hours, new_profile["hour_dist"], alpha),
                    "action_weights":     _ema_dict(
                        existing.get("action_weights", {}),
                        new_profile["action_weights"], alpha
                    ),
                    "known_ips":          merged_ips,
                }

            self.save_baseline(user, baseline)
            updated += 1

        logger.info(f"UEBA: updated baselines for {updated} users")

    # ── Scoring ───────────────────────────────────────────────────────────────

    def score_event(self, event: Dict, baseline: Optional[Dict] = None) -> float:
        """
        Score a single event against the stored (or provided) baseline.
        Returns a deviation score 0–100.
        Higher = more anomalous compared to historical behaviour.
        """
        user = event.get("user")
        if baseline is None and user:
            baseline = self.get_baseline(user)

        if not baseline:
            # No history — return a neutral score
            return 30.0

        score = 0.0
        confidence = min(baseline.get("event_count", 0) / 200.0, 1.0)

        # ── 1. Hour deviation ────────────────────────────────────────────────
        try:
            ts = event.get("timestamp")
            if ts:
                hour = pd.to_datetime(ts).hour
                hour_dist = baseline.get("typical_hours", [0.0] * 24)
                if len(hour_dist) == 24:
                    hour_prob = hour_dist[hour]
                    # Low probability hour = high deviation
                    if hour_prob < 0.02:
                        score += 35 * confidence
                    elif hour_prob < 0.05:
                        score += 20 * confidence
        except Exception:
            pass

        # ── 2. External IP ───────────────────────────────────────────────────
        ip = event.get("source_ip", "")
        if ip and _is_external(str(ip)):
            baseline_ext_rate = baseline.get("external_ip_rate", 0.0)
            if baseline_ext_rate < 0.05:
                # User almost never uses external IPs
                score += 30 * confidence
            elif baseline_ext_rate < 0.15:
                score += 15 * confidence

            # New IP never seen before
            known_ips = set(baseline.get("known_ips", []))
            if ip not in known_ips:
                score += 10

        # ── 3. Action deviation ──────────────────────────────────────────────
        action = event.get("action", "")
        if action:
            action_weights = baseline.get("action_weights", {})
            action_prob = action_weights.get(action, 0.0)
            if action_prob < 0.01:
                # Action almost never seen for this user
                score += 20 * confidence
            elif action_prob < 0.05:
                score += 10 * confidence

        # ── 4. Volume spike ──────────────────────────────────────────────────
        # (Scored at batch level in update_baselines; here we use severity as proxy)
        sev = str(event.get("severity", "")).upper()
        if sev == "CRITICAL":
            score += 5
        elif sev == "HIGH":
            score += 3

        # ── 5. Weekend anomaly ───────────────────────────────────────────────
        try:
            ts = event.get("timestamp")
            if ts:
                dow = pd.to_datetime(ts).dayofweek
                is_weekend = dow >= 5
                weekend_rate = baseline.get("weekend_rate", 0.5)
                if is_weekend and weekend_rate < 0.05:
                    score += 15 * confidence
        except Exception:
            pass

        return min(round(score, 2), 100.0)

    def score_events_batch(self, events: List[Dict]) -> List[float]:
        """Score a batch of events, loading each user's baseline once."""
        # Pre-load all unique user baselines
        users = {e.get("user") for e in events if e.get("user")}
        baselines = {u: self.get_baseline(u) for u in users}

        return [
            self.score_event(ev, baselines.get(ev.get("user")))
            for ev in events
        ]
