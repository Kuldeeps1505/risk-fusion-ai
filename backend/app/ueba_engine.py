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
import math
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from scipy.stats import vonmises  # circular normal distribution for circadian modeling
from scipy.optimize import curve_fit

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
            "typical_hours":      {"type": "float"},
            # Upgrade 3: Circadian rhythm parameters
            "circadian_mu":       {"type": "float"},   # peak hour (0-24, circular)
            "circadian_kappa":    {"type": "float"},   # concentration (sharpness of peak)
            "circadian_fitted":   {"type": "boolean"}, # whether curve_fit succeeded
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


# ── Upgrade 3: Circadian Rhythm Modeling ─────────────────────────────────────

def _hour_to_radians(hour: float) -> float:
    """Convert hour (0-23) to radians on a circle (0 = midnight)."""
    return (hour / 24.0) * 2 * math.pi


def _radians_to_hour(rad: float) -> float:
    """Convert radians back to hour (0-23)."""
    return (rad / (2 * math.pi)) * 24.0


def _fit_circadian(hour_dist: List[float]) -> Tuple[float, float, bool]:
    """
    Fit a von Mises (circular normal) distribution to the hour distribution.

    von Mises is the circular equivalent of a Gaussian — perfect for modeling
    time-of-day patterns that wrap around midnight.

    Returns:
        mu:     peak hour in radians (convert with _radians_to_hour)
        kappa:  concentration parameter (higher = sharper peak, more predictable user)
        fitted: whether the fit succeeded
    """
    if len(hour_dist) != 24 or sum(hour_dist) < 0.001:
        return 0.0, 1.0, False

    # Build angle array for each hour
    angles = np.array([_hour_to_radians(h) for h in range(24)])
    weights = np.array(hour_dist, dtype=float)
    weights = weights / weights.sum()  # normalise

    # Weighted circular mean (mu)
    sin_mean = np.sum(weights * np.sin(angles))
    cos_mean = np.sum(weights * np.cos(angles))
    mu = math.atan2(sin_mean, cos_mean)

    # Resultant length R — measures concentration
    R = math.sqrt(sin_mean**2 + cos_mean**2)
    R = min(R, 0.9999)  # avoid division by zero

    # Approximate kappa from R (Mardia & Jupp approximation)
    if R < 0.53:
        kappa = 2 * R + R**3 + 5 * R**5 / 6
    elif R < 0.85:
        kappa = -0.4 + 1.39 * R + 0.43 / (1 - R)
    else:
        kappa = 1 / (R**3 - 4 * R**2 + 3 * R)

    kappa = max(0.1, min(kappa, 50.0))  # clamp to reasonable range
    return float(mu), float(kappa), True


def _circadian_score(event_hour: int, mu: float, kappa: float) -> float:
    """
    Score how anomalous an event's hour is given the user's circadian model.

    Uses the von Mises log-likelihood: events far from the peak (mu) with a
    sharp distribution (high kappa) score highest.

    Returns 0-100 (higher = more anomalous).
    """
    event_rad = _hour_to_radians(event_hour)
    # von Mises log-probability (unnormalised)
    log_prob = kappa * math.cos(event_rad - mu)
    # Maximum possible log_prob = kappa (at the peak)
    # Minimum ≈ -kappa (at the antipode)
    # Normalise to 0-1 where 1 = most anomalous
    anomaly_01 = (kappa - log_prob) / (2 * kappa + 1e-9)
    return float(min(anomaly_01 * 100, 100.0))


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

        # Upgrade 3: Fit circadian (von Mises) model to hour distribution
        circ_mu, circ_kappa, circ_fitted = _fit_circadian(hour_dist)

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
            "circadian_mu":   circ_mu,
            "circadian_kappa":circ_kappa,
            "circadian_fitted":circ_fitted,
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
                    "circadian_mu":       new_profile["circadian_mu"],
                    "circadian_kappa":    new_profile["circadian_kappa"],
                    "circadian_fitted":   new_profile["circadian_fitted"],
                    "action_weights":     new_profile["action_weights"],
                    "known_ips":          new_profile["known_ips"],
                }
            else:
                # Incremental EMA update — old behaviour fades slowly
                old_count = existing.get("event_count", 0)
                new_count = old_count + new_profile["event_count"]

                confidence = min(old_count / 500.0, 1.0)
                alpha = EMA_ALPHA * (1.0 - confidence * 0.5)

                old_hours = existing.get("typical_hours", [0.0] * 24)
                if len(old_hours) != 24:
                    old_hours = [0.0] * 24

                old_ips = set(existing.get("known_ips", []))
                new_ips = set(new_profile["known_ips"])
                merged_ips = list(old_ips | new_ips)[:50]

                # EMA-update the hour distribution, then refit circadian model
                new_hour_dist = _ema_array(old_hours, new_profile["hour_dist"], alpha)
                new_mu, new_kappa, new_fitted = _fit_circadian(new_hour_dist)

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
                    "typical_hours":      new_hour_dist,
                    "circadian_mu":       new_mu,
                    "circadian_kappa":    new_kappa,
                    "circadian_fitted":   new_fitted,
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

        # ── 1. Circadian rhythm deviation (Upgrade 3) ────────────────────────
        # Uses von Mises distribution instead of flat bucket comparison.
        # Detects micro-deviations: user always logs in 8:47-9:03am,
        # today logged in at 2:14am → high circadian score.
        try:
            ts = event.get("timestamp")
            if ts:
                hour = pd.to_datetime(ts).hour
                circ_fitted = baseline.get("circadian_fitted", False)
                circ_mu     = baseline.get("circadian_mu",    0.0)
                circ_kappa  = baseline.get("circadian_kappa", 1.0)

                if circ_fitted and circ_kappa > 0.5:
                    # Use circadian model — more precise than bucket lookup
                    circ_dev = _circadian_score(hour, circ_mu, circ_kappa)
                    # Scale: kappa > 5 = very predictable user, deviation matters more
                    weight = min(1.0, circ_kappa / 5.0)
                    score += circ_dev * 0.40 * confidence * weight

                    # Also store the peak hour for explainability
                    peak_hour = _radians_to_hour(circ_mu) % 24
                    event["_circadian_peak_hour"] = round(peak_hour, 1)
                    event["_circadian_deviation"] = round(circ_dev, 1)
                else:
                    # Fallback: flat bucket comparison (original logic)
                    hour_dist = baseline.get("typical_hours", [0.0] * 24)
                    if len(hour_dist) == 24:
                        hour_prob = hour_dist[hour]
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


# ===========================================================================
# Upgrade 6 — Peer Group UEBA
# ===========================================================================

PEER_GROUPS_INDEX = "ueba-peer-groups"

PEER_GROUPS_MAPPING = {
    "mappings": {
        "properties": {
            "cluster_id":        {"type": "integer"},
            "cluster_label":     {"type": "keyword"},
            "members":           {"type": "keyword"},
            "centroid_actions":  {"type": "object", "enabled": False},
            "centroid_ext_rate": {"type": "float"},
            "centroid_weekend":  {"type": "float"},
            "centroid_avg_events":{"type": "float"},
            "member_count":      {"type": "integer"},
            "last_updated":      {"type": "date"},
        }
    }
}


class PeerGroupUEBA:
    """
    Clusters users by behavioral similarity (k-means on action_weights)
    and scores each user's deviation from their peer group centroid.

    Catches slow-burn insiders: their own baseline adapts to gradual
    escalation, but they still deviate from peers doing similar jobs.

    Example: "john.doe accessed 3x more databases than all other
    finance analysts this week."
    """

    def __init__(self, es_client, ueba_engine: UebaEngine, n_clusters: int = 5):
        self.es           = es_client.es
        self.ueba_engine  = ueba_engine
        self.n_clusters   = n_clusters
        self._ensure_index()

    def _ensure_index(self):
        try:
            if not self.es.indices.exists(index=PEER_GROUPS_INDEX):
                self.es.indices.create(index=PEER_GROUPS_INDEX, body=PEER_GROUPS_MAPPING)
                logger.info(f"Created peer-groups index: {PEER_GROUPS_INDEX}")
        except Exception as e:
            logger.warning(f"Could not create peer-groups index: {e}")

    # ── Feature vector for clustering ─────────────────────────────────────────

    def _baseline_to_vector(self, baseline: Dict) -> np.ndarray:
        """
        Convert a user baseline to a fixed-length feature vector for k-means.
        Features: top-10 action weights + external_ip_rate + weekend_rate + avg_events_per_day
        """
        # All known actions (sorted for consistency)
        ALL_ACTIONS = [
            'failed_login', 'login', 'lateral_movement', 'privilege_escalation',
            'data_export', 'bulk_query', 'after_hours_login', 'unauthorized_access',
            'file_access', 'query_db',
        ]
        action_weights = baseline.get("action_weights", {})
        action_vec = np.array([float(action_weights.get(a, 0.0)) for a in ALL_ACTIONS])

        scalar_vec = np.array([
            float(baseline.get("external_ip_rate",   0.0)),
            float(baseline.get("weekend_rate",        0.0)),
            min(float(baseline.get("avg_events_per_day", 0.0)) / 100.0, 1.0),  # normalise
        ])

        return np.concatenate([action_vec, scalar_vec])

    # ── Cluster all users ─────────────────────────────────────────────────────

    def cluster_users(self) -> Dict:
        """
        Load all user baselines, run k-means, save cluster assignments.
        Returns: {cluster_id: {label, members, centroid}}
        """
        from sklearn.cluster import KMeans
        from sklearn.preprocessing import StandardScaler

        baselines = self.ueba_engine.list_baselines(limit=500)
        if len(baselines) < self.n_clusters:
            logger.info(f"PeerGroup: only {len(baselines)} users — skipping clustering (need ≥{self.n_clusters})")
            return {}

        users   = [b["user"] for b in baselines]
        vectors = np.array([self._baseline_to_vector(b) for b in baselines])

        # Standardise features
        scaler  = StandardScaler()
        X_scaled = scaler.fit_transform(vectors)

        # K-means clustering
        k = min(self.n_clusters, len(baselines))
        km = KMeans(n_clusters=k, random_state=42, n_init=10)
        labels = km.fit_predict(X_scaled)

        # Build cluster summaries
        clusters: Dict[int, Dict] = {}
        for cluster_id in range(k):
            mask    = labels == cluster_id
            members = [users[i] for i in range(len(users)) if mask[i]]
            centroid_scaled = km.cluster_centers_[cluster_id]
            centroid_raw    = scaler.inverse_transform([centroid_scaled])[0]

            ALL_ACTIONS = [
                'failed_login', 'login', 'lateral_movement', 'privilege_escalation',
                'data_export', 'bulk_query', 'after_hours_login', 'unauthorized_access',
                'file_access', 'query_db',
            ]
            centroid_actions = {a: round(float(centroid_raw[i]), 4) for i, a in enumerate(ALL_ACTIONS)}
            top_action = max(centroid_actions, key=centroid_actions.get)

            clusters[cluster_id] = {
                "cluster_id":         cluster_id,
                "cluster_label":      f"group-{cluster_id}-{top_action}",
                "members":            members,
                "centroid_actions":   centroid_actions,
                "centroid_ext_rate":  round(float(centroid_raw[10]), 4),
                "centroid_weekend":   round(float(centroid_raw[11]), 4),
                "centroid_avg_events":round(float(centroid_raw[12]) * 100, 1),
                "member_count":       len(members),
                "last_updated":       datetime.now(timezone.utc).isoformat(),
            }

            # Save to ES
            try:
                self.es.index(index=PEER_GROUPS_INDEX, id=str(cluster_id), body=clusters[cluster_id])
            except Exception as e:
                logger.warning(f"Could not save cluster {cluster_id}: {e}")

        logger.info(f"PeerGroup: clustered {len(users)} users into {k} groups")
        return clusters

    def get_user_cluster(self, username: str) -> Optional[Dict]:
        """Find which cluster a user belongs to."""
        try:
            result = self.es.search(
                index=PEER_GROUPS_INDEX,
                body={"query": {"term": {"members": username}}, "size": 1}
            )
            hits = result["hits"]["hits"]
            return hits[0]["_source"] if hits else None
        except Exception:
            return None

    # ── Peer deviation scoring ────────────────────────────────────────────────

    def score_peer_deviation(self, username: str) -> Dict:
        """
        Score how much a user deviates from their peer group centroid.

        Returns:
          peer_deviation_score: 0-100 (higher = more deviant from peers)
          cluster_label:        which peer group they belong to
          deviations:           list of specific deviations with magnitude
          peer_count:           how many peers in the group
        """
        baseline = self.ueba_engine.get_baseline(username)
        if not baseline:
            return {"peer_deviation_score": 0, "cluster_label": None, "deviations": [], "peer_count": 0}

        cluster = self.get_user_cluster(username)
        if not cluster:
            return {"peer_deviation_score": 0, "cluster_label": "unclustered", "deviations": [], "peer_count": 0}

        centroid_actions  = cluster.get("centroid_actions", {})
        centroid_ext_rate = cluster.get("centroid_ext_rate", 0.0)
        centroid_weekend  = cluster.get("centroid_weekend", 0.0)
        centroid_avg_ev   = cluster.get("centroid_avg_events", 0.0)
        peer_count        = cluster.get("member_count", 1) - 1  # exclude self

        user_actions  = baseline.get("action_weights", {})
        user_ext_rate = baseline.get("external_ip_rate", 0.0)
        user_weekend  = baseline.get("weekend_rate", 0.0)
        user_avg_ev   = baseline.get("avg_events_per_day", 0.0)

        deviations = []
        score = 0.0

        # ── Action deviations ─────────────────────────────────────────────────
        for action, centroid_freq in centroid_actions.items():
            user_freq = user_actions.get(action, 0.0)
            if centroid_freq > 0.01:  # only compare meaningful actions
                ratio = user_freq / max(centroid_freq, 0.001)
                if ratio > 2.5:
                    magnitude = min((ratio - 1) * 20, 40)
                    score += magnitude
                    deviations.append({
                        "signal":    f"{action.replace('_', ' ')} frequency",
                        "user_value":  round(user_freq * 100, 1),
                        "peer_avg":    round(centroid_freq * 100, 1),
                        "ratio":       round(ratio, 1),
                        "description": f"{action.replace('_', ' ')}: {ratio:.1f}x more than peers",
                        "score_contribution": round(magnitude, 1),
                    })

        # ── External IP deviation ─────────────────────────────────────────────
        if centroid_ext_rate < 0.1 and user_ext_rate > 0.3:
            magnitude = min((user_ext_rate - centroid_ext_rate) * 50, 25)
            score += magnitude
            deviations.append({
                "signal":    "external IP usage",
                "user_value":  round(user_ext_rate * 100, 1),
                "peer_avg":    round(centroid_ext_rate * 100, 1),
                "ratio":       round(user_ext_rate / max(centroid_ext_rate, 0.01), 1),
                "description": f"External IP rate {user_ext_rate*100:.0f}% vs peer avg {centroid_ext_rate*100:.0f}%",
                "score_contribution": round(magnitude, 1),
            })

        # ── Volume deviation ──────────────────────────────────────────────────
        if centroid_avg_ev > 0:
            vol_ratio = user_avg_ev / centroid_avg_ev
            if vol_ratio > 3.0:
                magnitude = min((vol_ratio - 1) * 5, 20)
                score += magnitude
                deviations.append({
                    "signal":    "event volume",
                    "user_value":  round(user_avg_ev, 1),
                    "peer_avg":    round(centroid_avg_ev, 1),
                    "ratio":       round(vol_ratio, 1),
                    "description": f"{vol_ratio:.1f}x more events/day than peers",
                    "score_contribution": round(magnitude, 1),
                })

        # ── Weekend deviation ─────────────────────────────────────────────────
        if centroid_weekend < 0.05 and user_weekend > 0.2:
            magnitude = 15.0
            score += magnitude
            deviations.append({
                "signal":    "weekend activity",
                "user_value":  round(user_weekend * 100, 1),
                "peer_avg":    round(centroid_weekend * 100, 1),
                "ratio":       round(user_weekend / max(centroid_weekend, 0.01), 1),
                "description": f"Weekend activity {user_weekend*100:.0f}% vs peer avg {centroid_weekend*100:.0f}%",
                "score_contribution": magnitude,
            })

        deviations.sort(key=lambda x: -x["score_contribution"])

        return {
            "peer_deviation_score": round(min(score, 100.0), 1),
            "cluster_label":        cluster.get("cluster_label", "unknown"),
            "peer_count":           peer_count,
            "deviations":           deviations[:5],
            "cluster_id":           cluster.get("cluster_id"),
        }

    def get_all_peer_deviations(self, top_n: int = 20) -> List[Dict]:
        """Return top-N users by peer deviation score."""
        baselines = self.ueba_engine.list_baselines(limit=200)
        results = []
        for b in baselines:
            user = b.get("user")
            if not user:
                continue
            dev = self.score_peer_deviation(user)
            if dev["peer_deviation_score"] > 0:
                results.append({"user": user, **dev})
        results.sort(key=lambda x: -x["peer_deviation_score"])
        return results[:top_n]
