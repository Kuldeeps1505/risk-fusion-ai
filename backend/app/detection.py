# app/detection.py

# backend/app/detection.py
"""
Simplified Week 2 Detection - All components in one file
"""

import numpy as np
import pandas as pd
from typing import List, Dict, Optional, Tuple
from pyod.models.iforest import IForest
from pyod.models.ecod import ECOD
from datetime import datetime
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.preprocessing import LabelEncoder
import pickle
import os
import logging

logger = logging.getLogger(__name__)

# ── SHAP import (optional — degrades gracefully if not installed) ─────────────
try:
    import shap as _shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False
    logger.warning("shap not installed — explainability disabled. Run: pip install shap")


# ===========================================================================
# Upgrade 6 — NLP MITRE Mapper (TF-IDF cosine similarity)
# ===========================================================================

class MitreTfidfMapper:
    """
    Maps any action string to the closest MITRE ATT&CK technique using
    TF-IDF vectorization + cosine similarity.

    Handles:
    - Vendor-specific formats: "authentication_failure" → T1110 Brute Force
    - Partial matches: "priv_esc" → T1068 Exploitation
    - Unknown actions: returns best match with confidence score
    - Exact dictionary matches bypass NLP (faster)

    Confidence threshold: 0.25 — below this, returns T0000 Unknown
    """

    # Extended descriptions for each technique — richer text = better matching
    TECHNIQUE_DESCRIPTIONS = {
        'T1110': (
            'brute force password attack failed login authentication failure '
            'credential stuffing password spray repeated login attempts lockout '
            'auth_failure logon_failed authentication_error invalid_password'
        ),
        'T1078': (
            'valid accounts login logon successful authentication after hours '
            'off hours access unusual time credential use account access '
            'after_hours_login unauthorized_access user_login'
        ),
        'T1021': (
            'lateral movement remote services remote desktop rdp ssh smb '
            'network share access pivot internal movement host_access '
            'lateral_movement remote_access network_login rdp_access '
            'ssh_login remote_login smb_access winrm psexec rdp connect'
        ),
        'T1068': (
            'privilege escalation exploitation vulnerability exploit sudo '
            'admin elevation root access permission escalation priv_esc privesc '
            'privilege_escalation elevation_of_privilege escalate gain_admin '
            'become_root sudo_abuse privilege_abuse'
        ),
        'T1041': (
            'exfiltration data export upload transfer large data outbound '
            'data theft exfil bulk transfer data_export file_upload '
            'data_transfer outbound_transfer'
        ),
        'T1530': (
            'data from cloud storage bulk query database query large query '
            'data access cloud storage s3 blob query_db bulk_query '
            'database_access data_read'
        ),
        'T1005': (
            'data from local system file access read file local data '
            'file_access file_read local_file document_access'
        ),
        'T1566': (
            'phishing email attachment malicious link spear phishing '
            'email_click suspicious_email attachment_open'
        ),
        'T1059': (
            'command execution script shell powershell bash cmd '
            'command_execution script_run shell_command'
        ),
        'T1055': (
            'process injection dll injection code injection memory injection '
            'process_injection dll_inject'
        ),
    }

    CONFIDENCE_THRESHOLD = 0.15

    def __init__(self, mitre_map: Dict):
        self.mitre_map = mitre_map
        self._technique_ids   = list(self.TECHNIQUE_DESCRIPTIONS.keys())
        self._technique_texts = list(self.TECHNIQUE_DESCRIPTIONS.values())

        # Fit TF-IDF on technique descriptions
        self._vectorizer = TfidfVectorizer(
            analyzer='word',
            ngram_range=(1, 2),   # unigrams + bigrams
            min_df=1,
            sublinear_tf=True,
        )
        self._technique_matrix = self._vectorizer.fit_transform(self._technique_texts)

        # Reverse lookup: technique ID → full MITRE info
        self._id_to_info: Dict[str, Dict] = {}
        for action, info in mitre_map.items():
            tid = info['id']
            if tid not in self._id_to_info:
                self._id_to_info[tid] = info.copy()

        # Add techniques from descriptions not in the action map
        extra = {
            'T1566': {'id': 'T1566', 'name': 'Phishing',           'weight': 0.75},
            'T1059': {'id': 'T1059', 'name': 'Command Execution',   'weight': 0.80},
            'T1055': {'id': 'T1055', 'name': 'Process Injection',   'weight': 0.85},
        }
        for tid, info in extra.items():
            if tid not in self._id_to_info:
                self._id_to_info[tid] = info

        logger.info(f"MitreTfidfMapper ready — {len(self._technique_ids)} techniques indexed")

    def map(self, action: str) -> Dict:
        """
        Map an action string to the best-matching MITRE technique.
        Returns dict with id, name, weight, match_method, confidence.
        """
        if not action or not action.strip():
            return self._unknown()

        # Normalise: replace underscores/hyphens with spaces, lowercase
        query = action.lower().replace('_', ' ').replace('-', ' ').strip()

        try:
            query_vec = self._vectorizer.transform([query])
            sims = cosine_similarity(query_vec, self._technique_matrix)[0]
            best_idx = int(np.argmax(sims))
            best_score = float(sims[best_idx])

            if best_score < self.CONFIDENCE_THRESHOLD:
                result = self._unknown()
                result['confidence'] = best_score
                return result

            best_tid = self._technique_ids[best_idx]
            info = self._id_to_info.get(best_tid, self._unknown())
            return {
                'id':           info.get('id', 'T0000'),
                'name':         info.get('name', 'Unknown'),
                'weight':       info.get('weight', 0.5),
                'match_method': 'nlp_tfidf',
                'confidence':   round(best_score, 3),
            }
        except Exception as e:
            logger.debug(f"NLP MITRE mapping failed for '{action}': {e}")
            return self._unknown()

    def _unknown(self) -> Dict:
        return {'id': 'T0000', 'name': 'Unknown', 'weight': 0.5,
                'match_method': 'fallback', 'confidence': 0.0}


# ===========================================================================
# Upgrade 5 — XGBoost Fidelity + Full Detection Pipeline
# ===========================================================================

class SimpleDetector:
    """All-in-one detection: Anomaly + UEBA + Fidelity + MITRE"""
    
    # MITRE ATT&CK Mapping (simplified)
    MITRE_MAP = {
        'failed_login': {'id': 'T1110', 'name': 'Brute Force', 'weight': 0.7},
        'login': {'id': 'T1078', 'name': 'Valid Accounts', 'weight': 0.4},
        'lateral_movement': {'id': 'T1021', 'name': 'Remote Services', 'weight': 0.9},
        'privilege_escalation': {'id': 'T1068', 'name': 'Exploitation', 'weight': 0.95},
        'data_export': {'id': 'T1041', 'name': 'Exfiltration', 'weight': 0.95},
        'bulk_query': {'id': 'T1530', 'name': 'Data from Cloud', 'weight': 0.8},
        'after_hours_login': {'id': 'T1078', 'name': 'Valid Accounts', 'weight': 0.65},
        'unauthorized_access': {'id': 'T1078', 'name': 'Valid Accounts', 'weight': 0.75},
        'file_access': {'id': 'T1005', 'name': 'Data from Local System', 'weight': 0.6},
        'query_db': {'id': 'T1530', 'name': 'Data from Cloud', 'weight': 0.5},
    }
    
    def __init__(self, ueba_engine=None):
        self.iforest = IForest(contamination=0.05, random_state=42)
        self.ecod    = ECOD(contamination=0.05)
        self.baselines = {}
        self.ueba_engine = ueba_engine

        # ── Upgrade 5: XGBoost fidelity model ────────────────────────────────
        self._xgb_model = None          # loaded lazily
        self._xgb_model_path = os.path.join(
            os.path.dirname(__file__), '..', 'fidelity_model.pkl'
        )
        self._xgb_training_buffer: List[Dict] = []   # accumulates labeled events
        self._xgb_min_samples = 100     # train once we have this many labeled events
        self._try_load_xgb_model()

        # ── Step 2: Conformal prediction scorer (uncertainty quantification) ──
        try:
            from app.conformal_fidelity import ConformalFidelityScorer
            self._conformal_scorer = ConformalFidelityScorer(self)
            logger.info("Conformal fidelity scorer initialized")
        except Exception as _conf_err:
            self._conformal_scorer = None
            logger.debug(f"Conformal scorer unavailable: {_conf_err}")

        # ── Step 3: RAAD — Retrieval-Augmented Anomaly Detection ─────────────
        # Initialized lazily on first enrich_events call (needs es_client)
        self._raad_engine = None

    # ── Upgrade 7: SecBERT MITRE mapper (replaces TF-IDF) ────────────────
        try:
            from app.mitre_bert_mapper import MitreBertMapper
            self._mitre_mapper = MitreBertMapper(self.MITRE_MAP)
            logger.info("SecBERT MITRE mapper loaded")
        except Exception as e:
            logger.warning(f"SecBERT mapper unavailable, using TF-IDF: {e}")
            self._mitre_mapper = MitreTfidfMapper(self.MITRE_MAP)


        logger.info("SimpleDetector initialized — IForest+ECOD ensemble, XGBoost fidelity, NLP MITRE")
    
    # MITRE weight lookup for feature engineering
    MITRE_WEIGHTS = {k: v['weight'] for k, v in {
        'failed_login': {'weight': 0.7}, 'login': {'weight': 0.4},
        'lateral_movement': {'weight': 0.9}, 'privilege_escalation': {'weight': 0.95},
        'data_export': {'weight': 0.95}, 'bulk_query': {'weight': 0.8},
        'after_hours_login': {'weight': 0.65}, 'unauthorized_access': {'weight': 0.75},
        'file_access': {'weight': 0.6}, 'query_db': {'weight': 0.5},
    }.items()}

    def extract_features(self, events: List[Dict]) -> pd.DataFrame:
        """
        Extract 16 features for ML.
        Upgrade 1: Added circular time encoding, threat intel score,
        log-scaled bytes, MITRE weight, UEBA feedback, and action flags.
        """
        df = pd.DataFrame(events)

        # ── Timestamp ────────────────────────────────────────────────────────
        if 'timestamp' not in df.columns:
            df['timestamp'] = pd.Timestamp.now()
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')

        df['hour']        = df['timestamp'].dt.hour.fillna(12)
        df['day_of_week'] = df['timestamp'].dt.dayofweek.fillna(0)

        # ── Circular time encoding (replaces binary is_business_hours) ───────
        # Sine/cosine encoding preserves the circular nature of time:
        # 23:00 and 01:00 are close; 09:00 and 17:00 are both "business hours"
        df['hour_sin'] = np.sin(2 * np.pi * df['hour'] / 24)
        df['hour_cos'] = np.cos(2 * np.pi * df['hour'] / 24)
        df['day_sin']  = np.sin(2 * np.pi * df['day_of_week'] / 7)
        df['day_cos']  = np.cos(2 * np.pi * df['day_of_week'] / 7)

        # Keep binary flags too — they add signal alongside circular encoding
        df['is_business_hours'] = ((df['hour'] >= 9) & (df['hour'] <= 17)).astype(int)
        df['is_weekend']        = (df['day_of_week'] >= 5).astype(int)

        # ── Severity encoding ─────────────────────────────────────────────────
        if 'severity' not in df.columns:
            df['severity'] = 'MEDIUM'
        severity_map = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
        df['severity_num'] = df['severity'].map(severity_map).fillna(1)

        # ── IP features ───────────────────────────────────────────────────────
        if 'source_ip' not in df.columns:
            df['source_ip'] = None

        def is_external(ip):
            if pd.isna(ip) or ip is None or ip == '':
                return 0
            s = str(ip)
            return 0 if (s.startswith('192.168.') or s.startswith('10.') or
                         s.startswith('172.')) else 1

        df['is_external_ip'] = df['source_ip'].apply(is_external)

        # Threat intel score from AbuseIPDB (0–100, 0 if not enriched yet)
        df['threat_score'] = pd.to_numeric(
            df.get('threat_score', pd.Series([0] * len(df))), errors='coerce'
        ).fillna(0) / 100.0  # normalise to 0–1

        # New IP flag: 1 if this IP was looked up live (not cached/private)
        if 'threat_source' in df.columns:
            df['is_new_ip'] = (df['threat_source'] == 'abuseipdb').astype(int)
        else:
            df['is_new_ip'] = 0

        # ── Volume feature ────────────────────────────────────────────────────
        # Log-scale bytes transferred — raw bytes are heavily skewed
        df['bytes_log'] = np.log1p(
            pd.to_numeric(df.get('bytes_transferred', pd.Series([0] * len(df))),
                          errors='coerce').fillna(0)
        ) / 20.0  # normalise: log1p(485M bytes) ≈ 20

        # ── MITRE weight as feature ───────────────────────────────────────────
        # Higher weight = more dangerous technique = stronger anomaly signal
        if 'action' not in df.columns:
            df['action'] = 'unknown'
        df['mitre_weight'] = df['action'].map(self.MITRE_WEIGHTS).fillna(0.5)

        # ── UEBA feedback ─────────────────────────────────────────────────────
        # Feed previous UEBA score back into anomaly model — creates a
        # virtuous cycle: high UEBA deviation boosts anomaly score
        df['ueba_score_norm'] = pd.to_numeric(
            df.get('ueba_score', pd.Series([0] * len(df))), errors='coerce'
        ).fillna(0) / 100.0  # normalise to 0–1

        # ── Action flags ──────────────────────────────────────────────────────
        df['failed_login_flag']        = (df['action'] == 'failed_login').astype(int)
        df['high_risk_action_flag']    = df['action'].isin([
            'lateral_movement', 'privilege_escalation', 'data_export',
            'unauthorized_access'
        ]).astype(int)

        # ── Final feature matrix (16 features) ───────────────────────────────
        feature_cols = [
            # Circular time (4) — replaces coarse hour/day
            'hour_sin', 'hour_cos', 'day_sin', 'day_cos',
            # Binary time flags (2) — kept for direct signal
            'is_business_hours', 'is_weekend',
            # Severity (1)
            'severity_num',
            # IP features (3)
            'is_external_ip', 'threat_score', 'is_new_ip',
            # Volume (1)
            'bytes_log',
            # MITRE (1)
            'mitre_weight',
            # UEBA feedback (1)
            'ueba_score_norm',
            # Action flags (2)
            'failed_login_flag', 'high_risk_action_flag',
        ]

        features = df[feature_cols].fillna(0)
        logger.debug(f"Feature matrix: {features.shape[0]} events × {features.shape[1]} features")
        return features

    def detect_anomalies(self, events: List[Dict]) -> np.ndarray:
        """Ensemble anomaly detection: IForest + COPOD, averaged"""
        features = self.extract_features(events)
        X = features.values

        self.iforest.fit(X)
        self.ecod.fit(X)

        iforest_scores = self.iforest.decision_scores_
        ecod_scores    = self.ecod.decision_scores_

        def normalize(s: np.ndarray) -> np.ndarray:
            if s.max() > s.min():
                return (s - s.min()) / (s.max() - s.min()) * 100
            return np.zeros_like(s)

        # Ensemble: equal weight average of IForest + ECOD
        combined = (normalize(iforest_scores) + normalize(ecod_scores)) / 2.0
        return combined
    
    def build_baseline(self, events: List[Dict], user: str) -> Dict:
        """Build simple baseline for user"""
        if not events:
            return {}
        
        df = pd.DataFrame(events)
        
        if 'timestamp' not in df.columns:
            return {}
        
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        df = df.dropna(subset=['timestamp'])
        
        if len(df) == 0:
            return {}
        
        df['hour'] = df['timestamp'].dt.hour
        
        if 'source_ip' not in df.columns:
            df['source_ip'] = None
        
        if 'action' not in df.columns:
            df['action'] = 'unknown'
        
        def is_external(ip):
            if pd.isna(ip) or ip is None or ip == '':
                return 0
            ip_str = str(ip)
            return 0 if (ip_str.startswith('192.168.') or ip_str.startswith('10.')) else 1
        
        return {
            'typical_hours': df['hour'].mode().tolist()[:3] if len(df['hour'].mode()) > 0 else [9, 10, 11],
            'avg_events_per_day': len(df) / 7,
            'typical_actions': df['action'].value_counts().head(5).to_dict(),
            'external_ip_rate': df['source_ip'].apply(is_external).mean()
        }
    
    def calculate_ueba_score(self, event: Dict, baseline: Dict) -> float:
        """Calculate UEBA deviation score"""
        if not baseline:
            return 0.0
        
        score = 0.0
        
        # Check hour deviation
        try:
            timestamp = event.get('timestamp')
            if timestamp:
                hour = pd.to_datetime(timestamp).hour
                if hour not in baseline.get('typical_hours', []):
                    score += 40
        except:
            pass
        
        # Check external IP
        ip = event.get('source_ip', '')
        if ip:
            is_external = not (str(ip).startswith('192.168.') or str(ip).startswith('10.'))
            if is_external and baseline.get('external_ip_rate', 0) < 0.1:
                score += 40
        
        # Check action
        action = event.get('action', '')
        if action and action not in baseline.get('typical_actions', {}):
            score += 20
        
        return min(score, 100.0)
    
    def get_mitre_info(self, action: str) -> Dict:
        """
        Upgrade 6: NLP-based MITRE mapping.
        Uses TF-IDF cosine similarity to match any action string to the
        closest MITRE technique — handles vendor-specific log formats,
        typos, and unknown actions that the dictionary would miss.
        Falls back to dictionary for exact matches (faster + more reliable).
        """
        # Exact match first — fastest path
        if action in self.MITRE_MAP:
            result = self.MITRE_MAP[action].copy()
            result['match_method'] = 'exact'
            result['confidence'] = 1.0
            return result

        # NLP similarity match over the curated technique set
        result = self._mitre_mapper.map(action)

        # Dynamic catalog fallback: the curated set covers ~18 techniques, so
        # anything else previously resolved to T0000/Unknown at a flat 0.5
        # weight. Resolve those against the full ATT&CK catalog (~697
        # techniques, cached locally) with a tactic-derived weight instead.
        if result.get('id') in (None, 'T0000'):
            try:
                from app.mitre_catalog import get_catalog
                hit = get_catalog().lookup_action(action)
                if hit:
                    return {
                        'id': hit['id'],
                        'name': hit['name'],
                        'tactic': hit['tactic'],
                        'weight': hit['weight'],
                        'confidence': 0.6,          # catalog match, not curated
                        'match_method': f"catalog:{hit['match']}",
                    }
            except Exception as e:
                logger.debug(f"MITRE catalog fallback unavailable: {e}")

        return result

    def init_raad(self, es_client) -> bool:
        """
        Initialize RAAD engine with ES client.
        Called from main.py after app startup so ES is available.

        Returns:
            True if RAAD initialized successfully
        """
        try:
            from app.raad_engine import RAAdEngine
            bert_mapper = getattr(self, '_mitre_mapper', None)
            self._raad_engine = RAAdEngine(es_client, bert_mapper=bert_mapper)
            logger.info("RAAD engine initialized")
            return True
        except Exception as e:
            logger.warning(f"RAAD init failed: {e}")
            self._raad_engine = None
            return False

    # ── Upgrade 5: XGBoost Fidelity Scoring ──────────────────────────────────

    def _try_load_xgb_model(self):
        """Load persisted XGBoost model from disk if it exists."""
        try:
            if os.path.exists(self._xgb_model_path):
                with open(self._xgb_model_path, 'rb') as f:
                    self._xgb_model = pickle.load(f)
                logger.info("XGBoost fidelity model loaded from disk")
        except Exception as e:
            logger.warning(f"Could not load XGBoost model: {e}")

    def _save_xgb_model(self):
        try:
            with open(self._xgb_model_path, 'wb') as f:
                pickle.dump(self._xgb_model, f)
            logger.info("XGBoost fidelity model saved to disk")
        except Exception as e:
            logger.warning(f"Could not save XGBoost model: {e}")

    def _fidelity_features(self, anomaly: float, ueba: float,
                           mitre_weight: float, source_rel: float,
                           threat_score: float = 0.0,
                           bytes_log: float = 0.0,
                           is_external: int = 0) -> np.ndarray:
        """Build the feature vector used by XGBoost for fidelity prediction."""
        return np.array([[
            anomaly / 100.0,
            ueba / 100.0,
            mitre_weight,
            source_rel,
            threat_score / 100.0,
            bytes_log / 20.0,
            float(is_external),
            # Interaction features — non-linear combinations XGBoost exploits
            (anomaly / 100.0) * mitre_weight,          # anomaly × mitre danger
            (ueba / 100.0) * float(is_external),        # ueba × external IP
            (anomaly / 100.0) * (ueba / 100.0),         # both detectors agree
            (threat_score / 100.0) * float(is_external),# known-bad external IP
        ]])

    def _train_xgb_if_ready(self):
        """
        Bootstrap XGBoost from accumulated labeled events.
        Uses the formula-based fidelity score as weak labels initially.
        As analysts mark FP/TP, those override the weak labels.
        """
        if len(self._xgb_training_buffer) < self._xgb_min_samples:
            return

        try:
            from xgboost import XGBRegressor
        except ImportError:
            logger.warning("xgboost not installed — pip install xgboost")
            return

        logger.info(f"Training XGBoost fidelity model on {len(self._xgb_training_buffer)} samples")

        X, y = [], []
        strong_labels = 0   # count of ground-truth/analyst labels (vs weak self-labels)
        for ev in self._xgb_training_buffer:
            feat = self._fidelity_features(
                anomaly=float(ev.get('anomaly_score', 0)),
                ueba=float(ev.get('ueba_score', 0)),
                mitre_weight=float(ev.get('_mitre_weight', 0.5)),
                source_rel=float(ev.get('_source_rel', 0.85)),
                threat_score=float(ev.get('threat_score', 0)),
                bytes_log=float(np.log1p(ev.get('bytes_transferred', 0) or 0)),
                is_external=int(ev.get('_is_external', 0)),
            )
            # Label priority (highest-quality label wins):
            #   1. `_label_fidelity` — ground-truth / analyst-confirmed target
            #      (TP -> high, FP -> low). Set by the feedback engine or by the
            #      bootstrap harness when the true class is known.
            #   2. `_formula_fidelity` — WEAK self-label. Training on this only
            #      teaches the model to imitate the heuristic; it cannot exceed
            #      it. Present so the model has a cold-start target.
            if ev.get('_label_fidelity') is not None:
                label = float(ev['_label_fidelity'])
                strong_labels += 1
            else:
                label = float(ev.get('_formula_fidelity', 50))
            X.append(feat[0])
            y.append(label)

        X_arr = np.array(X)
        y_arr = np.array(y)

        model = XGBRegressor(
            n_estimators=200,
            max_depth=4,
            learning_rate=0.05,
            subsample=0.8,
            colsample_bytree=0.8,
            random_state=42,
            verbosity=0,
        )
        model.fit(X_arr, y_arr)
        self._xgb_model = model
        self._label_quality = {
            "total": len(y),
            "strong_labels": strong_labels,
            "weak_self_labels": len(y) - strong_labels,
            "strong_ratio": round(strong_labels / len(y), 3) if y else 0.0,
        }
        self._save_xgb_model()
        logger.info(
            "XGBoost fidelity model trained and saved "
            f"({strong_labels} ground-truth labels, {len(y) - strong_labels} weak self-labels)"
        )

    def calculate_fidelity(
        self,
        anomaly_score: float,
        ueba_score: float,
        mitre_weight: float,
        source_reliability: float = 0.95,
        threat_score: float = 0.0,
        bytes_transferred: float = 0.0,
        is_external: int = 0,
    ) -> Tuple[float, str]:
        """
        Upgrade 5: XGBoost fidelity scoring.
        Returns (fidelity_score, method) where method is 'xgboost' or 'formula'.

        When XGBoost model is available (≥100 training samples), uses it.
        Falls back to the weighted-sum formula otherwise.
        The formula result is always computed and stored as a training label
        so the XGBoost model improves over time.
        """
        # Always compute formula score — used as XGBoost training label
        formula_score = min(
            (anomaly_score * 0.30) +
            (mitre_weight * 100 * 0.25) +
            (ueba_score * 0.25) +
            (source_reliability * 100 * 0.20),
            100.0
        )

        if self._xgb_model is not None:
            try:
                feat = self._fidelity_features(
                    anomaly_score, ueba_score, mitre_weight, source_reliability,
                    threat_score, float(np.log1p(bytes_transferred or 0)), is_external
                )
                xgb_score = float(np.clip(self._xgb_model.predict(feat)[0], 0, 100))
                return xgb_score, 'xgboost'
            except Exception as e:
                logger.debug(f"XGBoost predict failed, using formula: {e}")

        return formula_score, 'formula'
    
    def classify_severity(self, fidelity: float) -> str:
        """Classify based on fidelity score"""
        if fidelity >= 75:
            return 'CRITICAL'
        elif fidelity >= 60:
            return 'HIGH'
        elif fidelity >= 40:
            return 'MEDIUM'
        elif fidelity >= 25:
            return 'LOW'
        else:
            return 'SUPPRESS'

    # =========================================================================
    # Upgrade 2 — Counterfactual Explainability (SHAP + rule-based fallback)
    # =========================================================================

    # Human-readable labels for each feature
    FEATURE_LABELS = {
        'hour_sin':              'time of day (sine)',
        'hour_cos':              'time of day (cosine)',
        'day_sin':               'day of week (sine)',
        'day_cos':               'day of week (cosine)',
        'is_business_hours':     'outside business hours',
        'is_weekend':            'weekend activity',
        'severity_num':          'raw severity level',
        'is_external_ip':        'external IP address',
        'threat_score':          'IP threat intelligence score',
        'is_new_ip':             'IP never seen before',
        'bytes_log':             'data volume transferred',
        'mitre_weight':          'MITRE technique danger level',
        'ueba_score_norm':       'UEBA behavioural deviation',
        'failed_login_flag':     'failed login action',
        'high_risk_action_flag': 'high-risk action type',
    }

    # Analyst-friendly explanation templates per feature
    FEATURE_EXPLANATIONS = {
        'is_business_hours':     ('outside business hours',    'during business hours'),
        'is_weekend':            ('weekend activity',          'weekday activity'),
        'is_external_ip':        ('external IP address',       'internal IP address'),
        'threat_score':          ('high-threat IP (AbuseIPDB)','clean IP (AbuseIPDB)'),
        'is_new_ip':             ('IP never seen before',      'known IP address'),
        'failed_login_flag':     ('failed login attempt',      'successful login'),
        'high_risk_action_flag': ('high-risk action',          'low-risk action'),
        'ueba_score_norm':       ('unusual user behaviour',    'normal user behaviour'),
        'mitre_weight':          ('dangerous MITRE technique', 'low-risk technique'),
        'bytes_log':             ('large data transfer',       'normal data volume'),
        'severity_num':          ('high raw severity',         'low raw severity'),
    }

    def explain_event(self, event: Dict) -> Dict:
        """
        Generate SHAP-based explanation for a single event's anomaly score.

        Returns:
          {
            "anomaly_score": 87.3,
            "verdict": "CRITICAL",
            "fidelity_score": 82.1,
            "explanation": "This scored CRITICAL because: ...",
            "top_reasons": [
              {"feature": "outside business hours", "contribution": 42.1, "direction": "increases_risk"},
              ...
            ],
            "counterfactual": {
              "description": "If the login had occurred at 10am from a known IP, score would be 23 → SUPPRESS",
              "changed_features": [...],
              "counterfactual_score": 23.1,
              "counterfactual_verdict": "SUPPRESS"
            },
            "method": "shap" | "rule_based"
          }
        """
        # Build feature vector for this single event
        features_df = self.extract_features([event])
        feature_names = features_df.columns.tolist()
        X = features_df.values  # shape (1, n_features)

        anomaly_score = float(event.get('anomaly_score', 0))
        fidelity      = float(event.get('fidelity_score', 0))
        verdict       = self.classify_severity(fidelity)

        # ── SHAP explanation ──────────────────────────────────────────────────
        shap_contributions = None
        method = 'rule_based'

        if SHAP_AVAILABLE:
            try:
                # Use TreeExplainer for IForest (fast, exact)
                explainer = _shap.TreeExplainer(self.iforest.detector_)
                shap_values = explainer.shap_values(X)  # shape (1, n_features)

                if shap_values is not None and len(shap_values) > 0:
                    sv = shap_values[0] if shap_values.ndim == 2 else shap_values
                    # Normalise SHAP values to 0-100 scale matching anomaly_score
                    sv_range = sv.max() - sv.min() if sv.max() != sv.min() else 1.0
                    sv_norm  = (sv / sv_range) * anomaly_score

                    shap_contributions = [
                        {
                            "feature":      feature_names[i],
                            "label":        self.FEATURE_LABELS.get(feature_names[i], feature_names[i]),
                            "value":        float(X[0][i]),
                            "shap_raw":     float(sv[i]),
                            "contribution": round(float(sv_norm[i]), 1),
                            "direction":    "increases_risk" if sv[i] > 0 else "decreases_risk",
                        }
                        for i in range(len(feature_names))
                    ]
                    shap_contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
                    method = 'shap'
            except Exception as e:
                logger.debug(f"SHAP failed, using rule-based: {e}")

        # ── Rule-based fallback (always available, also used to augment SHAP) ─
        if shap_contributions is None:
            shap_contributions = self._rule_based_contributions(event, X[0], feature_names, anomaly_score)
            method = 'rule_based'

        # ── Top reasons (top 5 risk-increasing features) ──────────────────────
        top_reasons = [c for c in shap_contributions if c["direction"] == "increases_risk"][:5]

        # ── Natural language explanation ──────────────────────────────────────
        explanation = self._build_explanation(event, top_reasons, verdict, fidelity, anomaly_score)

        # ── Counterfactual: what would make this SUPPRESS? ────────────────────
        counterfactual = self._build_counterfactual(event, shap_contributions, feature_names)

        return {
            "event_id":      event.get("event_id", ""),
            "anomaly_score": round(anomaly_score, 1),
            "fidelity_score":round(fidelity, 1),
            "verdict":       verdict,
            "explanation":   explanation,
            "top_reasons":   top_reasons,
            "all_contributions": shap_contributions[:10],
            "counterfactual":counterfactual,
            "method":        method,
        }

    def _rule_based_contributions(
        self, event: Dict, x: np.ndarray, feature_names: List[str], anomaly_score: float
    ) -> List[Dict]:
        """
        Rule-based contribution scores when SHAP is unavailable.
        Based on domain knowledge about which features drive anomaly scores.
        """
        # Domain weights — how much each feature contributes to anomaly score
        DOMAIN_WEIGHTS = {
            'is_business_hours':     -35,   # negative = being IN hours reduces risk
            'is_weekend':             25,
            'is_external_ip':         20,
            'threat_score':           30,
            'is_new_ip':              28,
            'failed_login_flag':      22,
            'high_risk_action_flag':  30,
            'ueba_score_norm':        25,
            'mitre_weight':           20,
            'bytes_log':              15,
            'severity_num':           18,
            'hour_sin':               10,
            'hour_cos':               10,
            'day_sin':                 5,
            'day_cos':                 5,
        }

        contributions = []
        for i, fname in enumerate(feature_names):
            val = float(x[i])
            base_weight = DOMAIN_WEIGHTS.get(fname, 5)
            # Scale by actual feature value
            contrib = val * base_weight
            contributions.append({
                "feature":      fname,
                "label":        self.FEATURE_LABELS.get(fname, fname),
                "value":        round(val, 3),
                "shap_raw":     round(contrib / 100, 3),
                "contribution": round(contrib, 1),
                "direction":    "increases_risk" if contrib > 0 else "decreases_risk",
            })

        contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
        return contributions

    def _build_explanation(
        self, event: Dict, top_reasons: List[Dict], verdict: str,
        fidelity: float, anomaly_score: float
    ) -> str:
        """Build a human-readable explanation string."""
        action  = str(event.get('action', 'event')).replace('_', ' ')
        user    = event.get('user', 'unknown')
        src_ip  = event.get('source_ip', 'unknown')
        mitre   = event.get('mitre_technique', '')
        mitre_n = event.get('mitre_tactic', '')

        # Build reason list
        reason_parts = []
        for r in top_reasons[:4]:
            label = r["label"]
            pts   = abs(r["contribution"])
            if pts > 1:
                reason_parts.append(f"{label} (+{pts:.0f}pts)")

        reasons_str = ", ".join(reason_parts) if reason_parts else "multiple anomalous signals"

        mitre_str = f" [{mitre} {mitre_n}]" if mitre and mitre != 'T0000' else ""

        return (
            f"This {action} by {user} from {src_ip} scored {verdict} "
            f"(fidelity: {fidelity:.0f}/100, anomaly: {anomaly_score:.0f}/100){mitre_str}. "
            f"Key factors: {reasons_str}."
        )

    def _build_counterfactual(
        self, event: Dict, contributions: List[Dict], feature_names: List[str]
    ) -> Dict:
        """
        Generate a counterfactual: what minimal changes would flip the verdict to SUPPRESS?
        Flips the top risk-increasing features to their 'safe' values and recomputes.
        """
        # Find top 3 risk-increasing features to flip
        risk_features = [c for c in contributions if c["direction"] == "increases_risk"][:3]

        if not risk_features:
            return {
                "description": "No dominant risk factors identified — score driven by combination of weak signals.",
                "changed_features": [],
                "counterfactual_score": None,
                "counterfactual_verdict": None,
            }

        # Build a modified event with safe values
        safe_values = {
            'is_business_hours':     1,   # during business hours
            'is_weekend':            0,   # weekday
            'is_external_ip':        0,   # internal IP
            'threat_score':          0,   # clean IP
            'is_new_ip':             0,   # known IP
            'failed_login_flag':     0,   # successful login
            'high_risk_action_flag': 0,   # low-risk action
            'ueba_score_norm':       0,   # normal behaviour
            'mitre_weight':          0.4, # low-risk technique
            'bytes_log':             0,   # no data transfer
            'severity_num':          1,   # MEDIUM severity
        }

        modified_event = dict(event)
        changed = []

        for rf in risk_features:
            fname = rf["feature"]
            if fname in safe_values:
                old_val = rf["value"]
                new_val = safe_values[fname]
                if abs(old_val - new_val) > 0.01:
                    changed.append({
                        "feature":   self.FEATURE_LABELS.get(fname, fname),
                        "from":      round(old_val, 2),
                        "to":        round(new_val, 2),
                        "pts_saved": round(abs(rf["contribution"]), 1),
                    })

        if not changed:
            return {
                "description": "Score is driven by features that cannot be easily changed (e.g. MITRE technique weight).",
                "changed_features": [],
                "counterfactual_score": None,
                "counterfactual_verdict": None,
            }

        # Estimate counterfactual score by subtracting saved points
        current_anomaly = float(event.get('anomaly_score', 50))
        pts_saved = sum(c["pts_saved"] for c in changed)
        cf_anomaly = max(0, current_anomaly - pts_saved)

        # Recompute fidelity with reduced anomaly
        mitre_weight = float(event.get('_mitre_weight', 0.5))
        source_rel   = 0.85
        ueba         = float(event.get('ueba_score', 0))
        cf_fidelity, _ = self.calculate_fidelity(cf_anomaly, ueba * 0.3, mitre_weight, source_rel)
        cf_verdict   = self.classify_severity(cf_fidelity)

        # Build description
        change_strs = []
        for c in changed:
            change_strs.append(f"{c['feature']} (-{c['pts_saved']:.0f}pts)")

        description = (
            f"If {', '.join(change_strs)}, "
            f"score would drop to {cf_fidelity:.0f} → {cf_verdict}."
        )

        return {
            "description":           description,
            "changed_features":      changed,
            "counterfactual_score":  round(cf_fidelity, 1),
            "counterfactual_verdict":cf_verdict,
            "pts_saved":             round(pts_saved, 1),
        }

    def enrich_events(self, events: List[Dict]) -> List[Dict]:
        """Full detection pipeline with persistent UEBA scoring."""
        if not events:
            return []

        logger.info(f"Enriching {len(events)} events...")

        # Step 1: Anomaly detection (IForest + COPOD ensemble)
        anomaly_scores = self.detect_anomalies(events)

        # Step 2: UEBA scoring
        # Prefer persistent engine (ES-backed, cross-batch history)
        # Fall back to in-memory batch baseline if engine not available
        if self.ueba_engine is not None:
            ueba_scores = self.ueba_engine.score_events_batch(events)
        else:
            # Legacy in-memory fallback
            users = set(e.get('user') for e in events if e.get('user'))
            for user in users:
                user_events = [e for e in events if e.get('user') == user]
                normal_events = [e for e in user_events if e.get('severity', 'MEDIUM') in ('LOW', 'MEDIUM')]
                baseline_source = normal_events if len(normal_events) >= 3 else user_events
                self.baselines[user] = self.build_baseline(baseline_source, user)
            ueba_scores = [
                self.calculate_ueba_score(ev, self.baselines.get(ev.get('user'), {}))
                for ev in events
            ]

        # Source reliability lookup
        SOURCE_RELIABILITY = {
            'SIEM': 0.90, 'EDR': 0.95, 'network': 0.85,
            'firewall': 0.88, 'application': 0.80, 'database': 0.92,
        }

        # Step 3: Enrich each event
        enriched = []
        for i, event in enumerate(events):
            event['anomaly_score'] = float(anomaly_scores[i])
            event['ueba_score']    = float(ueba_scores[i])

            # Upgrade 6: NLP MITRE mapping
            mitre = self.get_mitre_info(event.get('action', ''))
            event['mitre_technique']       = mitre['id']
            event['mitre_tactic']          = mitre['name']
            event['mitre_match_method']    = mitre.get('match_method', 'exact')
            event['mitre_match_confidence']= round(mitre.get('confidence', 1.0), 3)

            source_type = str(event.get('source_type', 'SIEM'))
            source_rel  = SOURCE_RELIABILITY.get(source_type, 0.85)

            # Upgrade 5: XGBoost fidelity scoring
            def _is_ext(ip):
                if not ip: return 0
                s = str(ip)
                return 0 if (s.startswith('192.168.') or s.startswith('10.') or
                             s.startswith('172.')) else 1

            fidelity, fidelity_method = self.calculate_fidelity(
                anomaly_score=event['anomaly_score'],
                ueba_score=event['ueba_score'],
                mitre_weight=mitre['weight'],
                source_reliability=source_rel,
                threat_score=float(event.get('threat_score', 0) or 0),
                bytes_transferred=float(event.get('bytes_transferred', 0) or 0),
                is_external=_is_ext(event.get('source_ip')),
            )
            event['fidelity_score']  = round(fidelity, 2)
            event['fidelity_method'] = fidelity_method
            event['verdict']         = self.classify_severity(fidelity)

            # ── Step 2: Conformal prediction interval ─────────────────────────
            if self._conformal_scorer is not None:
                try:
                    # Pass helper fields so conformal scorer can build feature vector
                    event['_mitre_weight'] = mitre['weight']
                    event['_source_rel']   = source_rel
                    event['_is_external']  = _is_ext(event.get('source_ip'))
                    ci = self._conformal_scorer.score(event)
                    event['confidence_interval_low']   = ci.interval_low
                    event['confidence_interval_high']  = ci.interval_high
                    event['confidence_interval_width'] = ci.interval_width
                    event['uncertainty_level']         = ci.uncertainty_level
                    event['force_tier2']               = ci.force_tier2
                    event['ci_method']                 = ci.method
                except Exception as _ci_err:
                    logger.debug(f"Conformal scoring failed for event: {_ci_err}")
                    event['confidence_interval_low']   = max(0.0, fidelity - 15.0)
                    event['confidence_interval_high']  = min(100.0, fidelity + 15.0)
                    event['confidence_interval_width'] = 30.0
                    event['uncertainty_level']         = 'medium'
                    event['force_tier2']               = False
                    event['ci_method']                 = 'fallback'

            # Accumulate training data for XGBoost (stores helper fields temporarily)
            self._xgb_training_buffer.append({
                **event,
                '_mitre_weight':    mitre['weight'],
                '_source_rel':      source_rel,
                '_is_external':     _is_ext(event.get('source_ip')),
                '_formula_fidelity': self.calculate_fidelity(
                    event['anomaly_score'], event['ueba_score'],
                    mitre['weight'], source_rel
                )[0],
            })

            # ── Step 3: RAAD signature boost ──────────────────────────────────
            if self._raad_engine is not None:
                try:
                    event = self._raad_engine.enrich_event(event)
                    # If RAAD found a strong match, upgrade the fidelity score
                    boost = float(event.get('signature_boost', 0))
                    if boost > 0:
                        old_fidelity = event['fidelity_score']
                        event['fidelity_score'] = round(
                            min(100.0, old_fidelity + boost), 2
                        )
                        # Re-classify verdict with boosted score
                        event['verdict'] = self.classify_severity(event['fidelity_score'])
                        logger.debug(
                            f"RAAD: {old_fidelity} + {boost} = {event['fidelity_score']} "
                            f"({event.get('matched_pattern_title', '')})"
                        )
                except Exception as _raad_err:
                    logger.debug(f"RAAD enrichment failed: {_raad_err}")

            enriched.append(event)

        # Try to train XGBoost if we have enough data
        self._train_xgb_if_ready()

        # Step 4: Update persistent baselines AFTER scoring
        # (so this batch's behaviour is learned for the NEXT run)
        if self.ueba_engine is not None:
            try:
                self.ueba_engine.update_baselines(events)
            except Exception as e:
                logger.warning(f"UEBA baseline update failed: {e}")

        logger.info(f"Enrichment complete — {len(enriched)} events")
        return enriched
