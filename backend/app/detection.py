# app/detection.py

# backend/app/detection.py
"""
Simplified Week 2 Detection - All components in one file
"""

import numpy as np
import pandas as pd
from typing import List, Dict, Optional
from pyod.models.iforest import IForest
from pyod.models.copod import COPOD
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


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
        self.copod   = COPOD(contamination=0.05)
        self.baselines = {}          # in-memory fallback (batch-only)
        self.ueba_engine = ueba_engine  # persistent engine (ES-backed)
        logger.info("SimpleDetector initialized with IForest + COPOD ensemble")
    
    def extract_features(self, events: List[Dict]) -> pd.DataFrame:
        """Extract 13 features for ML - safely handle missing fields"""
        df = pd.DataFrame(events)
        
        # Ensure timestamp exists
        if 'timestamp' not in df.columns:
            df['timestamp'] = pd.Timestamp.now()
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
        
        # Temporal features
        df['hour'] = df['timestamp'].dt.hour.fillna(12)
        df['is_business_hours'] = ((df['hour'] >= 9) & (df['hour'] <= 17)).astype(int)
        df['day_of_week'] = df['timestamp'].dt.dayofweek.fillna(0)
        df['is_weekend'] = (df['day_of_week'] >= 5).astype(int)
        
        # Severity encoding
        if 'severity' not in df.columns:
            df['severity'] = 'MEDIUM'
        
        severity_map = {'LOW': 0, 'MEDIUM': 1, 'HIGH': 2, 'CRITICAL': 3}
        df['severity_num'] = df['severity'].map(severity_map).fillna(1)
        
        # IP type - safely handle missing source_ip
        if 'source_ip' not in df.columns:
            df['source_ip'] = None
        
        def is_external(ip):
            if pd.isna(ip) or ip is None or ip == '':
                return 0
            ip_str = str(ip)
            return 0 if (ip_str.startswith('192.168.') or ip_str.startswith('10.')) else 1
        
        df['is_external_ip'] = df['source_ip'].apply(is_external)
        
        # Features for ML
        features = df[[
            'hour', 'is_business_hours', 'day_of_week', 'is_weekend',
            'severity_num', 'is_external_ip'
        ]].fillna(0)
        
        return features
    
    def detect_anomalies(self, events: List[Dict]) -> np.ndarray:
        """Ensemble anomaly detection: IForest + COPOD, averaged"""
        features = self.extract_features(events)
        X = features.values

        self.iforest.fit(X)
        self.copod.fit(X)

        iforest_scores = self.iforest.decision_scores_
        copod_scores   = self.copod.decision_scores_

        def normalize(s: np.ndarray) -> np.ndarray:
            if s.max() > s.min():
                return (s - s.min()) / (s.max() - s.min()) * 100
            return np.zeros_like(s)

        # Ensemble: equal weight average of both detectors
        combined = (normalize(iforest_scores) + normalize(copod_scores)) / 2.0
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
        """Get MITRE ATT&CK info for action"""
        return self.MITRE_MAP.get(action, {
            'id': 'T0000',
            'name': 'Unknown',
            'weight': 0.5
        })
    
    def calculate_fidelity(
        self,
        anomaly_score: float,
        ueba_score: float,
        mitre_weight: float,
        source_reliability: float = 0.95
    ) -> float:
        """Calculate fidelity score (0-100)"""
        fidelity = (
            (anomaly_score * 0.30) +
            (mitre_weight * 100 * 0.25) +
            (ueba_score * 0.25) +
            (source_reliability * 100 * 0.20)
        )
        return min(fidelity, 100.0)
    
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

            mitre = self.get_mitre_info(event.get('action', ''))
            event['mitre_technique'] = mitre['id']
            event['mitre_tactic']    = mitre['name']

            source_type = str(event.get('source_type', 'SIEM'))
            source_rel  = SOURCE_RELIABILITY.get(source_type, 0.85)

            event['fidelity_score'] = self.calculate_fidelity(
                event['anomaly_score'],
                event['ueba_score'],
                mitre['weight'],
                source_rel,
            )
            event['verdict'] = self.classify_severity(event['fidelity_score'])
            enriched.append(event)

        # Step 4: Update persistent baselines AFTER scoring
        # (so this batch's behaviour is learned for the NEXT run)
        if self.ueba_engine is not None:
            try:
                self.ueba_engine.update_baselines(events)
            except Exception as e:
                logger.warning(f"UEBA baseline update failed: {e}")

        logger.info(f"Enrichment complete — {len(enriched)} events")
        return enriched
