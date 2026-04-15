
# backend/app/config.py
import os

# Elasticsearch configuration
ELASTICSEARCH_HOST = os.getenv(
    "ELASTICSEARCH_HOST",
    "http://localhost:9200"
)

ELASTICSEARCH_INDEX = "risk-fusion-events"  # ← ADD THIS LINE

# API configuration
API_HOST = os.getenv("API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("API_PORT", "8000"))

# Logging
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# Detection configuration
ANOMALY_CONTAMINATION = float(os.getenv("ANOMALY_CONTAMINATION", "0.05"))
UEBA_BASELINE_DAYS = int(os.getenv("UEBA_BASELINE_DAYS", "7"))

# Fidelity scoring weights
FIDELITY_WEIGHTS = {
    "anomaly": float(os.getenv("FIDELITY_WEIGHT_ANOMALY", "0.30")),
    "mitre": float(os.getenv("FIDELITY_WEIGHT_MITRE", "0.25")),
    "ueba": float(os.getenv("FIDELITY_WEIGHT_UEBA", "0.25")),
    "source": float(os.getenv("FIDELITY_WEIGHT_SOURCE", "0.20")),
}

# Source reliability ratings
SOURCE_RELIABILITY = {
    "SIEM": 0.90,
    "EDR": 0.95,
    "network": 0.85,
    "firewall": 0.88,
    "application": 0.80,
    "database": 0.92,
}

# MITRE ATT&CK mapping
MITRE_TTP_MAP = {
    "failed_login": {"id": "T1110", "name": "Brute Force", "weight": 0.7},
    "login": {"id": "T1078", "name": "Valid Accounts", "weight": 0.4},
    "lateral_movement": {"id": "T1021", "name": "Remote Services", "weight": 0.9},
    "privilege_escalation": {"id": "T1068", "name": "Exploitation", "weight": 0.95},
    "data_export": {"id": "T1041", "name": "Exfiltration", "weight": 0.95},
    "bulk_query": {"id": "T1530", "name": "Data from Cloud", "weight": 0.8},
    "after_hours_login": {"id": "T1078", "name": "Valid Accounts", "weight": 0.65},
    "unauthorized_access": {"id": "T1078", "name": "Valid Accounts", "weight": 0.75},
    "file_access": {"id": "T1005", "name": "Data from Local System", "weight": 0.6},
    "query_db": {"id": "T1530", "name": "Data from Cloud", "weight": 0.5},
}




