# app/config.py
"""
Configuration settings for CyberSentinel
"""

import os
from typing import Literal

# Elasticsearch settings
ELASTICSEARCH_HOST = os.getenv("ELASTICSEARCH_HOST", "http://localhost:9200")
ELASTICSEARCH_INDEX = "cybersentinel-events"

# API settings
API_HOST = os.getenv("API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("API_PORT", 8000))
API_WORKERS = int(os.getenv("API_WORKERS", 4))

# Logging
LOG_LEVEL: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = os.getenv("LOG_LEVEL", "INFO")

# Detection settings (for later weeks)
ANOMALY_CONTAMINATION = float(os.getenv("ANOMALY_CONTAMINATION", 0.05))
UEBA_BASELINE_DAYS = int(os.getenv("UEBA_BASELINE_DAYS", 7))

# MITRE ATT&CK TTP mapping (simplified for week 1)
MITRE_TTP_MAP = {
    "failed_login": {
        "tactic": "Credential Access",
        "technique": "T1110",
        "technique_name": "Brute Force",
        "severity_weight": 0.7
    },
    "login": {
        "tactic": "Initial Access",
        "technique": "T1078",
        "technique_name": "Valid Accounts",
        "severity_weight": 0.4
    },
    "lateral_movement": {
        "tactic": "Lateral Movement",
        "technique": "T1021",
        "technique_name": "Remote Services",
        "severity_weight": 0.9
    },
    "privilege_escalation": {
        "tactic": "Privilege Escalation",
        "technique": "T1068",
        "technique_name": "Exploitation for Privilege Escalation",
        "severity_weight": 0.85
    },
    "data_export": {
        "tactic": "Exfiltration",
        "technique": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "severity_weight": 0.95
    },
    "file_access": {
        "tactic": "Collection",
        "technique": "T1005",
        "technique_name": "Data from Local System",
        "severity_weight": 0.5
    },
    "query_db": {
        "tactic": "Collection",
        "technique": "T1005",
        "technique_name": "Data from Information Repositories",
        "severity_weight": 0.6
    },
    "bulk_query": {
        "tactic": "Collection",
        "technique": "T1530",
        "technique_name": "Data from Cloud Storage Object",
        "severity_weight": 0.8
    }
}

# Source reliability ratings
SOURCE_RELIABILITY = {
    "EDR": 0.95,
    "SIEM": 0.85,
    "database": 0.90,
    "network": 0.75,
    "firewall": 0.80,
    "application": 0.70,
    "unknown": 0.50
}