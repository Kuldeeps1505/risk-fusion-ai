# app/models.py
"""
Data models for CyberSentinel AI
All logs normalize to NormalizedEvent schema
"""

from pydantic import BaseModel, Field, field_validator
from typing import Optional, Literal
from datetime import datetime
import uuid


class NormalizedEvent(BaseModel):
    """
    Unified event schema for all log sources.
    Every ingested log maps to this structure.
    """
    
    # ===== Core Identity =====
    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique event identifier"
    )
    timestamp: datetime = Field(
        description="Event occurrence time"
    )
    source_type: Literal["SIEM", "EDR", "network", "firewall", "application", "database"] = Field(
        description="Origin system type"
    )
    
    # ===== Security Context =====
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = Field(
        description="Event severity classification"
    )
    action: str = Field(
        description="Action performed (login, file_access, query_db, etc.)"
    )
    outcome: Literal["success", "failure", "blocked", "unknown"] = Field(
        default="unknown",
        description="Action result"
    )
    
    # ===== Entity Information =====
    user: Optional[str] = Field(
        default=None,
        description="Username or service account"
    )
    source_ip: Optional[str] = Field(
        default=None,
        description="Originating IP address"
    )
    destination_ip: Optional[str] = Field(
        default=None,
        description="Target IP address"
    )
    hostname: Optional[str] = Field(
        default=None,
        description="Machine hostname"
    )
    process_name: Optional[str] = Field(
        default=None,
        description="Process or service name"
    )
    
    # ===== Contextual Data =====
    resource_accessed: Optional[str] = Field(
        default=None,
        description="File path, DB table, API endpoint accessed"
    )
    bytes_transferred: Optional[int] = Field(
        default=None,
        description="Data volume transferred"
    )
    duration_ms: Optional[int] = Field(
        default=None,
        description="Action duration in milliseconds"
    )
    
    # ===== Raw Preservation =====
    raw_log: str = Field(
        description="Original unmodified log entry"
    )
    
    # ===== Enrichment Fields (populated by detection pipeline) =====
    anomaly_score: Optional[float] = Field(
        default=None,
        ge=0,
        le=100,
        description="PyOD anomaly confidence (0-100)"
    )
    ueba_deviation: Optional[float] = Field(
        default=None,
        ge=0,
        le=100,
        description="UEBA baseline deviation score (0-100)"
    )
    fidelity_score: Optional[float] = Field(
        default=None,
        ge=0,
        le=100,
        description="Overall fidelity ranking (0-100)"
    )
    mitre_tactic: Optional[str] = Field(
        default=None,
        description="MITRE ATT&CK tactic classification"
    )
    mitre_technique: Optional[str] = Field(
        default=None,
        description="MITRE ATT&CK technique ID (e.g., T1078)"
    )
    verdict: Optional[str] = Field(
        default=None,
        description="Final verdict (CRITICAL/HIGH/MEDIUM/LOW/SUPPRESS)"
    )
    anomaly_score: Optional[float] = None
    ueba_score: Optional[float] = None
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None
    fidelity_score: Optional[float] = None
    verdict: Optional[str] = None  # CRITICAL/HIGH/MEDIUM/LOW/SUPPRESS
    
    @field_validator('timestamp', mode='before')
    @classmethod
    def parse_timestamp(cls, v):
        """Handle multiple timestamp formats"""
        if isinstance(v, str):
            from dateutil import parser
            return parser.parse(v)
        return v
    
    class Config:
        json_schema_extra = {
            "example": {
                "event_id": "550e8400-e29b-41d4-a716-446655440000",
                "timestamp": "2026-02-18T14:32:10Z",
                "source_type": "SIEM",
                "severity": "HIGH",
                "action": "failed_login",
                "outcome": "failure",
                "user": "admin",
                "source_ip": "45.33.32.156",
                "destination_ip": None,
                "hostname": "web-server-01",
                "process_name": None,
                "resource_accessed": None,
                "bytes_transferred": None,
                "duration_ms": None,
                "raw_log": "Feb 18 14:32:10 Failed password for admin from 45.33.32.156",
                "anomaly_score": None,
                "ueba_deviation": None,
                "fidelity_score": None,
                "mitre_tactic": None,
                "mitre_technique": None,
                "verdict": None
            }
        }


class IngestionResponse(BaseModel):
    """Response from log ingestion endpoint"""
    status: Literal["success", "error"]
    filename: str
    events_parsed: int
    events_indexed: int
    sample_event_id: Optional[str] = None
    error_message: Optional[str] = None


class SearchRequest(BaseModel):
    """Search/filter parameters"""
    user: Optional[str] = None
    action: Optional[str] = None
    severity: Optional[str] = None
    source_ip: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    limit: int = Field(default=100, le=1000)


class HealthResponse(BaseModel):
    """Health check response"""
    api: str
    elasticsearch: str
    timestamp: datetime = Field(default_factory=datetime.now)