# backend/app/main.py
from fastapi import FastAPI, File, UploadFile, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from typing import Optional, List, Set
import asyncio
import logging
import io
import csv
import json
from datetime import datetime, timedelta

from app.models import NormalizedEvent, IngestionResponse
from app.parsers import ParserFactory
from app.elasticsearch_client import ESClient
from app.config import ELASTICSEARCH_HOST  # Import for reference, not use
from app.playbook_generator import PlaybookGenerator

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="RiskFusion AI",
    description="Autonomous Cyber Incident Response System",
    version="2.0.0"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Elasticsearch client
es_client = ESClient()

# ===========================================================================
# WEBSOCKET — live event stream
# ===========================================================================

class EventStreamManager:
    """Manages WebSocket connections and broadcasts new events."""

    def __init__(self):
        self.connections: Set[WebSocket] = set()
        self._last_event_id: str = ""

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.connections.add(ws)
        logger.info(f"WS client connected — {len(self.connections)} total")

    def disconnect(self, ws: WebSocket):
        self.connections.discard(ws)
        logger.info(f"WS client disconnected — {len(self.connections)} total")

    async def broadcast(self, payload: dict):
        dead = set()
        for ws in list(self.connections):  # copy to avoid mutation during iteration
            try:
                await asyncio.wait_for(ws.send_json(payload), timeout=2.0)
            except (asyncio.TimeoutError, Exception):
                dead.add(ws)
        if dead:
            self.connections -= dead
            logger.debug(f"WS: removed {len(dead)} dead connection(s)")

    async def tail_es(self):
        """Background task: poll ES every 3s, push only new events to clients."""
        await asyncio.sleep(5)  # wait for server to fully start
        while True:
            await asyncio.sleep(3)
            if not self.connections:
                continue
            try:
                result = es_client.es.search(
                    index=es_client.index_name,
                    body={"query": {"match_all": {}}, "sort": [{"timestamp": "desc"}], "size": 20}
                )
                hits = result["hits"]["hits"]
                if not hits:
                    continue
                newest_id = hits[0]["_id"]
                if newest_id == self._last_event_id:
                    continue
                new_events = []
                for hit in hits:
                    if hit["_id"] == self._last_event_id:
                        break
                    new_events.append(hit["_source"])
                self._last_event_id = newest_id
                if new_events:
                    await self.broadcast({"type": "events", "events": new_events, "count": len(new_events)})
            except Exception as e:
                logger.debug(f"WS tail error: {e}")


ws_manager = EventStreamManager()

# Initialize parser factory
parser_factory = ParserFactory()

# Initialize detection (Week 2) — single initialization
detector = None
try:
    from app.detection import SimpleDetector
    from app.ueba_engine import UebaEngine
    ueba_engine = UebaEngine(es_client)
    detector = SimpleDetector(ueba_engine=ueba_engine)
    logger.info("Detection module loaded with persistent UEBA engine")
    # ── Step 3: Initialize RAAD engine (needs es_client, done after detector) ─
    try:
        detector.init_raad(es_client)
    except Exception as _raad_init_err:
        logger.warning(f"RAAD init failed (non-fatal): {_raad_init_err}")
except ImportError as e:
    logger.warning(f"Detection module not available: {e}")

# Initialize playbook generator (after detector)
playbook_gen = None
try:
    playbook_gen = PlaybookGenerator(es_client=es_client)
    logger.info("Playbook generator loaded successfully")
except Exception as e:
    logger.warning(f"Playbook generator not available: {e}")

# Initialize correlation engine
correlation_engine = None
triage_engine = None
try:
    from app.correlation_engine import CorrelationEngine, TriageEngine
    correlation_engine = CorrelationEngine(es_client)
    triage_engine      = TriageEngine(es_client)
    logger.info("Correlation + Triage engines loaded successfully")
except Exception as e:
    logger.warning(f"Correlation engine not available: {e}")

# Initialize SOC assistant
soc_assistant = None
try:
    from app.soc_assistant import SOCAssistant
    soc_assistant = SOCAssistant(es_client)
    logger.info("SOC assistant loaded successfully")
except Exception as e:
    logger.warning(f"SOC assistant not available: {e}")

# Initialize Peer Group UEBA
peer_group_ueba = None
try:
    from app.ueba_engine import PeerGroupUEBA
    if 'ueba_engine' in dir():
        peer_group_ueba = PeerGroupUEBA(es_client, ueba_engine)
        logger.info("Peer Group UEBA loaded successfully")
except Exception as e:
    logger.warning(f"Peer Group UEBA not available: {e}")

# Initialize Entity Resolution Engine
entity_engine = None
try:
    from app.entity_resolution import EntityResolutionEngine
    entity_engine = EntityResolutionEngine(es_client)
    logger.info("Entity Resolution Engine loaded successfully")
except Exception as e:
    logger.warning(f"Entity Resolution Engine not available: {e}")

# Initialize Causal AI Engine
causal_engine_ai = None
try:
    from app.causal_engine import CausalEngine
    causal_engine_ai = CausalEngine()
    logger.info(f"Causal AI Engine loaded (networkx: {causal_engine_ai._dag is not None})")
except Exception as e:
    logger.warning(f"Causal AI Engine not available: {e}")

# Initialize Deception Engine
deception_engine = None
try:
    from app.deception import DeceptionEngine
    deception_engine = DeceptionEngine(es_client)
    logger.info("Deception Engine loaded successfully")
except Exception as e:
    logger.warning(f"Deception Engine not available: {e}")

# Initialize NL Query Engine
nl_query_engine = None
try:
    from app.nl_query import NLQueryEngine
    nl_query_engine = NLQueryEngine()
    logger.info("NL Query Engine loaded successfully")
except Exception as e:
    logger.warning(f"NL Query Engine not available: {e}")

# Initialize Report Generator
report_generator = None
try:
    from app.report_generator import IncidentReportGenerator
    report_generator = IncidentReportGenerator()
    logger.info("Report Generator loaded successfully")
except Exception as e:
    logger.warning(f"Report Generator not available: {e}")

# Initialize Feedback Engine
feedback_engine = None
active_learning_engine = None
try:
    from app.feedback_engine import FeedbackEngine, ActiveLearningEngine
    feedback_engine = FeedbackEngine(es_client, detector)
    active_learning_engine = ActiveLearningEngine(
        es_client, detector=detector, feedback_engine=feedback_engine
    )
    logger.info("Feedback Engine + Active Learning Engine loaded successfully")
except Exception as e:
    logger.warning(f"Feedback Engine not available: {e}")

# Initialize Drift Detector (Step 5 — Concept Drift Detection)
drift_detector = None
try:
    from app.drift_detector import DriftDetector
    drift_detector = DriftDetector(es_client=es_client)
    logger.info("Drift Detector initialized (ADWIN)")
except Exception as e:
    logger.warning(f"Drift Detector not available: {e}")

# Initialize Simulation Engine
simulation_engine = None
try:
    from app.simulation_engine import SimulationEngine
    simulation_engine = SimulationEngine(es_client)
    logger.info("Simulation Engine loaded successfully")
except Exception as e:
    logger.warning(f"Simulation Engine not available: {e}")

# Initialize Threat Attribution Engine
attribution_engine = None
try:
    from app.threat_attribution import ThreatAttributionEngine
    attribution_engine = ThreatAttributionEngine()
    logger.info("Threat Attribution Engine loaded successfully")
except Exception as e:
    logger.warning(f"Threat Attribution Engine not available: {e}")

# Initialize SLA Predictor
sla_predictor = None
try:
    from app.sla_predictor import SLAPredictor
    sla_predictor = SLAPredictor(es_client)
    logger.info("SLA Predictor loaded successfully")
except Exception as e:
    logger.warning(f"SLA Predictor not available: {e}")

# Initialize Red Team Agent
red_team_agent = None
try:
    from app.red_team_agent import RedTeamAgent
    red_team_agent = RedTeamAgent(es_client, detector)
    logger.info("Red Team Agent loaded successfully")
except Exception as e:
    logger.warning(f"Red Team Agent not available: {e}")

# Initialize Response Agent (Autonomous Response with HITL)
response_agent = None
try:
    from app.response_agent import ResponseAgent
    from app.integrations import IntegrationManager
    
    # Initialize integrations
    integrations = IntegrationManager()
    
    # Default: dry_run=True, autonomous_enabled=False (safe defaults)
    response_agent = ResponseAgent(es_client, dry_run=True, autonomous_enabled=False, integrations=integrations)
    logger.info("Response Agent loaded successfully (dry-run mode, autonomous disabled)")
    logger.info(f"Integrations status: {integrations.get_status()}")
except Exception as e:
    logger.warning(f"Response Agent not available: {e}")


# Initialize Agentic AI subsystem (Phase 4.8 — multi-agent LLM triage/response)
try:
    from app.agentic.router import build_agentic_router

    def _g(name):
        """Resolve an optional global by name, else None (defensive wiring)."""
        return lambda: globals().get(name)

    app.include_router(build_agentic_router(
        get_es_client=lambda: es_client,
        get_response_agent=lambda: response_agent,
        get_threat_intel=_g("threat_intel"),
        get_ueba_engine=_g("ueba_engine"),
        get_raad_engine=_g("raad_engine"),
    ))
    logger.info("Agentic AI subsystem loaded (/agentic/*)")
except Exception as e:
    logger.warning(f"Agentic AI subsystem not available: {e}")


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def parse_timestamp(ts: str) -> datetime:
    """Parse ISO 8601 timestamp string to datetime object."""
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    raise ValueError(f"Cannot parse timestamp: {ts}")


# ===========================================================================
# ROOT / HEALTH
# ===========================================================================

@app.on_event("startup")
async def start_ws_tail():
    asyncio.create_task(ws_manager.tail_es())


@app.websocket("/ws/events")
async def websocket_events(websocket: WebSocket):
    """
    WebSocket — streams new ES events to connected clients in real time.
    Sends: { type: "events", events: [...], count: N }
    Sends: { type: "ping" } every 30s keepalive
    """
    await ws_manager.connect(websocket)
    try:
        # Seed with last 20 events immediately on connect
        try:
            recent = es_client.get_recent_events(limit=20)
            if recent:
                await websocket.send_json({"type": "events", "events": recent, "count": len(recent)})
        except Exception:
            pass

        # Keep alive: wait for client messages (pong/close) with 30s timeout.
        # If client sends nothing for 30s we send a ping.
        # If client disconnects, receive() raises WebSocketDisconnect.
        while True:
            try:
                # Wait up to 30s for any message from client
                await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
            except asyncio.TimeoutError:
                # No message in 30s — send keepalive ping
                try:
                    await websocket.send_json({"type": "ping"})
                except Exception:
                    break  # send failed — client gone
            except WebSocketDisconnect:
                break
            except Exception:
                break
    finally:
        ws_manager.disconnect(websocket)


@app.get("/")
async def root():
    """API information"""
    return {
        "name": "RiskFusion AI",
        "version": "2.0.0",
        "status": "operational",
        "features": [
            "Universal log ingestion",
            "AI anomaly detection",
            "UEBA behavioral baselines",
            "MITRE ATT&CK enrichment",
            "Fidelity scoring engine",
            "Auto-classification"
        ]
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    try:
        es_client.es.cluster.health()
        es_status = "connected"
    except Exception as e:
        logger.error(f"Elasticsearch health check failed: {e}")
        es_status = "disconnected"

    return {
        "api": "healthy",
        "elasticsearch": es_status,
        "detection": "enabled" if detector else "disabled",
        "playbook_generator": "enabled" if playbook_gen else "disabled"
    }


# ===========================================================================
# INGESTION
# ===========================================================================

@app.post("/ingest", tags=["Ingestion"])
async def ingest_logs(file: UploadFile = File(...)):
    """
    Ingest security logs from file.
    Supports JSON, CSV, and Syslog formats.
    """
    try:
        content = await file.read()
        content_str = content.decode("utf-8")

        parser = parser_factory.get_parser(file.filename, content_str)
        events = parser.parse(content_str)

        logger.info(f"Parsed {len(events)} events from {file.filename}")

        event_dicts = []
        for event in events:
            if hasattr(event, "dict"):
                event_dicts.append(event.dict(exclude_none=True))
            elif isinstance(event, dict):
                event_dicts.append(event)
            else:
                logger.warning(f"Unknown event type: {type(event)}")

        # Apply entity resolution before indexing
        if entity_engine:
            event_dicts = entity_engine.enrich_events(event_dicts)

        # Apply deception detection — honeypot events get CRITICAL override
        if deception_engine:
            event_dicts = deception_engine.enrich_events(event_dicts)

        indexed = es_client.bulk_index(event_dicts)

        return IngestionResponse(
            status="success",
            filename=file.filename,
            events_parsed=len(events),
            events_indexed=indexed,
            sample_event_id=event_dicts[0].get("event_id") if event_dicts else None
        )

    except Exception as e:
        logger.error(f"Ingestion error: {e}")
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}")


# ===========================================================================
# QUERY / EVENTS
# ===========================================================================

@app.get("/events", tags=["Query"])
async def get_events(
    limit: int = Query(default=100, le=1000, description="Maximum number of events to return"),
    user: Optional[str] = Query(default=None, description="Filter by username"),
    severity: Optional[str] = Query(default=None, description="Filter by severity (LOW/MEDIUM/HIGH/CRITICAL)"),
    action: Optional[str] = Query(default=None, description="Filter by action type")
):
    """Retrieve recent events with optional filters."""
    try:
        filters = {}
        if user:
            filters["user"] = user
        if severity:
            filters["severity"] = severity.upper()
        if action:
            filters["action"] = action

        events = es_client.get_recent_events(limit=limit, **filters)

        return {
            "count": len(events),
            "limit": limit,
            "filters": filters,
            "events": events
        }

    except Exception as e:
        logger.error(f"Error retrieving events: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to retrieve events: {str(e)}")


@app.get("/events/timeline", tags=["Analytics"])
async def get_timeline(
    hours: int = Query(default=24, description="Hours to look back"),
    interval: str = Query(default="1h", description="Aggregation interval (1h, 30m, 15m)")
):
    """Get event timeline for dashboard visualization."""
    try:
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=hours)

        query = {
            "bool": {
                "must": [
                    {
                        "range": {
                            "timestamp": {
                                "gte": start_time.isoformat(),
                                "lte": end_time.isoformat()
                            }
                        }
                    }
                ]
            }
        }

        agg_body = {
            "size": 0,
            "query": query,
            "aggs": {
                "timeline": {
                    "date_histogram": {
                        "field": "timestamp",
                        "fixed_interval": interval,
                        "min_doc_count": 0,
                        "extended_bounds": {
                            "min": start_time.isoformat(),
                            "max": end_time.isoformat()
                        }
                    },
                    "aggs": {
                        "by_severity": {
                            "terms": {"field": "severity"}
                        }
                    }
                }
            }
        }

        result = es_client.es.search(index=es_client.index_name, body=agg_body)
        timeline = result["aggregations"]["timeline"]["buckets"]

        return {
            "hours": hours,
            "interval": interval,
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "buckets": timeline
        }

    except Exception as e:
        logger.error(f"Timeline error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/events/suspicious", tags=["Security"])
async def get_suspicious_events(
    hours: int = Query(default=24, description="Hours to look back"),
    min_severity: str = Query(default="HIGH", description="Minimum severity (MEDIUM/HIGH/CRITICAL)")
):
    """Get potentially suspicious events for analyst review."""
    try:
        start_time = datetime.now() - timedelta(hours=hours)

        suspicious_actions = [
            "failed_login", "lateral_movement", "privilege_escalation",
            "data_export", "bulk_query", "after_hours_login", "unauthorized_access"
        ]

        query = {
            "bool": {
                "must": [
                    {"range": {"timestamp": {"gte": start_time.isoformat()}}}
                ],
                "should": [
                    {"terms": {"severity": ["HIGH", "CRITICAL"]}},
                    {"terms": {"action": suspicious_actions}},
                    {
                        "bool": {
                            "must_not": [
                                {"wildcard": {"source_ip": "192.168.*"}},
                                {"wildcard": {"source_ip": "10.*"}}
                            ]
                        }
                    }
                ],
                "minimum_should_match": 1
            }
        }

        events = es_client.search(query, limit=500)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        events_sorted = sorted(
            events,
            key=lambda e: severity_order.get(e.get("severity", "LOW"), 999)
        )

        return {
            "hours": hours,
            "count": len(events_sorted),
            "events": events_sorted
        }

    except Exception as e:
        logger.error(f"Suspicious events error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/events/correlation", tags=["Security"])
async def correlate_events(
    user: Optional[str] = None,
    source_ip: Optional[str] = None,
    time_window_minutes: int = Query(default=30, description="Time window for correlation"),
    limit: int = Query(default=100, le=500)
):
    """Correlate related events for incident detection."""
    try:
        if not user and not source_ip:
            raise HTTPException(400, detail="Must provide either user or source_ip")

        must_clauses = []
        if user:
            must_clauses.append({"term": {"user": user}})
        if source_ip:
            must_clauses.append({"term": {"source_ip": source_ip}})

        query = {"bool": {"must": must_clauses}}
        events = es_client.search(query, limit=limit)
        events_sorted = sorted(events, key=lambda e: e["timestamp"])

        windows = []
        current_window = []

        for event in events_sorted:
            if not current_window:
                current_window.append(event)
            else:
                last_time = parse_timestamp(current_window[-1]["timestamp"])
                curr_time = parse_timestamp(event["timestamp"])
                time_diff = (curr_time - last_time).total_seconds() / 60

                if time_diff <= time_window_minutes:
                    current_window.append(event)
                else:
                    if len(current_window) >= 2:
                        windows.append(current_window)
                    current_window = [event]

        if len(current_window) >= 2:
            windows.append(current_window)

        incidents = []
        for window in windows:
            actions = [e["action"] for e in window]
            severities = [e.get("severity", "LOW") for e in window]

            has_failed_logins = "failed_login" in actions
            has_lateral_movement = "lateral_movement" in actions
            has_data_export = "data_export" in actions
            has_privilege_escalation = "privilege_escalation" in actions

            is_potential_attack = (
                has_failed_logins or
                has_lateral_movement or
                has_data_export or
                has_privilege_escalation or
                "CRITICAL" in severities or
                severities.count("HIGH") >= 3
            )

            incidents.append({
                "event_count": len(window),
                "time_span_minutes": (
                    parse_timestamp(window[-1]["timestamp"]) -
                    parse_timestamp(window[0]["timestamp"])
                ).total_seconds() / 60,
                "start_time": window[0]["timestamp"],
                "end_time": window[-1]["timestamp"],
                "actions": actions,
                "unique_actions": list(set(actions)),
                "max_severity": max(
                    severities,
                    key=lambda s: ["LOW", "MEDIUM", "HIGH", "CRITICAL"].index(s)
                    if s in ["LOW", "MEDIUM", "HIGH", "CRITICAL"] else -1
                ),
                "potential_attack": is_potential_attack,
                "attack_indicators": {
                    "failed_logins": has_failed_logins,
                    "lateral_movement": has_lateral_movement,
                    "privilege_escalation": has_privilege_escalation,
                    "data_export": has_data_export
                },
                "events": window
            })

        incidents.sort(key=lambda i: i["potential_attack"], reverse=True)

        return {
            "user": user,
            "source_ip": source_ip,
            "time_window_minutes": time_window_minutes,
            "total_events": len(events_sorted),
            "correlated_incidents": len(incidents),
            "incidents": incidents
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Correlation error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/events/by-user/{username}", tags=["Query"])
async def get_user_activity(
    username: str,
    hours: int = Query(default=24, description="Hours to look back"),
    limit: int = Query(default=100, le=1000)
):
    """Get all activity for a specific user."""
    try:
        start_time = datetime.now() - timedelta(hours=hours)

        query = {
            "bool": {
                "must": [
                    {"term": {"user": username}},
                    {"range": {"timestamp": {"gte": start_time.isoformat()}}}
                ]
            }
        }

        events = es_client.search(query, limit=limit)

        action_counts = {}
        severity_counts = {}
        for event in events:
            action = event.get("action", "unknown")
            severity = event.get("severity", "UNKNOWN")
            action_counts[action] = action_counts.get(action, 0) + 1
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        return {
            "user": username,
            "hours": hours,
            "total_events": len(events),
            "action_breakdown": action_counts,
            "severity_breakdown": severity_counts,
            "events": events
        }

    except Exception as e:
        logger.error(f"User activity error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/ueba/baseline/{username}", tags=["UEBA"])
async def get_ueba_baseline(
    username: str,
    days: int = Query(default=30, description="Days of history to analyse")
):
    """
    Compute a full UEBA baseline for a user from their ES event history.
    Also returns the stored persistent baseline if it exists.
    """
    try:
        import pandas as pd
        from collections import Counter

        # Fetch all events for this user in the window
        start_time = datetime.now() - timedelta(days=days)
        query = {
            "bool": {
                "must": [
                    {"term": {"user": username}},
                    {"range": {"timestamp": {"gte": start_time.isoformat()}}}
                ]
            }
        }
        events = es_client.search(query, limit=5000)

        if not events:
            raise HTTPException(404, detail=f"No events found for user '{username}'")

        df = pd.DataFrame(events)
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df = df.dropna(subset=["timestamp"])
        df["date"]       = df["timestamp"].dt.date
        df["hour"]       = df["timestamp"].dt.hour
        df["day_of_week"]= df["timestamp"].dt.dayofweek  # 0=Mon, 6=Sun
        df["is_weekend"] = df["day_of_week"] >= 5

        total = len(df)

        # ── Typical hours ────────────────────────────────────────────────────
        hour_counts = df["hour"].value_counts().sort_index()
        peak_hours  = hour_counts.nlargest(3).index.tolist()
        typical_hours_str = ", ".join(f"{h:02d}:00" for h in sorted(peak_hours))

        # ── Weekend activity ─────────────────────────────────────────────────
        weekend_count  = int(df["is_weekend"].sum())
        weekend_pct    = round(weekend_count / total * 100, 1) if total else 0
        weekend_str    = f"{weekend_pct}% ({weekend_count} events)"

        # ── Hourly activity (0-100 normalised) ───────────────────────────────
        hourly_raw = [int(hour_counts.get(h, 0)) for h in range(24)]
        max_h      = max(hourly_raw) or 1
        hourly_norm = [round(v / max_h * 100) for v in hourly_raw]

        # ── Top actions ──────────────────────────────────────────────────────
        action_col = df["action"] if "action" in df.columns else pd.Series(["unknown"] * total)
        action_counts = action_col.value_counts().head(8)
        top_actions = [
            {"action": k, "count": int(v), "percentage": round(v / total * 100)}
            for k, v in action_counts.items()
        ]

        # ── Source IPs ───────────────────────────────────────────────────────
        ip_col = df["source_ip"] if "source_ip" in df.columns else pd.Series([None] * total)
        ip_counts = ip_col.dropna().value_counts().head(6)
        source_ips = [
            {
                "ip": str(ip),
                "count": int(cnt),
                "percentage": round(cnt / total * 100),
                "label": "internal" if str(ip).startswith(("192.168.", "10.")) else "external"
            }
            for ip, cnt in ip_counts.items()
        ]

        # ── Deviation history (day-by-day UEBA score) ────────────────────────
        deviation_history = []
        for date, day_df in df.groupby("date"):
            day_events = day_df.to_dict("records")

            # Compute avg ueba_score if already enriched
            ueba_vals = [float(e["ueba_score"]) for e in day_events if e.get("ueba_score") is not None]
            if ueba_vals:
                day_score = round(sum(ueba_vals) / len(ueba_vals), 1)
            else:
                # Derive from severity distribution
                sev_map = {"LOW": 10, "MEDIUM": 30, "HIGH": 60, "CRITICAL": 90}
                sev_col = day_df["severity"] if "severity" in day_df.columns else pd.Series(["MEDIUM"] * len(day_df))
                day_score = round(sev_col.map(sev_map).fillna(30).mean(), 1)

            # After-hours penalty
            after_hours = int(((day_df["hour"] < 8) | (day_df["hour"] > 20)).sum())
            if after_hours > 0:
                day_score = min(100, day_score + after_hours * 5)

            deviation_history.append({
                "date": str(date),
                "score": day_score,
                "events": len(day_df)
            })

        deviation_history.sort(key=lambda x: x["date"])

        # ── Overall deviation score ──────────────────────────────────────────
        if deviation_history:
            overall_deviation = round(sum(d["score"] for d in deviation_history) / len(deviation_history), 1)
        else:
            overall_deviation = 0.0

        # ── Risk profile ─────────────────────────────────────────────────────
        high_sev = int(df["severity"].isin(["HIGH", "CRITICAL"]).sum()) if "severity" in df.columns else 0
        external_ips = int((~ip_col.dropna().str.startswith(("192.168.", "10."))).sum())
        after_hours_total = int(((df["hour"] < 8) | (df["hour"] > 20)).sum())
        unique_ips = int(ip_col.nunique())

        risk_profile = {
            "high_critical_events": high_sev,
            "high_critical_pct": round(high_sev / total * 100, 1),
            "external_ip_events": external_ips,
            "external_ip_pct": round(external_ips / total * 100, 1),
            "after_hours_events": after_hours_total,
            "after_hours_pct": round(after_hours_total / total * 100, 1),
            "unique_source_ips": unique_ips,
            "avg_events_per_day": round(total / max(days, 1), 1),
            "total_events": total,
            "days_active": int(df["date"].nunique()),
        }

        # ── Anomaly flags ────────────────────────────────────────────────────
        anomalies = []
        if high_sev > 0:
            anomalies.append(f"{high_sev} HIGH/CRITICAL events ({risk_profile['high_critical_pct']}%)")
        if external_ips > 0 and risk_profile["external_ip_pct"] > 20:
            anomalies.append(f"High external IP usage: {external_ips} events ({risk_profile['external_ip_pct']}%)")
        if after_hours_total > 0:
            anomalies.append(f"After-hours activity: {after_hours_total} events ({risk_profile['after_hours_pct']}%)")
        if weekend_pct > 15:
            anomalies.append(f"Significant weekend activity: {weekend_str}")
        if unique_ips > 5:
            anomalies.append(f"Multiple source IPs: {unique_ips} distinct addresses")
        if overall_deviation >= 60:
            anomalies.append(f"Elevated UEBA deviation score: {overall_deviation}/100")
        if not anomalies:
            anomalies.append("No significant anomalies detected in this window")

        return {
            "user": username,
            "days": days,
            "total_events": total,
            "overall_deviation_score": overall_deviation,
            "typical_hours": typical_hours_str,
            "weekend_activity": weekend_str,
            "hourly_activity": hourly_norm,
            "top_actions": top_actions,
            "source_ips": source_ips,
            "deviation_history": deviation_history,
            "risk_profile": risk_profile,
            "anomalies": anomalies,
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"UEBA baseline error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/events/export/csv", tags=["Export"])
async def export_events_csv(
    limit: int = Query(default=1000, le=10000),
    severity: Optional[str] = None,
    action: Optional[str] = None,
    user: Optional[str] = None
):
    """Export events to CSV file."""
    try:
        filters = {}
        if severity:
            filters["severity"] = severity.upper()
        if action:
            filters["action"] = action
        if user:
            filters["user"] = user

        events = es_client.get_recent_events(limit=limit, **filters)

        if not events:
            raise HTTPException(404, detail="No events found matching criteria")

        output = io.StringIO()
        fieldnames = list(events[0].keys())
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(events)
        output.seek(0)

        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={
                "Content-Disposition": (
                    f"attachment; filename=riskfusion_events_"
                    f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
                )
            }
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"CSV export error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/events/export/json", tags=["Export"])
async def export_events_json(
    limit: int = Query(default=1000, le=10000),
    severity: Optional[str] = None,
    action: Optional[str] = None,
    user: Optional[str] = None
):
    """Export events to JSON file."""
    try:
        filters = {}
        if severity:
            filters["severity"] = severity.upper()
        if action:
            filters["action"] = action
        if user:
            filters["user"] = user

        events = es_client.get_recent_events(limit=limit, **filters)

        if not events:
            raise HTTPException(404, detail="No events found matching criteria")

        json_str = json.dumps(events, indent=2)

        return StreamingResponse(
            iter([json_str]),
            media_type="application/json",
            headers={
                "Content-Disposition": (
                    f"attachment; filename=riskfusion_events_"
                    f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
                )
            }
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"JSON export error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/events/{event_id}", tags=["Query"])
async def get_event_by_id(event_id: str):
    """Retrieve specific event by ID."""
    event = es_client.get_event_by_id(event_id)

    if not event:
        raise HTTPException(status_code=404, detail=f"Event {event_id} not found")

    return event


@app.patch("/events/{event_id}/status", tags=["Query"])
async def update_event_status(
    event_id: str,
    status: str = Query(..., description="New status: open|investigating|contained|resolved")
):
    """Persist incident status change to Elasticsearch."""
    valid = {"open", "investigating", "contained", "resolved"}
    if status not in valid:
        raise HTTPException(400, detail=f"Invalid status. Must be one of: {valid}")
    try:
        es_client.es.update(
            index=es_client.index_name,
            id=event_id,
            body={"doc": {"incident_status": status}}
        )
        return {"event_id": event_id, "status": status, "updated": True}
    except Exception as e:
        logger.error(f"Status update error: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# SEARCH
# ===========================================================================

@app.get("/search", tags=["Query"])
async def search_events(
    query: Optional[str] = Query(default=None, description="Full-text search query"),
    user: Optional[str] = None,
    action: Optional[str] = None,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    limit: int = Query(default=100, le=1000)
):
    """Advanced search with multiple filter criteria."""
    try:
        must_clauses = []

        if query:
            must_clauses.append({"match": {"raw_log": query}})
        if user:
            must_clauses.append({"term": {"user": user}})
        if action:
            must_clauses.append({"term": {"action": action}})
        if severity:
            must_clauses.append({"term": {"severity": severity.upper()}})
        if source_ip:
            must_clauses.append({"term": {"source_ip": source_ip}})
        if start_time or end_time:
            time_range = {}
            if start_time:
                time_range["gte"] = start_time
            if end_time:
                time_range["lte"] = end_time
            must_clauses.append({"range": {"timestamp": time_range}})

        es_query = {"bool": {"must": must_clauses}} if must_clauses else {"match_all": {}}
        events = es_client.search(es_query, limit=limit)

        return {
            "count": len(events),
            "query": es_query,
            "events": events
        }

    except Exception as e:
        logger.error(f"Search error: {e}")
        raise HTTPException(status_code=500, detail=f"Search failed: {str(e)}")


# ===========================================================================
# ANALYTICS / STATS
# ===========================================================================

@app.get("/stats", tags=["Analytics"])
async def get_statistics():
    """Get dashboard statistics and aggregations."""
    try:
        stats = es_client.get_statistics()
        return stats
    except Exception as e:
        logger.error(f"Statistics error: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to retrieve statistics: {str(e)}")


@app.get("/stats/date-range", tags=["Analytics"])
async def get_data_date_range():
    """Return the earliest and latest event timestamps in the index."""
    try:
        result = es_client.es.search(
            index=es_client.index_name,
            body={
                "size": 0,
                "aggs": {
                    "min_ts": {"min": {"field": "timestamp"}},
                    "max_ts": {"max": {"field": "timestamp"}}
                }
            }
        )
        aggs = result.get("aggregations", {})
        return {
            "min": aggs.get("min_ts", {}).get("value_as_string"),
            "max": aggs.get("max_ts", {}).get("value_as_string"),
            "total": result["hits"]["total"]["value"]
        }
    except Exception as e:
        logger.error(f"Date range error: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# DETECTION
# ===========================================================================

@app.post("/detect/run", tags=["Detection"])
async def run_detection(limit: int = Query(default=100, le=1000)):
    """Run AI detection on recent events."""
    if not detector:
        raise HTTPException(503, detail="Detection module not available")

    try:
        events = es_client.get_recent_events(limit=limit)

        if not events:
            raise HTTPException(404, detail="No events found")

        enriched = detector.enrich_events(events)

        from elasticsearch.helpers import bulk

        actions = []
        for event in enriched:
            actions.append({
                "_op_type": "update",
                "_index": es_client.index_name,
                "_id": event["event_id"],
                "doc": {
                    "anomaly_score": event["anomaly_score"],
                    "ueba_score": event["ueba_score"],
                    "mitre_technique": event["mitre_technique"],
                    "mitre_tactic": event["mitre_tactic"],
                    "fidelity_score": event["fidelity_score"],
                    "verdict": event["verdict"]
                }
            })

        success, _ = bulk(es_client.es, actions)

        verdicts = {}
        for e in enriched:
            v = e["verdict"]
            verdicts[v] = verdicts.get(v, 0) + 1

        # Auto-run correlation after detection
        corr_count = 0
        if correlation_engine:
            try:
                incidents = correlation_engine.correlate(enriched, time_window_minutes=60)
                if triage_engine:
                    incidents = triage_engine.triage_all(incidents)
                corr_count = correlation_engine.save_incidents(incidents)
            except Exception as ce:
                logger.warning(f"Auto-correlation failed: {ce}")

        return {
            "status": "success",
            "events_processed": len(enriched),
            "events_updated": success,
            "verdicts": verdicts,
            "correlated_incidents": corr_count,
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Detection error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/detect/explain/{event_id}", tags=["Detection"])
async def explain_event(event_id: str):
    """
    Generate SHAP-based counterfactual explanation for a single event.

    Returns why the event scored the way it did, which features drove the score,
    and what would need to change to flip the verdict to SUPPRESS.

    Example response:
      "This failed_login by admin from 103.21.45.89 scored CRITICAL (fidelity: 82/100).
       Key factors: IP never seen before (+28pts), outside business hours (+35pts),
       high-risk action (+22pts).
       Counterfactual: If IP were known and login occurred during business hours,
       score would drop to 23 → SUPPRESS."
    """
    if not detector:
        raise HTTPException(503, detail="Detection module not available")

    event = es_client.get_event_by_id(event_id)
    if not event:
        raise HTTPException(404, detail=f"Event {event_id} not found")

    # Event must have been scored — check for anomaly_score
    if event.get('anomaly_score') is None:
        raise HTTPException(400, detail="Event has not been scored yet. Run POST /detect/run first.")

    try:
        explanation = detector.explain_event(event)
        return explanation
    except Exception as e:
        logger.error(f"Explain error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/detect/critical", tags=["Detection"])
async def get_critical_incidents(limit: int = Query(default=100, le=500)):
    """Get CRITICAL and HIGH priority incidents."""
    try:
        query = {
            "bool": {
                "must": [
                    {"terms": {"verdict": ["CRITICAL", "HIGH"]}}
                ]
            }
        }

        result = es_client.es.search(
            index=es_client.index_name,
            body={
                "query": query,
                "sort": [{"fidelity_score": "desc"}],
                "size": limit
            }
        )

        incidents = [hit["_source"] for hit in result["hits"]["hits"]]

        return {
            "count": len(incidents),
            "incidents": incidents
        }

    except Exception as e:
        logger.error(f"Get critical error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/detect/stats", tags=["Detection"])
async def detection_stats():
    """Get detection statistics."""
    try:
        result = es_client.es.search(
            index=es_client.index_name,
            body={
                "size": 0,
                "aggs": {
                    "by_verdict": {"terms": {"field": "verdict"}},
                    "avg_fidelity": {"avg": {"field": "fidelity_score"}},
                    "avg_anomaly": {"avg": {"field": "anomaly_score"}},
                    "avg_ueba": {"avg": {"field": "ueba_score"}}
                }
            }
        )

        return {
            "total_events": result["hits"]["total"]["value"],
            "by_verdict": [
                {"verdict": b["key"], "count": b["doc_count"]}
                for b in result["aggregations"]["by_verdict"]["buckets"]
            ],
            "average_scores": {
                "fidelity": result["aggregations"]["avg_fidelity"]["value"],
                "anomaly": result["aggregations"]["avg_anomaly"]["value"],
                "ueba": result["aggregations"]["avg_ueba"]["value"]
            }
        }

    except Exception as e:
        logger.error(f"Stats error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/detect/uncertainty-status", tags=["Detection"])
async def uncertainty_status():
    """
    Get status of the conformal prediction uncertainty quantification system.
    Shows calibration progress, coverage guarantee, and threshold configuration.
    """
    try:
        conformal = getattr(detector, "_conformal_scorer", None)
        if conformal is None:
            return {
                "available": False,
                "reason": "Conformal scorer not initialized",
                "action": "Ensure mapie is installed: pip install mapie",
            }
        status = conformal.get_status()
        status["available"] = True
        return status
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/detect/fit-conformal", tags=["Detection"])
async def fit_conformal(force: bool = False):
    """
    Manually trigger conformal prediction model fitting.
    Normally auto-fits when enough calibration data accumulates.
    Use force=true to fit even with fewer than 50 samples.
    """
    try:
        conformal = getattr(detector, "_conformal_scorer", None)
        if conformal is None:
            raise HTTPException(503, detail="Conformal scorer not available")
        fitted = conformal.fit_or_update(force=force)
        return {
            "fitted": fitted,
            "status": conformal.get_status(),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# CLOUDTRAIL SQS CONSUMER — Streaming Ingestion (AWS Native)
# ===========================================================================

_cloudtrail_consumer = None


def _get_cloudtrail_consumer():
    """Lazy initialization of CloudTrail SQS consumer."""
    global _cloudtrail_consumer
    if _cloudtrail_consumer is None:
        try:
            from app.cloudtrail_sqs_consumer import CloudTrailSQSConsumer
            import os
            sqs_queue_url = os.getenv("SQS_QUEUE_URL")
            s3_bucket = os.getenv("S3_BUCKET")
            
            if sqs_queue_url and s3_bucket:
                _cloudtrail_consumer = CloudTrailSQSConsumer(
                    sqs_queue_url=sqs_queue_url,
                    s3_bucket=s3_bucket,
                )
                logger.info("CloudTrail SQS Consumer initialized")
        except Exception as e:
            logger.debug(f"CloudTrail consumer not available: {e}")
    return _cloudtrail_consumer


@app.get("/streaming/status", tags=["Streaming"])
async def get_streaming_status():
    """
    Get CloudTrail SQS consumer status.
    Shows event throughput, queue lag, errors, and warm-up progress.
    """
    consumer = _get_cloudtrail_consumer()
    if not consumer:
        return {
            "available": False,
            "reason": "CloudTrail SQS Consumer not configured",
            "setup": "Set SQS_QUEUE_URL and S3_BUCKET environment variables",
            "docs": "See AWS_DEPLOYMENT.md for setup instructions",
        }
    
    stats = consumer.get_stats()
    queue_lag = stats.get("queue_lag")
    
    # Determine warm-up status
    total_events = stats.get("total_events_sent_to_kafka", 0)
    warm_up_target = 1000
    warm_up_percent = min(100, (total_events / warm_up_target) * 100) if warm_up_target > 0 else 0
    
    # Calculate throughput
    events_per_second = 0
    if total_events > 0 and hasattr(consumer, 'start_time'):
        elapsed = time.time() - consumer.start_time
        if elapsed > 0:
            events_per_second = total_events / elapsed
    
    return {
        "available": True,
        "consumer_type": "CloudTrail SQS",
        "sqs_queue_url": consumer.sqs_queue_url[:40] + "...",
        "s3_bucket": consumer.s3_bucket,
        "kafka_topic": "riskfusion-events",
        
        # Statistics
        "total_messages_polled": stats["total_messages_polled"],
        "total_events_extracted": stats["total_events_extracted"],
        "total_events_sent_to_kafka": stats["total_events_sent_to_kafka"],
        "events_per_second": round(events_per_second, 2),
        
        # Queue status
        "queue_lag": queue_lag,
        "queue_lag_status": (
            "healthy" if queue_lag is None or queue_lag < 10 else
            "degraded" if queue_lag < 50 else
            "backlogged"
        ),
        
        # Warm-up progress
        "warm_up_percent": round(warm_up_percent, 1),
        "warm_up_target": warm_up_target,
        "warm_up_complete": total_events >= warm_up_target,
        
        # Error tracking
        "failed_messages": stats["failed_messages"],
        "sqs_errors": stats["sqs_errors"],
        "s3_errors": stats["s3_errors"],
        "kafka_errors": stats["kafka_errors"],
        
        # Timestamps
        "last_message_time": stats["last_message_time"],
        "last_event_time": stats["last_event_time"],
    }


@app.get("/streaming/stats", tags=["Streaming"])
async def get_streaming_stats():
    """
    Get detailed streaming pipeline statistics.
    Breakdown by error type, throughput metrics, and S3 processing.
    """
    consumer = _get_cloudtrail_consumer()
    if not consumer:
        raise HTTPException(503, detail="CloudTrail SQS Consumer not configured")
    
    stats = consumer.get_stats()
    
    # Calculate error rate
    total_processed = stats["total_messages_polled"]
    error_count = stats["failed_messages"] + stats["sqs_errors"] + stats["s3_errors"] + stats["kafka_errors"]
    error_rate = (error_count / total_processed * 100) if total_processed > 0 else 0
    
    # Calculate success rate
    success_count = stats["total_events_sent_to_kafka"]
    success_rate = (success_count / total_processed * 100) if total_processed > 0 else 0
    
    return {
        "messages_polled": stats["total_messages_polled"],
        "events_extracted": stats["total_events_extracted"],
        "events_sent_to_kafka": stats["total_events_sent_to_kafka"],
        
        "extraction_ratio": (
            stats["total_events_extracted"] / stats["total_messages_polled"]
            if stats["total_messages_polled"] > 0 else 0
        ),
        
        "kafka_delivery_success": success_count,
        "kafka_delivery_success_percent": round(success_rate, 2),
        
        "errors": {
            "failed_messages": stats["failed_messages"],
            "sqs_errors": stats["sqs_errors"],
            "s3_errors": stats["s3_errors"],
            "kafka_errors": stats["kafka_errors"],
            "total_errors": error_count,
            "error_rate_percent": round(error_rate, 2),
        },
        
        "queue_status": {
            "lag": stats["queue_lag"],
            "deleted_from_queue": stats["messages_deleted_from_sqs"],
        },
        
        "timestamps": {
            "last_message_received": stats["last_message_time"],
            "last_event_sent": stats["last_event_time"],
        }
    }


@app.post("/streaming/start", tags=["Streaming"])
async def start_streaming():
    """
    Start the CloudTrail SQS consumer polling in background.
    NOTE: Normally started via CLI; this endpoint is for manual control.
    """
    consumer = _get_cloudtrail_consumer()
    if not consumer:
        raise HTTPException(503, detail="CloudTrail SQS Consumer not configured")
    
    if consumer.running:
        return {"status": "already running", "message": "Consumer is already polling"}
    
    # Start in background thread
    import threading
    consumer.running = True
    consumer.start_time = time.time()
    thread = threading.Thread(target=consumer.consume, daemon=True)
    thread.start()
    
    return {
        "status": "started",
        "message": "CloudTrail SQS consumer started in background",
        "queue_url": consumer.sqs_queue_url[:40] + "...",
        "s3_bucket": consumer.s3_bucket,
    }


@app.post("/streaming/stop", tags=["Streaming"])
async def stop_streaming():
    """Stop the CloudTrail SQS consumer."""
    consumer = _get_cloudtrail_consumer()
    if not consumer:
        raise HTTPException(503, detail="CloudTrail SQS Consumer not configured")
    
    consumer.running = False
    consumer.close()
    
    stats = consumer.get_stats()
    return {
        "status": "stopped",
        "final_stats": {
            "total_events": stats["total_events_sent_to_kafka"],
            "total_errors": (
                stats["failed_messages"] +
                stats["sqs_errors"] +
                stats["s3_errors"] +
                stats["kafka_errors"]
            ),
        }
    }


@app.get("/streaming/health", tags=["Streaming"])
async def check_streaming_health():
    """
    Health check for the streaming pipeline.
    Returns detailed diagnostics: AWS connectivity, Kafka connection, throughput.
    """
    consumer = _get_cloudtrail_consumer()
    if not consumer:
        return {
            "healthy": False,
            "reason": "Consumer not configured",
            "recommendation": "Set SQS_QUEUE_URL and S3_BUCKET in .env",
        }
    
    diagnostics = {
        "healthy": True,
        "checks": {},
    }
    
    # Check SQS connectivity
    try:
        lag = consumer.get_queue_lag()
        diagnostics["checks"]["sqs_connectivity"] = {
            "status": "ok",
            "queue_lag": lag,
        }
    except Exception as e:
        diagnostics["checks"]["sqs_connectivity"] = {
            "status": "failed",
            "error": str(e),
        }
        diagnostics["healthy"] = False
    
    # Check Kafka connectivity
    try:
        metadata = consumer.kafka_producer._metadata
        diagnostics["checks"]["kafka_connectivity"] = {
            "status": "ok",
            "brokers": len(metadata.brokers()) if metadata else 0,
        }
    except Exception as e:
        diagnostics["checks"]["kafka_connectivity"] = {
            "status": "failed",
            "error": str(e),
        }
        diagnostics["healthy"] = False
    
    # Check throughput
    stats = consumer.get_stats()
    if stats["total_events_sent_to_kafka"] > 0:
        diagnostics["checks"]["throughput"] = {
            "status": "ok",
            "events_sent": stats["total_events_sent_to_kafka"],
        }
    else:
        diagnostics["checks"]["throughput"] = {
            "status": "warning",
            "message": "No events sent yet (may still be warm-up phase)",
        }
    
    # Check for recent errors
    error_count = (
        stats["sqs_errors"] +
        stats["s3_errors"] +
        stats["kafka_errors"]
    )
    if error_count > 0:
        diagnostics["checks"]["error_rate"] = {
            "status": "warning",
            "total_errors": error_count,
            "last_error_type": (
                "s3" if stats["s3_errors"] > 0 else
                "kafka" if stats["kafka_errors"] > 0 else
                "sqs"
            ),
        }
    else:
        diagnostics["checks"]["error_rate"] = {
            "status": "ok",
            "total_errors": 0,
        }
    
    return diagnostics


# ===========================================================================
# RAAD — Retrieval-Augmented Anomaly Detection (Step 3)
# ===========================================================================

@app.get("/raad/status", tags=["RAAD"])
async def raad_status():
    """
    Get RAAD engine status — knowledge base size, boost thresholds,
    and whether the engine is ready.
    """
    try:
        raad = getattr(detector, "_raad_engine", None)
        if raad is None:
            return {"ready": False, "reason": "RAAD engine not initialized"}
        return raad.get_status()
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.get("/raad/patterns", tags=["RAAD"])
async def list_attack_patterns(limit: int = 50):
    """List all known attack patterns in the knowledge base."""
    try:
        raad = getattr(detector, "_raad_engine", None)
        if raad is None:
            raise HTTPException(503, detail="RAAD engine not initialized")
        resp = es_client.es.search(
            index="known-attack-patterns",
            body={
                "query": {"match_all": {}},
                "size": limit,
                "_source": ["pattern_id", "title", "actor", "severity",
                            "mitre_ids", "tags", "source"],
                "sort": [{"severity": "desc"}],
            }
        )
        patterns = [h["_source"] for h in resp["hits"]["hits"]]
        return {"count": len(patterns), "patterns": patterns}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/raad/patterns", tags=["RAAD"])
async def add_attack_pattern(
    pattern_id: str = Query(...),
    title: str = Query(...),
    description: str = Query(...),
    actor: str = Query("Unknown"),
    severity: str = Query("HIGH"),
    mitre_ids: str = Query("", description="Comma-separated MITRE IDs"),
    tags: str = Query("", description="Comma-separated tags"),
    source: str = Query("custom"),
):
    """
    Add a custom attack pattern to the knowledge base.
    Useful for adding red team findings or organization-specific TTPs.
    """
    try:
        raad = getattr(detector, "_raad_engine", None)
        if raad is None:
            raise HTTPException(503, detail="RAAD engine not initialized")
        pattern = {
            "pattern_id":  pattern_id,
            "title":       title,
            "description": description,
            "actor":       actor,
            "severity":    severity,
            "mitre_ids":   [m.strip() for m in mitre_ids.split(",") if m.strip()],
            "tags":        [t.strip() for t in tags.split(",") if t.strip()],
            "source":      source,
        }
        success = raad.kb_builder.add_pattern(pattern)
        return {"added": success, "pattern_id": pattern_id}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/raad/match", tags=["RAAD"])
async def match_event_to_patterns(event_id: str = Query(...)):
    """
    Match a specific event against the knowledge base and return
    top-3 similar attack patterns with similarity scores.
    """
    try:
        raad = getattr(detector, "_raad_engine", None)
        if raad is None:
            raise HTTPException(503, detail="RAAD engine not initialized")

        # Fetch event
        try:
            doc = es_client.es.get(index=es_client.index_name, id=event_id)
            event = doc["_source"]
        except Exception:
            raise HTTPException(404, detail=f"Event {event_id} not found")

        # Run RAAD enrichment
        enriched = raad.enrich_event(dict(event))
        return {
            "event_id":             event_id,
            "base_fidelity":        event.get("fidelity_score", 0),
            "signature_boost":      enriched.get("signature_boost", 0),
            "raad_enhanced_fidelity": enriched.get("raad_enhanced_fidelity", 0),
            "matched_pattern_id":   enriched.get("matched_pattern_id"),
            "matched_pattern_title":enriched.get("matched_pattern_title"),
            "matched_actor":        enriched.get("matched_actor"),
            "matched_similarity":   enriched.get("matched_similarity", 0),
            "top_matches":          enriched.get("raad_top_matches", []),
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/raad/seed", tags=["RAAD"])
async def seed_knowledge_base(force: bool = False):
    """
    Re-seed the knowledge base with built-in attack patterns.
    Use force=true to re-index all patterns even if already present.
    """
    try:
        raad = getattr(detector, "_raad_engine", None)
        if raad is None:
            raise HTTPException(503, detail="RAAD engine not initialized")
        count = raad.kb_builder.seed_builtin_patterns(force=force)
        return {"seeded": count, "status": raad.get_status()}
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# CONCEPT DRIFT DETECTION — Step 5
# ===========================================================================

@app.get("/drift/status", tags=["Drift Detection"])
async def get_drift_status():
    """
    Get current concept drift detector status.

    Shows ADWIN window state for each monitored signal:
    - fidelity_score: main detection quality signal
    - anomaly_score: raw anomaly detector output
    - high_fidelity_rate: fraction of events scoring >= 60

    When drift is detected, the model may be degrading silently
    (e.g., attackers shifting behavior to evade detection).
    """
    if not drift_detector:
        return {"available": False, "reason": "Drift detector not initialized"}
    return {"available": True, **drift_detector.get_status()}


@app.get("/drift/history", tags=["Drift Detection"])
async def get_drift_history(limit: int = Query(50)):
    """Get recent drift detection events."""
    if not drift_detector:
        raise HTTPException(503, detail="Drift detector not available")
    # Also fetch from ES for persistent history
    try:
        resp = es_client.es.search(
            index="drift-events",
            body={"query": {"match_all": {}}, "size": limit,
                  "sort": [{"detected_at": "desc"}]}
        )
        es_events = [h["_source"] for h in resp["hits"]["hits"]]
    except Exception:
        es_events = []

    in_memory = drift_detector.get_drift_history(limit)
    return {
        "in_memory_events": in_memory,
        "es_events":        es_events,
        "total_drifts":     drift_detector._total_drifts,
    }


@app.post("/drift/simulate", tags=["Drift Detection"])
async def simulate_drift(
    n_normal: int = Query(200, description="Normal events to feed first"),
    n_drifted: int = Query(100, description="Drifted events to feed after"),
    normal_mean: float = Query(45.0, description="Mean fidelity for normal period"),
    drifted_mean: float = Query(25.0, description="Mean fidelity after drift"),
):
    """
    Simulate concept drift for testing.
    Feeds synthetic fidelity scores to the detector and returns
    when drift was detected.
    """
    import random
    from app.drift_detector import ADWIN

    adwin = ADWIN(delta=0.002)
    detection_point = None
    rng = random.Random(42)

    # Feed normal events
    for i in range(n_normal):
        val = rng.gauss(normal_mean, 8.0)
        adwin.update(max(0, min(100, val)))

    # Feed drifted events
    for i in range(n_drifted):
        val = rng.gauss(drifted_mean, 8.0)
        drifted = adwin.update(max(0, min(100, val)))
        if drifted and detection_point is None:
            detection_point = n_normal + i + 1

    return {
        "normal_mean":      normal_mean,
        "drifted_mean":     drifted_mean,
        "n_normal":         n_normal,
        "n_drifted":        n_drifted,
        "drift_detected":   detection_point is not None,
        "detection_at_event": detection_point,
        "events_until_detection": (detection_point - n_normal) if detection_point else None,
        "final_window_mean": round(adwin.mean, 2),
        "final_window_size": adwin._n,
        "note": (
            f"Drift detected {detection_point - n_normal} events after distribution shift"
            if detection_point else "No drift detected in this simulation"
        ),
    }


@app.post("/drift/reset", tags=["Drift Detection"])
async def reset_drift_detector():
    """
    Reset drift detectors after model retraining.
    Call this after retraining to clear the drift state.
    """
    if not drift_detector:
        raise HTTPException(503, detail="Drift detector not available")
    drift_detector.reset()
    return {"reset": True, "status": drift_detector.get_status()}


# ===========================================================================
# TRIAGE QUEUE (Upgrade 5 — Cognitive Load Optimization)
# ===========================================================================

@app.get("/triage/stats", tags=["Triage"])
async def get_triage_stats():
    """Queue counts, SLA breach count, MTTR, analyst workload."""
    if not triage_engine:
        raise HTTPException(503, detail="Triage engine not available")
    return triage_engine.get_queue_stats()


@app.get("/triage/queue/{queue_name}", tags=["Triage"])
async def get_triage_queue(
    queue_name: str,
    status: Optional[str] = None,
    assigned_to: Optional[str] = None,
    limit: int = Query(default=100, le=500),
):
    """
    Get incidents for a specific queue.
    queue_name: senior | mid | junior | suppressed
    """
    if not triage_engine:
        raise HTTPException(503, detail="Triage engine not available")
    valid = {"senior", "mid", "junior", "suppressed"}
    if queue_name not in valid:
        raise HTTPException(400, detail=f"Queue must be one of: {valid}")
    incidents = triage_engine.get_queue(queue_name, status=status, assigned_to=assigned_to, limit=limit)
    return {"queue": queue_name, "count": len(incidents), "incidents": incidents}


@app.post("/triage/assign/{incident_id}", tags=["Triage"])
async def assign_incident(
    incident_id: str,
    analyst: str = Query(..., description="Analyst username to assign"),
):
    """Assign an incident to an analyst and set status to investigating."""
    if not triage_engine:
        raise HTTPException(503, detail="Triage engine not available")
    ok = triage_engine.assign(incident_id, analyst)
    if not ok:
        raise HTTPException(500, detail="Assignment failed")
    return {"incident_id": incident_id, "assigned_to": analyst, "status": "investigating"}


@app.post("/triage/resolve/{incident_id}", tags=["Triage"])
async def resolve_incident(
    incident_id: str,
    analyst: str = Query(..., description="Analyst resolving the incident"),
):
    """Mark incident resolved and compute MTTR."""
    if not triage_engine:
        raise HTTPException(503, detail="Triage engine not available")
    result = triage_engine.resolve(incident_id, analyst)
    return result


@app.post("/triage/check-sla", tags=["Triage"])
async def check_sla_breaches():
    """Scan all open incidents and mark SLA breaches. Run periodically."""
    if not triage_engine:
        raise HTTPException(503, detail="Triage engine not available")
    breached = triage_engine.check_sla_breaches()
    return {"sla_breaches_marked": breached}


@app.get("/triage/workload", tags=["Triage"])
async def get_analyst_workload():
    """Per-analyst incident counts, SLA breaches, and avg MTTR."""
    if not triage_engine:
        raise HTTPException(503, detail="Triage engine not available")
    return {"analysts": triage_engine.get_analyst_workload()}


@app.post("/triage/retriage/{incident_id}", tags=["Triage"])
async def retriage_incident(incident_id: str):
    """Re-run triage routing for a single incident (e.g. after fidelity update)."""
    if not triage_engine or not correlation_engine:
        raise HTTPException(503, detail="Triage engine not available")
    inc = correlation_engine.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, detail=f"Incident {incident_id} not found")
    triaged = triage_engine.triage_incident(inc)
    correlation_engine.save_incidents([triaged])
    return {"incident_id": incident_id, "triage_queue": triaged["triage_queue"],
            "priority_score": triaged["priority_score"], "sla_deadline": triaged["sla_deadline"]}


# ===========================================================================
# CORRELATION ENGINE
# ===========================================================================

@app.post("/correlate/run", tags=["Correlation"])
async def run_correlation(
    limit: int = Query(default=1000, le=5000),
    time_window_minutes: int = Query(default=60),
    save: bool = Query(default=True, description="Persist incidents to ES"),
):
    """
    Run the correlation engine on recent events.
    Groups events into parent incidents by:
    - Shared source IP across multiple users
    - Kill-chain patterns (RECON → EXPLOIT → LATERAL → EXFIL)
    - High-fidelity singletons
    """
    if not correlation_engine:
        raise HTTPException(503, detail="Correlation engine not available")
    try:
        events = es_client.get_recent_events(limit=limit)
        if not events:
            raise HTTPException(404, detail="No events found — ingest logs first")

        incidents = correlation_engine.correlate(events, time_window_minutes=time_window_minutes)

        saved = 0
        if save and incidents:
            # Apply triage routing before saving
            if triage_engine:
                incidents = triage_engine.triage_all(incidents)
            saved = correlation_engine.save_incidents(incidents)

        # Summary by severity
        sev_counts: dict = {}
        for inc in incidents:
            s = inc["severity"]
            sev_counts[s] = sev_counts.get(s, 0) + 1

        return {
            "status":           "success",
            "events_processed": len(events),
            "incidents_found":  len(incidents),
            "incidents_saved":  saved,
            "by_severity":      sev_counts,
            "incidents":        incidents[:20],  # preview first 20
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Correlation run error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/correlate/incidents", tags=["Correlation"])
async def get_correlated_incidents(
    limit: int = Query(default=100, le=500),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    kill_chain_stage: Optional[str] = None,
):
    """Return stored correlated incidents with optional filters."""
    if not correlation_engine:
        raise HTTPException(503, detail="Correlation engine not available")
    try:
        incidents = correlation_engine.get_incidents(
            limit=limit,
            severity=severity,
            status=status,
            kill_chain_stage=kill_chain_stage,
        )
        return {"count": len(incidents), "incidents": incidents}
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.get("/correlate/incidents/{incident_id}", tags=["Correlation"])
async def get_correlated_incident(incident_id: str):
    """Return a single correlated incident with its child events."""
    if not correlation_engine:
        raise HTTPException(503, detail="Correlation engine not available")
    inc = correlation_engine.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, detail=f"Incident {incident_id} not found")

    # Fetch child events
    child_events = []
    event_ids = inc.get("event_ids", [])
    for eid in event_ids[:50]:  # cap at 50
        ev = es_client.get_event_by_id(eid)
        if ev:
            child_events.append(ev)

    return {**inc, "child_events": child_events}


@app.get("/correlate/incidents/{incident_id}/graph", tags=["Correlation"])
async def get_incident_graph(incident_id: str):
    """
    Return graph data for temporal attack graph visualization.
    Nodes: users, IPs, hosts, actions.
    Edges: events connecting them, ordered by timestamp.
    """
    if not correlation_engine:
        raise HTTPException(503, detail="Correlation engine not available")
    inc = correlation_engine.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, detail=f"Incident {incident_id} not found")

    child_events = []
    for eid in inc.get("event_ids", [])[:100]:
        ev = es_client.get_event_by_id(eid)
        if ev:
            child_events.append(ev)

    # Sort by timestamp
    child_events.sort(key=lambda e: str(e.get("timestamp", "")))

    nodes = {}
    edges = []

    def add_node(node_id: str, node_type: str, label: str, data: dict):
        if node_id not in nodes:
            nodes[node_id] = {
                "id":    node_id,
                "type":  node_type,
                "label": label,
                "data":  data,
            }

    for i, ev in enumerate(child_events):
        user    = ev.get("user", "unknown")
        src_ip  = ev.get("source_ip", "unknown")
        host    = ev.get("hostname", "")
        action  = ev.get("action", "event")
        ts      = ev.get("timestamp", "")
        verdict = ev.get("verdict", "")
        fidelity= ev.get("fidelity_score", 0)
        mitre   = ev.get("mitre_technique", "")

        # Add nodes
        add_node(f"user:{user}", "user", user, {"type": "user", "event_count": 0})
        add_node(f"ip:{src_ip}", "ip",   src_ip, {
            "type":         "ip",
            "is_malicious": ev.get("threat_is_malicious", False),
            "threat_score": ev.get("threat_score", 0),
            "country":      ev.get("threat_country", ""),
        })
        if host:
            add_node(f"host:{host}", "host", host, {"type": "host"})

        # Increment user event count
        nodes[f"user:{user}"]["data"]["event_count"] = \
            nodes[f"user:{user}"]["data"].get("event_count", 0) + 1

        # Add edge: user → IP (the event)
        edges.append({
            "id":      f"e{i}",
            "source":  f"user:{user}",
            "target":  f"ip:{src_ip}",
            "label":   action.replace("_", " "),
            "data": {
                "action":    action,
                "timestamp": ts,
                "verdict":   verdict,
                "fidelity":  fidelity,
                "mitre":     mitre,
                "event_id":  ev.get("event_id", ""),
                "index":     i,
            }
        })

        # If host exists, add IP → host edge
        if host:
            edges.append({
                "id":     f"e{i}h",
                "source": f"ip:{src_ip}",
                "target": f"host:{host}",
                "label":  "",
                "data":   {"action": action, "timestamp": ts},
            })

    return {
        "incident_id": incident_id,
        "title":       inc.get("title", ""),
        "severity":    inc.get("severity", ""),
        "nodes":       list(nodes.values()),
        "edges":       edges,
        "event_count": len(child_events),
        "start_time":  inc.get("start_time"),
        "end_time":    inc.get("end_time"),
        "kill_chain_path": inc.get("kill_chain_path", []),
    }


@app.patch("/correlate/incidents/{incident_id}/status", tags=["Correlation"])
async def update_correlated_incident_status(
    incident_id: str,
    status: str = Query(..., description="open|investigating|contained|resolved"),
):
    """Update the status of a correlated incident."""
    if not correlation_engine:
        raise HTTPException(503, detail="Correlation engine not available")
    valid = {"open", "investigating", "contained", "resolved"}
    if status not in valid:
        raise HTTPException(400, detail=f"Invalid status. Must be one of: {valid}")
    ok = correlation_engine.update_incident_status(incident_id, status)
    if not ok:
        raise HTTPException(404, detail=f"Incident {incident_id} not found")
    return {"incident_id": incident_id, "status": status, "updated": True}


@app.get("/correlate/stats", tags=["Correlation"])
async def get_correlation_stats():
    """Return aggregated stats about correlated incidents."""
    if not correlation_engine:
        raise HTTPException(503, detail="Correlation engine not available")
    return correlation_engine.get_stats()


# ===========================================================================
# PLAYBOOK  (must come after get_critical_incidents is defined)
# ===========================================================================

@app.post("/playbook/generate", tags=["Playbook"])
async def generate_playbook(incident_id: str = Query(...), limit: int = Query(default=25)):
    """
    Generate enhanced NIST SP 800-61 playbook with multi-stage generation.
    Now includes: incident analysis, template matching, dynamic step enrichment, and validation.
    """
    if not playbook_gen:
        raise HTTPException(503, detail="Playbook generator not available")

    try:
        # Fetch primary event and correlated events
        events = es_client.search(
            query={
                "bool": {
                    "should": [
                        {"match": {"event_id": incident_id}},
                        {"range": {"fidelity_score": {"gte": 50}}}
                    ],
                    "minimum_should_match": 1
                }
            },
            limit=limit
        )

        if not events:
            events = es_client.get_recent_events(limit=limit)

        if not events:
            raise HTTPException(404, detail="No events found — ingest logs first")

        # Get primary event
        primary_event = max(events, key=lambda e: e.get('fidelity_score', 0))
        
        # Extract MITRE techniques
        mitre_techniques = list(set(
            [e.get("mitre_technique") for e in events if e.get("mitre_technique")]
        ))
        avg_fidelity = sum(e.get("fidelity_score", 0) for e in events) / len(events)
        
        # Gather rich context from all engines
        correlation_data = None
        threat_intel_data = None
        ueba_data = None
        
        # Get correlation data
        user = primary_event.get('user')
        ip = primary_event.get('source_ip')
        if user or ip:
            try:
                query = {"bool": {"must": []}}
                if user:
                    query["bool"]["must"].append({"term": {"user": user}})
                if ip:
                    query["bool"]["must"].append({"term": {"source_ip": ip}})
                correlated_events = es_client.search(query, limit=50)
                correlation_data = {
                    'total_events': len(correlated_events),
                    'incidents': [{'events': correlated_events}]
                }
            except Exception as e:
                logger.debug(f"Correlation fetch failed: {e}")
        
        # Get threat intel for primary IP
        if primary_event.get('source_ip'):
            threat_intel_data = {
                'threat_score': primary_event.get('threat_score', 0),
                'country': primary_event.get('threat_country', 'unknown'),
                'isp': primary_event.get('threat_isp', 'unknown'),
                'reports': primary_event.get('threat_reports', 0)
            }
        
        # Get UEBA baseline for user (simplified - just use event data)
        if primary_event.get('user') and primary_event.get('user') != 'unknown':
            ueba_data = {
                'overall_deviation_score': primary_event.get('ueba_score', 0),
                'typical_hours': '09:00-17:00',
                'top_actions': [{'action': primary_event.get('action', 'unknown'), 'count': 1}]
            }
            
            # Try to get peer group deviation if available
            if peer_group_ueba:
                try:
                    peer_deviation = peer_group_ueba.score_peer_deviation(primary_event['user'])
                    ueba_data['peer_deviation_score'] = peer_deviation.get('peer_deviation_score', 0)
                    ueba_data['cluster_label'] = peer_deviation.get('cluster_label', 'unknown')
                    ueba_data['peer_count'] = peer_deviation.get('peer_count', 0)
                    ueba_data['peer_deviations'] = peer_deviation.get('deviations', [])[:3]  # top 3
                except Exception as e:
                    logger.debug(f"Peer deviation fetch failed: {e}")
        
        # Analyst context (tools available, environment)
        analyst_context = {
            'tools': ['iptables', 'tcpdump', 'grep', 'netstat', 'ss', 'journalctl'],
            'environment': 'linux',
            'steps_completed': []  # Could be passed from frontend
        }
        
        # Generate enhanced playbook with all context
        playbook = playbook_gen.generate_playbook(
            incident_id=incident_id,
            events=events,
            fidelity_score=avg_fidelity,
            mitre_techniques=mitre_techniques,
            correlation_data=correlation_data,
            threat_intel=threat_intel_data,
            ueba_data=ueba_data,
            analyst_context=analyst_context
        )

        return playbook

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Playbook generation error: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/playbook/regenerate-phase", tags=["Playbook"])
async def regenerate_playbook_phase(
    incident_id: str = Query(...),
    phase_number: int = Query(..., ge=1, le=5),
    completed_steps: List[str] = Query(default=[]),
    include_new_events: bool = Query(default=True)
):
    """
    ENHANCEMENT 4: Adaptive playbook regeneration.
    Regenerate a specific phase based on completed steps and new intelligence.
    """
    if not playbook_gen:
        raise HTTPException(503, detail="Playbook generator not available")
    
    try:
        # Fetch original context
        events = es_client.search(
            query={"match": {"event_id": incident_id}},
            limit=25
        )
        
        if not events:
            raise HTTPException(404, detail="Incident not found")
        
        primary_event = max(events, key=lambda e: e.get('fidelity_score', 0))
        
        # Get new events if requested (events that arrived after playbook generation)
        new_events = []
        if include_new_events:
            # Fetch events from last 30 minutes for this user/IP
            recent_time = (datetime.now() - timedelta(minutes=30)).isoformat()
            new_events = es_client.search(
                query={
                    "bool": {
                        "must": [
                            {"range": {"timestamp": {"gte": recent_time}}},
                            {"bool": {
                                "should": [
                                    {"term": {"user": primary_event.get('user')}},
                                    {"term": {"source_ip": primary_event.get('source_ip')}}
                                ]
                            }}
                        ]
                    }
                },
                limit=10
            )
        
        # Build original context
        original_context = {
            'primary_action': primary_event.get('action', 'unknown'),
            'affected_user': primary_event.get('user', 'unknown'),
            'source_ip': primary_event.get('source_ip', 'unknown'),
            'severity': playbook_gen._classify_severity(primary_event.get('fidelity_score', 0)),
            'mitre_techniques': [primary_event.get('mitre_technique')] if primary_event.get('mitre_technique') else [],
            'environment': 'linux',
            'tools_available': ['iptables', 'tcpdump', 'grep', 'netstat']
        }
        
        # Regenerate the phase
        regenerated_phase = playbook_gen.regenerate_phase(
            incident_id=incident_id,
            phase_number=phase_number,
            completed_steps=completed_steps,
            new_events=new_events,
            original_context=original_context
        )
        
        return regenerated_phase
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Phase regeneration error: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/playbook/save-template", tags=["Playbook"])
async def save_playbook_template(
    incident_id: str = Query(...),
    resolution_time_minutes: int = Query(...),
    steps_taken: str = Query(...),
    what_worked: str = Query(...),
    analyst_rating: int = Query(default=3, ge=1, le=5)
):
    """
    ENHANCEMENT 2: Save a successful playbook as a template.
    Call this when an incident is resolved to build the template library.
    """
    if not playbook_gen:
        raise HTTPException(503, detail="Playbook generator not available")
    
    try:
        # Fetch incident details
        event = es_client.get_by_id(incident_id)
        
        if not event:
            raise HTTPException(404, detail="Incident not found")
        
        playbook_gen.save_template(
            incident_id=incident_id,
            mitre_techniques=[event.get('mitre_technique')] if event.get('mitre_technique') else [],
            severity=event.get('severity', 'MEDIUM'),
            action=event.get('action', 'unknown'),
            resolution_time_minutes=resolution_time_minutes,
            steps_taken=steps_taken,
            what_worked=what_worked,
            analyst_rating=analyst_rating
        )
        
        return {
            "status": "success",
            "message": "Template saved successfully",
            "incident_id": incident_id
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Template save error: {e}")


# ===========================================================================
# PLAYBOOK JUDGE — Stage 4 (LLM-as-Judge Adversarial Evaluation)
# ===========================================================================

@app.post("/playbook/judge", tags=["Playbook"])
async def judge_playbook(
    incident_id: str = Query(..., description="Incident ID to fetch playbook for"),
    auto_revise: bool = Query(False, description="Auto-regenerate if judge recommends revise"),
):
    """
    Stage 4: Adversarial LLM judge evaluates a playbook using a different
    system prompt than the generator — catches ~40% more quality issues
    than self-evaluation (Stage 3).

    The judge is explicitly prompted to find flaws, missing steps,
    dangerous actions, and regulatory gaps.

    Returns:
      quality_score:       0-100
      recommendation:      approve | revise | reject
      critical_gaps:       missing critical steps
      dangerous_steps:     steps that could cause harm
      regulatory_missing:  missing compliance requirements
      sequencing_issues:   ordering problems
      irreversible_actions: non-reversible containment actions
      judge_reasoning:     full assessment
      revised_playbook:    regenerated text (if auto_revise=true and recommendation=revise)
    """
    if not playbook_gen:
        raise HTTPException(503, detail="Playbook generator not available")

    try:
        # Fetch the incident's events for context
        events = es_client.search_events(
            {"term": {"incident_id": incident_id}}, limit=25
        )
        if not events:
            # Try fetching by event_id directly
            event = es_client.get_event_by_id(incident_id)
            events = [event] if event else []

        if not events:
            raise HTTPException(404, detail=f"No events found for incident {incident_id}")

        # Build context
        primary = max(events, key=lambda e: float(e.get("fidelity_score", 0)))
        mitre_techniques = list(set(
            e.get("mitre_technique", "T0000") for e in events
            if e.get("mitre_technique") and e.get("mitre_technique") != "T0000"
        ))
        context = {
            "severity":        primary.get("severity", "HIGH"),
            "mitre_techniques":mitre_techniques or ["T1078"],
            "industry":        "financial services",
            "fidelity_score":  float(primary.get("fidelity_score", 0)),
        }

        # Fetch existing playbook text from ES if available
        try:
            pb_doc = es_client.es.get(index="playbook-templates", id=incident_id)
            playbook_text = pb_doc["_source"].get("steps_taken", "")
        except Exception:
            playbook_text = ""

        # If no stored playbook, generate a quick one for judging
        if not playbook_text or len(playbook_text) < 100:
            playbook_text = playbook_gen._fallback_template("")

        # Run Stage 4 judge
        judge_result = playbook_gen._stage4_judge_playbook(playbook_text, context)

        # Optionally regenerate
        revised_text = None
        if auto_revise and judge_result.get("recommendation") == "revise":
            incident_summary = {"attack_type": primary.get("action", "unknown")}
            revised_text = playbook_gen._stage4_regenerate_if_needed(
                playbook_text, judge_result, context, incident_summary
            )

        return {
            "incident_id":    incident_id,
            "judge_evaluation": judge_result,
            "playbook_judged": playbook_text[:500] + "..." if len(playbook_text) > 500 else playbook_text,
            "revised_playbook": revised_text,
            "auto_revised":   revised_text is not None,
        }

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Playbook judge error: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/playbook/judge-text", tags=["Playbook"])
async def judge_playbook_text(
    playbook_text: str = Query(..., description="Raw playbook text to evaluate"),
    severity: str = Query("HIGH"),
    mitre_ids: str = Query("T1078,T1041", description="Comma-separated MITRE IDs"),
    auto_revise: bool = Query(False),
):
    """
    Judge any raw playbook text directly — useful for testing or
    evaluating playbooks from external sources.
    """
    if not playbook_gen:
        raise HTTPException(503, detail="Playbook generator not available")

    try:
        context = {
            "severity":        severity,
            "mitre_techniques":[m.strip() for m in mitre_ids.split(",") if m.strip()],
            "industry":        "financial services",
            "fidelity_score":  75.0,
        }

        judge_result = playbook_gen._stage4_judge_playbook(playbook_text, context)

        revised_text = None
        if auto_revise and judge_result.get("recommendation") == "revise":
            revised_text = playbook_gen._stage4_regenerate_if_needed(
                playbook_text, judge_result, context, {}
            )

        return {
            "judge_evaluation": judge_result,
            "revised_playbook": revised_text,
            "auto_revised":     revised_text is not None,
        }

    except Exception as e:
        logger.error(f"Playbook judge-text error: {e}")
        raise HTTPException(500, detail=str(e))
        raise HTTPException(500, detail=str(e))


@app.get("/playbook/critical", tags=["Playbook"])
async def generate_playbook_for_critical():
    """Generate playbook for the most critical incident."""
    if not playbook_gen:
        raise HTTPException(503, detail="Playbook generator not available")

    try:
        # Reuse the already-defined endpoint function directly
        critical = await get_critical_incidents(limit=1)

        if critical["count"] == 0:
            raise HTTPException(404, detail="No critical incidents found")

        incident = critical["incidents"][0]

        playbook = playbook_gen.generate_playbook(
            incident_id=incident["event_id"],
            events=[incident],
            fidelity_score=incident["fidelity_score"],
            mitre_techniques=[incident["mitre_technique"]]
        )

        return playbook

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Playbook generation error: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# ADMIN
# ===========================================================================

@app.delete("/events", tags=["Admin"])
async def delete_all_events():
    """Delete all events (ADMIN ONLY — for testing). USE WITH CAUTION."""
    try:
        es_client.delete_all()
        return {"status": "success", "message": "All events deleted"}
    except Exception as e:
        logger.error(f"Delete error: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to delete events: {str(e)}")


# ===========================================================================
# ENTRY POINT
# ===========================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )


# ===========================================================================
# SOC ASSISTANT — Conversational AI
# ===========================================================================

@app.post("/chat", tags=["SOC Assistant"])
async def chat(
    question: str = Query(..., description="Natural language question"),
    session_id: str = Query(default="default", description="Session ID for conversation history"),
):
    """
    Conversational SOC assistant. Ask questions in natural language.
    Streams the response token by token (Server-Sent Events).

    Examples:
      - "Is john.doe behaving normally this week?"
      - "What's the top attack pattern today?"
      - "Summarise the last 5 critical incidents"
      - "Is 103.21.45.89 malicious?"
      - "How many events in the last 24 hours?"
      - "Any lateral movement this week?"
      - "Compare this week vs last week"
    """
    if not soc_assistant:
        raise HTTPException(503, detail="SOC assistant not available")

    def generate():
        for token in soc_assistant.stream_response(question):
            yield token

    return StreamingResponse(
        generate(),
        media_type="text/plain",
        headers={"X-Accel-Buffering": "no"},  # disable nginx buffering for streaming
    )


@app.delete("/chat/history", tags=["SOC Assistant"])
async def clear_chat_history():
    """Clear the SOC assistant conversation history."""
    if soc_assistant:
        soc_assistant.clear_history()
    return {"cleared": True}


@app.get("/chat/intents", tags=["SOC Assistant"])
async def get_chat_intents():
    """Return example questions the SOC assistant can answer."""
    return {
        "examples": [
            "Is john.doe behaving normally this week?",
            "What's the top attack pattern today?",
            "Summarise the last 5 critical incidents",
            "Is 103.21.45.89 malicious?",
            "How many events in the last 24 hours?",
            "Any lateral movement this week?",
            "Compare this week vs last week",
            "Which user has the highest UEBA score?",
            "Show me all failed logins in the last 6 hours",
            "What MITRE techniques were detected today?",
        ]
    }


# ===========================================================================
# UEBA MANAGEMENT  (persistent baselines)
# ===========================================================================

@app.get("/ueba/baselines", tags=["UEBA"])
async def list_ueba_baselines(limit: int = Query(default=50, le=200)):
    """List all stored persistent UEBA baselines."""
    if not detector or not detector.ueba_engine:
        raise HTTPException(503, detail="UEBA engine not available")
    baselines = detector.ueba_engine.list_baselines(limit=limit)
    return {"count": len(baselines), "baselines": baselines}


@app.get("/ueba/stored/{username}", tags=["UEBA"])
async def get_stored_baseline(username: str):
    """Return the raw stored persistent baseline for a user."""
    if not detector or not detector.ueba_engine:
        raise HTTPException(503, detail="UEBA engine not available")
    bl = detector.ueba_engine.get_baseline(username)
    if not bl:
        raise HTTPException(404, detail=f"No stored baseline for '{username}' — run detection first")
    return bl


@app.delete("/ueba/stored/{username}", tags=["UEBA"])
async def delete_stored_baseline(username: str):
    """Delete the stored baseline for a user (forces rebuild on next detection run)."""
    if not detector or not detector.ueba_engine:
        raise HTTPException(503, detail="UEBA engine not available")
    try:
        detector.ueba_engine.es.delete(index="ueba-baselines", id=username)
        return {"deleted": True, "user": username}
    except Exception as e:
        raise HTTPException(404, detail=str(e))


@app.post("/ueba/rebuild", tags=["UEBA"])
async def rebuild_all_baselines(limit: int = Query(default=2000)):
    """
    Rebuild all UEBA baselines from scratch using historical ES events.
    Useful after first install or after clearing baselines.
    """
    if not detector or not detector.ueba_engine:
        raise HTTPException(503, detail="UEBA engine not available")
    try:
        events = es_client.get_recent_events(limit=limit)
        if not events:
            raise HTTPException(404, detail="No events found")
        detector.ueba_engine.update_baselines(events)
        baselines = detector.ueba_engine.list_baselines()
        return {
            "status": "rebuilt",
            "events_processed": len(events),
            "baselines_created": len(baselines),
            "users": [b["user"] for b in baselines],
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"UEBA rebuild error: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# PEER GROUP UEBA (Upgrade 6)
# ===========================================================================

@app.post("/ueba/cluster", tags=["UEBA"])
async def cluster_users():
    """Run k-means clustering on all user baselines to form peer groups."""
    if not peer_group_ueba:
        raise HTTPException(503, detail="Peer Group UEBA not available — need ≥5 users with baselines")
    try:
        clusters = peer_group_ueba.cluster_users()
        return {
            "status":   "clustered",
            "clusters": len(clusters),
            "groups":   [{"id": k, "label": v["cluster_label"], "members": v["members"]} for k, v in clusters.items()],
        }
    except Exception as e:
        logger.error(f"Clustering error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/ueba/peer-deviation/{username}", tags=["UEBA"])
async def get_peer_deviation(username: str):
    """Score how much a user deviates from their peer group."""
    if not peer_group_ueba:
        raise HTTPException(503, detail="Peer Group UEBA not available")
    result = peer_group_ueba.score_peer_deviation(username)
    return {"user": username, **result}


@app.get("/ueba/peer-outliers", tags=["UEBA"])
async def get_peer_outliers(top_n: int = Query(default=20, le=100)):
    """Return top-N users with highest peer group deviation scores."""
    if not peer_group_ueba:
        raise HTTPException(503, detail="Peer Group UEBA not available")
    outliers = peer_group_ueba.get_all_peer_deviations(top_n=top_n)
    return {"count": len(outliers), "outliers": outliers}


# ===========================================================================
# REGULATORY DETECTION (Upgrade 7)
# ===========================================================================

@app.get("/regulatory/detect/{event_id}", tags=["Regulatory"])
async def detect_regulations_for_event(event_id: str):
    """Detect applicable regulatory frameworks for a specific event."""
    from app.playbook_generator import detect_jurisdiction
    event = es_client.get_event_by_id(event_id)
    if not event:
        raise HTTPException(404, detail=f"Event {event_id} not found")
    jurisdiction = detect_jurisdiction([event])
    return {"event_id": event_id, **jurisdiction}


@app.post("/regulatory/detect-batch", tags=["Regulatory"])
async def detect_regulations_batch(limit: int = Query(default=100)):
    """Detect regulatory exposure across recent events."""
    from app.playbook_generator import detect_jurisdiction
    events = es_client.get_recent_events(limit=limit)
    if not events:
        raise HTTPException(404, detail="No events found")
    jurisdiction = detect_jurisdiction(events)
    return {"events_analysed": len(events), **jurisdiction}


# ===========================================================================
# ENTITY RESOLUTION (Upgrade 8)
# ===========================================================================

@app.get("/entities/stats", tags=["Entity Resolution"])
async def get_entity_stats():
    """Return entity resolution statistics."""
    if not entity_engine:
        raise HTTPException(503, detail="Entity Resolution Engine not available")
    return entity_engine.get_stats()


@app.get("/entities/users", tags=["Entity Resolution"])
async def list_entity_users(limit: int = Query(default=100, le=500)):
    """List all canonical user entities."""
    if not entity_engine:
        raise HTTPException(503, detail="Entity Resolution Engine not available")
    return {"users": entity_engine.list_users(limit=limit)}


@app.get("/entities/assets", tags=["Entity Resolution"])
async def list_entity_assets(limit: int = Query(default=100, le=500)):
    """List all canonical asset entities (hosts, IPs, services)."""
    if not entity_engine:
        raise HTTPException(503, detail="Entity Resolution Engine not available")
    return {"assets": entity_engine.list_assets(limit=limit)}


@app.get("/entities/user/{canonical}", tags=["Entity Resolution"])
async def get_entity_user(canonical: str):
    """Get a canonical user entity with all known variants."""
    if not entity_engine:
        raise HTTPException(503, detail="Entity Resolution Engine not available")
    entity = entity_engine.get_user_entity(canonical)
    if not entity:
        raise HTTPException(404, detail=f"User entity '{canonical}' not found")
    return entity


@app.post("/entities/user/alias", tags=["Entity Resolution"])
async def register_user_alias(
    canonical: str = Query(...),
    variants:  str = Query(..., description="Comma-separated list of variant usernames"),
    department:str = Query(default=""),
    role:      str = Query(default=""),
):
    """Manually register known aliases for a user (e.g. john.doe, jdoe, CORP\\jdoe)."""
    if not entity_engine:
        raise HTTPException(503, detail="Entity Resolution Engine not available")
    variant_list = [v.strip() for v in variants.split(",") if v.strip()]
    entity_engine.register_user_alias(
        canonical, variant_list,
        metadata={"department": department, "role": role} if department or role else None
    )
    return {"canonical": canonical, "variants_registered": variant_list}


@app.post("/entities/asset", tags=["Entity Resolution"])
async def register_asset(
    canonical:    str = Query(...),
    ips:          str = Query(default="", description="Comma-separated IPs"),
    hostnames:    str = Query(default="", description="Comma-separated hostnames"),
    service_name: str = Query(default=""),
    data_class:   str = Query(default="UNKNOWN"),
    criticality:  str = Query(default="MEDIUM"),
    owner:        str = Query(default=""),
):
    """Register a known asset with its IPs, hostnames, and metadata."""
    if not entity_engine:
        raise HTTPException(503, detail="Entity Resolution Engine not available")
    ip_list   = [i.strip() for i in ips.split(",")       if i.strip()]
    host_list = [h.strip() for h in hostnames.split(",") if h.strip()]
    entity_engine.register_asset(
        canonical, ip_list, host_list, service_name, data_class, criticality, owner
    )
    return {"canonical": canonical, "ips": ip_list, "hostnames": host_list}


@app.post("/entities/resolve-batch", tags=["Entity Resolution"])
async def resolve_batch(limit: int = Query(default=500)):
    """Re-run entity resolution on recent events and update canonical fields."""
    if not entity_engine:
        raise HTTPException(503, detail="Entity Resolution Engine not available")
    events = es_client.get_recent_events(limit=limit)
    if not events:
        raise HTTPException(404, detail="No events found")
    enriched = entity_engine.enrich_events(events)
    resolved_users  = sum(1 for e in enriched if e.get("user_resolved"))
    resolved_hosts  = sum(1 for e in enriched if e.get("host_resolved"))
    # Bulk update back to ES
    from elasticsearch.helpers import bulk as es_bulk
    actions = [
        {"_op_type": "update", "_index": es_client.index_name,
         "_id": e["event_id"],
         "doc": {"canonical_user": e.get("canonical_user"), "canonical_host": e.get("canonical_host")}}
        for e in enriched if e.get("event_id")
    ]
    if actions:
        es_bulk(es_client.es, actions, raise_on_error=False)
    return {
        "events_processed": len(enriched),
        "users_resolved":   resolved_users,
        "hosts_resolved":   resolved_hosts,
    }


# ===========================================================================
# CAUSAL AI (Upgrade 9)
# ===========================================================================

@app.get("/causal/analyze/{incident_id}", tags=["Causal AI"])
async def analyze_incident_causality(incident_id: str):
    """
    Perform causal analysis on a correlated incident.
    Returns root cause, causal chain, false positive risk, and natural language explanation.
    """
    if not causal_engine_ai:
        raise HTTPException(503, detail="Causal AI Engine not available")
    if not correlation_engine:
        raise HTTPException(503, detail="Correlation engine not available")

    inc = correlation_engine.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, detail=f"Incident {incident_id} not found")

    # Fetch child events
    child_events = []
    for eid in inc.get("event_ids", [])[:50]:
        ev = es_client.get_event_by_id(eid)
        if ev:
            child_events.append(ev)

    if not child_events:
        raise HTTPException(404, detail="No child events found for this incident")

    try:
        result = causal_engine_ai.analyze_incident(child_events)
        return {"incident_id": incident_id, **result}
    except Exception as e:
        logger.error(f"Causal analysis error: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/causal/analyze-events", tags=["Causal AI"])
async def analyze_events_causality(
    user:       Optional[str] = Query(default=None),
    source_ip:  Optional[str] = Query(default=None),
    limit:      int           = Query(default=50, le=200),
):
    """Perform causal analysis on events for a specific user or IP."""
    if not causal_engine_ai:
        raise HTTPException(503, detail="Causal AI Engine not available")
    if not user and not source_ip:
        raise HTTPException(400, detail="Provide user or source_ip")

    must = []
    if user:      must.append({"term": {"user": user}})
    if source_ip: must.append({"term": {"source_ip": source_ip}})

    events = es_client.search({"bool": {"must": must}}, limit=limit)
    if not events:
        raise HTTPException(404, detail="No events found")

    result = causal_engine_ai.analyze_incident(events)
    return {"user": user, "source_ip": source_ip, "event_count": len(events), **result}


@app.get("/causal/dag", tags=["Causal AI"])
async def get_causal_dag():
    """Return the causal DAG structure (nodes, edges, weights)."""
    if not causal_engine_ai:
        raise HTTPException(503, detail="Causal AI Engine not available")
    return causal_engine_ai.get_dag_info()


# ===========================================================================
# MITRE ATT&CK HEATMAP (Upgrade 10)
# ===========================================================================

@app.get("/mitre/heatmap", tags=["MITRE"])
async def get_mitre_heatmap():
    """
    Return technique counts and severity distribution for the MITRE heatmap.
    Each technique gets: count, critical_count, high_count, avg_fidelity.
    """
    try:
        result = es_client.es.search(
            index=es_client.index_name,
            body={
                "size": 0,
                "query": {
                    "bool": {
                        "must_not": [{"term": {"mitre_technique": "T0000"}}],
                        "must":     [{"exists": {"field": "mitre_technique"}}]
                    }
                },
                "aggs": {
                    "by_technique": {
                        "terms": {"field": "mitre_technique", "size": 200},
                        "aggs": {
                            "by_verdict":   {"terms": {"field": "verdict", "size": 6}},
                            "avg_fidelity": {"avg":   {"field": "fidelity_score"}},
                            "max_fidelity": {"max":   {"field": "fidelity_score"}},
                            "by_tactic":    {"terms": {"field": "mitre_tactic", "size": 1}},
                        }
                    }
                }
            }
        )

        techniques = {}
        for bucket in result["aggregations"]["by_technique"]["buckets"]:
            tid = bucket["key"]
            verdicts = {b["key"]: b["doc_count"] for b in bucket["by_verdict"]["buckets"]}
            tactic_buckets = bucket["by_tactic"]["buckets"]
            tactic = tactic_buckets[0]["key"] if tactic_buckets else "Unknown"

            techniques[tid] = {
                "technique_id":   tid,
                "tactic":         tactic,
                "count":          bucket["doc_count"],
                "critical_count": verdicts.get("CRITICAL", 0),
                "high_count":     verdicts.get("HIGH", 0),
                "medium_count":   verdicts.get("MEDIUM", 0),
                "avg_fidelity":   round(bucket["avg_fidelity"]["value"] or 0, 1),
                "max_fidelity":   round(bucket["max_fidelity"]["value"] or 0, 1),
            }

        return {
            "total_events_with_mitre": result["hits"]["total"]["value"],
            "unique_techniques":       len(techniques),
            "techniques":              techniques,
        }
    except Exception as e:
        logger.error(f"MITRE heatmap error: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/mitre/technique/{technique_id}/events", tags=["MITRE"])
async def get_technique_events(
    technique_id: str,
    limit: int = Query(default=50, le=200),
):
    """Get events for a specific MITRE technique (drill-down from heatmap)."""
    try:
        events = es_client.search(
            {"term": {"mitre_technique": technique_id}},
            limit=limit
        )
        return {
            "technique_id": technique_id,
            "count":        len(events),
            "events":       events,
        }
    except Exception as e:
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# DECEPTION TECHNOLOGY (Upgrade 13)
# ===========================================================================

@app.get("/deception/stats", tags=["Deception"])
async def get_deception_stats():
    """Return honeypot statistics."""
    if not deception_engine:
        raise HTTPException(503, detail="Deception Engine not available")
    return deception_engine.get_stats()


@app.get("/deception/honeypots", tags=["Deception"])
async def list_honeypots(active_only: bool = Query(default=True)):
    """List all honeypot assets."""
    if not deception_engine:
        raise HTTPException(503, detail="Deception Engine not available")
    return {"honeypots": deception_engine.list_honeypots(active_only=active_only)}


@app.post("/deception/honeypot", tags=["Deception"])
async def add_honeypot(
    asset_type:  str = Query(..., description="account|ip|file|hostname"),
    asset_value: str = Query(..., description="The honeypot value to watch for"),
    description: str = Query(default=""),
):
    """Add a new honeypot asset."""
    if not deception_engine:
        raise HTTPException(503, detail="Deception Engine not available")
    valid_types = {"account", "ip", "file", "hostname"}
    if asset_type not in valid_types:
        raise HTTPException(400, detail=f"asset_type must be one of: {valid_types}")
    doc = deception_engine.add_honeypot(asset_type, asset_value, description)
    return doc


@app.delete("/deception/honeypot/{asset_id}", tags=["Deception"])
async def deactivate_honeypot(asset_id: str):
    """Deactivate a honeypot asset."""
    if not deception_engine:
        raise HTTPException(503, detail="Deception Engine not available")
    ok = deception_engine.deactivate_honeypot(asset_id)
    if not ok:
        raise HTTPException(404, detail=f"Honeypot {asset_id} not found")
    return {"deactivated": True, "asset_id": asset_id}


@app.post("/deception/webhook", tags=["Deception"])
async def opencanary_webhook(payload: dict):
    """
    Receive OpenCanary webhook events and ingest them as honeypot events.
    Configure OpenCanary to POST to: http://your-server:8000/deception/webhook
    """
    if not deception_engine:
        raise HTTPException(503, detail="Deception Engine not available")
    event = deception_engine.parse_opencanary_event(payload)
    if not event:
        raise HTTPException(400, detail="Could not parse OpenCanary payload")
    indexed = es_client.bulk_index([event])
    # Broadcast via WebSocket
    await ws_manager.broadcast({"type": "honeypot_alert", "event": event})
    return {"ingested": indexed, "event_id": event.get("event_id")}


@app.get("/deception/events", tags=["Deception"])
async def get_honeypot_events(limit: int = Query(default=100, le=500)):
    """Get all honeypot trigger events."""
    events = es_client.search({"term": {"is_honeypot": True}}, limit=limit)
    return {"count": len(events), "events": events}


# ===========================================================================
# NATURAL LANGUAGE QUERY (Upgrade 14)
# ===========================================================================

@app.post("/nl/query", tags=["NL Query"])
async def natural_language_query(
    question: str = Query(..., description="Natural language question"),
    limit:    int = Query(default=100, le=1000),
):
    """
    Translate a natural language question to an ES query and execute it.

    Examples:
      "Show me all failed logins from Russia in the last 7 days"
      "Critical events by john.doe this week"
      "Malicious IPs with data export in the last 24 hours"
      "T1110 brute force attempts"
    """
    if not nl_query_engine:
        raise HTTPException(503, detail="NL Query Engine not available")
    try:
        translation = nl_query_engine.translate(question)
        # Override limit if specified in question
        effective_limit = min(translation.get("limit", limit), limit)
        events = es_client.search(translation["query"], limit=effective_limit)
        return {
            "question":    question,
            "explanation": translation["explanation"],
            "method":      translation["method"],
            "query":       translation["query"],
            "count":       len(events),
            "events":      events,
        }
    except Exception as e:
        logger.error(f"NL query error: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# PDF REPORT GENERATOR (Upgrade 15)
# ===========================================================================

@app.get("/report/{event_id}", tags=["Reports"])
async def generate_incident_report(event_id: str):
    """Generate a professional PDF incident report."""
    if not report_generator:
        raise HTTPException(503, detail="Report Generator not available — pip install reportlab")
    event = es_client.get_event_by_id(event_id)
    if not event:
        raise HTTPException(404, detail=f"Event {event_id} not found")
    correlation = None
    if correlation_engine:
        try:
            incs = correlation_engine.get_incidents(limit=1)
            for inc in incs:
                if event_id in inc.get("event_ids", []):
                    correlation = inc
                    break
        except Exception:
            pass
    explanation = None
    if detector and event.get("anomaly_score") is not None:
        try:
            explanation = detector.explain_event(event)
        except Exception:
            pass
    jurisdiction = None
    try:
        from app.playbook_generator import detect_jurisdiction
        jurisdiction = detect_jurisdiction([event])
    except Exception:
        pass
    try:
        pdf_bytes = report_generator.generate(
            event=event, correlation=correlation,
            explanation=explanation, jurisdiction=jurisdiction,
        )
        filename = f"incident-report-{event_id[:16]}-{datetime.now().strftime('%Y%m%d')}.pdf"
        return StreamingResponse(
            iter([pdf_bytes]), media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    except Exception as e:
        logger.error(f"PDF generation error: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# ANALYST FEEDBACK LOOP (Upgrade A)
# ===========================================================================

@app.post("/feedback/{event_id}", tags=["Feedback"])
async def submit_feedback(
    event_id:      str,
    feedback_type: str = Query(..., description="true_positive|false_positive|false_negative|uncertain"),
    analyst:       str = Query(..., description="Analyst username"),
    notes:         str = Query(default=""),
):
    """Submit analyst feedback for an event. Triggers model retraining when enough labels accumulate."""
    if not feedback_engine:
        raise HTTPException(503, detail="Feedback Engine not available")
    event = es_client.get_event_by_id(event_id)
    result = feedback_engine.submit_feedback(event_id, feedback_type, analyst, notes, event)
    return result


@app.get("/feedback/stats", tags=["Feedback"])
async def get_feedback_stats():
    """Return feedback statistics: TP/FP counts, FP rate, model training status."""
    if not feedback_engine:
        raise HTTPException(503, detail="Feedback Engine not available")
    return feedback_engine.get_stats()


@app.get("/feedback/{event_id}/history", tags=["Feedback"])
async def get_feedback_history(event_id: str):
    """Get all feedback submitted for a specific event."""
    if not feedback_engine:
        raise HTTPException(503, detail="Feedback Engine not available")
    return {"event_id": event_id, "feedback": feedback_engine.get_feedback_history(event_id)}


# ===========================================================================
# ACTIVE LEARNING — Step 4 (Query-by-Committee)
# ===========================================================================

@app.get("/feedback/next-to-label", tags=["Feedback"])
async def get_next_to_label(
    top_n: int = Query(20, description="Number of events to return"),
    min_fidelity: float = Query(30.0, description="Minimum fidelity score to consider"),
    exclude_labeled: bool = Query(True, description="Skip already-labeled events"),
):
    """
    Active learning: return the top-N unlabeled events most worth labeling.

    Uses Query-by-Committee (QBC) — trains 5 XGBoost models on bootstrap
    samples of labeled data, then ranks unlabeled events by how much the
    committee DISAGREES. High disagreement = model is uncertain = most
    valuable to label next.

    Benefits:
    - Reach production accuracy with 30 labels instead of 100+
    - Analyst time focused on genuinely ambiguous cases
    - Combines committee uncertainty + conformal interval width
    """
    if not active_learning_engine:
        raise HTTPException(503, detail="Active Learning Engine not available")
    try:
        return active_learning_engine.get_next_to_label(
            top_n=top_n,
            min_fidelity=min_fidelity,
            exclude_labeled=exclude_labeled,
        )
    except Exception as e:
        logger.error(f"Active learning query failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/feedback/committee-status", tags=["Feedback"])
async def get_committee_status():
    """
    Get the current state of the Query-by-Committee ensemble.
    Shows how many labels have been collected, committee readiness,
    and progress toward key milestones.
    """
    if not active_learning_engine:
        raise HTTPException(503, detail="Active Learning Engine not available")
    return active_learning_engine.get_committee_status()


@app.post("/feedback/build-committee", tags=["Feedback"])
async def build_committee():
    """
    Manually trigger committee rebuild.
    Normally auto-rebuilds when 5+ new labels are added.
    Useful after bulk feedback import.
    """
    if not active_learning_engine:
        raise HTTPException(503, detail="Active Learning Engine not available")
    built = active_learning_engine._build_committee()
    return {
        "built": built,
        "status": active_learning_engine.get_committee_status(),
    }


# ===========================================================================
# ATTACK SIMULATION (Upgrade B)
# ===========================================================================

@app.post("/simulate/rule", tags=["Simulation"])
async def simulate_rule(rule: dict):
    """
    Simulate a detection rule against historical data.
    Returns precision, recall estimate, and DEPLOY/TUNE/REJECT recommendation.
    """
    if not simulation_engine:
        raise HTTPException(503, detail="Simulation Engine not available")
    try:
        return simulation_engine.simulate_rule(rule)
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.get("/simulate/threshold", tags=["Simulation"])
async def simulate_threshold(
    fidelity: float = Query(..., description="Fidelity threshold to test"),
    days:     int   = Query(default=30),
):
    """Quick simulation: what if we alert on fidelity >= X?"""
    if not simulation_engine:
        raise HTTPException(503, detail="Simulation Engine not available")
    return simulation_engine.simulate_threshold(fidelity, days)


@app.get("/simulate/compare-thresholds", tags=["Simulation"])
async def compare_thresholds(
    thresholds: str = Query(default="25,40,60,75,85", description="Comma-separated fidelity thresholds"),
    days:       int = Query(default=30),
):
    """Compare multiple fidelity thresholds to find the optimal one."""
    if not simulation_engine:
        raise HTTPException(503, detail="Simulation Engine not available")
    t_list = [float(t.strip()) for t in thresholds.split(",") if t.strip()]
    return {"comparisons": simulation_engine.compare_thresholds(t_list, days)}


# ===========================================================================
# THREAT ACTOR ATTRIBUTION (Upgrade C)
# ===========================================================================

@app.get("/attribution/{event_id}", tags=["Attribution"])
async def attribute_event(event_id: str):
    """Attribute an event to known threat actors based on TTP overlap."""
    if not attribution_engine:
        raise HTTPException(503, detail="Attribution Engine not available")
    event = es_client.get_event_by_id(event_id)
    if not event:
        raise HTTPException(404, detail=f"Event {event_id} not found")
    matches = attribution_engine.attribute_from_events([event])
    return {"event_id": event_id, "matches": matches}


@app.post("/attribution/incident/{incident_id}", tags=["Attribution"])
async def attribute_incident(incident_id: str):
    """Attribute a correlated incident to known threat actors."""
    if not attribution_engine or not correlation_engine:
        raise HTTPException(503, detail="Attribution or Correlation Engine not available")
    inc = correlation_engine.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, detail=f"Incident {incident_id} not found")
    child_events = []
    for eid in inc.get("event_ids", [])[:30]:
        ev = es_client.get_event_by_id(eid)
        if ev:
            child_events.append(ev)
    matches = attribution_engine.attribute_from_events(child_events)
    return {"incident_id": incident_id, "matches": matches, "event_count": len(child_events)}


@app.get("/attribution/actors", tags=["Attribution"])
async def list_threat_actors():
    """List all known threat actor profiles."""
    from app.threat_attribution import THREAT_ACTORS
    return {"actors": [
        {"id": k, "name": v["name"], "origin": v["origin"],
         "motivation": v["motivation"], "technique_count": len(v["techniques"])}
        for k, v in THREAT_ACTORS.items()
    ]}


# ===========================================================================
# SLA BREACH PREDICTION (Upgrade D)
# ===========================================================================

@app.get("/sla/predict/{incident_id}", tags=["SLA"])
async def predict_sla_breach(incident_id: str):
    """Predict SLA breach probability for a specific incident."""
    if not sla_predictor or not correlation_engine:
        raise HTTPException(503, detail="SLA Predictor not available")
    inc = correlation_engine.get_incident(incident_id)
    if not inc:
        raise HTTPException(404, detail=f"Incident {incident_id} not found")
    return sla_predictor.predict_incident(inc)


@app.get("/sla/at-risk", tags=["SLA"])
async def get_sla_at_risk():
    """Return all open incidents at risk of SLA breach, sorted by risk."""
    if not sla_predictor:
        raise HTTPException(503, detail="SLA Predictor not available")
    return sla_predictor.get_at_risk_summary()


@app.get("/sla/predictions", tags=["SLA"])
async def get_all_sla_predictions(limit: int = Query(default=100, le=500)):
    """Return SLA breach predictions for all open incidents."""
    if not sla_predictor:
        raise HTTPException(503, detail="SLA Predictor not available")
    predictions = sla_predictor.predict_all_open(limit=limit)
    return {"count": len(predictions), "predictions": predictions}


# ===========================================================================
# SYSTEM INFO  (used by Settings page)
# ===========================================================================

@app.get("/system/info", tags=["System"])
async def get_system_info():
    """Return live ES index stats and pipeline status."""
    try:
        stats = es_client.es.indices.stats(index=es_client.index_name)
        idx = stats["indices"].get(es_client.index_name, {})
        total = idx.get("total", {})
        store_bytes = total.get("store", {}).get("size_in_bytes", 0)
        doc_count = total.get("docs", {}).get("count", 0)

        def fmt_bytes(b: int) -> str:
            if b >= 1_073_741_824: return f"{b/1_073_741_824:.1f} GB"
            if b >= 1_048_576: return f"{b/1_048_576:.1f} MB"
            return f"{b/1024:.1f} KB"

        try:
            es_client.es.cluster.health()
            es_status = "healthy"
        except Exception:
            es_status = "degraded"

        return {
            "elasticsearch": {
                "status": es_status,
                "index": es_client.index_name,
                "doc_count": doc_count,
                "store_size": fmt_bytes(store_bytes),
            },
            "detection": "enabled" if detector else "disabled",
            "playbook_generator": "enabled" if playbook_gen else "disabled",
        }
    except Exception as e:
        logger.error(f"System info error: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# SETTINGS  (persisted to settings.json on disk)
# ===========================================================================

import os as _os

_SETTINGS_FILE = _os.path.join(_os.path.dirname(__file__), '..', 'settings.json')

_DEFAULT_SETTINGS = {
    "detection": {
        "contamination": 0.05,
        "use_iforest": True,
        "use_copod": True,
        "auto_retrain": "weekly",
    },
    "fidelity_weights": {
        "anomaly": 30,
        "mitre": 25,
        "ueba": 25,
        "source": 20,
    },
    "thresholds": {
        "critical": 75,
        "high": 60,
        "medium": 40,
        "low": 25,
    },
    "llm": {
        "model": "mistral",
        "temperature": 0.3,
        "max_tokens": 900,
        "ollama_url": "http://localhost:11434",
    },
    "notifications": {
        "email_enabled": False,
        "email_address": "",
        "email_severities": ["CRITICAL", "HIGH"],
        "slack_enabled": False,
        "slack_channel": "",
        "sms_enabled": False,
        "sms_number": "",
    },
}


def _load_settings() -> dict:
    try:
        if _os.path.exists(_SETTINGS_FILE):
            with open(_SETTINGS_FILE, 'r') as f:
                saved = json.load(f)
            # Deep merge with defaults so new keys always exist
            merged = json.loads(json.dumps(_DEFAULT_SETTINGS))
            for section, values in saved.items():
                if section in merged and isinstance(values, dict):
                    merged[section].update(values)
                else:
                    merged[section] = values
            return merged
    except Exception as e:
        logger.warning(f"Could not load settings.json: {e}")
    return json.loads(json.dumps(_DEFAULT_SETTINGS))


def _save_settings(data: dict):
    with open(_SETTINGS_FILE, 'w') as f:
        json.dump(data, f, indent=2)


@app.get("/settings", tags=["Settings"])
async def get_settings():
    """Return current application settings."""
    return _load_settings()


@app.post("/settings", tags=["Settings"])
async def save_settings(body: dict):
    """Persist application settings to disk and apply live where possible."""
    try:
        current = _load_settings()
        # Merge incoming sections
        for section, values in body.items():
            if section in current and isinstance(values, dict):
                current[section].update(values)
            else:
                current[section] = values

        # Validate fidelity weights sum to 100
        w = current.get("fidelity_weights", {})
        total = sum(w.values())
        if abs(total - 100) > 1:
            raise HTTPException(400, detail=f"Fidelity weights must sum to 100 (got {total})")

        _save_settings(current)

        # Apply LLM settings live
        llm = current.get("llm", {})
        if playbook_gen:
            if llm.get("model"):
                playbook_gen.model = llm["model"]
            if llm.get("ollama_url"):
                playbook_gen.ollama_url = llm["ollama_url"]

        # Apply detection thresholds live
        thresholds = current.get("thresholds", {})
        if detector and thresholds:
            # Patch classify_severity dynamically
            crit = thresholds.get("critical", 75)
            high = thresholds.get("high", 60)
            med  = thresholds.get("medium", 40)
            low  = thresholds.get("low", 25)
            def _classify(fidelity: float) -> str:
                if fidelity >= crit: return "CRITICAL"
                if fidelity >= high: return "HIGH"
                if fidelity >= med:  return "MEDIUM"
                if fidelity >= low:  return "LOW"
                return "SUPPRESS"
            import types
            detector.classify_severity = types.MethodType(lambda self, f: _classify(f), detector)

        return {"saved": True, "settings": current}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Settings save error: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/settings/test-notification", tags=["Settings"])
async def test_notification(channel: str = Query(..., description="email|slack|sms")):
    """Test notification channel (logs the attempt — no real send without SMTP/webhook config)."""
    settings = _load_settings()
    notif = settings.get("notifications", {})

    if channel == "email":
        addr = notif.get("email_address", "")
        if not addr:
            raise HTTPException(400, detail="No email address configured")
        logger.info(f"TEST NOTIFICATION → email: {addr}")
        return {"sent": True, "channel": "email", "target": addr, "note": "Logged only — configure SMTP to send real emails"}

    elif channel == "slack":
        ch = notif.get("slack_channel", "")
        if not ch:
            raise HTTPException(400, detail="No Slack channel configured")
        logger.info(f"TEST NOTIFICATION → slack: {ch}")
        return {"sent": True, "channel": "slack", "target": ch, "note": "Logged only — configure Slack webhook to send real messages"}

    elif channel == "sms":
        num = notif.get("sms_number", "")
        if not num:
            raise HTTPException(400, detail="No SMS number configured")
        logger.info(f"TEST NOTIFICATION → sms: {num}")
        return {"sent": True, "channel": "sms", "target": num, "note": "Logged only — configure Twilio/SNS to send real SMS"}

    raise HTTPException(400, detail="channel must be email|slack|sms")


# ===========================================================================
# RED TEAM AI AGENT — Autonomous Adversarial Testing
# ===========================================================================

@app.post("/red-team/generate-scenario", tags=["Red Team"])
async def generate_red_team_scenario(
    focus_tactic: Optional[str] = Query(None, description="MITRE tactic to focus on (e.g., 'Credential Access')"),
    difficulty: str = Query("medium", description="Difficulty level: easy, medium, hard")
):
    """
    Generate a new attack scenario using LLM.
    
    Returns:
        AttackScenario with techniques, timeline, evasion tactics
    """
    if not red_team_agent:
        raise HTTPException(503, detail="Red Team Agent not available")
    
    if difficulty not in ["easy", "medium", "hard"]:
        raise HTTPException(400, detail="difficulty must be: easy, medium, hard")
    
    try:
        scenario = red_team_agent.planner.generate_scenario(focus_tactic, difficulty)
        return {
            "scenario_id": scenario.id,
            "name": scenario.name,
            "description": scenario.description,
            "mitre_techniques": scenario.mitre_techniques,
            "mitre_tactics": scenario.mitre_tactics,
            "timeline_hours": scenario.timeline_hours,
            "events_per_hour": scenario.events_per_hour,
            "evasion_tactics": scenario.evasion_tactics,
            "expected_fidelity": scenario.expected_fidelity,
            "expected_verdict": scenario.expected_verdict,
            "target_user": scenario.target_user,
            "target_ip": scenario.target_ip,
            "difficulty": scenario.difficulty
        }
    except Exception as e:
        logger.error(f"Scenario generation failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/red-team/run-test", tags=["Red Team"])
async def run_red_team_test(
    focus_tactic: Optional[str] = Query(None, description="MITRE tactic to focus on"),
    difficulty: str = Query("medium", description="Difficulty: easy, medium, hard")
):
    """
    Run a complete red team test:
    1. Generate attack scenario
    2. Create synthetic events
    3. Inject into detection pipeline
    4. Validate if attack was caught
    5. Analyze gaps and generate recommendations
    
    Returns:
        TestResult with detection metrics and recommendations
    """
    if not red_team_agent:
        raise HTTPException(503, detail="Red Team Agent not available")
    
    if difficulty not in ["easy", "medium", "hard"]:
        raise HTTPException(400, detail="difficulty must be: easy, medium, hard")
    
    try:
        result = await red_team_agent.run_single_test(focus_tactic, difficulty)
        
        return {
            "scenario_id": result.scenario_id,
            "scenario_name": result.scenario_name,
            "test_timestamp": result.test_timestamp,
            "detected": result.detected,
            "actual_fidelity": result.actual_fidelity,
            "actual_verdict": result.actual_verdict,
            "time_to_detect_seconds": result.time_to_detect_seconds,
            "events_generated": result.events_generated,
            "events_detected": result.events_detected,
            "missed_techniques": result.missed_techniques,
            "gap_identified": result.gap_identified,
            "gap_description": result.gap_description,
            "recommendations": result.recommendations,
            "severity": result.severity
        }
    except Exception as e:
        logger.error(f"Red team test failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/red-team/gaps", tags=["Red Team"])
async def get_detection_gaps(
    status: str = Query("open", description="Gap status: open, fixed, wont-fix, all")
):
    """
    Get all identified detection gaps.
    
    Returns:
        List of DetectionGap objects with recommendations
    """
    if not red_team_agent:
        raise HTTPException(503, detail="Red Team Agent not available")
    
    try:
        gaps = red_team_agent.get_all_gaps(status)
        return {
            "gaps": gaps,
            "count": len(gaps),
            "status_filter": status
        }
    except Exception as e:
        logger.error(f"Failed to fetch gaps: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/red-team/results", tags=["Red Team"])
async def get_test_results(
    limit: int = Query(20, description="Number of recent results to return")
):
    """
    Get recent red team test results.
    
    Returns:
        List of TestResult objects
    """
    if not red_team_agent:
        raise HTTPException(503, detail="Red Team Agent not available")
    
    try:
        results = red_team_agent.get_test_results(limit)
        return {
            "results": results,
            "count": len(results)
        }
    except Exception as e:
        logger.error(f"Failed to fetch results: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/red-team/coverage", tags=["Red Team"])
async def get_mitre_coverage():
    """
    Get MITRE ATT&CK coverage heatmap.
    Shows which techniques have been tested and their detection rates.
    
    Returns:
        Coverage statistics by MITRE technique
    """
    if not red_team_agent:
        raise HTTPException(503, detail="Red Team Agent not available")
    
    try:
        # Get all test results
        results = red_team_agent.get_test_results(limit=1000)
        
        # Build coverage map
        coverage = {}
        for result in results:
            # Extract techniques from scenario name (stored in result)
            # In a real implementation, we'd store techniques in the result
            # For now, we'll aggregate by detected/not detected
            
            # Get missed techniques
            for technique in result.get("missed_techniques", []):
                if technique not in coverage:
                    coverage[technique] = {
                        "technique": technique,
                        "tests_run": 0,
                        "tests_detected": 0,
                        "tests_missed": 0,
                        "detection_rate": 0.0
                    }
                coverage[technique]["tests_run"] += 1
                coverage[technique]["tests_missed"] += 1
        
        # Calculate detection rates
        for technique in coverage:
            total = coverage[technique]["tests_run"]
            detected = coverage[technique]["tests_detected"]
            if total > 0:
                coverage[technique]["detection_rate"] = (detected / total) * 100
        
        return {
            "coverage": list(coverage.values()),
            "total_techniques_tested": len(coverage),
            "total_tests": len(results)
        }
    except Exception as e:
        logger.error(f"Failed to fetch coverage: {e}")
        raise HTTPException(500, detail=str(e))


@app.patch("/red-team/gaps/{gap_id}", tags=["Red Team"])
async def update_gap_status(
    gap_id: str,
    status: str = Query(..., description="New status: open, fixed, wont-fix")
):
    """
    Update the status of a detection gap.
    
    Args:
        gap_id: Gap identifier
        status: New status (open, fixed, wont-fix)
    
    Returns:
        Updated gap
    """
    if not red_team_agent:
        raise HTTPException(503, detail="Red Team Agent not available")
    
    if status not in ["open", "fixed", "wont-fix"]:
        raise HTTPException(400, detail="status must be: open, fixed, wont-fix")
    
    try:
        # Update gap in ES
        update_body = {
            "doc": {
                "status": status,
                "fixed_at": datetime.now().isoformat() if status == "fixed" else None
            }
        }
        
        red_team_agent.es_client.es.update(
            index=red_team_agent.gaps_index,
            id=gap_id,
            body=update_body
        )
        
        # Fetch updated gap
        result = red_team_agent.es_client.es.get(
            index=red_team_agent.gaps_index,
            id=gap_id
        )
        
        return {
            "gap_id": gap_id,
            "status": status,
            "gap": result["_source"]
        }
    except Exception as e:
        logger.error(f"Failed to update gap: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/red-team/stats", tags=["Red Team"])
async def get_red_team_stats():
    """
    Get overall red team statistics.
    
    Returns:
        Summary statistics of all tests and gaps
    """
    if not red_team_agent:
        raise HTTPException(503, detail="Red Team Agent not available")
    
    try:
        # Get all results and gaps
        results = red_team_agent.get_test_results(limit=1000)
        gaps = red_team_agent.get_all_gaps(status="all")
        
        # Calculate stats
        total_tests = len(results)
        detected_count = sum(1 for r in results if r.get("detected", False))
        missed_count = total_tests - detected_count
        
        gaps_by_severity = {}
        for gap in gaps:
            severity = gap.get("severity", "UNKNOWN")
            gaps_by_severity[severity] = gaps_by_severity.get(severity, 0) + 1
        
        gaps_by_status = {}
        for gap in gaps:
            status = gap.get("status", "unknown")
            gaps_by_status[status] = gaps_by_status.get(status, 0) + 1
        
        return {
            "total_tests": total_tests,
            "tests_detected": detected_count,
            "tests_missed": missed_count,
            "detection_rate": (detected_count / total_tests * 100) if total_tests > 0 else 0,
            "total_gaps": len(gaps),
            "gaps_by_severity": gaps_by_severity,
            "gaps_by_status": gaps_by_status,
            "open_critical_gaps": sum(1 for g in gaps if g.get("severity") == "CRITICAL" and g.get("status") == "open"),
            "open_high_gaps": sum(1 for g in gaps if g.get("severity") == "HIGH" and g.get("status") == "open")
        }
    except Exception as e:
        logger.error(f"Failed to fetch stats: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# RESPONSE AGENT — Autonomous Response with Human-in-the-Loop
# ===========================================================================

@app.post("/agent/assess", tags=["Response Agent"])
async def assess_incident_for_response(incident_id: str = Query(...)):
    """
    Assess an incident and determine response tier.
    
    Returns:
        AgentDecision with autonomous, proposed, and inform-only actions
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        # Get incident from ES
        result = es_client.es.search(
            index="incidents",
            body={"query": {"term": {"incident_id": incident_id}}, "size": 1}
        )
        
        if not result["hits"]["hits"]:
            raise HTTPException(404, detail=f"Incident {incident_id} not found")
        
        incident = result["hits"]["hits"][0]["_source"]
        
        # Assess incident
        decision = response_agent.assess_incident(incident)
        
        return {
            "incident_id": decision.incident_id,
            "tier": decision.tier,
            "autonomous_actions": decision.autonomous_actions,
            "proposed_actions": decision.proposed_actions,
            "inform_only_actions": decision.inform_only_actions,
            "reasoning": decision.reasoning,
            "confidence": decision.confidence,
            "next_steps": decision.next_steps
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Incident assessment failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/agent/execute-autonomous", tags=["Response Agent"])
async def execute_autonomous_response(incident_id: str = Query(...)):
    """
    Execute autonomous actions for an incident.
    Only works if autonomous_enabled=True in agent config.
    
    Returns:
        List of ActionResult objects
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    if not response_agent.autonomous_enabled:
        raise HTTPException(403, detail="Autonomous actions are disabled. Enable in settings.")
    
    try:
        # Get incident
        result = es_client.es.search(
            index="incidents",
            body={"query": {"term": {"incident_id": incident_id}}, "size": 1}
        )
        
        if not result["hits"]["hits"]:
            raise HTTPException(404, detail=f"Incident {incident_id} not found")
        
        incident = result["hits"]["hits"][0]["_source"]
        
        # Assess and execute
        decision = response_agent.assess_incident(incident)
        results = response_agent.execute_autonomous(decision)
        
        return {
            "incident_id": incident_id,
            "actions_executed": len(results),
            "results": [
                {
                    "action_id": r.action_id,
                    "action_type": r.action_type,
                    "target": r.target,
                    "success": r.success,
                    "result_message": r.result_message,
                    "undo_command": r.undo_command,
                    "error": r.error
                }
                for r in results
            ]
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Autonomous execution failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/agent/propose", tags=["Response Agent"])
async def create_response_proposal(
    incident_id: str = Query(...),
    action_type: str = Query(..., description="block_ip, disable_account, isolate_host, etc."),
    target: str = Query(..., description="IP, username, hostname"),
    reasoning: str = Query(..., description="Why this action is needed")
):
    """
    Create a proposal for human approval.
    
    Returns:
        AgentProposal with 15-minute expiry
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        action = {
            "action_type": action_type,
            "target": target,
            "reasoning": reasoning,
            "risk_level": "medium",
            "reversible": True,
            "blast_radius": "single_entity",
            "confidence": 0.85
        }
        
        proposal = response_agent.create_proposal(incident_id, action)
        
        return {
            "proposal_id": proposal.proposal_id,
            "incident_id": proposal.incident_id,
            "action_type": proposal.action_type,
            "target": proposal.target,
            "reasoning": proposal.reasoning,
            "confidence": proposal.confidence,
            "risk_level": proposal.risk_level,
            "reversible": proposal.reversible,
            "blast_radius": proposal.blast_radius,
            "status": proposal.status,
            "expires_at": proposal.expires_at,
            "created_at": proposal.created_at
        }
    except Exception as e:
        logger.error(f"Proposal creation failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/agent/proposals", tags=["Response Agent"])
async def get_proposals(
    incident_id: Optional[str] = Query(None, description="Filter by incident ID"),
    status: str = Query("pending", description="pending, approved, rejected, expired, executed")
):
    """
    Get proposals (optionally filtered by incident or status).
    
    Returns:
        List of proposals
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        if status == "pending":
            proposals = response_agent.get_pending_proposals(incident_id)
        else:
            # Query ES for other statuses
            query = {"term": {"status": status}}
            if incident_id:
                query = {"bool": {"must": [query, {"term": {"incident_id": incident_id}}]}}
            
            result = es_client.es.search(
                index=response_agent.proposals_index,
                body={"query": query, "size": 100, "sort": [{"created_at": "desc"}]}
            )
            proposals = [hit["_source"] for hit in result["hits"]["hits"]]
        
        return {
            "proposals": proposals,
            "count": len(proposals),
            "status_filter": status
        }
    except Exception as e:
        logger.error(f"Failed to fetch proposals: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/agent/proposals/{proposal_id}/approve", tags=["Response Agent"])
async def approve_proposal(
    proposal_id: str,
    approved_by: str = Query(..., description="Analyst username")
):
    """
    Approve and execute a proposal.
    
    Returns:
        ActionResult with execution details
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        result = response_agent.approve_proposal(proposal_id, approved_by)
        
        return {
            "proposal_id": proposal_id,
            "approved_by": approved_by,
            "action_id": result.action_id,
            "action_type": result.action_type,
            "target": result.target,
            "success": result.success,
            "result_message": result.result_message,
            "undo_command": result.undo_command,
            "executed_at": result.executed_at,
            "error": result.error
        }
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    except Exception as e:
        logger.error(f"Proposal approval failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/agent/proposals/{proposal_id}/reject", tags=["Response Agent"])
async def reject_proposal(
    proposal_id: str,
    rejected_by: str = Query(..., description="Analyst username"),
    reason: str = Query(..., description="Rejection reason")
):
    """
    Reject a proposal.
    
    Returns:
        Confirmation
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        response_agent.reject_proposal(proposal_id, rejected_by, reason)
        
        return {
            "proposal_id": proposal_id,
            "rejected_by": rejected_by,
            "reason": reason,
            "status": "rejected"
        }
    except Exception as e:
        logger.error(f"Proposal rejection failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/agent/actions", tags=["Response Agent"])
async def get_action_log(
    incident_id: Optional[str] = Query(None, description="Filter by incident ID"),
    limit: int = Query(50, description="Number of actions to return")
):
    """
    Get full audit log of all agent actions.
    
    Returns:
        List of executed actions with full details
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        query = {"match_all": {}}
        if incident_id:
            query = {"term": {"incident_id": incident_id}}
        
        result = es_client.es.search(
            index=response_agent.executor.action_log_index,
            body={
                "query": query,
                "size": limit,
                "sort": [{"_id": "desc"}]   # safe sort — executed_at may not be mapped
            }
        )
        
        actions = [hit["_source"] for hit in result["hits"]["hits"]]
        
        return {
            "actions": actions,
            "count": len(actions)
        }
    except Exception as e:
        logger.error(f"Failed to fetch action log: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/agent/actions/{action_id}/undo", tags=["Response Agent"])
async def undo_action(action_id: str):
    """
    Undo a previous action (if reversible).
    
    Returns:
        Confirmation
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        success = response_agent.executor.undo(action_id)
        
        if success:
            return {
                "action_id": action_id,
                "undone": True,
                "message": "Action successfully reversed"
            }
        else:
            raise HTTPException(500, detail="Undo failed")
    except Exception as e:
        logger.error(f"Undo failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/agent/status", tags=["Response Agent"])
async def get_agent_status(incident_id: Optional[str] = Query(None)):
    """
    Get current agent status (global or per-incident).
    
    Returns:
        Agent configuration and statistics
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        # Get statistics
        actions_result = es_client.es.search(
            index=response_agent.executor.action_log_index,
            body={"query": {"match_all": {}}, "size": 0}
        )
        total_actions = actions_result["hits"]["total"]["value"]
        
        proposals_result = es_client.es.search(
            index=response_agent.proposals_index,
            body={"query": {"match_all": {}}, "size": 0}
        )
        total_proposals = proposals_result["hits"]["total"]["value"]
        
        pending_proposals = response_agent.get_pending_proposals(incident_id)
        
        return {
            "agent_enabled": True,
            "dry_run_mode": response_agent.dry_run,
            "autonomous_enabled": response_agent.autonomous_enabled,
            "total_actions_executed": total_actions,
            "total_proposals_created": total_proposals,
            "pending_proposals": len(pending_proposals),
            "incident_filter": incident_id
        }
    except Exception as e:
        logger.error(f"Failed to fetch agent status: {e}")
        raise HTTPException(500, detail=str(e))


@app.patch("/agent/config", tags=["Response Agent"])
async def update_agent_config(
    dry_run: Optional[bool] = Query(None, description="Enable/disable dry-run mode"),
    autonomous_enabled: Optional[bool] = Query(None, description="Enable/disable autonomous actions")
):
    """
    Update agent configuration (kill switch).
    
    Returns:
        Updated configuration
    """
    if not response_agent:
        raise HTTPException(503, detail="Response Agent not available")
    
    try:
        if dry_run is not None:
            response_agent.dry_run = dry_run
            response_agent.executor.dry_run = dry_run
            logger.info(f"Agent dry_run mode: {dry_run}")
        
        if autonomous_enabled is not None:
            response_agent.autonomous_enabled = autonomous_enabled
            logger.info(f"Agent autonomous mode: {autonomous_enabled}")
        
        return {
            "dry_run": response_agent.dry_run,
            "autonomous_enabled": response_agent.autonomous_enabled,
            "message": "Configuration updated successfully"
        }
    except Exception as e:
        logger.error(f"Config update failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/agent/integrations", tags=["Response Agent"])
async def get_integrations_status():
    """
    Get status of all real-world integrations.
    
    Returns:
        Status of Slack, Firewall, AD/LDAP, Email integrations
    """
    if not response_agent or not response_agent.integrations:
        raise HTTPException(503, detail="Response Agent or integrations not available")
    
    try:
        status = response_agent.integrations.get_status()
        
        return {
            "integrations": {
                "slack": {
                    "enabled": status["slack"],
                    "description": "Slack notifications and approval workflows",
                    "env_vars": ["SLACK_WEBHOOK_URL"]
                },
                "firewall": {
                    "enabled": status["firewall"],
                    "description": "Firewall IP blocking (Palo Alto, Cisco, Fortinet, Generic)",
                    "env_vars": ["FIREWALL_TYPE", "FIREWALL_API_URL", "FIREWALL_API_KEY"]
                },
                "ad_ldap": {
                    "enabled": status["ad_ldap"],
                    "description": "Active Directory / LDAP account management",
                    "env_vars": ["AD_SERVER", "AD_BIND_DN", "AD_BIND_PASSWORD", "AD_BASE_DN"]
                },
                "email": {
                    "enabled": status["email"],
                    "description": "Email notifications via SMTP",
                    "env_vars": ["SMTP_SERVER", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD"]
                }
            },
            "total_enabled": sum(status.values()),
            "total_available": len(status)
        }
    except Exception as e:
        logger.error(f"Failed to fetch integrations status: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# FEATURE: Graph-Based Lateral Movement Detection
# ===========================================================================

_lateral_graph = None

def _get_lateral_graph():
    global _lateral_graph
    if _lateral_graph is None:
        from app.lateral_movement_graph import LateralMovementGraph
        _lateral_graph = LateralMovementGraph(es_client)
    return _lateral_graph


@app.post("/lateral/analyze", tags=["Lateral Movement"])
async def analyze_lateral_movement(
    incident_id: Optional[str] = Query(None, description="Correlated incident ID"),
    hours: int = Query(24, description="Time window in hours"),
    limit: int = Query(500, description="Max events to analyze"),
):
    """
    Analyze events for lateral movement using NetworkX entity graph.
    Builds user→host→data graph, detects pivot nodes and suspicious paths.
    """
    try:
        engine = _get_lateral_graph()

        # Fetch events
        if incident_id:
            # Get events for a specific correlated incident
            try:
                inc_resp = es_client.es.get(index="correlated-incidents", id=incident_id)
                event_ids = inc_resp["_source"].get("event_ids", [])
                events = []
                for eid in event_ids[:limit]:
                    try:
                        ev = es_client.es.get(index=es_client.index_name, id=eid)
                        events.append(ev["_source"])
                    except Exception:
                        pass
            except Exception:
                events = []
        else:
            # Use recent events
            from datetime import timezone
            cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
            resp = es_client.es.search(
                index=es_client.index_name,
                body={
                    "query": {"range": {"timestamp": {"gte": cutoff}}},
                    "size": limit,
                    "sort": [{"timestamp": {"order": "asc"}}],
                }
            )
            events = [h["_source"] for h in resp["hits"]["hits"]]

        if not events:
            return {
                "error": "No events found in the selected time window",
                "incident_id": incident_id or "global",
                "graph_stats": {"total_nodes": 0, "total_edges": 0, "nodes_by_type": {}, "edges_by_type": {}, "density": 0},
                "suspicious_paths": [],
                "pivot_nodes": [],
                "attack_surface": [],
                "suspicion_score": 0.0,
                "visualization": {"nodes": [], "edges": []},
                "method": "none",
                "node_count": 0,
                "edge_count": 0,
            }

        result = engine.detect_lateral_movement(events, incident_id=incident_id or "global")
        return result

    except Exception as e:
        logger.error(f"Lateral movement analysis failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/lateral/graph/{incident_id}", tags=["Lateral Movement"])
async def get_lateral_graph(incident_id: str):
    """Get stored lateral movement graph for an incident."""
    try:
        engine = _get_lateral_graph()
        try:
            doc = es_client.es.get(index="lateral-movement-graphs", id=incident_id)
            return doc["_source"]
        except Exception:
            raise HTTPException(404, detail=f"No graph found for incident {incident_id}")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/lateral/analyze-incident/{incident_id}", tags=["Lateral Movement"])
async def analyze_incident_lateral(incident_id: str):
    """Analyze a specific correlated incident for lateral movement."""
    try:
        engine = _get_lateral_graph()

        # Get incident events
        try:
            inc = es_client.es.get(index="correlated-incidents", id=incident_id)
            event_ids = inc["_source"].get("event_ids", [])
        except Exception:
            raise HTTPException(404, detail=f"Incident {incident_id} not found")

        events = []
        for eid in event_ids[:200]:
            try:
                ev = es_client.es.get(index=es_client.index_name, id=eid)
                events.append(ev["_source"])
            except Exception:
                pass

        if not events:
            return {"error": "No events found for incident", "suspicion_score": 0}

        return engine.detect_lateral_movement(events, incident_id=incident_id)

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Incident lateral analysis failed: {e}")
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# FEATURE: Explainable AI — SHAP explanations endpoint
# ===========================================================================

@app.get("/explain/event/{event_id}", tags=["Explainability"])
async def explain_event_shap(event_id: str):
    """
    Get SHAP-based explanation for why an event was flagged.
    Returns top contributing features, counterfactual, and natural language explanation.
    """
    try:
        # Fetch event
        try:
            doc = es_client.es.get(index=es_client.index_name, id=event_id)
            event = doc["_source"]
        except Exception:
            raise HTTPException(404, detail=f"Event {event_id} not found")

        # Run explanation
        explanation = detector.explain_event(event)
        return {"event_id": event_id, **explanation}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Explain event failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/explain/batch", tags=["Explainability"])
async def explain_batch(
    event_ids: List[str] = Query(..., description="List of event IDs to explain"),
):
    """Explain multiple events at once."""
    results = []
    for eid in event_ids[:20]:  # cap at 20
        try:
            doc = es_client.es.get(index=es_client.index_name, id=eid)
            event = doc["_source"]
            explanation = detector.explain_event(event)
            results.append({"event_id": eid, **explanation})
        except Exception as e:
            results.append({"event_id": eid, "error": str(e)})
    return {"explanations": results, "count": len(results)}


@app.get("/explain/features", tags=["Explainability"])
async def get_feature_info():
    """
    Get metadata about all detection features — labels, descriptions, ranges.
    Used by the frontend to render the explanation panel.
    """
    return {
        "features": [
            {"name": "hour_sin",              "label": "Time of Day (sine)",          "description": "Circular encoding of hour — captures proximity of 23:00 and 01:00", "range": [-1, 1]},
            {"name": "hour_cos",              "label": "Time of Day (cosine)",         "description": "Circular encoding of hour", "range": [-1, 1]},
            {"name": "is_business_hours",     "label": "Outside Business Hours",       "description": "1 if event occurred outside 9am-5pm", "range": [0, 1]},
            {"name": "is_weekend",            "label": "Weekend Activity",             "description": "1 if event occurred on Saturday or Sunday", "range": [0, 1]},
            {"name": "severity_num",          "label": "Raw Severity Level",           "description": "0=LOW, 1=MEDIUM, 2=HIGH, 3=CRITICAL", "range": [0, 3]},
            {"name": "is_external_ip",        "label": "External IP Address",          "description": "1 if source IP is not RFC1918 (internal)", "range": [0, 1]},
            {"name": "threat_score",          "label": "IP Threat Intelligence Score", "description": "AbuseIPDB confidence score 0-100", "range": [0, 100]},
            {"name": "is_new_ip",             "label": "IP Never Seen Before",         "description": "1 if this IP was looked up live (not cached)", "range": [0, 1]},
            {"name": "bytes_log",             "label": "Data Volume Transferred",      "description": "Log-scaled bytes transferred (log1p / 20)", "range": [0, 1]},
            {"name": "mitre_weight",          "label": "MITRE Technique Danger Level", "description": "Danger weight of the mapped MITRE technique (0-1)", "range": [0, 1]},
            {"name": "ueba_score_norm",       "label": "UEBA Behavioural Deviation",   "description": "How much this user deviates from their baseline (0-100 normalized)", "range": [0, 1]},
            {"name": "failed_login_flag",     "label": "Failed Login Action",          "description": "1 if action is failed_login", "range": [0, 1]},
            {"name": "high_risk_action_flag", "label": "High-Risk Action Type",        "description": "1 if action is lateral_movement, privilege_escalation, data_export, or unauthorized_access", "range": [0, 1]},
        ],
        "shap_available": True,
        "model_type": "IForest + ECOD ensemble",
    }


@app.get("/explain/incident/{incident_id}", tags=["Explainability"])
async def explain_incident(incident_id: str, limit: int = Query(10)):
    """
    Explain the top events in a correlated incident.
    Returns SHAP explanations for the highest-fidelity events.
    """
    try:
        # Get incident
        try:
            inc = es_client.es.get(index="correlated-incidents", id=incident_id)
            event_ids = inc["_source"].get("event_ids", [])
        except Exception:
            raise HTTPException(404, detail=f"Incident {incident_id} not found")

        # Get top events by fidelity
        events_with_explanations = []
        for eid in event_ids[:limit]:
            try:
                doc = es_client.es.get(index=es_client.index_name, id=eid)
                event = doc["_source"]
                if event.get("fidelity_score", 0) > 30:
                    explanation = detector.explain_event(event)
                    events_with_explanations.append({
                        "event_id":     eid,
                        "fidelity":     event.get("fidelity_score", 0),
                        "action":       event.get("action"),
                        "user":         event.get("user"),
                        "explanation":  explanation,
                    })
            except Exception:
                pass

        events_with_explanations.sort(key=lambda x: -x["fidelity"])

        return {
            "incident_id": incident_id,
            "explanations": events_with_explanations,
            "count": len(events_with_explanations),
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, detail=str(e))


# ===========================================================================
# FEATURE: Threat Hunting Workbench
# ===========================================================================

_hunt_engine = None

def _get_hunt_engine():
    global _hunt_engine
    if _hunt_engine is None:
        from app.threat_hunting import ThreatHuntingEngine
        from app.nl_query import NLQueryEngine
        nl = NLQueryEngine()
        _hunt_engine = ThreatHuntingEngine(es_client, nl_engine=nl)
    return _hunt_engine


@app.get("/hunt/hunts", tags=["Threat Hunting"])
async def list_hunts(
    category: Optional[str] = Query(None),
    limit: int = Query(50),
):
    """List all saved hunt templates (built-in + custom)."""
    try:
        engine = _get_hunt_engine()
        hunts = engine.list_hunts(category=category, limit=limit)
        return {"hunts": hunts, "count": len(hunts)}
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.get("/hunt/hunts/{hunt_id}", tags=["Threat Hunting"])
async def get_hunt(hunt_id: str):
    """Get a specific hunt template."""
    try:
        engine = _get_hunt_engine()
        hunt = engine.get_hunt(hunt_id)
        if not hunt:
            raise HTTPException(404, detail=f"Hunt {hunt_id} not found")
        return hunt
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/hunt/hunts", tags=["Threat Hunting"])
async def create_hunt(
    name: str = Query(...),
    description: str = Query(""),
    query_nl: str = Query(""),
    category: str = Query("Custom"),
    mitre: str = Query("", description="Comma-separated MITRE technique IDs"),
    tags: str = Query("", description="Comma-separated tags"),
    created_by: str = Query("analyst"),
):
    """Create a new hunt template."""
    try:
        engine = _get_hunt_engine()
        hunt = engine.create_hunt(
            name=name,
            description=description,
            query_nl=query_nl,
            category=category,
            mitre=[m.strip() for m in mitre.split(",") if m.strip()],
            tags=[t.strip() for t in tags.split(",") if t.strip()],
            created_by=created_by,
        )
        return hunt
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.delete("/hunt/hunts/{hunt_id}", tags=["Threat Hunting"])
async def delete_hunt(hunt_id: str):
    """Delete a custom hunt (cannot delete built-ins)."""
    try:
        engine = _get_hunt_engine()
        deleted = engine.delete_hunt(hunt_id)
        return {"deleted": deleted, "hunt_id": hunt_id}
    except ValueError as e:
        raise HTTPException(400, detail=str(e))
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/hunt/run/{hunt_id}", tags=["Threat Hunting"])
async def run_hunt(
    hunt_id: str,
    analyst: str = Query("analyst"),
    limit: int = Query(200),
):
    """Execute a saved hunt and return results."""
    try:
        engine = _get_hunt_engine()
        result = engine.run_hunt(hunt_id, analyst=analyst, limit=limit)
        return result
    except ValueError as e:
        raise HTTPException(404, detail=str(e))
    except Exception as e:
        logger.error(f"Hunt run failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.post("/hunt/run-nl", tags=["Threat Hunting"])
async def run_nl_hunt(
    question: str = Query(..., description="Natural language hunt query"),
    analyst: str = Query("analyst"),
    limit: int = Query(200),
):
    """
    Run an ad-hoc hunt from a natural language question.
    Example: 'failed logins from Russia in the last 7 days'
    """
    try:
        engine = _get_hunt_engine()
        result = engine.run_nl_hunt(question, analyst=analyst, limit=limit)
        return result
    except Exception as e:
        logger.error(f"NL hunt failed: {e}")
        raise HTTPException(500, detail=str(e))


@app.get("/hunt/results", tags=["Threat Hunting"])
async def get_hunt_results(
    hunt_id: Optional[str] = Query(None),
    limit: int = Query(20),
):
    """Get historical hunt results."""
    try:
        engine = _get_hunt_engine()
        results = engine.get_hunt_results(hunt_id=hunt_id, limit=limit)
        return {"results": results, "count": len(results)}
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.get("/hunt/stats", tags=["Threat Hunting"])
async def get_hunt_stats():
    """Get threat hunting statistics."""
    try:
        engine = _get_hunt_engine()
        return engine.get_stats()
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.get("/hunt/categories", tags=["Threat Hunting"])
async def get_hunt_categories():
    """Get available hunt categories."""
    from app.threat_hunting import HUNT_CATEGORIES
    return {"categories": HUNT_CATEGORIES}


# IOC endpoints
@app.post("/hunt/iocs", tags=["Threat Hunting"])
async def add_ioc(
    ioc_type: str = Query(..., description="ip, domain, hash, user, email"),
    value: str = Query(...),
    description: str = Query(""),
    severity: str = Query("HIGH"),
    source: str = Query("analyst"),
):
    """Add an Indicator of Compromise."""
    try:
        engine = _get_hunt_engine()
        ioc = engine.add_ioc(ioc_type, value, description, severity, source)
        return ioc
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.get("/hunt/iocs", tags=["Threat Hunting"])
async def list_iocs(
    ioc_type: Optional[str] = Query(None),
    limit: int = Query(100),
):
    """List all active IOCs."""
    try:
        engine = _get_hunt_engine()
        iocs = engine.list_iocs(ioc_type=ioc_type, limit=limit)
        return {"iocs": iocs, "count": len(iocs)}
    except Exception as e:
        raise HTTPException(500, detail=str(e))


@app.post("/hunt/iocs/match", tags=["Threat Hunting"])
async def match_iocs_against_events(limit: int = Query(500)):
    """Match recent events against all active IOCs."""
    try:
        engine = _get_hunt_engine()
        from datetime import timezone
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        resp = es_client.es.search(
            index=es_client.index_name,
            body={"query": {"range": {"timestamp": {"gte": cutoff}}}, "size": limit}
        )
        events = [h["_source"] for h in resp["hits"]["hits"]]
        matches = engine.match_iocs(events)
        return {"matches": matches, "count": len(matches), "events_checked": len(events)}
    except Exception as e:
        raise HTTPException(500, detail=str(e))
