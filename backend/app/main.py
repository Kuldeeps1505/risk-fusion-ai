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
except ImportError as e:
    logger.warning(f"Detection module not available: {e}")

# Initialize playbook generator (after detector)
playbook_gen = None
try:
    playbook_gen = PlaybookGenerator()
    logger.info("Playbook generator loaded successfully")
except Exception as e:
    logger.warning(f"Playbook generator not available: {e}")

# Initialize correlation engine
correlation_engine = None
try:
    from app.correlation_engine import CorrelationEngine
    correlation_engine = CorrelationEngine(es_client)
    logger.info("Correlation engine loaded successfully")
except Exception as e:
    logger.warning(f"Correlation engine not available: {e}")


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
async def generate_playbook(incident_id: str = Query(...), limit: int = Query(default=10)):
    """Generate NIST SP 800-61 incident response playbook for a given incident ID."""
    if not playbook_gen:
        raise HTTPException(503, detail="Playbook generator not available")

    try:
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
            # last resort — grab any recent events to generate a contextual playbook
            events = es_client.get_recent_events(limit=limit)

        if not events:
            raise HTTPException(404, detail="No events found — ingest logs first")

        mitre_techniques = list(set(
            [e.get("mitre_technique") for e in events if e.get("mitre_technique")]
        ))
        avg_fidelity = sum(e.get("fidelity_score", 0) for e in events) / len(events)

        playbook = playbook_gen.generate_playbook(
            incident_id=incident_id,
            events=events,
            fidelity_score=avg_fidelity,
            mitre_techniques=mitre_techniques
        )

        return playbook

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Playbook generation error: {e}")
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
