# app/main.py
"""
CyberSentinel AI - Main FastAPI Application
REST API for log ingestion and querying
"""

from fastapi import FastAPI, UploadFile, File, HTTPException, Query
from fastapi.responses import JSONResponse
from typing import Optional, List
from datetime import datetime, timedelta
import logging
from fastapi.responses import StreamingResponse
import io
import csv
import json


from app.models import (
    NormalizedEvent,
    IngestionResponse,
    HealthResponse
)
from app.parsers import ParserFactory
from elasticsearch import Elasticsearch
from app.elasticsearch_client import ESClient
from app.config import ELASTICSEARCH_HOST

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="Risk Fusion AI",
    description="Autonomous Cyber Incident Response Engine for Banking",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Initialize Elasticsearch client
es_client = ESClient(host=ELASTICSEARCH_HOST)


@app.on_event("startup")
async def startup_event():
    """Run on application startup"""
    logger.info("=" * 60)
    logger.info("CyberSentinel AI Starting Up")
    logger.info("=" * 60)
    
    # Check Elasticsearch connection
    if es_client.ping():
        logger.info("✅ Elasticsearch connected")
    else:
        logger.error("❌ Elasticsearch not accessible")
        raise Exception("Cannot connect to Elasticsearch")


from datetime import datetime, timezone

def parse_timestamp(ts: str):
    """Ensure timestamp is timezone-aware"""
    try:
        if ts.endswith("Z"):
            return datetime.fromisoformat(ts.replace("Z", "+00:00"))

        dt = datetime.fromisoformat(ts)

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        return dt

    except Exception:
        # fallback if timestamp format varies
        return datetime.now(timezone.utc)


@app.get("/", tags=["System"])
async def root():
    """API root endpoint"""
    return {
        "service": "CyberSentinel AI",
        "version": "1.0.0",
        "status": "online",
        "description": "Autonomous Cyber Incident Response for Banking",
        "endpoints": {
            "health": "/health",
            "docs": "/docs",
            "ingest": "/ingest",
            "events": "/events",
            "search": "/search",
            "stats": "/stats"
        }
    }


@app.get("/health", response_model=HealthResponse, tags=["System"])
async def health_check():
    """
    Health check endpoint
    Returns API and Elasticsearch status
    """
    es_status = "connected" if es_client.ping() else "disconnected"
    
    return HealthResponse(
        api="healthy",
        elasticsearch=es_status,
        timestamp=datetime.now()
    )


@app.post("/ingest", response_model=IngestionResponse, tags=["Ingestion"])
async def ingest_logs(file: UploadFile = File(...)):
    """
    Main log ingestion endpoint
    
    Accepts files in multiple formats:
    - JSON (.json)
    - CSV (.csv)
    - Syslog (.log, .txt)
    
    Returns summary of ingested events
    """
    logger.info(f"Received file: {file.filename}")
    
    try:
        # Read file content
        content = await file.read()
        content_str = content.decode('utf-8')
        
        # Parse using appropriate parser
        logger.info(f"Parsing {file.filename}...")
        events = ParserFactory.parse(content_str, file.filename)
        
        if not events:
            raise HTTPException(
                status_code=400,
                detail="No events parsed from file. Check format and content."
            )
        
        logger.info(f"Parsed {len(events)} events")
        
        # Bulk index to Elasticsearch
        logger.info("Indexing to Elasticsearch...")
        indexed_count = es_client.bulk_index(events)
        
        if indexed_count == 0:
            raise HTTPException(
                status_code=500,
                detail="Failed to index events to Elasticsearch"
            )
        
        logger.info(f"Successfully indexed {indexed_count} events")
        
        return IngestionResponse(
            status="success",
            filename=file.filename,
            events_parsed=len(events),
            events_indexed=indexed_count,
            sample_event_id=events[0].event_id if events else None
        )
        
    except UnicodeDecodeError:
        logger.error("File encoding error")
        raise HTTPException(
            status_code=400,
            detail="File must be UTF-8 encoded text"
        )
    except ValueError as e:
        logger.error(f"Parsing error: {e}")
        raise HTTPException(
            status_code=400,
            detail=f"Parsing failed: {str(e)}"
        )
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Internal server error: {str(e)}"
        )


@app.get("/events", tags=["Query"])
async def get_events(
    limit: int = Query(default=100, le=1000, description="Maximum number of events to return"),
    user: Optional[str] = Query(default=None, description="Filter by username"),
    severity: Optional[str] = Query(default=None, description="Filter by severity (LOW/MEDIUM/HIGH/CRITICAL)"),
    action: Optional[str] = Query(default=None, description="Filter by action type")
):
    """
    Retrieve recent events with optional filters
    
    Query parameters:
    - limit: Maximum events to return (default 100, max 1000)
    - user: Filter by username
    - severity: Filter by severity level
    - action: Filter by action type
    """
    try:
        filters = {}
        if user:
            filters['user'] = user
        if severity:
            filters['severity'] = severity.upper()
        if action:
            filters['action'] = action
        
        events = es_client.get_recent_events(limit=limit, **filters)
        
        return {
            "count": len(events),
            "limit": limit,
            "filters": filters,
            "events": events
        }
        
    except Exception as e:
        logger.error(f"Error retrieving events: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to retrieve events: {str(e)}"
        )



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
    """
    Advanced search with multiple filter criteria
    
    Supports:
    - Full-text search across raw logs
    - Filtering by user, action, severity, source IP
    - Time range filtering
    """
    try:
        # Build Elasticsearch query
        must_clauses = []
        
        if query:
            must_clauses.append({
                "match": {"raw_log": query}
            })
        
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
        
        es_query = {
            "bool": {"must": must_clauses}
        } if must_clauses else {"match_all": {}}
        
        events = es_client.search(es_query, limit=limit)
        
        return {
            "count": len(events),
            "query": es_query,
            "events": events
        }
        
    except Exception as e:
        logger.error(f"Search error: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Search failed: {str(e)}"
        )


@app.get("/stats", tags=["Analytics"])
async def get_statistics():
    """
    Get dashboard statistics and aggregations
    
    Returns:
    - Total event count
    - Distribution by severity, action, user, source type
    - Hourly timeline
    """
    try:
        stats = es_client.get_statistics()
        return stats
    except Exception as e:
        logger.error(f"Statistics error: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to retrieve statistics: {str(e)}"
        )


@app.delete("/events", tags=["Admin"])
async def delete_all_events():
    """
    Delete all events (ADMIN ONLY - for testing)
    USE WITH CAUTION
    """
    try:
        es_client.delete_all()
        return {
            "status": "success",
            "message": "All events deleted"
        }
    except Exception as e:
        logger.error(f"Delete error: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to delete events: {str(e)}"
        )
    


@app.get("/events/timeline", tags=["Analytics"])
async def get_timeline(
    hours: int = Query(default=24, description="Hours to look back"),
    interval: str = Query(default="1h", description="Aggregation interval (1h, 30m, 15m)")
):
    """
    Get event timeline for dashboard visualization
    
    Returns hourly/interval breakdown of event counts by severity
    """
    try:
        # Calculate time range
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=hours)
        
        # Build query with time filter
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
        
        # Build aggregation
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
        
        result = es_client.es.search(
            index=es_client.index_name,
            body=agg_body
        )
        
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


@app.get("/events/by-user/{username}", tags=["Query"])
async def get_user_activity(
    username: str,
    hours: int = Query(default=24, description="Hours to look back"),
    limit: int = Query(default=100, le=1000)
):
    """
    Get all activity for a specific user
    Useful for user behavior analysis
    """
    try:
        start_time = datetime.now() - timedelta(hours=hours)
        
        query = {
            "bool": {
                "must": [
                    {"term": {"user": username}},
                    {
                        "range": {
                            "timestamp": {"gte": start_time.isoformat()}
                        }
                    }
                ]
            }
        }
        
        events = es_client.search(query, limit=limit)
        
        # Aggregate statistics for this user
        action_counts = {}
        severity_counts = {}
        
        for event in events:
            action = event.get('action', 'unknown')
            severity = event.get('severity', 'UNKNOWN')
            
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


@app.get("/events/suspicious", tags=["Security"])
async def get_suspicious_events(
    hours: int = Query(default=24, description="Hours to look back"),
    min_severity: str = Query(default="HIGH", description="Minimum severity (MEDIUM/HIGH/CRITICAL)")
):
    """
    Get potentially suspicious events for analyst review
    
    Filters by:
    - High/Critical severity
    - Known attack actions
    - External IPs
    - After-hours activity
    """
    try:
        start_time = datetime.now() - timedelta(hours=hours)
        
        suspicious_actions = [
            "failed_login", "lateral_movement", "privilege_escalation",
            "data_export", "bulk_query", "after_hours_login", "unauthorized_access"
        ]
        
        query = {
            "bool": {
                "must": [
                    {
                        "range": {
                            "timestamp": {"gte": start_time.isoformat()}
                        }
                    }
                ],
                "should": [
                    # High severity
                    {"terms": {"severity": ["HIGH", "CRITICAL"]}},
                    # Suspicious actions
                    {"terms": {"action": suspicious_actions}},
                    # External IPs (not 192.168.* or 10.*)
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
        
        # Sort by severity (CRITICAL first)
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        events_sorted = sorted(
            events,
            key=lambda e: severity_order.get(e.get('severity', 'LOW'), 999)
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
    """
    Correlate related events for incident detection
    
    Groups events by:
    - Same user within time window
    - Same source IP within time window
    - Sequential suspicious actions
    """
    try:
        if not user and not source_ip:
            raise HTTPException(400, detail="Must provide either user or source_ip")
        
        # Build query
        must_clauses = []
        if user:
            must_clauses.append({"term": {"user": user}})
        if source_ip:
            must_clauses.append({"term": {"source_ip": source_ip}})
        
        query = {"bool": {"must": must_clauses}}
        
        # Get events sorted by time
        events = es_client.search(query, limit=limit)
        events_sorted = sorted(events, key=lambda e: e['timestamp'])
        
        # Group events into time windows
        windows = []
        current_window = []
        
        for event in events_sorted:
            if not current_window:
                current_window.append(event)
            else:
                last_time = parse_timestamp(current_window[-1]['timestamp'])
                curr_time = parse_timestamp(event['timestamp'])
                
                time_diff = (curr_time - last_time).total_seconds() / 60
                
                if time_diff <= time_window_minutes:
                    current_window.append(event)
                else:
                    if len(current_window) >= 2:  # Only include multi-event windows
                        windows.append(current_window)
                    current_window = [event]
        
        # Add final window if it has multiple events
        if len(current_window) >= 2:
            windows.append(current_window)
        
        # Analyze windows for attack patterns
        incidents = []
        for window in windows:
            actions = [e['action'] for e in window]
            severities = [e.get('severity', 'LOW') for e in window]
            
            # Check for known attack chains
            has_failed_logins = 'failed_login' in actions
            has_lateral_movement = 'lateral_movement' in actions
            has_data_export = 'data_export' in actions
            has_privilege_escalation = 'privilege_escalation' in actions
            
            is_potential_attack = (
                has_failed_logins or
                has_lateral_movement or
                has_data_export or
                has_privilege_escalation or
                'CRITICAL' in severities or
                severities.count('HIGH') >= 3
            )
            
            incidents.append({
                "event_count": len(window),
                "time_span_minutes": (
                    parse_timestamp(window[-1]['timestamp']) -
                    parse_timestamp(window[0]['timestamp'])
                ).total_seconds() / 60,
                "start_time": window[0]['timestamp'],
                "end_time": window[-1]['timestamp'],
                "actions": actions,
                "unique_actions": list(set(actions)),
                "max_severity": max(severities, key=lambda s: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].index(s)),
                "potential_attack": is_potential_attack,
                "attack_indicators": {
                    "failed_logins": has_failed_logins,
                    "lateral_movement": has_lateral_movement,
                    "privilege_escalation": has_privilege_escalation,
                    "data_export": has_data_export
                },
                "events": window
            })
        
        # Sort by potential attacks first
        incidents.sort(key=lambda i: i['potential_attack'], reverse=True)
        
        return {
            "user": user,
            "source_ip": source_ip,
            "time_window_minutes": time_window_minutes,
            "total_events": len(events_sorted),
            "correlated_incidents": len(incidents),
            "incidents": incidents
        }
        
    except Exception as e:
        logger.error(f"Correlation error: {e}")
        raise HTTPException(500, detail=str(e))
    

@app.get("/events/export/csv", tags=["Export"])
async def export_events_csv(
    limit: int = Query(default=1000, le=10000),
    severity: Optional[str] = None,
    action: Optional[str] = None,
    user: Optional[str] = None
):
    """
    Export events to CSV file
    
    Returns a downloadable CSV file with filtered events
    """
    try:
        # Build filters
        filters = {}
        if severity:
            filters['severity'] = severity.upper()
        if action:
            filters['action'] = action
        if user:
            filters['user'] = user
        
        # Get events
        events = es_client.get_recent_events(limit=limit, **filters)
        
        if not events:
            raise HTTPException(404, detail="No events found matching criteria")
        
        # Create CSV in memory
        output = io.StringIO()
        
        # Write header
        if events:
            fieldnames = list(events[0].keys())
            writer = csv.DictWriter(output, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(events)
        
        # Return as downloadable file
        output.seek(0)
        
        return StreamingResponse(
            iter([output.getvalue()]),
            media_type="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename=cybersentinel_events_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            }
        )
        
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
    """
    Export events to JSON file
    
    Returns a downloadable JSON file with filtered events
    """
    try:
        # Build filters
        filters = {}
        if severity:
            filters['severity'] = severity.upper()
        if action:
            filters['action'] = action
        if user:
            filters['user'] = user
        
        # Get events
        events = es_client.get_recent_events(limit=limit, **filters)
        
        if not events:
            raise HTTPException(404, detail="No events found matching criteria")
        
        # Create JSON
        json_str = json.dumps(events, indent=2)
        
        return StreamingResponse(
            iter([json_str]),
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=cybersentinel_events_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            }
        )
        
    except Exception as e:
        logger.error(f"JSON export error: {e}")
        raise HTTPException(500, detail=str(e))
    


@app.get("/events/{event_id}", tags=["Query"])
async def get_event_by_id(event_id: str):
    """Retrieve specific event by ID"""
    event = es_client.get_event_by_id(event_id)
    
    if not event:
        raise HTTPException(
            status_code=404,
            detail=f"Event {event_id} not found"
        )
    
    return event


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )