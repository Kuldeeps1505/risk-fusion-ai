"""
FastAPI router for the agentic subsystem (Phase 4.8)
====================================================
Mount in main.py with:

    from app.agentic.router import build_agentic_router
    app.include_router(build_agentic_router(get_es_client, get_response_agent))

Endpoints:
  POST /agentic/handle?incident_id=...   run the multi-agent pipeline on a stored incident
  POST /agentic/handle-inline            run the pipeline on an incident posted in the body
  GET  /agentic/traces                   recent reasoning traces (audit)
  GET  /agentic/graph                    the LangGraph node/edge spec (architecture view)
  GET  /agentic/backends                 available orchestrator backends
  POST /agentic/eval                     run the offline eval harness, return metrics

Environment variables:
  AGENTIC_BACKEND    'langgraph', 'hand-rolled', or 'auto' (default: 'auto')
"""

from __future__ import annotations

import logging
import os
from typing import Any, Callable, Dict, Optional

from fastapi import APIRouter, Body, HTTPException, Query

from .orchestrator import AgenticOrchestrator
from .orchestrator_factory import create_orchestrator, get_available_backends
from .evals import run_eval

logger = logging.getLogger(__name__)


def build_agentic_router(
    get_es_client: Callable[[], Any],
    get_response_agent: Optional[Callable[[], Any]] = None,
    get_threat_intel: Optional[Callable[[], Any]] = None,
    get_ueba_engine: Optional[Callable[[], Any]] = None,
    get_raad_engine: Optional[Callable[[], Any]] = None,
) -> APIRouter:
    router = APIRouter(prefix="/agentic", tags=["agentic"])

    # Read backend preference from environment (default: auto-detect)
    backend = os.getenv("AGENTIC_BACKEND", "auto").lower()
    if backend not in ("langgraph", "hand-rolled", "auto"):
        logger.warning(
            f"Invalid AGENTIC_BACKEND={backend}; using auto-detect. "
            f"Valid options: langgraph, hand-rolled, auto"
        )
        backend = "auto"

    def _make_orch() -> AgenticOrchestrator:
        es = get_es_client()
        legacy = get_response_agent() if get_response_agent else None
        executor = getattr(legacy, "executor", None) if legacy else None
        return create_orchestrator(
            backend=backend,
            es_client=es,
            executor=executor,
            response_agent_legacy=legacy,
            threat_intel=get_threat_intel() if get_threat_intel else None,
            ueba_engine=get_ueba_engine() if get_ueba_engine else None,
            raad_engine=get_raad_engine() if get_raad_engine else None,
            # inherit safety posture from the legacy agent so the kill switch is shared
            kill_switch_on=True,
            dry_run=getattr(legacy, "dry_run", True) if legacy else True,
            autonomous_enabled=getattr(legacy, "autonomous_enabled", False) if legacy else False,
        )

    @router.post("/handle")
    def handle(incident_id: str = Query(...)) -> Dict[str, Any]:
        es = get_es_client()
        try:
            doc = es.es.get(index="correlated-incidents", id=incident_id)
            incident = doc["_source"]
            incident["incident_id"] = incident_id
        except Exception:
            # fall back to a single event as the incident
            try:
                doc = es.es.get(index="risk-fusion-events", id=incident_id)
                incident = doc["_source"]
                incident["incident_id"] = incident_id
            except Exception:
                raise HTTPException(status_code=404, detail=f"incident {incident_id} not found")
        trace = _make_orch().handle_incident(incident)
        return trace.to_dict()

    @router.post("/handle-inline")
    def handle_inline(incident: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
        if "incident_id" not in incident:
            incident["incident_id"] = "inline"
        return _make_orch().handle_incident(incident).to_dict()

    @router.get("/traces")
    def traces(limit: int = 20) -> Dict[str, Any]:
        es = get_es_client()
        try:
            res = es.es.search(index="agent-traces",
                               body={"query": {"match_all": {}}, "size": limit})
            return {"traces": [h["_source"] for h in res["hits"]["hits"]]}
        except Exception:
            return {"traces": []}

    @router.get("/graph")
    def graph() -> Dict[str, Any]:
        orch = _make_orch()
        return orch.to_langgraph_spec()

    @router.get("/backends")
    def backends() -> Dict[str, Any]:
        """Show available orchestrator backends and current selection."""
        available = get_available_backends()
        return {
            "available": available,
            "current": backend,
            "help": (
                "Set AGENTIC_BACKEND environment variable to 'langgraph', 'hand-rolled', or 'auto'. "
                "LangGraph recommended for production. Hand-rolled is dependency-free fallback."
            ),
        }

    @router.post("/eval")
    def eval_endpoint(use_llm: bool = Query(False)) -> Dict[str, Any]:
        return run_eval(use_llm=use_llm).to_dict()

    return router
