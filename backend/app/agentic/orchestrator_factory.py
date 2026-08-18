"""
Orchestrator factory and adapter
==================================
Provides switchable orchestrator implementations (hand-rolled vs LangGraph)
with automatic fallback for backward compatibility.

Usage:
    # Use LangGraph (recommended)
    orch = create_orchestrator(backend='langgraph')

    # Use hand-rolled (legacy, no dependencies)
    orch = create_orchestrator(backend='hand-rolled')

    # Auto-detect best available
    orch = create_orchestrator()  # tries LangGraph, falls back to hand-rolled
"""

from __future__ import annotations

import logging
from typing import Literal, Optional

from .orchestrator import AgenticOrchestrator
from .llm import LLMClient
from .memory import AgentMemory
from .tools import ToolRegistry
from .safety import SafetyPolicy

logger = logging.getLogger(__name__)

# Try to import LangGraph version; gracefully skip if not installed
try:
    from .langgraph_orchestrator import LangGraphAgenticOrchestrator

    LANGGRAPH_AVAILABLE = True
except ImportError:
    LANGGRAPH_AVAILABLE = False
    logger.warning(
        "LangGraph not installed. Install with: pip install langgraph langchain-core. "
        "Falling back to hand-rolled orchestrator."
    )


def create_orchestrator(
    backend: Literal["langgraph", "hand-rolled", "auto"] = "auto",
    es_client=None,
    executor=None,
    response_agent_legacy=None,
    threat_intel=None,
    ueba_engine=None,
    raad_engine=None,
    llm: Optional[LLMClient] = None,
    kill_switch_on: bool = True,
    dry_run: bool = True,
    autonomous_enabled: bool = False,
    max_response_iterations: int = 3,
) -> AgenticOrchestrator:
    """
    Factory function to create an orchestrator instance.

    Args:
        backend: 'langgraph' (uses LangGraph StateGraph), 'hand-rolled' (original),
                 or 'auto' (auto-detect, preferring LangGraph if available).
        es_client: ElasticSearch client
        executor: Executor for tool calls
        response_agent_legacy: Legacy ResponseAgent for proposal creation
        threat_intel: Threat intelligence engine
        ueba_engine: UEBA engine
        raad_engine: RAAD engine
        llm: LLM client
        kill_switch_on: Enable kill switch
        dry_run: Run in dry-run mode
        autonomous_enabled: Enable autonomous execution
        max_response_iterations: Max iterations for critic loop

    Returns:
        An AgenticOrchestrator instance (hand-rolled or LangGraph-based).

    Raises:
        ValueError: If requested backend is not available.
    """
    if backend == "auto":
        if LANGGRAPH_AVAILABLE:
            backend = "langgraph"
            logger.info("Using LangGraph orchestrator (langgraph installed)")
        else:
            backend = "hand-rolled"
            logger.info(
                "LangGraph not available; using hand-rolled orchestrator. "
                "For LangGraph support, install: pip install langgraph langchain-core"
            )

    if backend == "langgraph":
        if not LANGGRAPH_AVAILABLE:
            raise ValueError(
                "LangGraph backend requested but not installed. "
                "Install with: pip install langgraph langchain-core"
            )
        logger.info("Creating LangGraph orchestrator")
        return LangGraphAgenticOrchestrator(
            es_client=es_client,
            executor=executor,
            response_agent_legacy=response_agent_legacy,
            threat_intel=threat_intel,
            ueba_engine=ueba_engine,
            raad_engine=raad_engine,
            llm=llm,
            kill_switch_on=kill_switch_on,
            dry_run=dry_run,
            autonomous_enabled=autonomous_enabled,
            max_response_iterations=max_response_iterations,
        )

    elif backend == "hand-rolled":
        logger.info("Creating hand-rolled orchestrator (dependency-free)")
        return AgenticOrchestrator(
            es_client=es_client,
            executor=executor,
            response_agent_legacy=response_agent_legacy,
            threat_intel=threat_intel,
            ueba_engine=ueba_engine,
            raad_engine=raad_engine,
            llm=llm,
            kill_switch_on=kill_switch_on,
            dry_run=dry_run,
            autonomous_enabled=autonomous_enabled,
            max_response_iterations=max_response_iterations,
        )

    else:
        raise ValueError(
            f"Unknown backend: {backend}. Choose 'langgraph', 'hand-rolled', or 'auto'."
        )


def get_available_backends() -> dict[str, bool]:
    """Return availability status of all backends."""
    return {
        "langgraph": LANGGRAPH_AVAILABLE,
        "hand-rolled": True,  # Always available
    }
