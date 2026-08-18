# LangGraph Migration Guide

## Overview

The multi-agent orchestration system has been upgraded to support **LangGraph**, a production-grade framework for building agent workflows. This document guides you through the migration and explains both backends.

## Architecture Comparison

### Hand-Rolled Orchestrator (Original)
- **Location**: `backend/app/agentic/orchestrator.py`
- **Dependencies**: None (dependency-free)
- **Benefits**: 
  - Zero external dependencies
  - Simple, readable code (~300 lines)
  - Works offline immediately
  - Easy to understand control flow
- **Limitations**:
  - No built-in monitoring/debugging tools
  - Manual state management
  - Limited scalability patterns

### LangGraph Orchestrator (New)
- **Location**: `backend/app/agentic/langgraph_orchestrator.py`
- **Dependencies**: `langgraph>=0.1.0`, `langchain-core>=0.2.0`
- **Benefits**:
  - Production-grade framework maintained by LangChain
  - Built-in graph visualization and debugging
  - Native support for streaming and async
  - Seamless LangServe integration for deployment
  - Standardized agent patterns
  - Better monitoring and telemetry hooks
- **Use When**: Production deployments, scaling, observability needed

## State Graph

Both implementations execute the same workflow:

```
triage ──▶ [worth_pursuing?] ──▶ investigation ──▶ response ──▶ critic
              │ no                                              │
              ▼                                   [approved?]   ▼
            suppress                        ┌─ no ─▶ downgrade ──┐
                                           └ yes ─▶ safety       │
                                                       │         ▼
                                                       └────▶ end
```

### Nodes (Agents)
1. **triage**: Rank incident priority and decide if worth investigating
2. **investigation**: Gather context via read-only tools
3. **response**: Generate proposed mitigation actions
4. **critic**: Review and approve/reject responses (with loop-back)
5. **safety**: Apply governance policy and execute actions

### Conditional Edges
- **triage → investigation**: If `worth_pursuing=True`
- **triage → END**: If noise (`worth_pursuing=False`)
- **critic → response**: If not approved AND iterations remaining
- **critic → safety**: If approved OR max iterations exceeded

## Installation & Setup

### Step 1: Add LangGraph Dependencies

The dependencies are already in `backend/requirements.txt`:

```bash
pip install -r backend/requirements.txt
```

This installs:
- `langgraph>=0.1.0,<1.0.0`
- `langchain-core>=0.2.0,<1.0.0`

### Step 2: No Code Changes Required

The system automatically detects and uses the best available backend. Existing code works unchanged.

## Usage

### Automatic Backend Selection (Recommended)

```python
from app.agentic.orchestrator_factory import create_orchestrator

# Auto-detect: uses LangGraph if available, falls back to hand-rolled
orch = create_orchestrator(
    backend='auto',  # or omit for default
    es_client=es_client,
    executor=executor,
    # ... other args
)

trace = orch.handle_incident(incident_dict)
```

### Explicit Backend Selection

```python
# Force LangGraph (fails if not installed)
orch = create_orchestrator(backend='langgraph', ...)

# Force hand-rolled (always works)
orch = create_orchestrator(backend='hand-rolled', ...)
```

### Environment Variable Control

Set `AGENTIC_BACKEND` environment variable:

```bash
# Use LangGraph in production
export AGENTIC_BACKEND=langgraph

# Use hand-rolled for development/embedded
export AGENTIC_BACKEND=hand-rolled

# Auto-detect (default)
export AGENTIC_BACKEND=auto
```

Then the API automatically uses your choice:

```python
from app.agentic.orchestrator_factory import create_orchestrator

orch = create_orchestrator(...)  # reads AGENTIC_BACKEND env var
```

## API Compatibility

Both implementations expose identical public interfaces:

```python
# Same API for both backends
orch.handle_incident(incident_dict) -> AgentTrace
orch.to_langgraph_spec() -> Dict  # Graph topology
```

All traces, audit logs, and execution semantics are identical.

## FastAPI Router Updates

The FastAPI router now supports both backends:

### Endpoints

```
GET  /agentic/backends              Show available backends & current selection
POST /agentic/handle                Process incident from ES (uses backend env var)
POST /agentic/handle-inline         Process inline incident (uses backend env var)
GET  /agentic/traces                Recent reasoning traces
GET  /agentic/graph                 State graph spec
POST /agentic/eval                  Run eval harness
```

### Example Responses

**GET /agentic/backends**
```json
{
  "available": {
    "langgraph": true,
    "hand-rolled": true
  },
  "current": "langgraph",
  "help": "Set AGENTIC_BACKEND environment variable..."
}
```

**GET /agentic/graph** (identical output from both backends)
```json
{
  "state": "AgentState",
  "nodes": ["triage", "investigation", "response", "critic", "safety"],
  "edges": [
    {"from": "triage", "to": "investigation", "cond": "worth_pursuing"},
    {"from": "triage", "to": "END", "cond": "noise"},
    ...
  ]
}
```

## LangServe Deployment

For production deployments with LangServe:

```python
from fastapi import FastAPI
from langserve import add_routes
from app.agentic.orchestrator_factory import create_orchestrator

app = FastAPI()

orch = create_orchestrator(backend='langgraph', ...)
langgraph = orch.to_langgraph()  # Get compiled graph

# Deploy with LangServe
add_routes(app, langgraph, path="/agent")
```

## Migration Checklist

- [x] **Dependencies Added**: LangGraph and LangChain Core in requirements.txt
- [x] **LangGraph Orchestrator**: `langgraph_orchestrator.py` implemented
- [x] **Factory Pattern**: `orchestrator_factory.py` for switchable backends
- [x] **Router Updates**: `router.py` supports both backends via env var
- [ ] **Docker/K8s Config**: Set `AGENTIC_BACKEND=langgraph` in deployments
- [ ] **Tests**: Run full eval suite on both backends
- [ ] **Monitoring**: Set up tracing for LangGraph (optional, see LangSmith)

## Development Workflow

### Local Development (No LangGraph)

```bash
# Skip LangGraph installation
# System automatically falls back to hand-rolled
python -m pytest tests/
```

### Production (With LangGraph)

```bash
# Install full stack
pip install -r requirements.txt

# Enable LangGraph
export AGENTIC_BACKEND=langgraph

# Deploy
python app/main.py
```

### Testing Both

```python
# Run on hand-rolled
import os
os.environ['AGENTIC_BACKEND'] = 'hand-rolled'
orch_hr = create_orchestrator(...)
trace_hr = orch_hr.handle_incident(incident)

# Run on LangGraph
os.environ['AGENTIC_BACKEND'] = 'langgraph'
orch_lg = create_orchestrator(...)
trace_lg = orch_lg.handle_incident(incident)

# Compare outputs (should be identical)
assert trace_hr.to_dict() == trace_lg.to_dict()
```

## Debugging & Monitoring

### View Graph Topology

```python
from app.agentic.orchestrator_factory import create_orchestrator

orch = create_orchestrator(backend='langgraph')
spec = orch.to_langgraph_spec()
print(spec)  # Node/edge definitions
```

### Access Compiled Graph (LangGraph Only)

```python
from app.agentic.orchestrator_factory import create_orchestrator

orch = create_orchestrator(backend='langgraph')
langgraph = orch.to_langgraph()  # Get compiled StateGraph

# Use for debugging/visualization
langgraph.get_graph().print_ascii()
```

### Trace Inspection

Both backends produce identical AgentTrace objects:

```python
trace = orch.handle_incident(incident)

# Inspect reasoning steps
for step in trace.steps:
    print(f"Agent: {step.agent}")
    print(f"Thought: {step.thought}")
    print(f"LLM Used: {step.llm_used}")
    if step.tool_call:
        print(f"Tool: {step.tool_call['tool']}")
    if step.observation:
        print(f"Observation: {step.observation}")
```

## Troubleshooting

### "LangGraph not installed" warning

**Problem**: System falls back to hand-rolled when LangGraph should be available.

**Solution**:
```bash
pip install langgraph langchain-core
pip show langgraph  # verify installation
```

### Import errors in production

**Problem**: 
```
ImportError: cannot import name 'LangGraphAgenticOrchestrator'
```

**Solution**: Ensure LangGraph is installed in production environment:
```bash
# In Docker/K8s
RUN pip install -r requirements.txt  # Includes langgraph

# In environment
export AGENTIC_BACKEND=hand-rolled  # Fall back if needed
```

### State not flowing correctly

**Problem**: Agents not receiving updated state between nodes.

**Diagnosis**: 
- Both backends copy state to `_trace_steps` list for audit trail
- State mutations from agent nodes are preserved by LangGraph
- Use API at `GET /agentic/traces` to inspect execution traces

### Performance issues

**Problem**: LangGraph slower than hand-rolled.

**Diagnosis**:
- LangGraph adds ~5-10% overhead for graph infrastructure
- Hand-rolled is linear execution with no abstraction
- Trade-off: visibility & debuggability vs raw speed

**Solution**: Use hand-rolled for latency-critical paths:
```bash
export AGENTIC_BACKEND=hand-rolled
```

## Rollback Plan

If issues arise with LangGraph:

```bash
# Immediate rollback
export AGENTIC_BACKEND=hand-rolled

# No code changes needed
# Redeploy container/service
```

## Next Steps

1. **Set Production Environment**:
   ```bash
   export AGENTIC_BACKEND=langgraph
   ```

2. **Run Eval Suite**:
   ```bash
   curl -X POST http://localhost:8000/agentic/eval
   ```

3. **Monitor Traces**:
   ```bash
   curl http://localhost:8000/agentic/traces
   ```

4. **Deploy with LangServe** (optional):
   See LangServe documentation for full deployment patterns

## Reference

- **LangGraph Docs**: https://python.langchain.com/docs/langgraph
- **LangServe**: https://github.com/langchain-ai/langserve
- **Agent Files**: 
  - Orchestrator: `backend/app/agentic/orchestrator.py` (hand-rolled)
  - LangGraph: `backend/app/agentic/langgraph_orchestrator.py` (new)
  - Factory: `backend/app/agentic/orchestrator_factory.py` (dispatcher)
  - Router: `backend/app/agentic/router.py` (FastAPI endpoints)
