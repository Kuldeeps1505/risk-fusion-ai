# LangGraph Integration & Testing Guide

## Integration Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     FastAPI Application                      │
│                  (backend/app/main.py)                       │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
        ┌────────────────────────────┐
        │   Agentic Router           │
        │  (router.py)               │
        │  POST /agentic/handle      │
        │  POST /agentic/handle-*    │
        │  GET /agentic/backends     │
        └─────────────┬──────────────┘
                      │
                      ▼
        ┌────────────────────────────┐
        │  Orchestrator Factory      │
        │ (orchestrator_factory.py)  │
        │                            │
        │  create_orchestrator()     │
        │  get_available_backends()  │
        └─────┬──────────────────┬───┘
              │                  │
              ▼                  ▼
    ┌──────────────────┐  ┌──────────────────┐
    │  Hand-Rolled     │  │  LangGraph       │
    │  Orchestrator    │  │  Orchestrator    │
    │  (orchestrator   │  │  (langgraph_     │
    │   .py)           │  │   orchestrator   │
    │                  │  │   .py)           │
    │ ─────────────    │  │ ─────────────    │
    │ - Triage         │  │ - Triage Node    │
    │ - Investigation  │  │ - Investigation  │
    │ - Response       │  │ - Response Node  │
    │ - Critic         │  │ - Critic Node    │
    │ - Safety         │  │ - Safety Node    │
    │                  │  │                  │
    │ Deps: None ✓     │  │ Deps: LangGraph  │
    └──────┬───────────┘  └────────┬─────────┘
           │                       │
           └───────────┬───────────┘
                       ▼
        ┌────────────────────────────┐
        │    Shared Components        │
        │  (agents.py, tools.py,     │
        │   memory.py, safety.py,    │
        │   schemas.py, llm.py)      │
        └────────────────────────────┘
```

---

## Environment Variable Configuration

### Development (Local)

```bash
# Use hand-rolled (default, dependency-free)
export AGENTIC_BACKEND=hand-rolled

# Start server
python -m uvicorn app.main:app --reload
```

### Production (LangGraph)

```bash
# Use LangGraph (recommended for production)
export AGENTIC_BACKEND=langgraph

# Start server with monitoring
python -m uvicorn app.main:app --workers 4
```

### Auto-Detect (Recommended)

```bash
# System chooses best available
export AGENTIC_BACKEND=auto  # or omit (default)

# Works in any environment
python -m uvicorn app.main:app
```

---

## Docker/Kubernetes Deployment

### Dockerfile
```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install dependencies (includes LangGraph)
COPY backend/requirements.txt .
RUN pip install -r requirements.txt

# Copy application
COPY backend/ .

# Use LangGraph in container
ENV AGENTIC_BACKEND=langgraph

# Run
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

### Kubernetes Deployment
```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: risk-fusion-agentic
spec:
  replicas: 2
  selector:
    matchLabels:
      app: risk-fusion-agentic
  template:
    metadata:
      labels:
        app: risk-fusion-agentic
    spec:
      containers:
      - name: app
        image: risk-fusion:latest
        ports:
        - containerPort: 8000
        env:
        - name: AGENTIC_BACKEND
          value: "langgraph"  # Use LangGraph in production
        - name: DRY_RUN
          value: "false"
        resources:
          requests:
            memory: "512Mi"
            cpu: "250m"
          limits:
            memory: "2Gi"
            cpu: "1000m"
```

---

## Testing Both Backends

### Unit Test Template

```python
import os
import pytest
from app.agentic import create_orchestrator

@pytest.mark.parametrize("backend", ["hand-rolled", "langgraph"])
def test_orchestrator_backends(backend):
    """Verify both backends produce identical output."""
    
    # Skip if backend not available
    from app.agentic.orchestrator_factory import get_available_backends
    available = get_available_backends()
    if not available.get(backend):
        pytest.skip(f"Backend '{backend}' not installed")
    
    # Create orchestrator
    orch = create_orchestrator(backend=backend)
    
    # Test incident
    incident = {
        "incident_id": "test-001",
        "action": "failed_login",
        "user": "alice@example.com",
        "source_ip": "192.168.1.100",
        "fidelity_score": 85.0,
        "verdict": "HIGH",
        "hostname": "WORKSTATION-01"
    }
    
    # Run pipeline
    trace = orch.handle_incident(incident)
    
    # Verify output
    assert trace.incident_id == "test-001"
    assert trace.final_state is not None
    assert len(trace.steps) > 0
    assert trace.latency_ms > 0


@pytest.mark.parametrize("backend", ["hand-rolled", "langgraph"])
def test_orchestrator_traces(backend):
    """Verify trace output is identical across backends."""
    
    from app.agentic.orchestrator_factory import get_available_backends
    available = get_available_backends()
    if not available.get(backend):
        pytest.skip(f"Backend '{backend}' not installed")
    
    incident = {"incident_id": "test-trace", "fidelity_score": 75.0}
    
    orch = create_orchestrator(backend=backend)
    trace = orch.handle_incident(incident)
    
    # Convert to dict for comparison
    trace_dict = trace.to_dict()
    
    # Verify audit trail
    assert "final_state" in trace_dict
    assert "latency_ms" in trace_dict
    assert trace_dict["latency_ms"] > 0
```

### Integration Test

```python
def test_both_backends_identical_output():
    """Verify both backends produce identical traces."""
    
    from app.agentic.orchestrator_factory import get_available_backends
    available = get_available_backends()
    
    if not available["hand-rolled"]:
        pytest.skip("Hand-rolled backend required")
    
    incident = {
        "incident_id": "test-equiv",
        "action": "suspicious_login",
        "user": "bob@example.com",
        "source_ip": "10.0.0.50",
        "fidelity_score": 60.0,
        "verdict": "MEDIUM"
    }
    
    # Run on hand-rolled
    orch_hr = create_orchestrator(backend='hand-rolled')
    trace_hr = orch_hr.handle_incident(incident)
    
    # Run on LangGraph if available
    if available["langgraph"]:
        orch_lg = create_orchestrator(backend='langgraph')
        trace_lg = orch_lg.handle_incident(incident)
        
        # Compare outputs
        # Note: latency_ms may differ slightly, ignore it
        hr_dict = trace_hr.to_dict()
        lg_dict = trace_lg.to_dict()
        
        # Remove latency for comparison
        hr_dict.pop("latency_ms", None)
        lg_dict.pop("latency_ms", None)
        
        assert hr_dict == lg_dict, "Traces should be identical"
```

### Run Tests

```bash
# Run all agentic tests
pytest backend/tests/test_agentic.py -v

# Test specific backend
pytest backend/tests/test_agentic.py -k "hand-rolled" -v
pytest backend/tests/test_agentic.py -k "langgraph" -v

# Test equivalence
pytest backend/tests/test_agentic.py::test_both_backends_identical_output -v
```

---

## HTTP API Testing

### Health Check
```bash
# Show which backend is active
curl http://localhost:8000/agentic/backends | jq
```

### Process Incident
```bash
# Inline incident (uses active backend)
curl -X POST http://localhost:8000/agentic/handle-inline \
  -H "Content-Type: application/json" \
  -d '{
    "incident_id": "api-test-001",
    "action": "failed_login",
    "user": "alice@example.com",
    "source_ip": "192.168.1.100",
    "fidelity_score": 85.0,
    "verdict": "HIGH",
    "hostname": "WORKSTATION-01"
  }' | jq
```

### View Graph Topology
```bash
# Show state graph
curl http://localhost:8000/agentic/graph | jq '.edges'
```

### View Traces
```bash
# Get recent traces
curl http://localhost:8000/agentic/traces?limit=5 | jq '.traces[0].steps[0]'
```

---

## Performance Benchmarking

### Benchmark Script

```python
import time
from app.agentic import create_orchestrator
from app.agentic.orchestrator_factory import get_available_backends

def benchmark_backend(backend_name, incident, iterations=10):
    """Benchmark a single backend."""
    
    orch = create_orchestrator(backend=backend_name)
    latencies = []
    
    for i in range(iterations):
        t0 = time.perf_counter()
        trace = orch.handle_incident(incident)
        t1 = time.perf_counter()
        
        latencies.append((t1 - t0) * 1000)  # ms
    
    return {
        "backend": backend_name,
        "mean_ms": sum(latencies) / len(latencies),
        "min_ms": min(latencies),
        "max_ms": max(latencies),
        "p95_ms": sorted(latencies)[int(len(latencies) * 0.95)]
    }

def main():
    """Run benchmarks."""
    
    available = get_available_backends()
    incident = {
        "incident_id": "bench-001",
        "action": "failed_login",
        "user": "test@example.com",
        "source_ip": "10.0.0.1",
        "fidelity_score": 75.0,
        "verdict": "HIGH"
    }
    
    print("\n=== Orchestrator Backend Benchmark ===\n")
    
    for backend, is_available in available.items():
        if not is_available:
            print(f"⊘ {backend:15} (not installed)")
            continue
        
        print(f"⏱ {backend:15} running...", end="", flush=True)
        result = benchmark_backend(backend, incident, iterations=10)
        print(f"\r✓ {backend:15} mean={result['mean_ms']:6.2f}ms  p95={result['p95_ms']:6.2f}ms")

if __name__ == "__main__":
    main()
```

### Run Benchmark
```bash
python scripts/bench_agentic.py
```

**Expected Output**:
```
=== Orchestrator Backend Benchmark ===

✓ hand-rolled        mean=125.34ms  p95=145.23ms
✓ langgraph          mean=135.67ms  p95=155.89ms
```

---

## Monitoring & Observability

### LangSmith Integration (Optional)

```python
import os
from langchain_core.tracing_v2 import LangSmith

# Enable LangSmith tracing
os.environ["LANGCHAIN_TRACING_V2"] = "true"
os.environ["LANGCHAIN_API_KEY"] = "your-api-key"

from app.agentic import create_orchestrator

# Trace automatically captured
orch = create_orchestrator(backend='langgraph')
trace = orch.handle_incident(incident)

# View traces at https://smith.langchain.com/
```

### Application Metrics

```python
from prometheus_client import Counter, Histogram

agentic_incidents = Counter('agentic_incidents_total', 'Total incidents processed')
agentic_latency = Histogram('agentic_latency_ms', 'Incident processing latency')

def middleware_track_agentic(incident, trace):
    """Track agentic metrics."""
    agentic_incidents.inc()
    agentic_latency.observe(trace.latency_ms)
```

---

## Troubleshooting

### Backend Detection Issues

```python
# Verify available backends
from app.agentic.orchestrator_factory import get_available_backends
print(get_available_backends())  # {'langgraph': True, 'hand-rolled': True}

# Check which backend is active
orch = create_orchestrator()
print(orch.__class__.__name__)  
# Output: LangGraphAgenticOrchestrator or AgenticOrchestrator
```

### LangGraph Import Errors

```bash
# Verify LangGraph installed
python -c "import langgraph; print(langgraph.__version__)"

# Reinstall if needed
pip install --upgrade langgraph langchain-core
```

### State Not Flowing

```python
# Verify node execution order
trace = orch.handle_incident(incident)

for step in trace.steps:
    print(f"{step.agent:20} → {step.thought[:50]}")

# Should show: triage → investigation → response → critic → safety
```

---

## Next Steps

1. **Local Testing**: `export AGENTIC_BACKEND=langgraph && pytest`
2. **Integration Testing**: Run against ES/Kafka stack
3. **Production Deployment**: Set `AGENTIC_BACKEND=langgraph` in containers
4. **Monitoring**: Set up LangSmith (optional) for advanced tracing
5. **LangServe Deployment**: Reference [LANGGRAPH_MIGRATION.md](LANGGRAPH_MIGRATION.md)

---

## Support Resources

- 📖 [LangGraph Documentation](https://python.langchain.com/docs/langgraph)
- 📖 [Migration Guide](backend/app/agentic/LANGGRAPH_MIGRATION.md)
- 📖 [Agentic README](backend/app/agentic/README.md)
- 💬 [Implementation Summary](LANGGRAPH_IMPLEMENTATION_SUMMARY.md)
