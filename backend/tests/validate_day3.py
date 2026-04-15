# validate_day3.py
"""
Day 3 Validation: Complete API workflow
"""

import requests
import time
from pathlib import Path

API_BASE = "http://localhost:8000"

print("=" * 60)
print("CyberSentinel Day 3 Validation")
print("=" * 60)

# Test 1: API is running
print("\n✓ Test 1: API Health")
try:
    response = requests.get(f"{API_BASE}/health", timeout=5)
    assert response.status_code == 200
    assert response.json()["api"] == "healthy"
    print("  API is healthy ✅")
except requests.exceptions.ConnectionError:
    print("  ❌ API not running. Start with: uvicorn app.main:app --reload")
    exit(1)

# Test 2: Ingest JSON
print("\n✓ Test 2: Ingest JSON File")
with open("data/sample_logs/test_logs.json", 'rb') as f:
    response = requests.post(f"{API_BASE}/ingest", files={"file": f})
assert response.status_code == 200
data = response.json()
assert data["status"] == "success"
assert data["events_parsed"] > 0
print(f"  Ingested {data['events_parsed']} events ✅")

time.sleep(2)

# Test 3: Query events
print("\n✓ Test 3: Query Events")
response = requests.get(f"{API_BASE}/events?limit=10")
assert response.status_code == 200
count = response.json()["count"]
assert count > 0
print(f"  Retrieved {count} events ✅")

# Test 4: Search with filters
print("\n✓ Test 4: Search with Filters")
response = requests.get(f"{API_BASE}/search?severity=HIGH")
assert response.status_code == 200
print(f"  Search returned {response.json()['count']} HIGH severity events ✅")

# Test 5: Statistics
print("\n✓ Test 5: Statistics Endpoint")
response = requests.get(f"{API_BASE}/stats")
assert response.status_code == 200
stats = response.json()
assert stats["total_events"] > 0
print(f"  Total events in system: {stats['total_events']} ✅")

print("\n" + "=" * 60)
print("🎉 ALL DAY 3 VALIDATIONS PASSED!")
print("=" * 60)
print("\nWorking endpoints:")
print("  ✅ /health")
print("  ✅ /ingest")
print("  ✅ /events")
print("  ✅ /search")
print("  ✅ /stats")
print("\nReady to proceed to Day 4: Sample Data Generation\n")