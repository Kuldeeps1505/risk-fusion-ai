# tests/test_integration.py
"""
Integration tests for CyberSentinel API
Tests full workflow: upload → parse → index → query
"""

import pytest
import requests
from pathlib import Path
import time

API_BASE = "http://localhost:8000"

def test_health_check():
    """Test API and Elasticsearch health"""
    response = requests.get(f"{API_BASE}/health")
    assert response.status_code == 200
    
    data = response.json()
    assert data["api"] == "healthy"
    assert data["elasticsearch"] == "connected"
    print("✅ Health check passed")


def test_ingest_json():
    """Test JSON log ingestion"""
    file_path = Path("data/sample_logs/test_logs.json")
    assert file_path.exists(), "test_logs.json not found"
    
    with open(file_path, 'rb') as f:
        response = requests.post(
            f"{API_BASE}/ingest",
            files={"file": f}
        )
    
    assert response.status_code == 200
    data = response.json()
    
    assert data["status"] == "success"
    assert data["events_parsed"] > 0
    assert data["events_indexed"] == data["events_parsed"]
    print(f"✅ Ingested {data['events_parsed']} events from JSON")
    
    time.sleep(2)  # Wait for indexing


def test_ingest_csv():
    """Test CSV log ingestion"""
    file_path = Path("data/sample_logs/test_logs.csv")
    assert file_path.exists(), "test_logs.csv not found"
    
    with open(file_path, 'rb') as f:
        response = requests.post(
            f"{API_BASE}/ingest",
            files={"file": f}
        )
    
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    print(f"✅ Ingested {data['events_parsed']} events from CSV")
    
    time.sleep(2)


def test_ingest_syslog():
    """Test syslog ingestion"""
    file_path = Path("data/sample_logs/test_logs.log")
    assert file_path.exists(), "test_logs.log not found"
    
    with open(file_path, 'rb') as f:
        response = requests.post(
            f"{API_BASE}/ingest",
            files={"file": f}
        )
    
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    print(f"✅ Ingested {data['events_parsed']} events from syslog")
    
    time.sleep(2)


def test_retrieve_events():
    """Test event retrieval"""
    response = requests.get(f"{API_BASE}/events?limit=10")
    assert response.status_code == 200
    
    data = response.json()
    assert data["count"] > 0
    assert "events" in data
    print(f"✅ Retrieved {data['count']} events")


def test_search_by_user():
    """Test search filtering by user"""
    response = requests.get(f"{API_BASE}/search?user=admin")
    assert response.status_code == 200
    
    data = response.json()
    # May or may not have admin events depending on test data
    print(f"✅ Search by user returned {data['count']} events")


def test_search_by_severity():
    """Test search filtering by severity"""
    response = requests.get(f"{API_BASE}/search?severity=HIGH")
    assert response.status_code == 200
    
    data = response.json()
    if data["count"] > 0:
        # Verify all returned events are HIGH severity
        for event in data["events"]:
            assert event["severity"] == "HIGH"
    print(f"✅ Search by severity returned {data['count']} events")


def test_statistics():
    """Test statistics aggregation"""
    response = requests.get(f"{API_BASE}/stats")
    assert response.status_code == 200
    
    data = response.json()
    assert "total_events" in data
    assert data["total_events"] > 0
    assert "by_severity" in data
    assert "by_action" in data
    print(f"✅ Statistics: {data['total_events']} total events")


if __name__ == "__main__":
    print("="*60)
    print("Running Integration Tests")
    print("="*60)
    print("\nMake sure API server is running:")
    print("  uvicorn app.main:app --reload\n")
    
    pytest.main([__file__, "-v", "-s"])