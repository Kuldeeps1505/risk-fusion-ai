# tests/test_day5_queries.py
"""
Day 5 integration tests for advanced query endpoints
"""

import pytest
import requests

API_BASE = "http://localhost:8000"

def test_timeline_endpoint():
    """Test timeline aggregation"""
    response = requests.get(f"{API_BASE}/events/timeline?hours=24")
    assert response.status_code == 200
    
    data = response.json()
    assert "buckets" in data
    assert isinstance(data["buckets"], list)
    print("✅ Timeline endpoint working")


def test_user_activity_endpoint():
    """Test user activity analysis"""
    response = requests.get(f"{API_BASE}/events/by-user/admin?hours=168")
    assert response.status_code == 200
    
    data = response.json()
    assert "user" in data
    assert data["user"] == "admin"
    assert "total_events" in data
    print(f"✅ User activity: {data['total_events']} events for admin")


def test_suspicious_events_endpoint():
    """Test suspicious event detection"""
    response = requests.get(f"{API_BASE}/events/suspicious?hours=168")
    assert response.status_code == 200
    
    data = response.json()
    assert "count" in data
    assert "events" in data
    
    # Should find some suspicious events in our test data
    if data["count"] > 0:
        sample_event = data["events"][0]
        assert sample_event["severity"] in ["HIGH", "CRITICAL"] or \
               sample_event["action"] in ["failed_login", "lateral_movement", "data_export"]
    
    print(f"✅ Suspicious events: found {data['count']}")


def test_correlation_endpoint():
    """Test event correlation"""
    response = requests.get(
        f"{API_BASE}/events/correlation?user=admin&time_window_minutes=30"
    )
    assert response.status_code == 200
    
    data = response.json()
    assert "incidents" in data
    assert isinstance(data["incidents"], list)
    print(f"✅ Correlation: {data['correlated_incidents']} incident windows found")


def test_csv_export():
    """Test CSV export"""
    response = requests.get(f"{API_BASE}/events/export/csv?limit=10")
    assert response.status_code == 200
    assert "text/csv" in response.headers["content-type"]
    assert "attachment" in response.headers["content-disposition"]
    
    content = response.text
    assert "timestamp" in content  # CSV header
    assert len(content.split('\n')) >= 2  # Header + at least 1 row
    print("✅ CSV export working")


def test_json_export():
    """Test JSON export"""
    response = requests.get(f"{API_BASE}/events/export/json?limit=10")
    assert response.status_code == 200
    assert "application/json" in response.headers["content-type"]
    
    data = response.json()
    assert isinstance(data, list)
    assert len(data) >= 1
    print(f"✅ JSON export working: {len(data)} events")


if __name__ == "__main__":
    print("=" * 60)
    print("Day 5 Query Endpoint Tests")
    print("=" * 60)
    pytest.main([__file__, "-v", "-s"])