# test_es_client.py

from app.elasticsearch_client import ESClient
from app.models import NormalizedEvent
from datetime import datetime

print("Testing ESClient...")

# Initialize client
client = ESClient()
assert client.ping(), "Elasticsearch not accessible"
print("✅ Connected to Elasticsearch")

# Create test events
events = [
    NormalizedEvent(
        timestamp=datetime.now(),
        source_type="SIEM",
        severity="HIGH",
        action="failed_login",
        outcome="failure",
        user="test_user",
        source_ip="1.2.3.4",
        raw_log="test1"
    ),
    NormalizedEvent(
        timestamp=datetime.now(),
        source_type="EDR",
        severity="CRITICAL",
        action="lateral_movement",
        outcome="success",
        user="test_user",
        source_ip="1.2.3.4",
        raw_log="test2"
    )
]

# Bulk index
indexed = client.bulk_index(events)
assert indexed == 2, f"Expected 2 indexed, got {indexed}"
print(f"✅ Indexed {indexed} events")

# Retrieve
import time
time.sleep(2)  # Wait for index refresh
retrieved = client.get_recent_events(limit=10, user="test_user")
assert len(retrieved) >= 2, f"Expected at least 2 retrieved, got {len(retrieved)}"
print(f"✅ Retrieved {len(retrieved)} events")

# Statistics
stats = client.get_statistics()
assert stats["total_events"] >= 2, "Statistics query failed"
print(f"✅ Statistics: {stats['total_events']} total events")

# Cleanup
client.delete_all()
print("✅ Cleaned up test data")

print("\n" + "="*50)
print("ELASTICSEARCH CLIENT TESTS PASSED")
print("="*50)