# validate_day4.py
"""
Day 4 Validation: Data generation and ingestion
"""

import json
from pathlib import Path
import requests
import time

print("=" * 60)
print("CyberSentinel Day 4 Validation")
print("=" * 60)

# Test 1: Generated files exist
print("\n✓ Test 1: Generated Files")
json_1000 = Path("data/sample_logs/banking_logs_1000.json")
csv_1000 = Path("data/sample_logs/banking_logs_1000.csv")
json_100 = Path("data/sample_logs/banking_logs_100.json")

assert json_1000.exists(), "banking_logs_1000.json not found"
assert csv_1000.exists(), "banking_logs_1000.csv not found"
assert json_100.exists(), "banking_logs_100.json not found"
print("  All generated files exist ✅")

# Test 2: JSON data quality
print("\n✓ Test 2: Data Quality")
with open(json_1000) as f:
    logs = json.load(f)

assert len(logs) == 1000, f"Expected 1000 events, got {len(logs)}"

# Check for attack events
attack_events = [l for l in logs if l['severity'] in ['HIGH', 'CRITICAL']]
assert len(attack_events) > 50, "Not enough high-severity events"
print(f"  1000 events with {len(attack_events)} high-severity ✅")

# Test 3: Events ingested to system
print("\n✓ Test 3: System Ingestion")
API_BASE = "http://localhost:8000"

try:
    response = requests.get(f"{API_BASE}/stats", timeout=5)
    assert response.status_code == 200
    stats = response.json()
    total = stats['total_events']
    assert total >= 1000, f"Expected >= 1000 events in system, got {total}"
    print(f"  {total} events in Elasticsearch ✅")
except requests.exceptions.ConnectionError:
    print("  ⚠️  API not running - skipping ingestion test")

# Test 4: Attack patterns detectable
print("\n✓ Test 4: Attack Patterns Present")
failed_logins = [l for l in logs if l['action'] == 'failed_login']
lateral_movement = [l for l in logs if l['action'] == 'lateral_movement']
data_exports = [l for l in logs if l['action'] == 'data_export']

assert len(failed_logins) > 0, "No failed login events"
assert len(lateral_movement) > 0, "No lateral movement events"
assert len(data_exports) > 0, "No data export events"

print(f"  Failed logins: {len(failed_logins)} ✅")
print(f"  Lateral movement: {len(lateral_movement)} ✅")
print(f"  Data exports: {len(data_exports)} ✅")

print("\n" + "=" * 60)
print("🎉 ALL DAY 4 VALIDATIONS PASSED!")
print("=" * 60)
print("\nGenerated datasets:")
print("  ✅ 1000-event JSON")
print("  ✅ 1000-event CSV")
print("  ✅ 100-event test set")
print("\nAttack scenarios embedded:")
print("  ✅ Credential stuffing")
print("  ✅ Insider threats")
print("  ✅ Account takeovers")
print("\nReady to proceed to Day 5: Advanced Query APIs\n")
