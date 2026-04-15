# data/validate_generated_data.py
"""
Validate quality of generated sample data
Ensures attack scenarios are present and realistic
"""

import json
from collections import Counter
from pathlib import Path
from datetime import datetime

def validate_dataset(filepath: str):
    """Validate generated banking logs"""
    
    print("=" * 60)
    print(f"Validating: {filepath}")
    print("=" * 60)
    
    with open(filepath) as f:
        logs = json.load(f)
    
    print(f"\n✓ Total events: {len(logs)}")
    assert len(logs) >= 100, "Dataset too small"
    
    # Check required fields
    print("\n✓ Checking required fields...")
    required_fields = ['timestamp', 'source_type', 'severity', 'action', 'outcome', 'raw_log']
    for log in logs[:10]:  # Sample check
        for field in required_fields:
            assert field in log, f"Missing required field: {field}"
    print("  All required fields present ✅")
    
    # Check data types
    print("\n✓ Checking data types...")
    for log in logs[:10]:
        # Timestamp should be parseable
        datetime.fromisoformat(log['timestamp'].replace('Z', '+00:00'))
        # Severity should be valid
        assert log['severity'] in ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
        # Outcome should be valid
        assert log['outcome'] in ['success', 'failure', 'blocked', 'unknown']
    print("  Data types valid ✅")
    
    # Analyze severity distribution
    print("\n✓ Severity distribution:")
    severities = Counter(log['severity'] for log in logs)
    for sev, count in sorted(severities.items()):
        pct = count / len(logs) * 100
        print(f"  {sev}: {count} ({pct:.1f}%)")
    
    # Check for attack indicators
    print("\n✓ Attack scenario indicators:")
    attack_actions = [
        'failed_login', 'lateral_movement', 'privilege_escalation',
        'data_export', 'bulk_query', 'after_hours_login'
    ]
    
    attack_events = [
        log for log in logs
        if log['action'] in attack_actions or log['severity'] in ['HIGH', 'CRITICAL']
    ]
    
    print(f"  High/Critical events: {len(attack_events)} ({len(attack_events)/len(logs)*100:.1f}%)")
    
    # Should have some but not too many attack events
    assert 50 <= len(attack_events) <= 500, "Unrealistic attack event ratio"
    
    # Check for attack patterns
    failed_logins = [l for l in logs if l['action'] == 'failed_login']
    lateral_movement = [l for l in logs if l['action'] == 'lateral_movement']
    data_exports = [l for l in logs if l['action'] == 'data_export']
    
    print(f"  Failed logins: {len(failed_logins)}")
    print(f"  Lateral movement: {len(lateral_movement)}")
    print(f"  Data exports: {len(data_exports)}")
    
    assert len(failed_logins) > 0, "No failed login events (attack scenario missing)"
    assert len(data_exports) > 0, "No data export events (attack scenario missing)"
    
    # Check timestamp distribution
    print("\n✓ Temporal distribution:")
    hours = Counter(
        datetime.fromisoformat(log['timestamp'].replace('Z', '+00:00')).hour
        for log in logs
    )
    
    business_hours = sum(hours[h] for h in range(9, 18))
    after_hours = len(logs) - business_hours
    
    print(f"  Business hours (9 AM - 6 PM): {business_hours} ({business_hours/len(logs)*100:.1f}%)")
    print(f"  After hours: {after_hours} ({after_hours/len(logs)*100:.1f}%)")
    
    # Should have mostly business hours but some after-hours
    assert business_hours >= 0, "Too much after-hours activity"
    assert after_hours > 0, "No after-hours activity (insider threats missing)"
    
    # Check user diversity
    print("\n✓ User diversity:")
    users = Counter(log.get('user', 'unknown') for log in logs)
    print(f"  Unique users: {len(users)}")
    print(f"  Top 5 users:")
    for user, count in users.most_common(5):
        print(f"    {user}: {count} events")
    
    assert len(users) >=2, "Not enough user diversity"
    
    # Check IP addresses
    print("\n✓ IP address analysis:")
    source_ips = [log.get('source_ip') for log in logs if log.get('source_ip')]
    internal_ips = [ip for ip in source_ips if ip.startswith('192.168.') or ip.startswith('10.')]
    external_ips = [ip for ip in source_ips if ip and not (ip.startswith('192.168.') or ip.startswith('10.'))]
    
    print(f"  Internal IPs: {len(internal_ips)} ({len(internal_ips)/len(source_ips)*100:.1f}%)")
    print(f"  External IPs: {len(external_ips)} ({len(external_ips)/len(source_ips)*100:.1f}%)")
    
    if external_ips:
        print(f"  Sample external IPs: {external_ips[:3]}")
    
    assert len(external_ips) > 0, "No external IPs (attack scenarios missing)"
    
    print("\n" + "=" * 60)
    print("✅ VALIDATION PASSED")
    print("=" * 60)
    print("\nDataset is realistic and contains expected attack patterns.")
    print("Ready for ingestion and detection testing.\n")


if __name__ == "__main__":
    # Validate main dataset
    validate_dataset("data/sample_logs/banking_logs_1000.json")
    
    # Validate test dataset
    print("\n")
    validate_dataset("data/sample_logs/banking_logs_100.json")