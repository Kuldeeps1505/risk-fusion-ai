# backend/data/generate_attack_scenarios.py
import json
import random
from datetime import datetime, timedelta
import uuid

def generate_events():
    """Generate 1000 events with realistic attack scenarios"""
    events = []
    base_time = datetime(2026, 2, 19, 0, 0, 0)
    
    # Scenario 1: Normal business activity (700 events)
    users = ['alice.johnson', 'bob.smith', 'carol.white', 'david.brown', 'emma.davis']
    for i in range(700):
        hour = random.choice([9, 10, 11, 12, 13, 14, 15, 16, 17])  # Business hours
        timestamp = base_time.replace(hour=hour, minute=random.randint(0, 59))
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'SIEM',
            'severity': random.choice(['LOW', 'LOW', 'LOW', 'MEDIUM']),
            'action': random.choice(['login', 'logout', 'view_account', 'query_db']),
            'outcome': 'success',
            'user': random.choice(users),
            'source_ip': f'192.168.1.{random.randint(10, 50)}',
            'hostname': f'workstation-{random.randint(1, 20)}',
            'raw_log': f'Normal business activity at {timestamp.isoformat()}'
        })
    
    # Scenario 2: Credential Stuffing Attack (50 events)
    attack_time = base_time.replace(hour=2, minute=15)  # 2:15 AM
    attacker_ip = '45.33.32.156'
    
    for i in range(45):
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': (attack_time + timedelta(seconds=i*2)).isoformat() + 'Z',
            'source_type': 'SIEM',
            'severity': 'HIGH',
            'action': 'failed_login',
            'outcome': 'failure',
            'user': random.choice(['admin', 'root', 'administrator']),
            'source_ip': attacker_ip,
            'hostname': 'login-server',
            'raw_log': f'Failed login attempt #{i+1} from {attacker_ip}'
        })
    
    # Successful breach after brute force
    events.append({
        'event_id': str(uuid.uuid4()),
        'timestamp': (attack_time + timedelta(minutes=2)).isoformat() + 'Z',
        'source_type': 'SIEM',
        'severity': 'CRITICAL',
        'action': 'login',
        'outcome': 'success',
        'user': 'admin',
        'source_ip': attacker_ip,
        'hostname': 'login-server',
        'raw_log': f'Successful admin login from {attacker_ip} after multiple failed attempts'
    })
    
    # Lateral movement
    for i in range(4):
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': (attack_time + timedelta(minutes=5+i)).isoformat() + 'Z',
            'source_type': 'EDR',
            'severity': 'CRITICAL',
            'action': 'lateral_movement',
            'outcome': 'success',
            'user': 'admin',
            'source_ip': attacker_ip,
            'destination_ip': f'192.168.1.{random.randint(100, 110)}',
            'hostname': f'server-{i+1}',
            'raw_log': f'Lateral movement detected: admin accessing server-{i+1}'
        })
    
    # Scenario 3: Data Exfiltration (10 events)
    exfil_time = base_time.replace(hour=2, minute=47)
    
    for i in range(10):
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': (exfil_time + timedelta(minutes=i)).isoformat() + 'Z',
            'source_type': 'EDR',
            'severity': 'CRITICAL',
            'action': 'data_export',
            'outcome': 'success',
            'user': 'admin',
            'source_ip': attacker_ip,
            'destination_ip': attacker_ip,
            'hostname': 'db-server-01',
            'resource_accessed': f'/database/customer_pii_{i}',
            'bytes_transferred': random.randint(50000000, 500000000),
            'raw_log': f'Large data transfer to external IP: {random.randint(50, 500)}MB exported'
        })
    
    # Scenario 4: Privilege Escalation (5 events)
    priv_time = base_time.replace(hour=2, minute=30)
    
    for i in range(5):
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': (priv_time + timedelta(minutes=i)).isoformat() + 'Z',
            'source_type': 'EDR',
            'severity': 'CRITICAL',
            'action': 'privilege_escalation',
            'outcome': 'success',
            'user': 'lowpriv_user',
            'source_ip': attacker_ip,
            'hostname': 'app-server-03',
            'raw_log': f'Privilege escalation: lowpriv_user → SYSTEM'
        })
    
    # Scenario 5: Insider Threat - After Hours Bulk Queries (30 events)
    insider_time = base_time.replace(hour=23, minute=30)  # 11:30 PM
    insider_ip = '103.21.45.89'
    
    for i in range(30):
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': (insider_time + timedelta(minutes=i)).isoformat() + 'Z',
            'source_type': 'database',
            'severity': 'HIGH',
            'action': 'bulk_query',
            'outcome': 'success',
            'user': 'eve.martinez',
            'source_ip': insider_ip,
            'hostname': 'db-server-02',
            'resource_accessed': '/database/transactions',
            'raw_log': f'Bulk query: SELECT * FROM transactions (200+ rows)'
        })
    
    # Scenario 6: Weekend Suspicious Activity (10 events)
    weekend_time = base_time.replace(day=21, hour=3)  # Saturday 3 AM
    
    for i in range(10):
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': (weekend_time + timedelta(minutes=i*5)).isoformat() + 'Z',
            'source_type': 'SIEM',
            'severity': 'MEDIUM',
            'action': 'after_hours_login',
            'outcome': 'success',
            'user': random.choice(['alice.johnson', 'bob.smith']),
            'source_ip': f'203.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}',
            'hostname': 'vpn-gateway',
            'raw_log': f'Weekend login from unusual location'
        })
    
    # Fill remaining with normal activity
    remaining = 1000 - len(events)
    for i in range(remaining):
        hour = random.choice([9, 10, 11, 12, 13, 14, 15, 16])
        timestamp = base_time.replace(hour=hour, minute=random.randint(0, 59))
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'SIEM',
            'severity': 'LOW',
            'action': random.choice(['login', 'logout', 'file_access', 'api_call']),
            'outcome': 'success',
            'user': random.choice(users),
            'source_ip': f'192.168.1.{random.randint(10, 50)}',
            'hostname': f'workstation-{random.randint(1, 20)}',
            'raw_log': 'Normal activity'
        })
    
    # Shuffle to mix scenarios
    random.shuffle(events)
    
    return events

if __name__ == '__main__':
    events = generate_events()
    
    # Save
    with open('sample_logs/banking_logs_1000_with_attacks.json', 'w') as f:
        json.dump(events, f, indent=2)
    
    print(f"✅ Generated {len(events)} events with attack scenarios")
    print("\nBreakdown:")
    print(f"  - Normal activity: ~700 events")
    print(f"  - Credential stuffing: 50 events")
    print(f"  - Data exfiltration: 10 events")
    print(f"  - Privilege escalation: 5 events")
    print(f"  - Insider threat: 30 events")
    print(f"  - Weekend suspicious: 10 events")