# data/generate_samples.py
# backend/data/generate_samples.py
import json
import random
from datetime import datetime, timedelta
import uuid

def generate_banking_events(count=1000):
    """Generate realistic banking security events with attack scenarios"""
    events = []
    base_time = datetime(2026, 2, 19, 0, 0, 0)
    
    users = ['alice.johnson', 'bob.smith', 'carol.white', 'david.brown', 'emma.davis', 'admin', 'eve.martinez']
    internal_ips = [f'192.168.1.{i}' for i in range(10, 50)]
    external_ips = ['45.33.32.156', '103.21.45.89', '203.45.67.89', '87.65.43.21']
    
    # 70% Normal Activity
    for i in range(int(count * 0.7)):
        hour = random.choice([9, 10, 11, 12, 13, 14, 15, 16, 17])
        minute = random.randint(0, 59)
        second = random.randint(0, 59)  # ← FIXED: random seconds
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'SIEM',
            'severity': random.choice(['LOW', 'LOW', 'LOW', 'MEDIUM']),
            'action': random.choice(['login', 'logout', 'view_account', 'query_db', 'file_access']),
            'outcome': 'success',
            'user': random.choice(users[:5]),  # Normal users only
            'source_ip': random.choice(internal_ips),
            'hostname': f'workstation-{random.randint(1, 20)}',
            'raw_log': f'Normal business activity'
        })
    
    # 10% Failed Logins (Credential Stuffing)
    for i in range(int(count * 0.1)):
        hour = random.choice([2, 3, 22, 23])  # After hours
        minute = random.randint(0, 59)
        second = random.randint(0, 59)  # ← FIXED
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'SIEM',
            'severity': 'HIGH',
            'action': 'failed_login',
            'outcome': 'failure',
            'user': random.choice(['admin', 'root', 'administrator']),
            'source_ip': random.choice(external_ips),
            'hostname': 'login-server',
            'raw_log': f'Failed login attempt from external IP'
        })
    
    # 5% Data Exfiltration
    for i in range(int(count * 0.05)):
        hour = random.choice([2, 3, 23])
        minute = random.randint(0, 59)
        second = random.randint(0, 59)  # ← FIXED
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'EDR',
            'severity': 'CRITICAL',
            'action': 'data_export',
            'outcome': 'success',
            'user': 'admin',
            'source_ip': random.choice(external_ips),
            'destination_ip': random.choice(external_ips),
            'hostname': 'db-server-01',
            'resource_accessed': '/database/customer_pii',
            'bytes_transferred': random.randint(100000000, 500000000),
            'raw_log': f'Large data transfer to external IP'
        })
    
    # 3% Lateral Movement
    for i in range(int(count * 0.03)):
        hour = random.choice([2, 3, 22])
        minute = random.randint(0, 59)
        second = random.randint(0, 59)  # ← FIXED
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'EDR',
            'severity': 'CRITICAL',
            'action': 'lateral_movement',
            'outcome': 'success',
            'user': 'admin',
            'source_ip': random.choice(external_ips),
            'destination_ip': random.choice(internal_ips),
            'hostname': f'server-{random.randint(1, 10)}',
            'raw_log': 'Lateral movement detected'
        })
    
    # 2% Privilege Escalation
    for i in range(int(count * 0.02)):
        hour = random.choice([2, 14, 22])
        minute = random.randint(0, 59)
        second = random.randint(0, 59)  # ← FIXED
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'EDR',
            'severity': 'CRITICAL',
            'action': 'privilege_escalation',
            'outcome': 'success',
            'user': random.choice(users),
            'source_ip': random.choice(external_ips),
            'hostname': 'app-server-03',
            'raw_log': 'Privilege escalation detected'
        })
    
    # 5% Insider Threat - Bulk Queries
    for i in range(int(count * 0.05)):
        hour = random.choice([22, 23, 0, 1])
        minute = random.randint(0, 59)
        second = random.randint(0, 59)  # ← FIXED
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'database',
            'severity': 'HIGH',
            'action': 'bulk_query',
            'outcome': 'success',
            'user': 'eve.martinez',
            'source_ip': random.choice(external_ips),
            'hostname': 'db-server-02',
            'resource_accessed': '/database/transactions',
            'raw_log': 'Bulk query executed'
        })
    
    # 5% After Hours Login
    for i in range(int(count * 0.05)):
        hour = random.choice([22, 23, 0, 1, 2, 3])
        minute = random.randint(0, 59)
        second = random.randint(0, 59)  # ← FIXED
        timestamp = base_time.replace(hour=hour, minute=minute, second=second)
        
        events.append({
            'event_id': str(uuid.uuid4()),
            'timestamp': timestamp.isoformat() + 'Z',
            'source_type': 'SIEM',
            'severity': 'MEDIUM',
            'action': 'after_hours_login',
            'outcome': 'success',
            'user': random.choice(users),
            'source_ip': random.choice(external_ips + internal_ips),
            'hostname': 'vpn-gateway',
            'raw_log': 'After hours login'
        })
    
    # Shuffle to randomize
    random.shuffle(events)
    
    return events[:count]  # Ensure exact count

if __name__ == '__main__':
    import os
    os.makedirs('sample_logs', exist_ok=True)
    
    # Generate 1000 events
    events = generate_banking_events(1000)
    
    with open('sample_logs/banking_logs_1000.json', 'w') as f:
        json.dump(events, f, indent=2)
    
    print(f"✅ Generated {len(events)} events")
    
    # Show breakdown
    actions = {}
    for e in events:
        actions[e['action']] = actions.get(e['action'], 0) + 1
    
    print("\nAction breakdown:")
    for action, count in sorted(actions.items(), key=lambda x: x[1], reverse=True):
        print(f"  {action}: {count}")


