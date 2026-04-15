# tests/test_query_performance.py
"""
Performance testing for query endpoints
Ensures queries complete within acceptable time limits
"""

import requests
import time
from statistics import mean, stdev

API_BASE = "http://localhost:8000"

def measure_query(endpoint: str, params: dict = None, iterations: int = 5):
    """Measure query performance over multiple iterations"""
    times = []
    
    for i in range(iterations):
        start = time.time()
        response = requests.get(f"{API_BASE}{endpoint}", params=params)
        elapsed = time.time() - start
        
        assert response.status_code == 200, f"Query failed: {response.status_code}"
        times.append(elapsed)
        
        time.sleep(0.5)  # Brief pause between iterations
    
    return {
        "mean": mean(times),
        "min": min(times),
        "max": max(times),
        "stdev": stdev(times) if len(times) > 1 else 0,
        "count": len(times)
    }


def main():
    print("=" * 60)
    print("CyberSentinel Query Performance Tests")
    print("=" * 60)
    
    tests = [
        {
            "name": "Basic event retrieval (100 events)",
            "endpoint": "/events",
            "params": {"limit": 100},
            "max_acceptable_ms": 500
        },
        {
            "name": "Filtered search (severity=HIGH)",
            "endpoint": "/search",
            "params": {"severity": "HIGH", "limit": 100},
            "max_acceptable_ms": 700
        },
        {
            "name": "User activity query",
            "endpoint": "/events/by-user/admin",
            "params": {"hours": 24},
            "max_acceptable_ms": 800
        },
        {
            "name": "Statistics aggregation",
            "endpoint": "/stats",
            "params": {},
            "max_acceptable_ms": 1000
        },
        {
            "name": "Timeline aggregation",
            "endpoint": "/events/timeline",
            "params": {"hours": 24, "interval": "1h"},
            "max_acceptable_ms": 1000
        },
        {
            "name": "Suspicious events detection",
            "endpoint": "/events/suspicious",
            "params": {"hours": 24},
            "max_acceptable_ms": 1000
        }
    ]
    
    results = []
    
    for test in tests:
        print(f"\n📊 Testing: {test['name']}")
        print(f"   Endpoint: {test['endpoint']}")
        
        perf = measure_query(test['endpoint'], test['params'], iterations=5)
        
        mean_ms = perf['mean'] * 1000
        max_ms = perf['max'] * 1000
        
        print(f"   Mean: {mean_ms:.0f} ms")
        print(f"   Min: {perf['min']*1000:.0f} ms")
        print(f"   Max: {max_ms:.0f} ms")
        print(f"   StdDev: {perf['stdev']*1000:.0f} ms")
        
        if mean_ms <= test['max_acceptable_ms']:
            print(f"   ✅ PASSED (under {test['max_acceptable_ms']} ms threshold)")
            results.append(True)
        else:
            print(f"   ⚠️  SLOW (exceeds {test['max_acceptable_ms']} ms threshold)")
            results.append(False)
    
    print("\n" + "=" * 60)
    print(f"Performance Summary: {sum(results)}/{len(results)} tests passed")
    print("=" * 60)
    
    if all(results):
        print("\n✅ All queries meet performance targets")
    else:
        print("\n⚠️  Some queries are slower than target")
        print("   Consider indexing optimization or caching")
    
    return all(results)


if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)