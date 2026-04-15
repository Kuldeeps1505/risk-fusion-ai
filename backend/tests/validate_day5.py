# validate_day5.py
"""
Day 5 Validation: Advanced queries and exports
"""

import requests

API_BASE = "http://localhost:8000"

print("=" * 60)
print("CyberSentinel Day 5 Validation")
print("=" * 60)

endpoints_to_test = [
    "/events/timeline?hours=24",
    "/events/by-user/admin",
    "/events/suspicious?hours=168",
    "/events/correlation?user=admin",
    "/events/export/csv?limit=10",
    "/events/export/json?limit=10",
]

passed = 0
for endpoint in endpoints_to_test:
    print(f"\n✓ Testing: {endpoint}")
    try:
        response = requests.get(f"{API_BASE}{endpoint}", timeout=10)
        assert response.status_code == 200
        print(f"  Status: 200 ✅")
        passed += 1
    except Exception as e:
        print(f"  Failed: {e} ❌")

print("\n" + "=" * 60)
print(f"Results: {passed}/{len(endpoints_to_test)} endpoints working")
print("=" * 60)

if passed == len(endpoints_to_test):
    print("\n✅ ALL DAY 5 VALIDATIONS PASSED!")
    print("\nNew capabilities:")
    print("  ✅ Timeline aggregation")
    print("  ✅ User activity analysis")
    print("  ✅ Suspicious event detection")
    print("  ✅ Event correlation")
    print("  ✅ CSV export")
    print("  ✅ JSON export")
    print("\nReady for Day 6: Documentation & Polish\n")
else:
    print("\n⚠️  Some endpoints failed - review errors above\n")