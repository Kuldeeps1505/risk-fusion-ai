# validate_final.py
"""
Final comprehensive system validation
Run this before submission or demo
"""

import subprocess
import sys
from pathlib import Path
import json
import requests

def check(description, condition, fix_hint=None):
    """Check a condition and report"""
    status = "✅" if condition else "❌"
    print(f"{status} {description}")
    if not condition and fix_hint:
        print(f"   Fix: {fix_hint}")
    return condition

def main():
    print("=" * 70)
    print("CyberSentinel AI - Final Validation")
    print("=" * 70)
    print()
    
    checks_passed = []
    
    # 1. File structure
    print("📁 File Structure Checks")
    print("-" * 70)
    
    required_files = [
        "docker-compose.yml",
        "requirements.txt",
        "README.md",
        "app/main.py",
        "app/models.py",
        "app/parsers.py",
        "app/elasticsearch_client.py",
        "data/generate_samples.py",
        "tests/test_week1_complete.py",
        "docs/architecture.md",
        "demo_final.sh"
    ]
    
    for file in required_files:
        checks_passed.append(
            check(f"File exists: {file}", Path(file).exists(),
                  f"File missing: {file}")
        )
    
    # 2. Generated data
    print("\n📊 Generated Data Checks")
    print("-" * 70)
    
    data_files = [
        "data/sample_logs/banking_logs_1000.json",
        "data/sample_logs/banking_logs_1000.csv",
        "data/sample_logs/banking_logs_100.json"
    ]
    
    for file in data_files:
        exists = Path(file).exists()
        checks_passed.append(
            check(f"Data file: {file}", exists,
                  "Run: python data/generate_samples.py")
        )
        
        if exists and file.endswith('.json'):
            with open(file) as f:
                data = json.load(f)
                expected = 1000 if "1000" in file else 100
                checks_passed.append(
                    check(f"  {file} has {expected} events",
                          len(data) == expected)
                )
    
    # 3. Docker
    print("\n🐳 Docker Checks")
    print("-" * 70)
    
    try:
        result = subprocess.run(
            ["docker", "ps"],
            capture_output=True,
            text=True,
            check=True
        )
        checks_passed.append(
            check("Docker is running", True)
        )
        
        es_running = "cybersentinel-elasticsearch" in result.stdout
        checks_passed.append(
            check("Elasticsearch container running", es_running,
                  "Run: docker-compose up -d")
        )
    except:
        checks_passed.append(
            check("Docker is running", False,
                  "Start Docker Desktop")
        )
    
    # 4. API
    print("\n🚀 API Checks")
    print("-" * 70)
    
    try:
        response = requests.get("http://localhost:8000/health", timeout=5)
        api_running = response.status_code == 200
        checks_passed.append(
            check("API is accessible", api_running,
                  "Run: uvicorn app.main:app --reload")
        )
        
        if api_running:
            health = response.json()
            checks_passed.append(
                check("API status: healthy",
                      health.get("api") == "healthy")
            )
            checks_passed.append(
                check("Elasticsearch connected",
                      health.get("elasticsearch") == "connected")
            )
    except:
        checks_passed.append(
            check("API is accessible", False,
                  "Run: uvicorn app.main:app --reload")
        )
    
    # 5. Data in system
    print("\n💾 Data Checks")
    print("-" * 70)
    
    try:
        response = requests.get("http://localhost:8000/stats")
        if response.status_code == 200:
            stats = response.json()
            total = stats.get("total_events", 0)
            checks_passed.append(
                check(f"Events in system: {total}", total > 0,
                      "Run: curl -X POST http://localhost:8000/ingest -F 'file=@data/sample_logs/banking_logs_1000.json'")
            )
    except:
        pass
    
    # 6. Tests
    print("\n🧪 Test Checks")
    print("-" * 70)
    
    test_files = [
        "tests/test_integration.py",
        "tests/test_week1_complete.py",
        "tests/test_edge_cases.py"
    ]
    
    for test_file in test_files:
        checks_passed.append(
            check(f"Test file: {test_file}", Path(test_file).exists())
        )
    
    # 7. Documentation
    print("\n📖 Documentation Checks")
    print("-" * 70)
    
    doc_files = [
        "docs/architecture.md",
        "docs/quick_reference.md",
        "README.md"
    ]
    
    for doc in doc_files:
        path = Path(doc)
        exists = path.exists()
        checks_passed.append(
            check(f"Documentation: {doc}", exists)
        )
        
        if exists:
            size = path.stat().st_size
            checks_passed.append(
                check(f"  {doc} is substantial (>{1000} bytes)",
                      size > 1000)
            )
    
    # 8. Demo script
    print("\n🎬 Demo Checks")
    print("-" * 70)
    
    demo_executable = Path("demo_final.sh")
    if demo_executable.exists():
        import stat
        is_executable = demo_executable.stat().st_mode & stat.S_IXUSR
        checks_passed.append(
            check("Demo script is executable", is_executable,
                  "Run: chmod +x demo_final.sh")
        )
    
    # Summary
    print("\n" + "=" * 70)
    passed = sum(checks_passed)
    total = len(checks_passed)
    percentage = (passed / total * 100) if total > 0 else 0
    
    print(f"Results: {passed}/{total} checks passed ({percentage:.0f}%)")
    print("=" * 70)
    
    if passed == total:
        print("\n✅ SYSTEM READY FOR DEMO/SUBMISSION")
        print("\nNext steps:")
        print("  1. Run demo: ./demo_final.sh")
        print("  2. Run full test suite: pytest tests/test_week1_complete.py -v")
        print("  3. Review documentation: docs/")
        print()
        return 0
    else:
        print("\n⚠️  ISSUES FOUND - Fix above items before demo")
        print()
        return 1

if __name__ == "__main__":
    sys.exit(main())