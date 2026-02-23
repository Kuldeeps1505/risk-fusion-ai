# validate_day1.py
"""
Day 1 validation checklist
Run this script to verify everyone's environment is correct
"""

import sys
import subprocess
from elasticsearch import Elasticsearch
from app.models import NormalizedEvent
from datetime import datetime

def check_python_version():
    """Verify Python 3.11+"""
    print("✓ Checking Python version...")
    version = sys.version_info
    assert version.major == 3 and version.minor >= 11, \
        f"Python 3.11+ required, found {version.major}.{version.minor}"
    print(f"  Python {version.major}.{version.minor}.{version.micro} ✅")

def check_docker():
    """Verify Docker is running"""
    print("\n✓ Checking Docker...")
    try:
        result = subprocess.run(
            ["docker", "ps"],
            capture_output=True,
            text=True,
            check=True
        )
        print("  Docker is running ✅")
    except subprocess.CalledProcessError:
        raise Exception("Docker is not running or not installed")

def check_elasticsearch():
    """Verify Elasticsearch is accessible"""
    print("\n✓ Checking Elasticsearch...")
   

    es = Elasticsearch(
        "https://localhost:9200",
        basic_auth=("elastic", "eCSlTApjOQ0DDwZAU*DH"),
        verify_certs=False
    )

    
    if not es.ping():
        raise Exception("Elasticsearch is not responding at localhost:9200")
    
    health = es.cluster.health()
    print(f"  Cluster: {health['cluster_name']}")
    print(f"  Status: {health['status']}")
    print("  Elasticsearch connected ✅")
    
    return es

def check_pydantic_models():
    """Verify Pydantic models work"""
    print("\n✓ Checking Pydantic models...")
    
    event = NormalizedEvent(
        timestamp=datetime.now(),
        source_type="SIEM",
        severity="HIGH",
        action="test_action",
        outcome="success",
        raw_log="test log entry"
    )
    
    assert event.event_id is not None, "Event ID not generated"
    assert isinstance(event.timestamp, datetime), "Timestamp not parsed"
    print(f"  Event ID: {event.event_id[:8]}...")
    print("  Pydantic models working ✅")

def check_elasticsearch_operations(es):
    """Verify ES index/search works"""
    print("\n✓ Checking Elasticsearch operations...")
    
    # Create test event
    test_event = NormalizedEvent(
        timestamp=datetime.now(),
        source_type="SIEM",
        severity="LOW",
        action="validation_test",
        outcome="success",
        user="test_user",
        raw_log="Day 1 validation test"
    )
    
    # Index it
    result = es.index(
        index="test-validation",
        document=test_event.model_dump(mode='json')
    )
    assert result['result'] == 'created', "Index failed"
    print(f"  Indexed test document ✅")
    
    # Search for it
    es.indices.refresh(index="test-validation")
    search_result = es.search(
        index="test-validation",
        query={"match": {"user": "test_user"}}
    )
    
    assert search_result['hits']['total']['value'] >= 1, "Search failed"
    print(f"  Search returned results ✅")
    
    # Cleanup
    es.indices.delete(index="test-validation")
    print(f"  Cleanup complete ✅")

def main():
    print("=" * 60)
    print("CyberSentinel Day 1 Validation")
    print("=" * 60)
    
    try:
        check_python_version()
        check_docker()
        es = check_elasticsearch()
        check_pydantic_models()
        check_elasticsearch_operations(es)
        
        print("\n" + "=" * 60)
        print("🎉 ALL VALIDATIONS PASSED — Day 1 Complete!")
        print("=" * 60)
        print("\nYour environment is correctly configured.")
        print("Ready to proceed to Day 2: Log Parsers\n")
        
        return 0
        
    except Exception as e:
        print("\n" + "=" * 60)
        print("❌ VALIDATION FAILED")
        print("=" * 60)
        print(f"\nError: {str(e)}\n")
        print("Fix the issue above before proceeding to Day 2.\n")
        return 1

if __name__ == "__main__":
    sys.exit(main())