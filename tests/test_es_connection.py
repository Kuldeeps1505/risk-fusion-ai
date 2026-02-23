# test_es_connection.py
from elasticsearch import Elasticsearch
import json
from datetime import datetime
import urllib3

# Disable SSL warnings for local development
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def test_elasticsearch_connection():
    """Test basic Elasticsearch operations"""
    
    # Connect - explicitly disable SSL verification for local dev
    es = Elasticsearch(
        "https://localhost:9200",
         basic_auth=("elastic", "eCSlTApjOQ0DDwZAU*DH"),
        verify_certs=False
       
    )
    
    # Test 1: Cluster health
    print("Test 1: Cluster Health")
    health = es.cluster.health()
    print(f"  Status: {health['status']}")
    print(f"  Cluster Name: {health['cluster_name']}")
    assert health['status'] in ['green', 'yellow'], "Cluster not healthy"
    print("  ✅ PASSED\n")
    
    # Test 2: Index a document
    print("Test 2: Index Document")
    test_doc = {
        "timestamp": datetime.now().isoformat(),
        "test": "hello from CyberSentinel",
        "user": "test_user"
    }
    result = es.index(index="test-index", document=test_doc)
    print(f"  Indexed with ID: {result['_id']}")
    assert result['result'] == 'created', "Document not created"
    print("  ✅ PASSED\n")
    
    # Test 3: Search for document
    print("Test 3: Search Document")
    es.indices.refresh(index="test-index")  # Force refresh
    search_result = es.search(index="test-index", query={"match_all": {}})
    hits = search_result['hits']['hits']
    print(f"  Found {len(hits)} documents")
    assert len(hits) >= 1, "Search returned no results"
    print(f"  Sample: {hits[0]['_source']}")
    print("  ✅ PASSED\n")
    
    # Test 4: Delete test index
    print("Test 4: Cleanup")
    es.indices.delete(index="test-index")
    print("  Test index deleted")
    print("  ✅ PASSED\n")
    
    print("=" * 60)
    print("ALL TESTS PASSED — Elasticsearch is ready!")
    print("=" * 60)

if __name__ == "__main__":
    test_elasticsearch_connection()





