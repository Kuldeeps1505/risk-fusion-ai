# app/elasticsearch_client.py

# backend/app/elasticsearch_client.py
from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk
from typing import List, Dict, Optional
import logging
from datetime import datetime

from app.config import ELASTICSEARCH_HOST, ELASTICSEARCH_INDEX

logger = logging.getLogger(__name__)


class ESClient:
    """Elasticsearch client for event storage and retrieval"""
    
    def __init__(self):
        """Initialize Elasticsearch connection"""
        logger.info(f"Connecting to Elasticsearch at {ELASTICSEARCH_HOST}")
        
        self.es = Elasticsearch(
            ELASTICSEARCH_HOST,
            verify_certs=False,
            ssl_show_warn=False
        )
        
        self.index_name = ELASTICSEARCH_INDEX
        
        # Create index if it doesn't exist — non-fatal if ES is unavailable
        try:
            self._create_index_if_not_exists()
            logger.info(f"ESClient initialized with index: {self.index_name}")
        except Exception as e:
            logger.warning(f"Elasticsearch unavailable at startup: {e}. API will start but ES-dependent endpoints will fail.")
    
    def _create_index_if_not_exists(self):
        """Create index with proper mappings if it doesn't exist"""
        if not self.es.indices.exists(index=self.index_name):
            mappings = {
                "mappings": {
                    "properties": {
                        "event_id": {"type": "keyword"},
                        "timestamp": {"type": "date"},
                        "source_type": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "action": {"type": "keyword"},
                        "outcome": {"type": "keyword"},
                        "user": {"type": "keyword"},
                        "source_ip": {"type": "ip"},
                        "destination_ip": {"type": "ip"},
                        "hostname": {"type": "keyword"},
                        "process_name": {"type": "keyword"},
                        "resource_accessed": {"type": "text"},
                        "bytes_transferred": {"type": "long"},
                        "duration_ms": {"type": "integer"},
                        "raw_log": {"type": "text"},
                        
                        # Week 2: Detection enrichment fields
                        "anomaly_score": {"type": "float"},
                        "ueba_score": {"type": "float"},
                        "mitre_technique": {"type": "keyword"},
                        "mitre_tactic": {"type": "keyword"},
                        "fidelity_score": {"type": "float"},
                        "verdict": {"type": "keyword"}
                    }
                }
            }
            
            self.es.indices.create(index=self.index_name, body=mappings)
            logger.info(f"Created index: {self.index_name}")
        else:
            logger.info(f"Index already exists: {self.index_name}")
    
    def bulk_index(self, events: List[Dict]) -> int:
        """Bulk index events to Elasticsearch"""
        if not events:
            return 0
        
        actions = []
        for event in events:
            action = {
                "_index": self.index_name,
                "_id": event.get("event_id"),
                "_source": event
            }
            actions.append(action)
        
        success, failed = bulk(self.es, actions, raise_on_error=False)
        
        if failed:
            logger.warning(f"Failed to index {len(failed)} events")
        
        logger.info(f"Indexed {success} events successfully")
        return success
    
    def get_recent_events(self, limit: int = 100, **filters) -> List[Dict]:
        """Get recent events with optional filters"""
        query = {"match_all": {}}
        
        # Build filter query
        if filters:
            must_clauses = []
            for key, value in filters.items():
                must_clauses.append({"term": {key: value}})
            
            query = {
                "bool": {
                    "must": must_clauses
                }
            }
        
        result = self.es.search(
            index=self.index_name,
            body={
                "query": query,
                "sort": [{"timestamp": "desc"}],
                "size": limit
            }
        )
        
        return [hit["_source"] for hit in result["hits"]["hits"]]
    
    def get_event_by_id(self, event_id: str) -> Optional[Dict]:
        """Get single event by ID"""
        try:
            result = self.es.get(index=self.index_name, id=event_id)
            return result["_source"]
        except:
            return None
    
    def search(self, query: Dict, limit: int = 100) -> List[Dict]:
        """Execute custom search query"""
        result = self.es.search(
            index=self.index_name,
            body={
                "query": query,
                "size": limit
            }
        )
        
        return [hit["_source"] for hit in result["hits"]["hits"]]
    
    def get_statistics(self) -> Dict:
        """Get aggregated statistics"""
        result = self.es.search(
            index=self.index_name,
            body={
                "size": 0,
                "aggs": {
                    "by_severity": {
                        "terms": {"field": "severity"}
                    },
                    "by_action": {
                        "terms": {"field": "action", "size": 20}
                    },
                    "by_user": {
                        "terms": {"field": "user", "size": 20}
                    },
                    "by_source_type": {
                        "terms": {"field": "source_type"}
                    }
                }
            }
        )
        
        return {
            "total_events": result["hits"]["total"]["value"],
            "by_severity": [
                {"key": b["key"], "doc_count": b["doc_count"]}
                for b in result["aggregations"]["by_severity"]["buckets"]
            ],
            "by_action": [
                {"key": b["key"], "doc_count": b["doc_count"]}
                for b in result["aggregations"]["by_action"]["buckets"]
            ],
            "by_user": [
                {"key": b["key"], "doc_count": b["doc_count"]}
                for b in result["aggregations"]["by_user"]["buckets"]
            ],
            "by_source_type": [
                {"key": b["key"], "doc_count": b["doc_count"]}
                for b in result["aggregations"]["by_source_type"]["buckets"]
            ]
        }
    
    def delete_all(self):
        """Delete all events (for testing only)"""
        self.es.delete_by_query(
            index=self.index_name,
            body={"query": {"match_all": {}}}
        )
        logger.warning("Deleted all events from index")

