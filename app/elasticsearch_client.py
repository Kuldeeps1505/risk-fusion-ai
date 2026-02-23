# app/elasticsearch_client.py
"""
Elasticsearch client for CyberSentinel
Handles indexing, searching, and data retrieval
"""

from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk
from typing import List, Optional, Dict, Any
from app.models import NormalizedEvent
from app.config import ELASTICSEARCH_HOST, ELASTICSEARCH_INDEX
import logging

logger = logging.getLogger(__name__)

class ESClient:
    def __init__(self):

        self.index_name = "security-events"

        self.es = Elasticsearch(
            "https://localhost:9200",
            basic_auth=("elastic", "eCSlTApjOQ0DDwZAU*DH"),
            verify_certs=False
        )

        self._create_index_if_not_exists()


    def _create_index_if_not_exists(self):

        if self.es.indices.exists(index=self.index_name):
            return

        mapping = {
            "mappings": {
                "properties": {
                    "timestamp": {"type": "date"},
                    "source_type": {"type": "keyword"},
                    "severity": {"type": "keyword"},
                    "action": {"type": "keyword"},
                    "outcome": {"type": "keyword"},
                    "user": {"type": "keyword"},
                    "raw_log": {"type": "text"}
                }
            }
        }

        self.es.indices.create(
            index=self.index_name,
            body=mapping
        )


class ESClient:
    """Elasticsearch operations client"""
    
    def __init__(self, host: str = ELASTICSEARCH_HOST):
        """
        Initialize Elasticsearch client
        
        Args:
            host: Elasticsearch host URL
        """
        self.es = Elasticsearch(host)
        self.index_name = ELASTICSEARCH_INDEX
        self._create_index_if_not_exists()
        logger.info(f"ESClient initialized for index: {self.index_name}")
    
    def _create_index_if_not_exists(self):
        """Create index with proper mappings if it doesn't exist"""
        
        if self.es.indices.exists(index=self.index_name):
            logger.info(f"Index {self.index_name} already exists")
            return
        
        # Define mappings for optimal search and aggregation
        mappings = {
            "mappings": {
                "properties": {
                    # Core fields
                    "event_id": {"type": "keyword"},
                    "timestamp": {"type": "date"},
                    "source_type": {"type": "keyword"},
                    "severity": {"type": "keyword"},
                    "action": {"type": "keyword"},
                    "outcome": {"type": "keyword"},
                    
                    # Entity fields
                    "user": {"type": "keyword"},
                    "source_ip": {"type": "ip"},
                    "destination_ip": {"type": "ip"},
                    "hostname": {"type": "keyword"},
                    "process_name": {"type": "keyword"},
                    
                    # Contextual fields
                    "resource_accessed": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                    "bytes_transferred": {"type": "long"},
                    "duration_ms": {"type": "integer"},
                    
                    # Enrichment fields
                    "anomaly_score": {"type": "float"},
                    "ueba_deviation": {"type": "float"},
                    "fidelity_score": {"type": "float"},
                    "mitre_tactic": {"type": "keyword"},
                    "mitre_technique": {"type": "keyword"},
                    "verdict": {"type": "keyword"},
                    
                    # Raw log for full-text search
                    "raw_log": {"type": "text"}
                }
            },
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,  # Demo environment
                "refresh_interval": "1s"
            }
        }
        
        self.es.indices.create(index=self.index_name, body=mappings)
        logger.info(f"Created index: {self.index_name}")
    
    def ping(self) -> bool:
        """Check if Elasticsearch is accessible"""
        return self.es.ping()
    
    def bulk_index(self, events: List[NormalizedEvent]) -> int:
        """
        Bulk index events to Elasticsearch
        
        Args:
            events: List of NormalizedEvent objects
            
        Returns:
            Number of successfully indexed events
        """
        if not events:
            return 0
        
        actions = [
            {
                "_index": self.index_name,
                "_id": event.event_id,
                "_source": event.model_dump(mode='json')
            }
            for event in events
        ]
        
        try:
            success, failed = bulk(self.es, actions, raise_on_error=False)
            
            if failed:
                logger.warning(f"Bulk index: {success} succeeded, {len(failed)} failed")
                for fail in failed[:5]:  # Log first 5 failures
                    logger.error(f"Failed to index: {fail}")
            else:
                logger.info(f"Bulk indexed {success} events")
            
            return success
            
        except Exception as e:
            logger.error(f"Bulk index error: {e}")
            return 0
    
    def get_recent_events(self, limit: int = 100, **filters) -> List[Dict[str, Any]]:
        """
        Get most recent events with optional filters
        
        Args:
            limit: Maximum number of events to return
            **filters: Optional filters (user, severity, action, etc.)
            
        Returns:
            List of event dictionaries
        """
        query = {"match_all": {}}
        
        # Apply filters if provided
        if filters:
            must_clauses = []
            for key, value in filters.items():
                if value:
                    must_clauses.append({"term": {key: value}})
            
            if must_clauses:
                query = {"bool": {"must": must_clauses}}
        
        try:
            result = self.es.search(
                index=self.index_name,
                body={
                    "query": query,
                    "sort": [{"timestamp": "desc"}],
                    "size": min(limit, 1000)  # Cap at 1000
                }
            )
            
            events = [hit["_source"] for hit in result["hits"]["hits"]]
            logger.info(f"Retrieved {len(events)} events")
            return events
            
        except Exception as e:
            logger.error(f"Search error: {e}")
            return []
    
    def get_event_by_id(self, event_id: str) -> Optional[Dict[str, Any]]:
        """
        Retrieve single event by ID
        
        Args:
            event_id: Event UUID
            
        Returns:
            Event dictionary or None if not found
        """
        try:
            result = self.es.get(index=self.index_name, id=event_id)
            return result["_source"]
        except Exception as e:
            logger.debug(f"Event {event_id} not found: {e}")
            return None
    
    def search(self, query: Dict[str, Any], limit: int = 100) -> List[Dict[str, Any]]:
        """
        Execute custom Elasticsearch query
        
        Args:
            query: Elasticsearch query DSL
            limit: Maximum results
            
        Returns:
            List of matching events
        """
        try:
            result = self.es.search(
                index=self.index_name,
                body={
                    "query": query,
                    "sort": [{"timestamp": "desc"}],
                    "size": limit
                }
            )
            return [hit["_source"] for hit in result["hits"]["hits"]]
        except Exception as e:
            logger.error(f"Custom search error: {e}")
            return []
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get aggregated statistics for dashboard
        
        Returns:
            Dictionary of aggregation results
        """
        try:
            result = self.es.search(
                index=self.index_name,
                body={
                    "size": 0,  # Don't return documents
                    "aggs": {
                        "by_severity": {
                            "terms": {"field": "severity", "size": 10}
                        },
                        "by_action": {
                            "terms": {"field": "action", "size": 20}
                        },
                        "by_user": {
                            "terms": {"field": "user", "size": 10}
                        },
                        "by_source_type": {
                            "terms": {"field": "source_type", "size": 10}
                        },
                        "timeline": {
                            "date_histogram": {
                                "field": "timestamp",
                                "calendar_interval": "hour"
                            }
                        }
                    }
                }
            )
            
            return {
                "total_events": result["hits"]["total"]["value"],
                "by_severity": result["aggregations"]["by_severity"]["buckets"],
                "by_action": result["aggregations"]["by_action"]["buckets"],
                "by_user": result["aggregations"]["by_user"]["buckets"],
                "by_source_type": result["aggregations"]["by_source_type"]["buckets"],
                "timeline": result["aggregations"]["timeline"]["buckets"]
            }
            
        except Exception as e:
            logger.error(f"Statistics aggregation error: {e}")
            return {
                "total_events": 0,
                "by_severity": [],
                "by_action": [],
                "by_user": [],
                "by_source_type": [],
                "timeline": []
            }
    
    def delete_all(self):
        """Delete all events (USE WITH CAUTION - for testing only)"""
        try:
            self.es.delete_by_query(
                index=self.index_name,
                body={"query": {"match_all": {}}}
            )
            logger.warning("Deleted all events from index")
        except Exception as e:
            logger.error(f"Delete all error: {e}")


















