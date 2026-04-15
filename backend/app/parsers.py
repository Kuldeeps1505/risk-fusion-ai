# app/parsers.py
# backend/app/parsers.py
import json
import csv
import io
import re
import logging
from typing import List, Dict, Optional
from datetime import datetime
import uuid

from app.models import NormalizedEvent

logger = logging.getLogger(__name__)


class JSONParser:
    """Parser for JSON log files"""
    
    def parse(self, content: str) -> List[Dict]:
        """Parse JSON content and return list of event dictionaries"""
        try:
            # Parse JSON
            data = json.loads(content)
            
            # Handle both single object and array
            if isinstance(data, list):
                events = data
            else:
                events = [data]
            
            # Convert to NormalizedEvent and back to dict
            normalized = []
            for event in events:
                try:
                    # Ensure required fields exist
                    if 'event_id' not in event:
                        event['event_id'] = str(uuid.uuid4())
                    
                    if 'timestamp' not in event:
                        event['timestamp'] = datetime.utcnow().isoformat() + 'Z'
                    
                    # Validate with Pydantic
                    normalized_event = NormalizedEvent(**event)
                    # Convert back to dict
                    normalized.append(normalized_event.dict(exclude_none=True))
                except Exception as e:
                    logger.warning(f"Skipping invalid event: {e}")
                    continue
            
            logger.info(f"JSONParser: Parsed {len(normalized)} events")
            return normalized
            
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON: {e}")
            raise ValueError(f"Invalid JSON: {e}")


class CSVParser:
    """Parser for CSV log files"""
    
    def parse(self, content: str) -> List[Dict]:
        """Parse CSV content and return list of event dictionaries"""
        try:
            reader = csv.DictReader(io.StringIO(content))
            events = []
            
            for row in reader:
                try:
                    # Convert CSV row to event
                    event_data = {
                        'event_id': row.get('event_id') or str(uuid.uuid4()),
                        'timestamp': row.get('timestamp'),
                        'source_type': row.get('source_type'),
                        'severity': row.get('severity'),
                        'action': row.get('action'),
                        'outcome': row.get('outcome'),
                        'user': row.get('user'),
                        'source_ip': row.get('source_ip'),
                        'destination_ip': row.get('destination_ip'),
                        'hostname': row.get('hostname'),
                        'resource_accessed': row.get('resource_accessed'),
                        'bytes_transferred': int(row['bytes_transferred']) if row.get('bytes_transferred') else None,
                        'raw_log': row.get('raw_log', str(row))
                    }
                    
                    # Validate with Pydantic
                    normalized_event = NormalizedEvent(**event_data)
                    # Convert to dict
                    events.append(normalized_event.dict(exclude_none=True))
                    
                except Exception as e:
                    logger.warning(f"Skipping invalid CSV row: {e}")
                    continue
            
            logger.info(f"CSVParser: Parsed {len(events)} events")
            return events
            
        except Exception as e:
            logger.error(f"CSV parsing error: {e}")
            raise ValueError(f"Invalid CSV: {e}")


class SyslogParser:
    """Parser for Syslog format files"""
    
    def parse(self, content: str) -> List[Dict]:
        """Parse syslog content and return list of event dictionaries"""
        events = []
        lines = content.strip().split('\n')
        
        for line in lines:
            if not line.strip():
                continue
            
            try:
                event = self._parse_syslog_line(line)
                if event:
                    # Validate with Pydantic
                    normalized_event = NormalizedEvent(**event)
                    # Convert to dict
                    events.append(normalized_event.dict(exclude_none=True))
            except Exception as e:
                logger.warning(f"Skipping invalid syslog line: {e}")
                continue
        
        logger.info(f"SyslogParser: Parsed {len(events)} events")
        return events
    
    def _parse_syslog_line(self, line: str) -> Optional[Dict]:
        """Parse a single syslog line"""
        # Basic syslog pattern: <priority>timestamp hostname process: message
        pattern = r'^<(\d+)>(\S+\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(\S+):\s+(.+)$'
        match = re.match(pattern, line)
        
        if match:
            priority, timestamp_str, hostname, process, message = match.groups()
            
            return {
                'event_id': str(uuid.uuid4()),
                'timestamp': datetime.utcnow().isoformat() + 'Z',
                'source_type': 'syslog',
                'severity': 'MEDIUM',
                'action': 'syslog_event',
                'outcome': 'unknown',
                'hostname': hostname,
                'raw_log': line
            }
        
        # Fallback: treat as raw log
        return {
            'event_id': str(uuid.uuid4()),
            'timestamp': datetime.utcnow().isoformat() + 'Z',
            'source_type': 'syslog',
            'severity': 'LOW',
            'action': 'unparsed',
            'outcome': 'unknown',
            'raw_log': line
        }


class ParserFactory:
    """Factory to get appropriate parser based on file type"""
    
    def get_parser(self, filename: str, content: str):
        """Return appropriate parser based on filename/content"""
        
        # Try JSON first
        if filename.endswith('.json') or content.strip().startswith(('[', '{')):
            logger.info("Using JSONParser")
            return JSONParser()
        
        # Try CSV
        elif filename.endswith('.csv') or ',' in content.split('\n')[0]:
            logger.info("Using CSVParser")
            return CSVParser()
        
        # Default to Syslog
        else:
            logger.info("Using SyslogParser")
            return SyslogParser()

