# app/parsers.py
"""
Universal log parsing engine
Handles JSON, CSV, and syslog formats
"""

import json
import csv
import io
import re
from typing import List
from datetime import datetime
from dateutil import parser as date_parser
from app.models import NormalizedEvent
import logging

logger = logging.getLogger(__name__)


class JSONParser:
    """Parse structured JSON logs"""
    
    def parse(self, content: str) -> List[NormalizedEvent]:
        """
        Parse JSON content into NormalizedEvent objects
        
        Args:
            content: JSON string (single object or array)
            
        Returns:
            List of NormalizedEvent objects
        """
        events = []
        
        try:
            data = json.loads(content)
            
            # Handle both single object and array
            if isinstance(data, dict):
                data = [data]
            elif not isinstance(data, list):
                raise ValueError("JSON must be object or array")
            
            for item in data:
                if not isinstance(item, dict):
                    logger.warning(f"Skipping non-dict item: {item}")
                    continue
                
                try:
                    event = NormalizedEvent(
                        timestamp=item.get('timestamp', datetime.now().isoformat()),
                        source_type=item.get('source_type', 'SIEM'),
                        severity=item.get('severity', 'MEDIUM'),
                        action=item.get('action', 'unknown'),
                        outcome=item.get('outcome', 'unknown'),
                        user=item.get('user'),
                        source_ip=item.get('source_ip'),
                        destination_ip=item.get('destination_ip'),
                        hostname=item.get('hostname'),
                        process_name=item.get('process_name'),
                        resource_accessed=item.get('resource_accessed'),
                        bytes_transferred=item.get('bytes_transferred'),
                        duration_ms=item.get('duration_ms'),
                        raw_log=json.dumps(item)
                    )
                    events.append(event)
                    
                except Exception as e:
                    logger.error(f"Failed to parse JSON item: {e}")
                    logger.debug(f"Problematic item: {item}")
                    continue
            
            logger.info(f"JSON parser: {len(events)} events parsed from {len(data)} items")
            return events
            
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON: {e}")


class CSVParser:
    """Parse CSV logs with header row"""
    
    def parse(self, content: str) -> List[NormalizedEvent]:
        """
        Parse CSV content into NormalizedEvent objects
        
        Args:
            content: CSV string with header row
            
        Returns:
            List of NormalizedEvent objects
        """
        events = []
        
        try:
            reader = csv.DictReader(io.StringIO(content))
            
            for row_num, row in enumerate(reader, start=2):  # Start at 2 (after header)
                try:
                    event = NormalizedEvent(
                        timestamp=row.get('timestamp', datetime.now().isoformat()),
                        source_type=row.get('source_type', 'SIEM'),
                        severity=row.get('severity', 'MEDIUM'),
                        action=row.get('action', 'unknown'),
                        outcome=row.get('outcome', 'unknown'),
                        user=row.get('user'),
                        source_ip=row.get('source_ip'),
                        destination_ip=row.get('destination_ip'),
                        hostname=row.get('hostname'),
                        process_name=row.get('process_name'),
                        resource_accessed=row.get('resource_accessed'),
                        bytes_transferred=int(row['bytes_transferred']) if row.get('bytes_transferred') else None,
                        duration_ms=int(row['duration_ms']) if row.get('duration_ms') else None,
                        raw_log=str(dict(row))
                    )
                    events.append(event)
                    
                except Exception as e:
                    logger.error(f"Failed to parse CSV row {row_num}: {e}")
                    continue
            
            logger.info(f"CSV parser: {len(events)} events parsed")
            return events
            
        except Exception as e:
            raise ValueError(f"CSV parsing error: {e}")


class SyslogParser:
    """Parse unstructured syslog format logs"""
    
    # Common syslog patterns for banking security events
    PATTERNS = {
        'failed_login': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*'
            r'[Ff]ailed (?:password|login|authentication) for (?:invalid user )?(?P<user>\S+)'
            r'(?: from)?.*?(?P<source_ip>\d+\.\d+\.\d+\.\d+)',
            re.IGNORECASE
        ),
        'successful_login': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*'
            r'[Aa]ccepted (?:password|publickey) for (?P<user>\S+)'
            r'.*?from (?P<source_ip>\d+\.\d+\.\d+\.\d+)',
            re.IGNORECASE
        ),
        'file_access': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*'
            r'[Uu]ser (?P<user>\S+) (?:accessed|opened|modified) (?P<resource>[^\s]+)',
            re.IGNORECASE
        ),
        'privilege_escalation': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+).*'
            r'(?P<user>\S+).*?(?:sudo|su|escalat)',
            re.IGNORECASE
        ),
        'generic': re.compile(
            r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)'
        )
    }
    
    def parse(self, content: str) -> List[NormalizedEvent]:
        """
        Parse syslog content into NormalizedEvent objects
        
        Args:
            content: Raw syslog text (one event per line)
            
        Returns:
            List of NormalizedEvent objects
        """
        events = []
        lines = content.strip().split('\n')
        
        for line_num, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            
            # Try each pattern
            matched = False
            for action_type, pattern in self.PATTERNS.items():
                match = pattern.search(line)
                
                if match:
                    data = match.groupdict()
                    
                    # Parse timestamp (syslog often lacks year)
                    try:
                        ts_str = data.get('timestamp', '')
                        ts = date_parser.parse(ts_str, fuzzy=True)
                        # Add current year if missing
                        if ts.year == 1900:
                            ts = ts.replace(year=datetime.now().year)
                    except:
                        ts = datetime.now()
                    
                    # Determine severity based on action type
                    if 'failed' in action_type.lower() or 'escalat' in action_type.lower():
                        severity = 'HIGH'
                    elif 'successful' in action_type.lower():
                        severity = 'MEDIUM'
                    else:
                        severity = 'LOW'
                    
                    # Determine outcome
                    if 'failed' in action_type.lower():
                        outcome = 'failure'
                    elif 'successful' in action_type.lower() or 'accepted' in line.lower():
                        outcome = 'success'
                    else:
                        outcome = 'unknown'
                    
                    event = NormalizedEvent(
                        timestamp=ts,
                        source_type="SIEM",
                        severity=severity,
                        action=action_type if action_type != 'generic' else 'unknown',
                        outcome=outcome,
                        user=data.get('user'),
                        source_ip=data.get('source_ip'),
                        resource_accessed=data.get('resource'),
                        raw_log=line
                    )
                    events.append(event)
                    matched = True
                    break
            
            if not matched:
                # Fallback: create minimal event
                logger.debug(f"Line {line_num} matched no pattern: {line[:50]}...")
                event = NormalizedEvent(
                    timestamp=datetime.now(),
                    source_type="SIEM",
                    severity="LOW",
                    action="unparsed",
                    outcome="unknown",
                    raw_log=line
                )
                events.append(event)
        
        logger.info(f"Syslog parser: {len(events)} events parsed from {len(lines)} lines")
        return events


class ParserFactory:
    """
    Automatically detect log format and route to appropriate parser
    """
    
    @staticmethod
    def get_parser(content: str, filename: str = "") -> 'BaseParser':
        """
        Detect format and return appropriate parser
        
        Args:
            content: Log file content
            filename: Original filename (helps with detection)
            
        Returns:
            Parser instance (JSONParser, CSVParser, or SyslogParser)
        """
        # Check file extension first
        if filename.endswith('.json'):
            logger.info("Format detection: JSON (by extension)")
            return JSONParser()
        elif filename.endswith('.csv'):
            logger.info("Format detection: CSV (by extension)")
            return CSVParser()
        elif filename.endswith(('.log', '.txt')):
            logger.info("Format detection: Syslog (by extension)")
            return SyslogParser()
        
        # Content-based detection
        content_sample = content[:1000]  # Check first 1KB
        
        # Try JSON
        try:
            json.loads(content_sample)
            logger.info("Format detection: JSON (by content)")
            return JSONParser()
        except json.JSONDecodeError:
            pass
        
        # Check for CSV (look for comma-separated header)
        lines = content_sample.split('\n', 2)
        if len(lines) >= 2 and ',' in lines[0]:
            # Check if first line looks like a header
            first_line = lines[0]
            if len(first_line.split(',')) >= 3:
                # Likely CSV
                logger.info("Format detection: CSV (by content)")
                return CSVParser()
        
        # Default to syslog
        logger.info("Format detection: Syslog (default)")
        return SyslogParser()
    
    @staticmethod
    def parse(content: str, filename: str = "") -> List[NormalizedEvent]:
        """
        One-step parse: detect format and parse
        
        Args:
            content: Log file content
            filename: Original filename
            
        Returns:
            List of NormalizedEvent objects
        """
        parser = ParserFactory.get_parser(content, filename)
        return parser.parse(content)