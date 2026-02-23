#!/bin/bash

# CyberSentinel AI - Final Week 1 Demo Script
# This script demonstrates the full system capabilities

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Configuration
API_BASE="http://localhost:8000"
DATA_FILE="data/sample_logs/banking_logs_1000.json"

echo ""
echo "================================================================"
echo "        🛡️  CyberSentinel AI - Week 1 Demo"
echo "================================================================"
echo ""

# Check if API is running
check_api() {
    echo -e "${BLUE}Checking API status...${NC}"
    if curl -s --max-time 5 "$API_BASE/health" > /dev/null; then
        echo -e "${GREEN}✓ API is running${NC}"
        return 0
    else
        echo -e "${RED}✗ API is not running${NC}"
        echo -e "${YELLOW}Please start the API first:${NC}"
        echo "  uvicorn app.main:app --reload"
        return 1
    fi
}

# Check if data file exists
check_data() {
    echo -e "${BLUE}Checking data file...${NC}"
    if [ -f "$DATA_FILE" ]; then
        EVENT_COUNT=$(jq '. | length' "$DATA_FILE")
        echo -e "${GREEN}✓ Data file found: $EVENT_COUNT events${NC}"
        return 0
    else
        echo -e "${RED}✗ Data file not found: $DATA_FILE${NC}"
        echo -e "${YELLOW}Please generate data first:${NC}"
        echo "  python data/generate_samples.py"
        return 1
    fi
}

# Step 1: System Health
demo_health() {
    echo ""
    echo "================================================================"
    echo "STEP 1: System Health Check"
    echo "================================================================"
    echo ""
    
    curl -s "$API_BASE/health" | jq '.'
    
    echo ""
    read -p "Press Enter to continue..."
}

# Step 2: Ingest Data
demo_ingest() {
    echo ""
    echo "================================================================"
    echo "STEP 2: Ingest Banking Security Logs"
    echo "================================================================"
    echo ""
    
    echo -e "${BLUE}Uploading $EVENT_COUNT events...${NC}"
    echo ""
    
    RESPONSE=$(curl -s -X POST "$API_BASE/ingest" \
        -F "file=@$DATA_FILE")
    
    echo "$RESPONSE" | jq '.'
    
    # Extract counts
    PARSED=$(echo "$RESPONSE" | jq -r '.events_parsed')
    INDEXED=$(echo "$RESPONSE" | jq -r '.events_indexed')
    
    if [ "$PARSED" == "$INDEXED" ]; then
        echo ""
        echo -e "${GREEN}✓ Successfully ingested $INDEXED events${NC}"
    else
        echo ""
        echo -e "${RED}⚠ Warning: Parsed $PARSED but only indexed $INDEXED${NC}"
    fi
    
    echo ""
    echo "Waiting for Elasticsearch to refresh index..."
    sleep 3
    
    echo ""
    read -p "Press Enter to continue..."
}

# Step 3: Query Events
demo_query() {
    echo ""
    echo "================================================================"
    echo "STEP 3: Query Recent Events"
    echo "================================================================"
    echo ""
    
    echo -e "${BLUE}Retrieving 5 most recent events...${NC}"
    echo ""
    
    curl -s "$API_BASE/events?limit=5" | \
        jq -r '.events[] | "[\(.timestamp)] \(.severity) - \(.action) by \(.user // "unknown") from \(.source_ip // "N/A")"'
    
    echo ""
    read -p "Press Enter to continue..."
}

# Step 4: Suspicious Events
demo_suspicious() {
    echo ""
    echo "================================================================"
    echo "STEP 4: Detect Suspicious Events (Last 7 Days)"
    echo "================================================================"
    echo ""
    
    echo -e "${BLUE}Analyzing events for suspicious patterns...${NC}"
    echo ""
    
    SUSPICIOUS=$(curl -s "$API_BASE/events/suspicious?hours=168")
    COUNT=$(echo "$SUSPICIOUS" | jq -r '.count')
    
    echo -e "${YELLOW}Found $COUNT suspicious events${NC}"
    echo ""
    echo "Top 5 suspicious events:"
    echo ""
    
    echo "$SUSPICIOUS" | jq -r '.events[0:5] | .[] | 
        "  • [\(.severity)] \(.action) by \(.user // "unknown") from \(.source_ip // "N/A")"'
    
    echo ""
    read -p "Press Enter to continue..."
}

# Step 5: User Activity Analysis
demo_user_activity() {
    echo ""
    echo "================================================================"
    echo "STEP 5: Analyze Admin Account Activity"
    echo "================================================================"
    echo ""
    
    echo -e "${BLUE}Retrieving all 'admin' account activity (last 7 days)...${NC}"
    echo ""
    
    ACTIVITY=$(curl -s "$API_BASE/events/by-user/admin?hours=168")
    
    TOTAL=$(echo "$ACTIVITY" | jq -r '.total_events')
    echo "Total admin events: $TOTAL"
    echo ""
    
    echo "Action breakdown:"
    echo "$ACTIVITY" | jq -r '.action_breakdown | to_entries[] | "  \(.key): \(.value)"'
    echo ""
    
    echo "Severity breakdown:"
    echo "$ACTIVITY" | jq -r '.severity_breakdown | to_entries[] | "  \(.key): \(.value)"'
    
    echo ""
    read -p "Press Enter to continue..."
}

# Step 6: Event Correlation
demo_correlation() {
    echo ""
    echo "================================================================"
    echo "STEP 6: Correlate Events for Incident Detection"
    echo "================================================================"
    echo ""
    
    echo -e "${BLUE}Correlating admin account events (30-min windows)...${NC}"
    echo ""
    
    CORRELATION=$(curl -s "$API_BASE/events/correlation?user=admin&time_window_minutes=30")
    
    INCIDENTS=$(echo "$CORRELATION" | jq -r '.correlated_incidents')
    echo "Correlated incident windows: $INCIDENTS"
    echo ""
    
    if [ "$INCIDENTS" -gt 0 ]; then
        echo "First incident details:"
        echo "$CORRELATION" | jq '.incidents[0] | {
            event_count,
            time_span_minutes,
            start_time,
            max_severity,
            potential_attack,
            attack_indicators,
            actions: .unique_actions
        }'
    fi
    
    echo ""
    read -p "Press Enter to continue..."
}

# Step 7: Statistics Dashboard
demo_stats() {
    echo ""
    echo "================================================================"
    echo "STEP 7: System Statistics"
    echo "================================================================"
    echo ""
    
    echo -e "${BLUE}Generating dashboard statistics...${NC}"
    echo ""
    
    STATS=$(curl -s "$API_BASE/stats")
    
    TOTAL=$(echo "$STATS" | jq -r '.total_events')
    echo "Total events in system: $TOTAL"
    echo ""
    
    echo "Severity distribution:"
    echo "$STATS" | jq -r '.by_severity[] | "  \(.key): \(.doc_count)"'
    echo ""
    
    echo "Top 5 actions:"
    echo "$STATS" | jq -r '.by_action[0:5][] | "  \(.key): \(.doc_count)"'
    
    echo ""
    read -p "Press Enter to continue..."
}

# Step 8: Export
demo_export() {
    echo ""
    echo "================================================================"
    echo "STEP 8: Export Critical Events"
    echo "================================================================"
    echo ""
    
    OUTPUT_FILE="critical_events_$(date +%Y%m%d_%H%M%S).csv"
    
    echo -e "${BLUE}Exporting CRITICAL severity events to CSV...${NC}"
    echo ""
    
    curl -s "$API_BASE/events/export/csv?severity=CRITICAL&limit=100" \
        -o "$OUTPUT_FILE"
    
    if [ -f "$OUTPUT_FILE" ]; then
        LINE_COUNT=$(wc -l < "$OUTPUT_FILE")
        echo -e "${GREEN}✓ Exported to: $OUTPUT_FILE${NC}"
        echo "  Lines: $LINE_COUNT (including header)"
        echo ""
        echo "First 3 rows:"
        head -n 4 "$OUTPUT_FILE" | column -t -s ','
    else
        echo -e "${RED}✗ Export failed${NC}"
    fi
    
    echo ""
    read -p "Press Enter to continue..."
}

# Step 9: Timeline
demo_timeline() {
    echo ""
    echo "================================================================"
    echo "STEP 9: Event Timeline (Last 24 Hours)"
    echo "================================================================"
    echo ""
    
    echo -e "${BLUE}Generating hourly event timeline...${NC}"
    echo ""
    
    TIMELINE=$(curl -s "$API_BASE/events/timeline?hours=24&interval=1h")
    
    echo "Timeline buckets (showing first 5 hours):"
    echo "$TIMELINE" | jq -r '.buckets[0:5][] | 
        "\(.key_as_string // .key): \(.doc_count) events"'
    
    echo ""
    read -p "Press Enter to finish..."
}

# Main execution
main() {
    # Pre-flight checks
    if ! check_api; then
        exit 1
    fi
    
    if ! check_data; then
        exit 1
    fi
    
    echo ""
    echo -e "${GREEN}All checks passed. Starting demo...${NC}"
    echo ""
    read -p "Press Enter to begin..."
    
    # Run demo steps
    demo_health
    demo_ingest
    demo_query
    demo_suspicious
    demo_user_activity
    demo_correlation
    demo_stats
    demo_export
    demo_timeline
    
    # Completion
    echo ""
    echo "================================================================"
    echo "           ✅ Demo Complete!"
    echo "================================================================"
    echo ""
    echo "Summary of capabilities demonstrated:"
    echo "  1. ✓ System health monitoring"
    echo "  2. ✓ Log ingestion (1000 events)"
    echo "  3. ✓ Event querying and filtering"
    echo "  4. ✓ Suspicious event detection"
    echo "  5. ✓ User activity analysis"
    echo "  6. ✓ Event correlation for incidents"
    echo "  7. ✓ Statistical aggregations"
    echo "  8. ✓ CSV export functionality"
    echo "  9. ✓ Timeline visualization data"
    echo ""
    echo "Week 1 MVP: Fully Operational ✅"
    echo ""
    echo "Next: Week 2 AI Detection Layer"
    echo "  • PyOD anomaly detection"
    echo "  • UEBA behavioral baselines"
    echo "  • Fidelity scoring engine"
    echo "  • LLM playbook generation"
    echo ""
}

# Run main function
main
