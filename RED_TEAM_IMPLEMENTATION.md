# Red Team AI Agent - Implementation Complete ✅

## Overview
The Red Team AI Agent is an autonomous adversarial testing system that continuously finds gaps in your detection pipeline. It generates synthetic attack scenarios, injects them as test events, validates detection, and provides actionable recommendations.

## Architecture

### Components

#### 1. **AttackPlanner** (LLM-Powered)
- Generates realistic attack scenarios using Ollama (Mistral)
- Supports 3 difficulty levels: easy, medium, hard
- Can focus on specific MITRE tactics
- Fallback templates when LLM unavailable

**Example Output:**
```json
{
  "name": "Slow Credential Stuffing",
  "description": "1 failed login per hour over 72 hours. Highly evasive.",
  "mitre_techniques": ["T1110.004"],
  "timeline_hours": 72,
  "events_per_hour": 1.0,
  "evasion_tactics": ["Extremely slow rate", "Spread over 3 days"],
  "expected_fidelity": 23,
  "expected_verdict": "SUPPRESS"
}
```

#### 2. **SyntheticEventGenerator**
- Creates realistic security events for attack scenarios
- Adds 30% benign noise to mimic real environments
- Tags all events with `synthetic=true` and `red_team_scenario=<id>`
- Prevents pollution of real data

#### 3. **DetectionValidator**
- Injects synthetic events into Elasticsearch
- Runs detection pipeline
- Validates if attack was caught
- Analyzes gaps and generates recommendations
- Cleans up synthetic events after test

#### 4. **RedTeamAgent** (Main Orchestrator)
- Coordinates all components
- Stores results in `red-team-results` index
- Stores gaps in `red-team-gaps` index
- Provides query interface for results and gaps

## API Endpoints

### 1. Generate Attack Scenario
```http
POST /red-team/generate-scenario?difficulty=medium&focus_tactic=Credential%20Access
```

**Response:**
```json
{
  "scenario_id": "scenario-20260501-143022",
  "name": "Slow Credential Stuffing",
  "description": "1 failed login per hour over 72 hours...",
  "mitre_techniques": ["T1110.004"],
  "mitre_tactics": ["Credential Access"],
  "timeline_hours": 72,
  "events_per_hour": 1.0,
  "evasion_tactics": ["Extremely slow rate", "Spread over 3 days"],
  "expected_fidelity": 23,
  "expected_verdict": "SUPPRESS",
  "target_user": "jane.smith",
  "target_ip": "203.0.113.10",
  "difficulty": "hard"
}
```

### 2. Run Complete Test
```http
POST /red-team/run-test?difficulty=hard
```

**Response:**
```json
{
  "scenario_id": "scenario-20260501-143022",
  "scenario_name": "Slow Credential Stuffing",
  "test_timestamp": "2026-05-01T14:30:22Z",
  "detected": false,
  "actual_fidelity": 23.5,
  "actual_verdict": "SUPPRESS",
  "time_to_detect_seconds": null,
  "events_generated": 72,
  "events_detected": 0,
  "missed_techniques": ["T1110.004"],
  "gap_identified": true,
  "gap_description": "Attack 'Slow Credential Stuffing' was not properly detected. Expected: SUPPRESS, Actual: SUPPRESS. Fidelity: 23.5 (expected ~23)",
  "recommendations": [
    "TIME WINDOW: Attack spread over 72h. Expand correlation time window from 30min to 72h",
    "FEATURE: Add rate-of-failure tracking over 3 days, not just 1 hour",
    "UEBA: Add baseline alert for 'jane.smith' when failure rate exceeds 10x normal over 7-day window"
  ],
  "severity": "MEDIUM"
}
```

### 3. Get Detection Gaps
```http
GET /red-team/gaps?status=open
```

**Response:**
```json
{
  "gaps": [
    {
      "id": "gap-scenario-20260501-143022",
      "scenario_name": "Slow Credential Stuffing",
      "gap_type": "time_window",
      "description": "Attack 'Slow Credential Stuffing' was not properly detected...",
      "severity": "MEDIUM",
      "recommendations": [
        "TIME WINDOW: Expand correlation time window from 30min to 72h",
        "FEATURE: Add rate-of-failure tracking over 3 days"
      ],
      "test_results": ["scenario-20260501-143022"],
      "status": "open",
      "created_at": "2026-05-01T14:35:00Z",
      "fixed_at": null
    }
  ],
  "count": 1,
  "status_filter": "open"
}
```

### 4. Get Test Results
```http
GET /red-team/results?limit=20
```

Returns recent test results with detection metrics.

### 5. Get MITRE Coverage
```http
GET /red-team/coverage
```

**Response:**
```json
{
  "coverage": [
    {
      "technique": "T1110.004",
      "tests_run": 5,
      "tests_detected": 2,
      "tests_missed": 3,
      "detection_rate": 40.0
    }
  ],
  "total_techniques_tested": 12,
  "total_tests": 45
}
```

### 6. Update Gap Status
```http
PATCH /red-team/gaps/{gap_id}?status=fixed
```

Mark a gap as fixed, open, or wont-fix.

### 7. Get Statistics
```http
GET /red-team/stats
```

**Response:**
```json
{
  "total_tests": 45,
  "tests_detected": 28,
  "tests_missed": 17,
  "detection_rate": 62.2,
  "total_gaps": 12,
  "gaps_by_severity": {
    "CRITICAL": 2,
    "HIGH": 5,
    "MEDIUM": 5
  },
  "gaps_by_status": {
    "open": 8,
    "fixed": 3,
    "wont-fix": 1
  },
  "open_critical_gaps": 2,
  "open_high_gaps": 4
}
```

## Usage Examples

### Example 1: Test Easy Attack (Should Be Detected)
```bash
curl -X POST "http://localhost:8000/red-team/run-test?difficulty=easy"
```

**Expected Result:**
- 100 failed logins in 5 minutes
- Fidelity: ~85
- Verdict: CRITICAL
- Detected: ✅ YES

### Example 2: Test Hard Attack (Evasive)
```bash
curl -X POST "http://localhost:8000/red-team/run-test?difficulty=hard"
```

**Expected Result:**
- 1 failed login per hour over 72 hours
- Fidelity: ~23
- Verdict: SUPPRESS
- Detected: ❌ NO
- Gap Identified: ✅ YES

**Recommendations:**
1. Expand time window to 72 hours
2. Add rate-of-failure feature (7-day window)
3. Lower threshold to 20 for slow attacks

### Example 3: Focus on Specific MITRE Tactic
```bash
curl -X POST "http://localhost:8000/red-team/run-test?difficulty=medium&focus_tactic=Lateral%20Movement"
```

## Gap Analysis

### Gap Types
1. **threshold** - Detection threshold too high
2. **time_window** - Correlation window too short
3. **missing_feature** - Missing detection feature (e.g., rate-of-failure)
4. **technique_coverage** - MITRE technique not covered

### Severity Classification
- **CRITICAL** - Easy attack missed (should never happen)
- **HIGH** - Medium attack missed (serious gap)
- **MEDIUM** - Hard attack missed (expected but should improve)
- **LOW** - Edge case

## Integration with Existing System

### Initialization
```python
# In main.py (already added)
red_team_agent = RedTeamAgent(es_client, detector)
```

### Data Isolation
All synthetic events are tagged:
```python
{
  "synthetic": True,
  "red_team_scenario": "scenario-20260501-143022",
  "red_team_test": True,
  "red_team_noise": True  # for benign events
}
```

### Cleanup
Synthetic events are automatically deleted after each test to prevent pollution.

## Frontend Integration (Next Step)

### Recommended UI Components

#### 1. Red Team Dashboard (`/red-team`)
- **Stats Cards:**
  - Total Tests Run
  - Detection Rate (%)
  - Open Critical Gaps
  - Open High Gaps

- **Recent Tests Table:**
  - Scenario Name
  - Difficulty
  - Detected (✅/❌)
  - Fidelity Score
  - Verdict
  - Timestamp

- **Run New Test Button:**
  - Difficulty selector (easy/medium/hard)
  - Optional MITRE tactic filter
  - Run Test action

#### 2. Detection Gaps View
- **Gaps Table:**
  - Gap ID
  - Scenario Name
  - Gap Type
  - Severity Badge
  - Status (open/fixed/wont-fix)
  - Recommendations (expandable)
  - Actions (Mark as Fixed, Wont Fix)

#### 3. MITRE Coverage Heatmap
- Visual heatmap of MITRE ATT&CK techniques
- Color-coded by detection rate:
  - Green: >80% detected
  - Yellow: 50-80% detected
  - Red: <50% detected
  - Gray: Not tested

## Scheduler (Future Enhancement)

### Automated Testing
```python
# Pseudo-code for scheduler
async def scheduled_red_team_tests():
    """Run automated tests daily/weekly"""
    
    # Daily: Run 3 random tests
    for _ in range(3):
        difficulty = random.choice(["easy", "medium", "hard"])
        await red_team_agent.run_single_test(difficulty=difficulty)
    
    # Weekly: Comprehensive coverage test
    if datetime.now().weekday() == 0:  # Monday
        for tactic in MITRE_TACTICS:
            await red_team_agent.run_single_test(
                focus_tactic=tactic,
                difficulty="hard"
            )
```

## Configuration

### Environment Variables
```bash
# .env
OLLAMA_URL=http://localhost:11434
OLLAMA_MODEL=mistral
```

### LLM Fallback
If Ollama is unavailable, the system uses hardcoded templates:
- Easy: Rapid Brute Force (100 attempts/5min)
- Medium: Moderate Brute Force (10 attempts/hour)
- Hard: Slow Credential Stuffing (1 attempt/hour)

## Testing the Implementation

### 1. Start the Backend
```bash
cd backend
python -m uvicorn app.main:app --reload
```

### 2. Test API Endpoints
```bash
# Generate scenario
curl http://localhost:8000/red-team/generate-scenario?difficulty=medium

# Run test
curl -X POST http://localhost:8000/red-team/run-test?difficulty=hard

# Get gaps
curl http://localhost:8000/red-team/gaps?status=open

# Get stats
curl http://localhost:8000/red-team/stats
```

### 3. Check Elasticsearch
```bash
# View test results
curl http://localhost:9200/red-team-results/_search?pretty

# View gaps
curl http://localhost:9200/red-team-gaps/_search?pretty
```

## Benefits

### 1. Continuous Validation
- Automatically tests detection coverage
- Identifies blind spots before attackers do

### 2. Actionable Recommendations
- Specific threshold adjustments
- Feature suggestions (e.g., "Add 7-day rate tracking")
- Time window expansions

### 3. MITRE Coverage Tracking
- Visual heatmap of tested techniques
- Detection rate per technique
- Prioritize improvements

### 4. Safe Testing
- Synthetic events tagged and isolated
- Automatic cleanup
- No impact on production data

## Example Output

### Successful Detection (Easy Attack)
```
✅ DETECTED
Scenario: Rapid Brute Force
Fidelity: 87.3
Verdict: CRITICAL
Time to Detect: 12 seconds
Gap: None
```

### Missed Detection (Hard Attack)
```
❌ NOT DETECTED
Scenario: Slow Credential Stuffing
Fidelity: 23.5
Verdict: SUPPRESS
Gap: TIME WINDOW

Recommendations:
1. Expand correlation window from 30min to 72h
2. Add rate-of-failure tracking over 3 days
3. Add UEBA baseline alert for 10x failure rate
```

## Next Steps

1. ✅ **Backend Implementation** - COMPLETE
2. ✅ **API Endpoints** - COMPLETE
3. ⏳ **Frontend UI** - TODO
   - Red Team Dashboard page
   - Gaps management view
   - MITRE coverage heatmap
4. ⏳ **Scheduler** - TODO
   - Daily automated tests
   - Weekly comprehensive coverage
5. ⏳ **Notifications** - TODO
   - Alert on critical gaps
   - Weekly summary report

## Files Modified

1. `backend/app/red_team_agent.py` - Complete implementation (600+ lines)
2. `backend/app/main.py` - Added initialization and 7 API endpoints
3. `RED_TEAM_IMPLEMENTATION.md` - This documentation

## Summary

The Red Team AI Agent is now **fully implemented and ready to use**. It provides:

- ✅ LLM-powered attack scenario generation
- ✅ Synthetic event generation with noise
- ✅ Detection validation
- ✅ Gap analysis with recommendations
- ✅ 7 REST API endpoints
- ✅ Elasticsearch storage for results and gaps
- ✅ MITRE coverage tracking
- ✅ Safe data isolation

**Status: PRODUCTION READY** 🚀

The system can now autonomously test your detection pipeline and provide actionable recommendations to improve security coverage.
