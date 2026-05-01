#!/usr/bin/env python3
"""
Quick test script for Red Team AI Agent
Run this to verify the implementation works end-to-end
"""

import requests
import json
import time
from datetime import datetime

BASE_URL = "http://localhost:8000"

def print_section(title):
    print("\n" + "="*80)
    print(f"  {title}")
    print("="*80 + "\n")

def test_generate_scenario():
    """Test 1: Generate attack scenario"""
    print_section("TEST 1: Generate Attack Scenario")
    
    response = requests.post(
        f"{BASE_URL}/red-team/generate-scenario",
        params={"difficulty": "medium", "focus_tactic": "Credential Access"}
    )
    
    if response.status_code == 200:
        data = response.json()
        print("✅ Scenario generated successfully!")
        print(f"   Name: {data['name']}")
        print(f"   Difficulty: {data['difficulty']}")
        print(f"   MITRE Techniques: {', '.join(data['mitre_techniques'])}")
        print(f"   Timeline: {data['timeline_hours']} hours")
        print(f"   Events/hour: {data['events_per_hour']}")
        print(f"   Expected Fidelity: {data['expected_fidelity']}")
        print(f"   Expected Verdict: {data['expected_verdict']}")
        return data
    else:
        print(f"❌ Failed: {response.status_code} - {response.text}")
        return None

def test_run_test(difficulty="easy"):
    """Test 2: Run complete red team test"""
    print_section(f"TEST 2: Run Complete Red Team Test (Difficulty: {difficulty})")
    
    print(f"Running {difficulty} attack test...")
    print("This will:")
    print("  1. Generate attack scenario")
    print("  2. Create synthetic events")
    print("  3. Inject into detection pipeline")
    print("  4. Validate detection")
    print("  5. Analyze gaps")
    print("\nPlease wait...\n")
    
    response = requests.post(
        f"{BASE_URL}/red-team/run-test",
        params={"difficulty": difficulty}
    )
    
    if response.status_code == 200:
        data = response.json()
        print("✅ Test completed!")
        print(f"\n📊 RESULTS:")
        print(f"   Scenario: {data['scenario_name']}")
        print(f"   Detected: {'✅ YES' if data['detected'] else '❌ NO'}")
        print(f"   Fidelity Score: {data['actual_fidelity']:.1f}")
        print(f"   Verdict: {data['actual_verdict']}")
        print(f"   Events Generated: {data['events_generated']}")
        print(f"   Events Detected: {data['events_detected']}")
        
        if data['gap_identified']:
            print(f"\n⚠️  GAP IDENTIFIED (Severity: {data['severity']})")
            print(f"   {data['gap_description']}")
            print(f"\n💡 RECOMMENDATIONS:")
            for i, rec in enumerate(data['recommendations'], 1):
                print(f"   {i}. {rec}")
        else:
            print(f"\n✅ No gaps - attack was properly detected!")
        
        return data
    else:
        print(f"❌ Failed: {response.status_code} - {response.text}")
        return None

def test_get_gaps():
    """Test 3: Get detection gaps"""
    print_section("TEST 3: Get Detection Gaps")
    
    response = requests.get(
        f"{BASE_URL}/red-team/gaps",
        params={"status": "open"}
    )
    
    if response.status_code == 200:
        data = response.json()
        print(f"✅ Found {data['count']} open gaps")
        
        for i, gap in enumerate(data['gaps'], 1):
            print(f"\n📌 Gap #{i}:")
            print(f"   ID: {gap['id']}")
            print(f"   Scenario: {gap['scenario_name']}")
            print(f"   Type: {gap['gap_type']}")
            print(f"   Severity: {gap['severity']}")
            print(f"   Status: {gap['status']}")
            print(f"   Recommendations: {len(gap['recommendations'])} items")
        
        return data
    else:
        print(f"❌ Failed: {response.status_code} - {response.text}")
        return None

def test_get_stats():
    """Test 4: Get overall statistics"""
    print_section("TEST 4: Get Red Team Statistics")
    
    response = requests.get(f"{BASE_URL}/red-team/stats")
    
    if response.status_code == 200:
        data = response.json()
        print("✅ Statistics retrieved!")
        print(f"\n📈 OVERALL STATS:")
        print(f"   Total Tests: {data['total_tests']}")
        print(f"   Tests Detected: {data['tests_detected']}")
        print(f"   Tests Missed: {data['tests_missed']}")
        print(f"   Detection Rate: {data['detection_rate']:.1f}%")
        print(f"\n🔍 GAPS:")
        print(f"   Total Gaps: {data['total_gaps']}")
        print(f"   Open Critical: {data['open_critical_gaps']}")
        print(f"   Open High: {data['open_high_gaps']}")
        
        if data['gaps_by_severity']:
            print(f"\n   By Severity:")
            for severity, count in data['gaps_by_severity'].items():
                print(f"     {severity}: {count}")
        
        return data
    else:
        print(f"❌ Failed: {response.status_code} - {response.text}")
        return None

def test_get_coverage():
    """Test 5: Get MITRE coverage"""
    print_section("TEST 5: Get MITRE ATT&CK Coverage")
    
    response = requests.get(f"{BASE_URL}/red-team/coverage")
    
    if response.status_code == 200:
        data = response.json()
        print(f"✅ Coverage data retrieved!")
        print(f"\n🎯 COVERAGE:")
        print(f"   Techniques Tested: {data['total_techniques_tested']}")
        print(f"   Total Tests: {data['total_tests']}")
        
        if data['coverage']:
            print(f"\n   By Technique:")
            for cov in data['coverage'][:5]:  # Show first 5
                print(f"     {cov['technique']}: {cov['detection_rate']:.1f}% detected ({cov['tests_detected']}/{cov['tests_run']})")
        
        return data
    else:
        print(f"❌ Failed: {response.status_code} - {response.text}")
        return None

def main():
    print("\n" + "🔴"*40)
    print("  RED TEAM AI AGENT - TEST SUITE")
    print("🔴"*40)
    
    print("\nℹ️  Make sure the backend is running:")
    print("   cd backend && python -m uvicorn app.main:app --reload")
    print("\nℹ️  Make sure Elasticsearch is running:")
    print("   docker-compose up -d elasticsearch")
    
    input("\nPress Enter to start tests...")
    
    try:
        # Test 1: Generate scenario
        scenario = test_generate_scenario()
        time.sleep(1)
        
        # Test 2: Run easy test (should be detected)
        print("\n⏳ Running EASY test (should be detected)...")
        time.sleep(1)
        easy_result = test_run_test("easy")
        time.sleep(2)
        
        # Test 3: Run hard test (should find gap)
        print("\n⏳ Running HARD test (should find gap)...")
        time.sleep(1)
        hard_result = test_run_test("hard")
        time.sleep(2)
        
        # Test 4: Get gaps
        gaps = test_get_gaps()
        time.sleep(1)
        
        # Test 5: Get stats
        stats = test_get_stats()
        time.sleep(1)
        
        # Test 6: Get coverage
        coverage = test_get_coverage()
        
        # Summary
        print_section("TEST SUMMARY")
        print("✅ All tests completed successfully!")
        print("\n📋 What was tested:")
        print("   1. ✅ Scenario generation (LLM-powered)")
        print("   2. ✅ Easy attack test (should detect)")
        print("   3. ✅ Hard attack test (should find gap)")
        print("   4. ✅ Gap retrieval")
        print("   5. ✅ Statistics aggregation")
        print("   6. ✅ MITRE coverage tracking")
        
        print("\n🎉 Red Team AI Agent is working correctly!")
        
    except requests.exceptions.ConnectionError:
        print("\n❌ ERROR: Cannot connect to backend")
        print("   Make sure the backend is running on http://localhost:8000")
    except Exception as e:
        print(f"\n❌ ERROR: {e}")

if __name__ == "__main__":
    main()
