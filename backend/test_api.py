import requests
import json
import time

BASE_URL = "http://localhost:8000"

def test_health():
    try:
        response = requests.get(f"{BASE_URL}/health")
        print(f"Health Check: {response.status_code} - {response.json()}")
    except Exception as e:
        print(f"Health Check Failed: {e}")

def test_scan():
    # Vulnerable code snippet (SQL Injection)
    code = """
import sqlite3
def get_user(username):
    conn = sqlite3.connect('example.db')
    cursor = conn.cursor()
    # Vulnerable to SQL Injection
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchone()
    """
    
    payload = {
        "code_snippet": code,
        "scan_type": "all",
        "include_explanation": True
    }
    
    print("\nSending Scan Request...")
    try:
        response = requests.post(f"{BASE_URL}/scan", json=payload)
        print(f"Scan Status: {response.status_code}")
        
        if response.status_code == 200:
            data = response.json()
            
            # Print Tool Summary
            print("\n--- Static Analysis Results ---")
            for result in data.get('results', []):
                tool = result['tool']
                count = len(result['issues'])
                print(f"Tool: {tool.upper()} - Found {count} issues")
            
            # Print LLM Explanation
            print("\n--- Gemini AI Explanation ---")
            explanation = data.get('llm_explanation')
            if explanation:
                if explanation.startswith("Error"):
                    print(f"!! LLM Error detected in response !! -> {explanation}")
                else:
                    print(explanation)
            else:
                print("No explanation returned.")
                
        else:
            print(f"Error Response: {response.text}")
            
    except Exception as e:
        print(f"Scan Failed: {e}")

if __name__ == "__main__":
    # Wait a moment for server to potentiall start if run concurrently
    time.sleep(1)
    test_health()
    test_scan()
