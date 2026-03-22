import subprocess
import json
import os
import sys
from typing import List, Dict, Any

def run_bandit(target_path: str) -> List[Dict[str, Any]]:
    """
    Runs Bandit on the target path and returns a list of issues.
    """
    try:
        # Use sys.executable -m bandit to ensure we use the installed package
        result = subprocess.run(
            [sys.executable, "-m", "bandit", "-r", target_path, "-f", "json", "-q"],
            capture_output=True,
            text=True
        )
        
        if result.stdout.strip():
            data = json.loads(result.stdout)
            return data.get("results", [])
        return []
    except Exception as e:
        print(f"Error running Bandit: {e}")
        return []

def run_semgrep(target_path: str) -> List[Dict[str, Any]]:
    """
    Runs Semgrep on the target path and returns a list of issues.
    """
    try:
        semgrep_cmd = "semgrep"
        if os.name == 'nt':
            # Construct path to semgrep in Scripts folder
            scripts_dir = os.path.dirname(sys.executable)
            semgrep_cmd = os.path.join(scripts_dir, "semgrep.exe")
            
        result = subprocess.run(
            [semgrep_cmd, "--config=auto", "--json", target_path],
            capture_output=True,
            text=True
        )
        
        if result.stdout.strip():
            data = json.loads(result.stdout)
            return data.get("results", [])
        return []
    except Exception as e:
        print(f"Error running Semgrep: {e}")
        return []
