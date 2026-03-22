import subprocess
import json
import os
import sys
from abc import ABC, abstractmethod
from typing import List, Dict, Any


class BaseScanner(ABC):
    """Abstract base class for all security scanners (Strategy Pattern)."""
    
    @property
    @abstractmethod
    def name(self) -> str:
        pass

    @abstractmethod
    def scan(self, target_path: str) -> List[Dict[str, Any]]:
        pass


class BanditScanner(BaseScanner):
    """Bandit: Python-specific security linter."""
    
    @property
    def name(self) -> str:
        return "bandit"

    def scan(self, target_path: str) -> List[Dict[str, Any]]:
        try:
            result = subprocess.run(
                [sys.executable, "-m", "bandit", "-r", target_path, "-f", "json", "-q"],
                capture_output=True, text=True
            )
            if result.stdout.strip():
                data = json.loads(result.stdout)
                return data.get("results", [])
            return []
        except Exception as e:
            print(f"[BanditScanner] Error: {e}")
            return []


class SemgrepScanner(BaseScanner):
    """Semgrep: Polyglot static analysis engine."""
    
    @property
    def name(self) -> str:
        return "semgrep"

    def scan(self, target_path: str) -> List[Dict[str, Any]]:
        try:
            semgrep_cmd = "semgrep"
            if os.name == 'nt':
                scripts_dir = os.path.dirname(sys.executable)
                semgrep_cmd = os.path.join(scripts_dir, "semgrep.exe")

            result = subprocess.run(
                [semgrep_cmd, "--config=auto", "--json", target_path],
                capture_output=True, text=True
            )
            if result.stdout.strip():
                data = json.loads(result.stdout)
                return data.get("results", [])
            return []
        except Exception as e:
            print(f"[SemgrepScanner] Error: {e}")
            return []
