import hashlib
import time
from typing import Optional, Any

class ScanCache:
    """
    In-memory cache for scan results.
    Uses SHA-256 hash of code content to detect duplicate scans.
    """

    def __init__(self, ttl_seconds: int = 3600):
        self._cache = {}
        self._ttl = ttl_seconds

    def _hash(self, code: str, language: str) -> str:
        raw = f"{language}:{code}"
        return hashlib.sha256(raw.encode()).hexdigest()

    def get(self, code: str, language: str) -> Optional[Any]:
        key = self._hash(code, language)
        if key in self._cache:
            entry = self._cache[key]
            if time.time() - entry["time"] < self._ttl:
                print(f"[Cache] HIT for hash {key[:8]}...")
                return entry["data"]
            else:
                del self._cache[key]
        return None

    def set(self, code: str, language: str, data: Any):
        key = self._hash(code, language)
        self._cache[key] = {"data": data, "time": time.time()}
        print(f"[Cache] STORED hash {key[:8]}...")


# Global cache instance (1 hour TTL)
scan_cache = ScanCache(ttl_seconds=3600)
