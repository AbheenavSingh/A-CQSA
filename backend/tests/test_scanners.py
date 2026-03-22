import pytest
from unittest.mock import patch, MagicMock
from app.scanners.base import BanditScanner, SemgrepScanner
from app.scanners import ScannerFactory
from app.llm_engine import calculate_security_score
from app.cache import ScanCache


class TestScannerFactory:
    """Test the Strategy Pattern scanner factory."""

    def test_python_returns_bandit_and_semgrep(self):
        scanners = ScannerFactory.get_scanners("python")
        names = [s.name for s in scanners]
        assert "bandit" in names
        assert "semgrep" in names

    def test_javascript_returns_semgrep_only(self):
        scanners = ScannerFactory.get_scanners("javascript")
        names = [s.name for s in scanners]
        assert "semgrep" in names
        assert "bandit" not in names

    def test_unknown_language_defaults(self):
        scanners = ScannerFactory.get_scanners("rust")
        assert len(scanners) >= 1


class TestBanditScanner:
    """Test Bandit scanner with mocked subprocess."""

    @patch("app.scanners.base.subprocess.run")
    def test_bandit_parses_results(self, mock_run):
        mock_run.return_value = MagicMock(
            stdout='{"results": [{"test_id": "B101", "test_name": "assert_used", "issue_severity": "LOW"}]}',
            returncode=0
        )
        scanner = BanditScanner()
        issues = scanner.scan("/tmp/test")
        assert len(issues) == 1
        assert issues[0]["test_id"] == "B101"

    @patch("app.scanners.base.subprocess.run")
    def test_bandit_empty_output(self, mock_run):
        mock_run.return_value = MagicMock(stdout="", returncode=0)
        scanner = BanditScanner()
        issues = scanner.scan("/tmp/test")
        assert issues == []

    @patch("app.scanners.base.subprocess.run")
    def test_bandit_handles_exception(self, mock_run):
        mock_run.side_effect = Exception("Command not found")
        scanner = BanditScanner()
        issues = scanner.scan("/tmp/test")
        assert issues == []


class TestSemgrepScanner:
    """Test Semgrep scanner with mocked subprocess."""

    @patch("app.scanners.base.subprocess.run")
    def test_semgrep_parses_results(self, mock_run):
        mock_run.return_value = MagicMock(
            stdout='{"results": [{"check_id": "eval-injection", "extra": {"severity": "HIGH"}}]}',
            returncode=0
        )
        scanner = SemgrepScanner()
        issues = scanner.scan("/tmp/test")
        assert len(issues) == 1
        assert issues[0]["check_id"] == "eval-injection"


class TestSecurityScore:
    """Test the security score calculation."""

    def test_no_issues_gives_high_score(self):
        score = calculate_security_score([], "python")
        assert score >= 90

    def test_high_severity_lowers_score(self):
        issues = [
            {"issue_severity": "HIGH"},
            {"issue_severity": "HIGH"},
            {"issue_severity": "HIGH"},
        ]
        score = calculate_security_score(issues, "python")
        assert score < 60

    def test_low_severity_minor_penalty(self):
        issues = [{"issue_severity": "LOW"}]
        score = calculate_security_score(issues, "python")
        assert score >= 90


class TestScanCache:
    """Test the in-memory cache."""

    def test_cache_miss(self):
        cache = ScanCache()
        assert cache.get("code", "python") is None

    def test_cache_hit(self):
        cache = ScanCache()
        cache.set("code", "python", {"result": True})
        result = cache.get("code", "python")
        assert result == {"result": True}

    def test_different_language_is_cache_miss(self):
        cache = ScanCache()
        cache.set("code", "python", {"result": True})
        assert cache.get("code", "javascript") is None
