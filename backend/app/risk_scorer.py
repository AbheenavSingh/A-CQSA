"""
Context-Aware Risk Scorer
==========================
Multi-factor risk scoring that goes beyond simple severity counting.

Formula: Risk = SeverityWeight × TPConfidence × ExposureFactor × FileCriticality

This provides meaningful prioritization for developers and management dashboards.
"""

from typing import List, Dict, Any, Optional


# Severity weights (used in risk formula)
SEVERITY_WEIGHT = {
    "CRITICAL": 10, "HIGH": 7, "ERROR": 7,
    "MEDIUM": 4, "WARNING": 4, "LOW": 1, "INFO": 0.5,
}

# Files with these keywords in path are considered high-criticality
CRITICAL_FILE_KEYWORDS = [
    "auth", "login", "password", "secret", "token", "payment",
    "admin", "config", "settings", "database", "db", "api",
    "middleware", "security", "crypto", "session", "key",
]

# Entry-point files get higher exposure score
ENTRY_POINT_PATTERNS = [
    "main", "app", "server", "index", "wsgi", "asgi",
    "manage", "views", "routes", "urls", "handlers",
]

# OWASP Top 10 (2021) mapping from common rule patterns
OWASP_MAPPING = {
    "A01": {"name": "Broken Access Control", "keywords": ["access", "auth", "permission", "role", "csrf"]},
    "A02": {"name": "Cryptographic Failures", "keywords": ["crypto", "hash", "md5", "sha1", "ssl", "tls", "secret", "password", "hardcoded"]},
    "A03": {"name": "Injection", "keywords": ["sql", "injection", "exec", "eval", "command", "os.system", "subprocess", "shell"]},
    "A04": {"name": "Insecure Design", "keywords": ["design", "logic", "workflow"]},
    "A05": {"name": "Security Misconfiguration", "keywords": ["config", "debug", "default", "cors", "header"]},
    "A06": {"name": "Vulnerable Components", "keywords": ["dependency", "package", "version", "outdated"]},
    "A07": {"name": "Auth Failures", "keywords": ["login", "session", "token", "jwt", "cookie"]},
    "A08": {"name": "Software Integrity", "keywords": ["deserial", "pickle", "yaml", "integrity"]},
    "A09": {"name": "Logging Failures", "keywords": ["log", "monitor", "audit", "trace"]},
    "A10": {"name": "SSRF", "keywords": ["request", "url", "fetch", "ssrf", "redirect"]},
}


class ContextRiskScorer:
    """Computes context-aware risk scores at issue, file, and repo level."""

    @staticmethod
    def get_file_criticality(file_path: str) -> float:
        """Score 1.0-2.0 based on file path sensitivity."""
        path_lower = file_path.lower()
        for keyword in CRITICAL_FILE_KEYWORDS:
            if keyword in path_lower:
                return 2.0
        return 1.0

    @staticmethod
    def get_exposure_factor(file_path: str) -> float:
        """Score 1.0-1.5 based on whether file is an entry point."""
        path_lower = file_path.lower()
        for pattern in ENTRY_POINT_PATTERNS:
            if pattern in path_lower:
                return 1.5
        return 1.0

    @staticmethod
    def score_issue(
        severity: str,
        tp_confidence: float = 0.5,
        file_path: str = "snippet",
    ) -> float:
        """
        Compute risk score for a single issue.
        Risk = SeverityWeight × TPConfidence × ExposureFactor × FileCriticality
        """
        sev_weight = SEVERITY_WEIGHT.get(severity.upper(), 1)
        exposure = ContextRiskScorer.get_exposure_factor(file_path)
        criticality = ContextRiskScorer.get_file_criticality(file_path)

        risk = sev_weight * tp_confidence * exposure * criticality
        return round(risk, 2)

    @staticmethod
    def score_file(issues: List[Dict]) -> float:
        """Aggregate risk score for a file (sum of issue risks, capped at 100)."""
        total = sum(
            ContextRiskScorer.score_issue(
                severity=i.get("severity", "LOW"),
                tp_confidence=i.get("tp_confidence", 0.5),
                file_path=i.get("file_path", "snippet")
            ) for i in issues
        )
        return min(100.0, round(total, 2))

    @staticmethod
    def score_repo(all_issues: List[Dict]) -> float:
        """
        Compute repo-wide risk score (0-100).
        100 = extremely risky, 0 = clean.
        """
        if not all_issues:
            return 0.0

        total_risk = sum(
            ContextRiskScorer.score_issue(
                severity=i.get("severity", i.get("issue_severity",
                         i.get("extra", {}).get("severity", "LOW"))),
                tp_confidence=i.get("tp_confidence", 0.5),
                file_path=i.get("filename", i.get("path", "snippet"))
            ) for i in all_issues
        )
        # Normalize: cap at 100
        return min(100.0, round(total_risk, 2))

    @staticmethod
    def get_top_risky_files(all_issues: List[Dict], top_n: int = 5) -> List[Dict]:
        """Get the top N riskiest files."""
        file_risks = {}
        for issue in all_issues:
            fp = issue.get("filename", issue.get("path", "snippet"))
            if fp not in file_risks:
                file_risks[fp] = {"path": fp, "issues": [], "risk_score": 0}
            file_risks[fp]["issues"].append(issue)

        for fp, data in file_risks.items():
            data["risk_score"] = ContextRiskScorer.score_file(data["issues"])
            data["issue_count"] = len(data["issues"])
            del data["issues"]  # Don't return full issue data

        sorted_files = sorted(file_risks.values(), key=lambda x: x["risk_score"], reverse=True)
        return sorted_files[:top_n]

    @staticmethod
    def get_top_urgent_issues(all_issues: List[Dict], top_n: int = 5) -> List[Dict]:
        """Get the top N most urgent issues to fix."""
        scored = []
        for issue in all_issues:
            sev = issue.get("severity", issue.get("issue_severity",
                    issue.get("extra", {}).get("severity", "LOW")))
            risk = ContextRiskScorer.score_issue(
                severity=sev,
                tp_confidence=issue.get("tp_confidence", 0.5),
                file_path=issue.get("filename", issue.get("path", "snippet"))
            )
            scored.append({
                "risk_score": risk,
                "severity": sev,
                "title": issue.get("issue_text", issue.get("check_id",
                         issue.get("extra", {}).get("message", "Issue"))),
                "file": issue.get("filename", issue.get("path", "snippet")),
                "line": issue.get("line_number", issue.get("start", {}).get("line", "?")),
                "tool": issue.get("_tool", "scanner"),
                "tp_confidence": issue.get("tp_confidence", 0.5),
            })

        sorted_issues = sorted(scored, key=lambda x: x["risk_score"], reverse=True)
        return sorted_issues[:top_n]

    @staticmethod
    def map_to_owasp(all_issues: List[Dict]) -> Dict[str, int]:
        """Map findings to OWASP Top 10 categories."""
        owasp_counts = {cat: 0 for cat in OWASP_MAPPING}

        for issue in all_issues:
            text = " ".join([
                str(issue.get("issue_text", "")),
                str(issue.get("test_name", "")),
                str(issue.get("check_id", "")),
                str(issue.get("extra", {}).get("message", "")),
                str(issue.get("rule_id", "")),
            ]).lower()

            for cat_id, cat_info in OWASP_MAPPING.items():
                for keyword in cat_info["keywords"]:
                    if keyword in text:
                        owasp_counts[cat_id] += 1
                        break  # One category per issue max

        return {
            cat_id: {
                "name": OWASP_MAPPING[cat_id]["name"],
                "count": count
            }
            for cat_id, count in owasp_counts.items()
        }
