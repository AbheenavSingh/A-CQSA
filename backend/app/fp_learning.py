"""
False Positive Learning Engine
==============================
Adaptive confidence scoring that learns from:
1. LLM verification results
2. Developer feedback (thumbs up/down)
3. Historical patterns (same rule across scans)

This is the core research contribution — turns A-CQSA from a static
analysis aggregator into an adaptive auditing platform.
"""

import hashlib
from typing import Optional, List, Dict
from sqlalchemy.orm import Session
from sqlalchemy import func
from .models import FindingHistory


def compute_code_hash(code: str) -> str:
    """SHA-256 hash of code for deduplication."""
    return hashlib.sha256(code.strip().encode()).hexdigest()


class FPClassifier:
    """
    Heuristic-based False Positive Classifier.
    
    Computes tp_confidence (0.0-1.0) for each finding using:
    - Base severity weight
    - LLM verification result
    - Historical false positive rate for this rule
    - Developer feedback signals
    """

    SEVERITY_PRIOR = {
        "CRITICAL": 0.95,
        "HIGH": 0.85,
        "ERROR": 0.85,
        "MEDIUM": 0.65,
        "WARNING": 0.55,
        "LOW": 0.40,
        "INFO": 0.20,
    }

    @staticmethod
    def compute_confidence(
        severity: str,
        llm_verified: Optional[bool] = None,
        llm_confidence: float = 0.5,
        historical_tp_rate: float = 0.5,
        user_feedback: Optional[str] = None
    ) -> float:
        """
        Compute true-positive confidence score.
        
        Formula:
        confidence = w1*severity_prior + w2*llm_signal + w3*history_signal + w4*feedback_signal
        
        Weights: severity=0.25, llm=0.35, history=0.25, feedback=0.15
        """
        # 1. Severity prior
        sev_score = FPClassifier.SEVERITY_PRIOR.get(severity.upper(), 0.5)

        # 2. LLM verification signal
        if llm_verified is True:
            llm_signal = 0.5 + (llm_confidence * 0.5)  # 0.5 - 1.0
        elif llm_verified is False:
            llm_signal = 0.5 - (llm_confidence * 0.5)  # 0.0 - 0.5
        else:
            llm_signal = 0.5  # No LLM data

        # 3. Historical TP rate for this rule
        history_signal = historical_tp_rate

        # 4. User feedback override
        if user_feedback == "tp":
            feedback_signal = 1.0
        elif user_feedback == "fp":
            feedback_signal = 0.0
        else:
            feedback_signal = 0.5  # No feedback

        # Weighted combination
        confidence = (
            0.25 * sev_score +
            0.35 * llm_signal +
            0.25 * history_signal +
            0.15 * feedback_signal
        )

        return round(min(1.0, max(0.0, confidence)), 3)

    @staticmethod
    def get_recommendation(confidence: float) -> str:
        """Human-readable recommendation based on confidence."""
        if confidence >= 0.8:
            return "HIGH_CONFIDENCE_TP"
        elif confidence >= 0.6:
            return "LIKELY_TP"
        elif confidence >= 0.4:
            return "UNCERTAIN"
        elif confidence >= 0.2:
            return "LIKELY_FP"
        else:
            return "HIGH_CONFIDENCE_FP"


def get_rule_tp_rate(db: Session, rule_id: str, tool: str) -> float:
    """
    Calculate historical true-positive rate for a specific rule.
    Uses past LLM verifications and user feedback.
    """
    total = db.query(func.count(FindingHistory.id)).filter(
        FindingHistory.rule_id == rule_id,
        FindingHistory.tool == tool
    ).scalar() or 0

    if total < 3:
        return 0.5  # Not enough data, use neutral prior

    # Count confirmed true positives
    tp_count = db.query(func.count(FindingHistory.id)).filter(
        FindingHistory.rule_id == rule_id,
        FindingHistory.tool == tool,
        (FindingHistory.user_feedback == "tp") |
        ((FindingHistory.llm_verified == True) & (FindingHistory.llm_confidence >= 0.7))
    ).scalar() or 0

    return round(tp_count / total, 3)


def record_finding(db: Session, audit_id: int, finding: dict) -> FindingHistory:
    """Store a finding in the learning history."""
    code_snippet = finding.get("code", finding.get("extra", {}).get("lines", ""))
    code_hash = compute_code_hash(str(code_snippet))

    rule_id = finding.get("test_id") or finding.get("check_id") or finding.get("rule_id", "unknown")
    tool = finding.get("_tool", "unknown")
    severity = str(finding.get("issue_severity",
                     finding.get("extra", {}).get("severity", "LOW"))).upper()

    # Get historical TP rate
    historical_rate = get_rule_tp_rate(db, rule_id, tool)

    # Compute initial confidence
    confidence = FPClassifier.compute_confidence(
        severity=severity,
        historical_tp_rate=historical_rate
    )

    record = FindingHistory(
        audit_id=audit_id,
        tool=tool,
        rule_id=rule_id,
        language=finding.get("_language", "python"),
        severity=severity,
        file_path=finding.get("filename", finding.get("path", "snippet")),
        line_number=finding.get("line_number", finding.get("start", {}).get("line")),
        code_hash=code_hash,
        tp_confidence=confidence,
        description=finding.get("issue_text", finding.get("extra", {}).get("message", "")),
    )
    db.add(record)
    return record


def update_finding_with_llm(db: Session, finding_id: int, llm_result: dict):
    """Update a finding after LLM verification."""
    record = db.query(FindingHistory).filter(FindingHistory.id == finding_id).first()
    if not record:
        return
    record.llm_verified = llm_result.get("verified", True)
    record.llm_confidence = llm_result.get("confidence", 0.5)

    # Recompute confidence
    historical_rate = get_rule_tp_rate(db, record.rule_id, record.tool)
    record.tp_confidence = FPClassifier.compute_confidence(
        severity=record.severity,
        llm_verified=record.llm_verified,
        llm_confidence=record.llm_confidence,
        historical_tp_rate=historical_rate,
        user_feedback=record.user_feedback
    )
    db.commit()


def submit_feedback(db: Session, finding_id: int, feedback: str) -> dict:
    """
    Developer submits feedback: 'tp' (true positive) or 'fp' (false positive).
    This updates the confidence and feeds back into the learning loop.
    """
    record = db.query(FindingHistory).filter(FindingHistory.id == finding_id).first()
    if not record:
        return {"error": "Finding not found"}

    record.user_feedback = feedback

    # Recompute confidence with feedback
    historical_rate = get_rule_tp_rate(db, record.rule_id, record.tool)
    record.tp_confidence = FPClassifier.compute_confidence(
        severity=record.severity,
        llm_verified=record.llm_verified,
        llm_confidence=record.llm_confidence or 0.5,
        historical_tp_rate=historical_rate,
        user_feedback=feedback
    )
    db.commit()

    recommendation = FPClassifier.get_recommendation(record.tp_confidence)
    return {
        "finding_id": finding_id,
        "feedback": feedback,
        "new_confidence": record.tp_confidence,
        "recommendation": recommendation
    }


def get_findings_stats(db: Session) -> dict:
    """Get aggregate stats about false positive learning effectiveness."""
    total = db.query(func.count(FindingHistory.id)).scalar() or 0
    with_feedback = db.query(func.count(FindingHistory.id)).filter(
        FindingHistory.user_feedback.isnot(None)
    ).scalar() or 0

    fp_count = db.query(func.count(FindingHistory.id)).filter(
        FindingHistory.user_feedback == "fp"
    ).scalar() or 0

    tp_count = db.query(func.count(FindingHistory.id)).filter(
        FindingHistory.user_feedback == "tp"
    ).scalar() or 0

    avg_confidence = db.query(func.avg(FindingHistory.tp_confidence)).scalar() or 0.5

    # Top false positive rules
    top_fp_rules = db.query(
        FindingHistory.rule_id,
        FindingHistory.tool,
        func.count(FindingHistory.id).label("total"),
        func.avg(FindingHistory.tp_confidence).label("avg_conf")
    ).group_by(FindingHistory.rule_id, FindingHistory.tool)\
     .order_by(func.avg(FindingHistory.tp_confidence).asc())\
     .limit(5).all()

    return {
        "total_findings": total,
        "findings_with_feedback": with_feedback,
        "confirmed_tp": tp_count,
        "confirmed_fp": fp_count,
        "fp_rate": round(fp_count / max(with_feedback, 1) * 100, 1),
        "avg_confidence": round(float(avg_confidence), 3),
        "top_likely_fp_rules": [
            {"rule": r[0], "tool": r[1], "occurrences": r[2], "avg_confidence": round(float(r[3]), 3)}
            for r in top_fp_rules
        ]
    }
