from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, Float, Boolean
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime

Base = declarative_base()

class AuditRecord(Base):
    __tablename__ = "audit_records"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    target = Column(String(500))  # Snippet or Repo URL
    language = Column(String(50))
    scan_results = Column(JSON)   # Raw results from scanners
    llm_explanation = Column(Text)
    severity_score = Column(String(20))  # HIGH / MEDIUM / LOW
    security_score = Column(Integer, default=0)  # 0-100 score
    risk_score = Column(Float, default=0.0)  # Context-aware risk score


class FindingHistory(Base):
    """Stores every individual finding for the False Positive Learning Engine."""
    __tablename__ = "finding_history"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    audit_id = Column(Integer, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)

    # Finding identity
    tool = Column(String(50))       # bandit, semgrep
    rule_id = Column(String(200))   # B101, B105, python.lang.security...
    language = Column(String(50))
    severity = Column(String(20))
    file_path = Column(String(500), default="snippet")
    line_number = Column(Integer, nullable=True)
    code_hash = Column(String(64))  # SHA-256 of the code snippet

    # LLM verdict
    llm_verified = Column(Boolean, nullable=True)    # True = TP, False = FP
    llm_confidence = Column(Float, default=0.5)      # 0.0 - 1.0

    # Developer feedback
    user_feedback = Column(String(20), nullable=True) # "tp", "fp", or None

    # Computed
    tp_confidence = Column(Float, default=0.5)        # Final confidence score
    description = Column(Text, nullable=True)
