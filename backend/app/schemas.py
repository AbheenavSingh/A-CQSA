from pydantic import BaseModel
from typing import Optional, List


class ScanRequestDTO(BaseModel):
    repo_url: Optional[str] = None
    code_snippet: Optional[str] = None
    language: str = "python"
    scan_type: str = "all"
    include_explanation: bool = False


class VulnerabilityItem(BaseModel):
    tool: str
    title: str
    description: str
    severity: str
    line: Optional[int] = None
    code: Optional[str] = None
    verified: Optional[bool] = None  # LLM verification result


class ScanResultDTO(BaseModel):
    tool: str
    issues: List[dict]


class FileRiskItem(BaseModel):
    path: str
    severity: str  # HIGH, MEDIUM, LOW, SAFE
    issue_count: int
    issues: List[str] = []  # Brief issue descriptions


class AuditResponseDTO(BaseModel):
    results: List[ScanResultDTO]
    llm_explanation: Optional[str] = None
    security_score: int = 0
    verified_issues: Optional[List[VulnerabilityItem]] = None
    file_risk_map: Optional[List[FileRiskItem]] = None


class ChatRequestDTO(BaseModel):
    message: str
    code_context: Optional[str] = None
    language: str = "python"


class ChatResponseDTO(BaseModel):
    reply: str
