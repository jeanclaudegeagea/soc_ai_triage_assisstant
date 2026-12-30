import re
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator

from security import MAX_LOG_CHARS, MAX_QUESTION_CHARS
from services.roles import validate_role


class AnalyzeRequest(BaseModel):
    logs: str = Field(..., min_length=1, max_length=MAX_LOG_CHARS)
    role: str = "SOC Analyst"
    files: Optional[List[str]] = Field(default=None, max_length=50)

    @field_validator("role")
    @classmethod
    def _check_role(cls, value: str) -> str:
        return validate_role(value)


class AnalyzeResponse(BaseModel):
    severity: str
    severity_score: int
    cves: List[str]
    attack_story: str
    explanation: str
    potential_impact: str
    recommendations: List[str]
    metrics: dict


class AskRequest(BaseModel):
    role: str = "SOC Analyst"
    logs: str = Field(default="", max_length=MAX_LOG_CHARS)
    report: dict = Field(default_factory=dict)
    question: str = Field(..., min_length=1, max_length=MAX_QUESTION_CHARS)

    @field_validator("role")
    @classmethod
    def _check_role(cls, value: str) -> str:
        return validate_role(value)


class AskResponse(BaseModel):
    answer: str


_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


class PDFReportRequest(BaseModel):
    role: str = "SOC Analyst"
    report: dict
    full_analysis: Optional[dict] = None
    filename: Optional[str] = "soc_detailed_security_report.pdf"

    @field_validator("role")
    @classmethod
    def _check_role(cls, value: str) -> str:
        return validate_role(value)

    @field_validator("filename")
    @classmethod
    def _clean_filename(cls, value: Optional[str]) -> str:
        name = _SAFE_FILENAME_RE.sub("_", value or "").strip("._")[:100]
        if not name:
            name = "soc_detailed_security_report"
        if not name.lower().endswith(".pdf"):
            name += ".pdf"
        return name
