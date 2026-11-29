"""
Pydantic Schemas for API Request and Response validation.
Built for Pydantic V2 and OpenAPI generation.
"""

from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class CodeAnalysisRequest(BaseModel):
    source_code: str = Field(..., description="Python source code snippet to audit", min_length=1)
    filename: str = Field("target_script.py", description="Target filename for contextual audit")

    model_config = {
        "json_schema_extra": {
            "example": {
                "filename": "auth_service.py",
                "source_code": "import os\ndef login(uid):\n    return os.getenv('SECRET_KEY')",
            }
        }
    }


class LocationSchema(BaseModel):
    line_number: int
    column_offset: int
    line_end: Optional[int] = None
    snippet: str


class FindingSchema(BaseModel):
    rule_id: str
    title: str
    description: str
    severity: str
    owasp_category: str
    cwe_id: str
    location: LocationSchema
    remediation_advice: str
    exploitability_score: float
    confidence: float


class ComplexitySchema(BaseModel):
    total_lines_of_code: int
    blank_lines: int
    comment_lines: int
    cyclomatic_complexity: int
    max_nesting_depth: int
    function_count: int
    class_count: int
    complexity_rating: str


class SecurityScoreSchema(BaseModel):
    raw_score: float
    letter_grade: str
    risk_summary: str
    is_deployable: bool


class AuditReportResponse(BaseModel):
    audit_id: str
    target_filename: str
    timestamp: str
    security_score: SecurityScoreSchema
    metrics: ComplexitySchema
    findings: List[FindingSchema]
    remediation_diff: Optional[str] = None
    agent_reasoning_trace: List[str]


class HealthCheckResponse(BaseModel):
    status: str
    app_name: str
    version: str
    environment: str
    rules_loaded: int
