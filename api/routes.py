"""
API Route Handlers for the Agentic Code Evaluator.
"""

from fastapi import APIRouter, HTTPException, UploadFile, File, status
from typing import Dict, Any, List
from core.config import settings
from analyzer.security_rules import SECURITY_RULES_REGISTRY
from agents.orchestrator import AgenticEvaluatorPipeline
from api.schemas import (
    CodeAnalysisRequest,
    AuditReportResponse,
    HealthCheckResponse,
)

router = APIRouter()
pipeline = AgenticEvaluatorPipeline()


@router.get("/health", response_model=HealthCheckResponse, tags=["Telemetry"])
async def health_check():
    """Returns real-time health telemetry and security engine status."""
    return HealthCheckResponse(
        status="HEALTHY",
        app_name=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
        rules_loaded=len(SECURITY_RULES_REGISTRY),
    )


@router.get("/api/v1/rules", tags=["Rules Registry"])
async def list_security_rules() -> Dict[str, Any]:
    """Returns the registered catalog of OWASP/CWE static security rules."""
    formatted_rules = {}
    for rule_id, data in SECURITY_RULES_REGISTRY.items():
        formatted_rules[rule_id] = {
            "title": data["title"],
            "severity": data["severity"].value,
            "owasp_category": data["owasp_category"].value,
            "cwe_id": data["cwe_id"],
            "exploitability_score": data["exploitability_score"],
        }
    return {
        "total_rules": len(formatted_rules),
        "rules": formatted_rules,
    }


@router.post("/api/v1/analyze", response_model=AuditReportResponse, tags=["Audit Engine"])
async def analyze_code_snippet(request: CodeAnalysisRequest):
    """Audits a raw Python source code snippet through the multi-agent AST pipeline."""
    if not request.source_code.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Source code string cannot be empty.",
        )

    report = pipeline.evaluate(request.source_code, request.filename)
    return report.to_dict()


@router.post("/api/v1/analyze/file", response_model=AuditReportResponse, tags=["Audit Engine"])
async def analyze_uploaded_file(file: UploadFile = File(...)):
    """Audits an uploaded Python (.py) file."""
    if not file.filename.endswith(".py"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Solo se admiten archivos de extensión .py para análisis de AST.",
        )

    content = await file.read()
    source_code = content.decode("utf-8", errors="replace")

    report = pipeline.evaluate(source_code, file.filename)
    return report.to_dict()
