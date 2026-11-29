"""
Auditor Agent.
Responsible for extracting structural facts and security anomalies from the AST.
"""

from typing import List, Dict, Any
from core.models import VulnerabilityFinding, ComplexityMetrics
from analyzer.engine import ASTAnalysisEngine


class AuditorAgent:
    def __init__(self, engine: ASTAnalysisEngine = None):
        self.engine = engine or ASTAnalysisEngine()

    def audit(self, source_code: str, filename: str) -> Dict[str, Any]:
        report = self.engine.analyze_source(source_code, filename)
        return {
            "report": report,
            "findings": report.findings,
            "metrics": report.metrics,
            "log": f"AuditorAgent: Analizados {report.metrics.total_lines_of_code} líneas en '{filename}'. Detectados {len(report.findings)} hallazgos.",
        }
