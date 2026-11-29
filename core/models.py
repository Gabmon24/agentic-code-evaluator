"""
Core Domain Models for Agentic Code Evaluator.
Represents vulnerabilities, metrics, severity tiers, and audit reports.
"""

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import List, Dict, Any, Optional
import json


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class OWASPCategory(str, Enum):
    A01_BROKEN_ACCESS_CONTROL = "A01:2021-Broken Access Control"
    A02_CRYPTOGRAPHIC_FAILURES = "A02:2021-Cryptographic Failures"
    A03_INJECTION = "A03:2021-Injection"
    A04_INSECURE_DESIGN = "A04:2021-Insecure Design"
    A05_SECURITY_MISCONFIGURATION = "A05:2021-Security Misconfiguration"
    A07_IDENTIFICATION_FAILURES = "A07:2021-Identification and Authentication Failures"
    A08_SOFTWARE_INTEGRITY = "A08:2021-Software and Data Integrity Failures"
    A09_LOGGING_FAILURES = "A09:2021-Security Logging and Monitoring Failures"


@dataclass
class CodeLocation:
    line_number: int
    column_offset: int
    line_end: Optional[int] = None
    snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class VulnerabilityFinding:
    rule_id: str
    title: str
    description: str
    severity: SeverityLevel
    owasp_category: OWASPCategory
    cwe_id: str
    location: CodeLocation
    remediation_advice: str
    exploitability_score: float  # Scale 1.0 to 10.0
    confidence: float = 1.0     # Scale 0.0 to 1.0

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["owasp_category"] = self.owasp_category.value
        return d


@dataclass
class ComplexityMetrics:
    total_lines_of_code: int = 0
    blank_lines: int = 0
    comment_lines: int = 0
    cyclomatic_complexity: int = 1
    max_nesting_depth: int = 0
    function_count: int = 0
    class_count: int = 0

    @property
    def complexity_rating(self) -> str:
        if self.cyclomatic_complexity <= 5:
            return "LOW_RISK"
        elif self.cyclomatic_complexity <= 10:
            return "MODERATE_RISK"
        elif self.cyclomatic_complexity <= 20:
            return "HIGH_RISK"
        return "CRITICAL_REFACTOR_REQUIRED"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["complexity_rating"] = self.complexity_rating
        return d


@dataclass
class SecurityScore:
    raw_score: float  # 0 to 100
    letter_grade: str  # A+, A, B, C, D, F
    risk_summary: str
    is_deployable: bool

    @classmethod
    def calculate(cls, findings: List[VulnerabilityFinding], complexity: ComplexityMetrics) -> "SecurityScore":
        base_score = 100.0
        
        # Penalties per severity
        penalties = {
            SeverityLevel.CRITICAL: 35.0,
            SeverityLevel.HIGH: 20.0,
            SeverityLevel.MEDIUM: 8.0,
            SeverityLevel.LOW: 2.5,
            SeverityLevel.INFO: 0.5,
        }

        for f in findings:
            penalty = penalties.get(f.severity, 5.0) * (f.confidence if f.confidence else 1.0)
            base_score -= penalty

        # Complexity penalty if cyclomatic complexity is extreme
        if complexity.cyclomatic_complexity > 15:
            base_score -= min(15.0, (complexity.cyclomatic_complexity - 15) * 1.5)

        raw = max(0.0, min(100.0, round(base_score, 1)))

        if raw >= 95.0:
            grade = "A+"
            summary = "Excelente postura de seguridad. Código limpio y defendible."
            deployable = True
        elif raw >= 85.0:
            grade = "A"
            summary = "Buena postura. Sin vulnerabilidades críticas o de alto impacto."
            deployable = True
        elif raw >= 70.0:
            grade = "B"
            summary = "Riesgo moderado. Existen advertencias que requieren remediación preventiva."
            deployable = True
        elif raw >= 50.0:
            grade = "C"
            summary = "Riesgo alto. Presencia de vulnerabilidades que comprometen la integridad."
            deployable = False
        elif raw >= 30.0:
            grade = "D"
            summary = "Riesgo severo. No apto para despliegue en entornos productivos."
            deployable = False
        else:
            grade = "F"
            summary = "Crítico. Bloqueo inmediato de CI/CD por riesgo inminente de explotación."
            deployable = False

        return cls(raw_score=raw, letter_grade=grade, risk_summary=summary, is_deployable=deployable)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    audit_id: str
    target_filename: str
    timestamp: str
    security_score: SecurityScore
    metrics: ComplexityMetrics
    findings: List[VulnerabilityFinding] = field(default_factory=list)
    remediation_diff: Optional[str] = None
    agent_reasoning_trace: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "target_filename": self.target_filename,
            "timestamp": self.timestamp,
            "security_score": self.security_score.to_dict(),
            "metrics": self.metrics.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "remediation_diff": self.remediation_diff,
            "agent_reasoning_trace": self.agent_reasoning_trace,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)
