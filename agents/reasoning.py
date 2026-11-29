"""
Vulnerability Reasoner Agent.
Analyzes severity, contextual exploitability, and attack surfaces.
"""

from typing import List, Dict, Any
from core.models import VulnerabilityFinding, SeverityLevel


class ReasoningAgent:
    def reason(self, findings: List[VulnerabilityFinding], filename: str) -> Dict[str, Any]:
        """Evaluates findings in context, classifies threat priority, and generates an executive risk narrative."""
        if not findings:
            return {
                "risk_profile": "SECURE",
                "executive_summary": f"El archivo '{filename}' supera todos los filtros de seguridad estática sin vulnerabilidades identificadas.",
                "action_items": ["Mantener buenas prácticas de diseño y suites de pruebas actualizadas."],
                "log": "ReasoningAgent: Postura de seguridad verificada. Cero vectores de explotación detectados.",
            }

        critical_count = sum(1 for f in findings if f.severity == SeverityLevel.CRITICAL)
        high_count = sum(1 for f in findings if f.severity == SeverityLevel.HIGH)

        action_items = []
        for f in findings:
            action_items.append(f"[{f.rule_id}] {f.title}: {f.remediation_advice}")

        if critical_count > 0:
            profile = "CRITICAL_THREAT"
            summary = (
                f"ALERTA ROJA: Se detectaron {critical_count} vulnerabilidad(es) críticas con vectores de ataque directos "
                f"(ej. Inyección o RCE). El despliegue debe ser bloqueado inmediatamente en el pipeline de CI/CD."
            )
        elif high_count > 0:
            profile = "HIGH_RISK"
            summary = (
                f"ADVERTENCIA DE SEGURIDAD: Identificadas {high_count} vulnerabilidad(es) de severidad alta. "
                f"Riesgo potencial de filtración de datos, ejecución arbitraria o compromiso de credenciales."
            )
        else:
            profile = "MODERATE_WARNINGS"
            summary = f"Identificadas {len(findings)} observaciones que requieren refactorización preventiva antes de producción."

        return {
            "risk_profile": profile,
            "executive_summary": summary,
            "action_items": action_items,
            "log": f"ReasoningAgent: Evaluados {len(findings)} hallazgos. Perfil de amenaza asignado: {profile}.",
        }
