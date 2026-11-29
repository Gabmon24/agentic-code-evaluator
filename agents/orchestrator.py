"""
Multi-Agent Orchestrator Pipeline.
Coordinates the consensus between Auditor, Reasoner, and Remediator agents.
"""

from typing import Optional
from core.models import AuditReport
from agents.auditor import AuditorAgent
from agents.reasoning import ReasoningAgent
from agents.remediator import RemediatorAgent


class AgenticEvaluatorPipeline:
    def __init__(
        self,
        auditor: Optional[AuditorAgent] = None,
        reasoner: Optional[ReasoningAgent] = None,
        remediator: Optional[RemediatorAgent] = None,
    ):
        self.auditor = auditor or AuditorAgent()
        self.reasoner = reasoner or ReasoningAgent()
        self.remediator = remediator or RemediatorAgent()

    def evaluate(self, source_code: str, filename: str = "target_script.py") -> AuditReport:
        """Executes full multi-agent consensus evaluation on source code."""
        # Step 1: Static AST Audit
        audit_res = self.auditor.audit(source_code, filename)
        report: AuditReport = audit_res["report"]
        report.agent_reasoning_trace.append(audit_res["log"])

        # Step 2: Reasoning & Threat Classification
        reason_res = self.reasoner.reason(report.findings, filename)
        report.agent_reasoning_trace.append(reason_res["log"])
        report.agent_reasoning_trace.append(f"Risk Assessment: {reason_res['executive_summary']}")

        # Step 3: Automated Remediation Patch Generation
        diff, rem_log = self.remediator.generate_remediation(source_code, report.findings, filename)
        report.remediation_diff = diff
        report.agent_reasoning_trace.append(rem_log)

        return report
