"""
High-Level AST Analysis Engine.
"""

import ast
import uuid
from datetime import datetime
from typing import Tuple
from core.models import AuditReport, SecurityScore, ComplexityMetrics
from analyzer.ast_visitor import SecurityASTVisitor
from analyzer.complexity import compute_complexity


class ASTAnalysisEngine:
    def analyze_source(self, source_code: str, filename: str = "snippet.py") -> AuditReport:
        """Parses source code into an AST and performs static security and complexity auditing."""
        audit_id = f"audit-{uuid.uuid4().hex[:12]}"
        timestamp = datetime.utcnow().isoformat() + "Z"
        source_lines = source_code.splitlines()

        try:
            tree = ast.parse(source_code, filename=filename)
        except SyntaxError as e:
            # Handle syntax errors gracefully
            metrics = ComplexityMetrics(total_lines_of_code=len(source_lines))
            score = SecurityScore(
                raw_score=0.0,
                letter_grade="F",
                risk_summary=f"Fallo de sintaxis en el código: {e.msg} (Línea {e.lineno})",
                is_deployable=False,
            )
            report = AuditReport(
                audit_id=audit_id,
                target_filename=filename,
                timestamp=timestamp,
                security_score=score,
                metrics=metrics,
                findings=[],
                agent_reasoning_trace=[f"AST Parser: Syntax error detected at line {e.lineno}: {e.msg}"],
            )
            return report

        # 1. Run security visitor
        visitor = SecurityASTVisitor(source_lines)
        visitor.visit(tree)

        # 2. Compute complexity metrics
        metrics = compute_complexity(source_code, tree)

        # 3. Calculate score
        score = SecurityScore.calculate(visitor.findings, metrics)

        report = AuditReport(
            audit_id=audit_id,
            target_filename=filename,
            timestamp=timestamp,
            security_score=score,
            metrics=metrics,
            findings=visitor.findings,
            agent_reasoning_trace=[
                f"AST Parser: Sintaxis validada exitosamente para {filename}.",
                f"Security Visitor: Identificados {len(visitor.findings)} hallazgo(s) de seguridad.",
                f"Complexity Analyzer: Complejidad Ciclomática = {metrics.cyclomatic_complexity} ({metrics.complexity_rating}).",
                f"Scorer: Puntuación calculada {score.raw_score}/100 (Grado {score.letter_grade}).",
            ],
        )
        return report
