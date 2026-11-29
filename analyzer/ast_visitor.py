"""
Security AST Visitor.
Traverses Python syntax trees to detect vulnerabilities with zero regex fragility.
"""

import ast
from typing import List, Optional
from core.models import VulnerabilityFinding, CodeLocation, SeverityLevel, OWASPCategory
from analyzer.security_rules import SECURITY_RULES_REGISTRY
from analyzer.entropy import evaluate_secret_risk


class SecurityASTVisitor(ast.NodeVisitor):
    def __init__(self, source_lines: List[str]):
        self.source_lines = source_lines
        self.findings: List[VulnerabilityFinding] = []

    def _get_snippet(self, line_no: int) -> str:
        if 1 <= line_no <= len(self.source_lines):
            return self.source_lines[line_no - 1].strip()
        return ""

    def _add_finding(self, rule_id: str, node: ast.AST, custom_description: Optional[str] = None):
        rule = SECURITY_RULES_REGISTRY[rule_id]
        line_no = getattr(node, "lineno", 1)
        col_offset = getattr(node, "col_offset", 0)
        line_end = getattr(node, "end_lineno", line_no)
        snippet = self._get_snippet(line_no)

        finding = VulnerabilityFinding(
            rule_id=rule_id,
            title=rule["title"],
            description=custom_description or rule["description"],
            severity=rule["severity"],
            owasp_category=rule["owasp_category"],
            cwe_id=rule["cwe_id"],
            location=CodeLocation(
                line_number=line_no,
                column_offset=col_offset,
                line_end=line_end,
                snippet=snippet,
            ),
            remediation_advice=rule["remediation"],
            exploitability_score=rule["exploitability_score"],
            confidence=1.0,
        )
        self.findings.append(finding)

    def visit_Call(self, node: ast.Call):
        func = node.func

        # 1. Check for eval() and exec()
        if isinstance(func, ast.Name):
            if func.id in ("eval", "exec"):
                self._add_finding("SEC-001", node)

        # 2. Check for os.system()
        if isinstance(func, ast.Attribute):
            if isinstance(func.value, ast.Name) and func.value.id == "os" and func.attr == "system":
                self._add_finding("SEC-003", node, "Invocación directa de comando de sistema con os.system().")

            # 3. Check for subprocess calls with shell=True
            if isinstance(func.value, ast.Name) and func.value.id in ("subprocess", "sp"):
                if func.attr in ("Popen", "run", "call", "check_output", "check_call"):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self._add_finding(
                                "SEC-003",
                                node,
                                f"Llamada a subprocess.{func.attr} con shell=True explícito.",
                            )

            # 4. Check for pickle.loads() or pickle.load()
            if isinstance(func.value, ast.Name) and func.value.id == "pickle":
                if func.attr in ("loads", "load"):
                    self._add_finding("SEC-004", node)

            # 5. Check for weak hashing: hashlib.md5 or hashlib.sha1
            if isinstance(func.value, ast.Name) and func.value.id == "hashlib":
                if func.attr in ("md5", "sha1"):
                    self._add_finding(
                        "SEC-006",
                        node,
                        f"Uso de función hash insegura: hashlib.{func.attr}().",
                    )

            # 6. Check for SQL Injection in execute(), raw(), query()
            if func.attr in ("execute", "raw", "query", "executescript"):
                if node.args:
                    first_arg = node.args[0]
                    # Direct f-string or string concatenation (+ or %)
                    if isinstance(first_arg, ast.JoinedStr):  # f"SELECT ... {var}"
                        self._add_finding(
                            "SEC-002",
                            node,
                            "Consulta SQL construida mediante f-string sin parametrización.",
                        )
                    elif isinstance(first_arg, ast.BinOp):
                        if isinstance(first_arg.op, (ast.Add, ast.Mod)):  # "SELECT..." + var OR "SELECT..." % var
                            self._add_finding(
                                "SEC-002",
                                node,
                                "Consulta SQL construida mediante concatenación directa o formateo de cadenas.",
                            )

            # 7. Check for app.run(host='0.0.0.0', debug=True)
            if func.attr == "run":
                is_public_host = False
                is_debug_active = False
                for kw in node.keywords:
                    if kw.arg == "host" and isinstance(kw.value, ast.Constant) and kw.value.value in ("0.0.0.0", "::"):
                        is_public_host = True
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        is_debug_active = True
                if is_public_host and is_debug_active:
                    self._add_finding("SEC-008", node)

        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        # Check string assignments for hardcoded secrets
        snippet = self._get_snippet(getattr(node, "lineno", 1))
        is_secret, reason, _ = evaluate_secret_risk(snippet)
        if is_secret:
            self._add_finding("SEC-005", node, reason)

        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        # Detect bare except or except Exception: pass
        is_broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in ("Exception", "BaseException"))
        if is_broad and len(node.body) == 1:
            first_stmt = node.body[0]
            if isinstance(first_stmt, ast.Pass):
                self._add_finding(
                    "SEC-007",
                    node,
                    "Bloque de excepción genérico que suprime errores de forma silenciosa con 'pass'.",
                )

        self.generic_visit(node)
