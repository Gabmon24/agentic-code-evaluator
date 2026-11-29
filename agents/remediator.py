"""
Remediation Specialist Agent.
Generates actionable unified diffs and refactored code solutions.
"""

import difflib
from typing import List, Optional, Tuple
from core.models import VulnerabilityFinding


class RemediatorAgent:
    def generate_remediation(self, source_code: str, findings: List[VulnerabilityFinding], filename: str) -> Tuple[Optional[str], str]:
        """Generates refactored source code and a unified diff against vulnerable findings."""
        if not findings:
            return None, "RemediatorAgent: Código limpio, no se requiere parche de remediación."

        lines = source_code.splitlines(keepends=True)
        remediated_lines = list(lines)

        for finding in findings:
            line_idx = finding.location.line_number - 1
            if 0 <= line_idx < len(remediated_lines):
                original_line = remediated_lines[line_idx]

                # Specific automated refactoring patterns
                if finding.rule_id == "SEC-001":
                    # eval -> ast.literal_eval
                    fixed = original_line.replace("eval(", "ast.literal_eval(")
                    remediated_lines[line_idx] = fixed
                elif finding.rule_id == "SEC-003":
                    if "os.system(" in original_line:
                        fixed = original_line.replace("os.system(", "subprocess.run(shlex.split(") + "  # Refactored: avoid os.system\n"
                        remediated_lines[line_idx] = fixed
                    elif "shell=True" in original_line:
                        fixed = original_line.replace("shell=True", "shell=False")
                        remediated_lines[line_idx] = fixed
                elif finding.rule_id == "SEC-005":
                    # secret assignment -> os.getenv
                    if "=" in original_line:
                        var_name = original_line.split("=")[0].strip()
                        fixed = f"    {var_name} = os.getenv('{var_name.upper()}', '')  # Refactored: retrieved from environment\n"
                        remediated_lines[line_idx] = fixed
                elif finding.rule_id == "SEC-006":
                    # md5 -> sha256
                    fixed = original_line.replace("hashlib.md5(", "hashlib.sha256(")
                    remediated_lines[line_idx] = fixed
                elif finding.rule_id == "SEC-007":
                    # pass in except -> log error
                    if "pass" in original_line:
                        indent = len(original_line) - len(original_line.lstrip())
                        spaces = " " * indent
                        fixed = f"{spaces}logger.error('Error capturado en bloque de excepción seguro')\n"
                        remediated_lines[line_idx] = fixed

        # Generate unified diff
        diff_generator = difflib.unified_diff(
            lines,
            remediated_lines,
            fromfile=f"a/{filename}",
            tofile=f"b/{filename}",
            lineterm="",
        )
        diff_text = "\n".join(diff_generator)

        log = f"RemediatorAgent: Generado parche unificado de remediación para {len(findings)} vulnerabilidad(es)."
        return (diff_text if diff_text.strip() else None), log
