"""
Unit tests for the Security AST Visitor.
Verifies deterministic detection of OWASP Top 10 vulnerabilities.
"""

import unittest
import sys
import os

# Ensure package is on python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from analyzer.engine import ASTAnalysisEngine
from core.models import SeverityLevel


class TestSecurityASTVisitor(unittest.TestCase):
    def setUp(self):
        self.engine = ASTAnalysisEngine()

    def test_detects_eval_and_exec(self):
        code = "def run(x):\n    eval(x)\n    exec(x)\n"
        report = self.engine.analyze_source(code)
        rule_ids = [f.rule_id for f in report.findings]
        self.assertIn("SEC-001", rule_ids)
        self.assertEqual(rule_ids.count("SEC-001"), 2)
        self.assertFalse(report.security_score.is_deployable)

    def test_detects_sql_injection_fstring(self):
        code = "def query_user(cursor, uid):\n    cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n"
        report = self.engine.analyze_source(code)
        rule_ids = [f.rule_id for f in report.findings]
        self.assertIn("SEC-002", rule_ids)
        self.assertEqual(report.findings[0].severity, SeverityLevel.CRITICAL)

    def test_detects_sql_injection_concatenation(self):
        code = "def query_user(cursor, name):\n    cursor.execute('SELECT * FROM users WHERE name = ' + name)\n"
        report = self.engine.analyze_source(code)
        rule_ids = [f.rule_id for f in report.findings]
        self.assertIn("SEC-002", rule_ids)

    def test_detects_os_system_and_shell_true(self):
        code = "import os, subprocess\nos.system('dir')\nsubprocess.run('ls', shell=True)\n"
        report = self.engine.analyze_source(code)
        rule_ids = [f.rule_id for f in report.findings]
        self.assertIn("SEC-003", rule_ids)
        self.assertEqual(rule_ids.count("SEC-003"), 2)

    def test_detects_pickle_insecure_deserialization(self):
        code = "import pickle\ndef unpack(data):\n    return pickle.loads(data)\n"
        report = self.engine.analyze_source(code)
        rule_ids = [f.rule_id for f in report.findings]
        self.assertIn("SEC-004", rule_ids)

    def test_detects_weak_hash_md5(self):
        code = "import hashlib\ndef gen_hash(v):\n    return hashlib.md5(v).hexdigest()\n"
        report = self.engine.analyze_source(code)
        rule_ids = [f.rule_id for f in report.findings]
        self.assertIn("SEC-006", rule_ids)

    def test_detects_blind_exception_pass(self):
        code = "def unsafe_op():\n    try:\n        do_something()\n    except:\n        pass\n"
        report = self.engine.analyze_source(code)
        rule_ids = [f.rule_id for f in report.findings]
        self.assertIn("SEC-007", rule_ids)

    def test_clean_code_scores_perfect_a_plus(self):
        code = (
            "import os, hashlib\n"
            "def safe_login(user_id: int) -> dict:\n"
            "    token = os.getenv('AUTH_TOKEN')\n"
            "    signature = hashlib.sha256(b'payload').hexdigest()\n"
            "    return {'id': user_id, 'sig': signature}\n"
        )
        report = self.engine.analyze_source(code)
        self.assertEqual(len(report.findings), 0)
        self.assertEqual(report.security_score.letter_grade, "A+")
        self.assertEqual(report.security_score.raw_score, 100.0)
        self.assertTrue(report.security_score.is_deployable)


if __name__ == "__main__":
    unittest.main()
