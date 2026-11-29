"""
Unit tests for the Multi-Agent consensus pipeline.
"""

import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agents.orchestrator import AgenticEvaluatorPipeline
from core.models import SeverityLevel


class TestAgenticPipeline(unittest.TestCase):
    def setUp(self):
        self.pipeline = AgenticEvaluatorPipeline()

    def test_pipeline_generates_remediation_diff_for_vulnerabilities(self):
        code = (
            "import os, hashlib\n"
            "def insecure_worker(payload):\n"
            "    token = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'\n"
            "    eval(payload)\n"
            "    hashlib.md5(b'test')\n"
            "    os.system('rm /tmp/cache')\n"
        )
        report = self.pipeline.evaluate(code, "worker.py")
        self.assertIsNotNone(report.remediation_diff)
        self.assertIn("ast.literal_eval", report.remediation_diff)
        self.assertIn("os.getenv", report.remediation_diff)
        self.assertIn("sha256", report.remediation_diff)
        self.assertFalse(report.security_score.is_deployable)
        self.assertIn("CRITICAL_THREAT", report.agent_reasoning_trace[5])

    def test_pipeline_trace_is_populated(self):
        code = "def add(a, b):\n    return a + b\n"
        report = self.pipeline.evaluate(code, "math_lib.py")
        self.assertIsNone(report.remediation_diff)
        self.assertTrue(report.security_score.is_deployable)
        self.assertEqual(report.security_score.letter_grade, "A+")
        self.assertGreater(len(report.agent_reasoning_trace), 3)


if __name__ == "__main__":
    unittest.main()
