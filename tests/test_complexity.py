"""
Unit tests for Cyclomatic and Structural Complexity calculation.
"""

import unittest
import ast
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from analyzer.complexity import compute_complexity


class TestComplexity(unittest.TestCase):
    def test_linear_code_has_complexity_one(self):
        code = "a = 1\nb = 2\nc = a + b\nprint(c)\n"
        tree = ast.parse(code)
        metrics = compute_complexity(code, tree)
        self.assertEqual(metrics.cyclomatic_complexity, 1)
        self.assertEqual(metrics.complexity_rating, "LOW_RISK")

    def test_branching_increases_cyclomatic_complexity(self):
        code = (
            "def check_status(x, y):\n"
            "    if x > 0:\n"
            "        if y > 0:\n"
            "            return 'positive'\n"
            "        elif y == 0:\n"
            "            return 'zero_y'\n"
            "        else:\n"
            "            return 'negative_y'\n"
            "    while x < 0:\n"
            "        x += 1\n"
            "    return 'done'\n"
        )
        tree = ast.parse(code)
        metrics = compute_complexity(code, tree)
        # 1 base + 1 if + 1 inner if + 1 elif + 1 while = 5
        self.assertGreaterEqual(metrics.cyclomatic_complexity, 5)
        self.assertEqual(metrics.function_count, 1)
        self.assertGreaterEqual(metrics.max_nesting_depth, 3)


if __name__ == "__main__":
    unittest.main()
