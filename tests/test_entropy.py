"""
Unit tests for Entropy and Secret Detection.
"""

import unittest
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from analyzer.entropy import calculate_shannon_entropy, evaluate_secret_risk


class TestEntropyAndSecrets(unittest.TestCase):
    def test_english_text_has_low_entropy(self):
        text = "this is a normal description string with common english words"
        entropy = calculate_shannon_entropy(text)
        self.assertLess(entropy, 4.0)

    def test_random_cryptographic_key_has_high_entropy(self):
        # 32 chars of high entropy base64 string
        crypto_key = "aG82Zk1xQnpWd1h5WjBhMWMyZDRlNWY2"
        entropy = calculate_shannon_entropy(crypto_key)
        self.assertGreaterEqual(entropy, 4.2)

    def test_detects_aws_key_pattern(self):
        line = "aws_access = 'AKIAIOSFODNN7EXAMPLE'"
        is_secret, reason, score = evaluate_secret_risk(line)
        self.assertTrue(is_secret)
        self.assertIn("AWS", reason)
        self.assertGreaterEqual(score, 9.0)

    def test_detects_github_pat_pattern(self):
        line = "token = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'"
        is_secret, reason, score = evaluate_secret_risk(line)
        self.assertTrue(is_secret)
        self.assertIn("GitHub", reason)

    def test_does_not_flag_normal_variable(self):
        line = "user_status = 'pending_verification'"
        is_secret, _, _ = evaluate_secret_risk(line)
        self.assertFalse(is_secret)


if __name__ == "__main__":
    unittest.main()
