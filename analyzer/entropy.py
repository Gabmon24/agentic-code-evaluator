"""
Shannon Entropy Calculator.
Used for deterministic detection of hardcoded secrets, API tokens, and private keys.
"""

import math
import re
from typing import Tuple


def calculate_shannon_entropy(data: str) -> float:
    """Calculates the Shannon entropy of a given string.
    High entropy (> 4.2 for alphanumeric strings of length >= 16) strongly correlates with cryptographic keys and secrets.
    """
    if not data:
        return 0.0

    entropy = 0.0
    length = len(data)
    frequencies = {}
    for char in data:
        frequencies[char] = frequencies.get(char, 0) + 1

    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


# Known high-risk secret patterns
SECRET_PATTERNS = [
    (r"(?i)(AKIA[0-9A-Z]{16})", "AWS Access Key ID", 9.5),
    (r"(?i)(ghp_[0-9a-zA-Z]{36})", "GitHub Personal Access Token", 9.8),
    (r"(?i)(xox[baprs]-[0-9a-zA-Z]{10,48})", "Slack API Token", 9.5),
    (r"(?i)(sk-[a-zA-Z0-9]{20,48})", "OpenAI / AI Secret Key", 9.5),
    (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "Private Encryption Key", 10.0),
    (r"(?i)(?:password|secret|apikey|token|auth_token)\s*=\s*['\"][A-Za-z0-9_\-+=/]{12,}['\"]", "Hardcoded Credential Assignment", 8.5),
]


def evaluate_secret_risk(text: str) -> Tuple[bool, str, float]:
    """Evaluates whether a string or assignment is a high-risk hardcoded secret.
    Returns: (is_secret, reason, exploitability_score)
    """
    # 1. Check known signature patterns
    for pattern, name, score in SECRET_PATTERNS:
        if re.search(pattern, text):
            return True, f"Identificado patrón de secreto conocido: {name}", score

    # 2. Check general Shannon entropy on long string literals
    # Extract string literal contents
    match = re.search(r"['\"]([A-Za-z0-9_\-+=/]{18,})['\"]", text)
    if match:
        candidate = match.group(1)
        entropy = calculate_shannon_entropy(candidate)
        # Check if entropy exceeds threshold and isn't just an obvious repeated pattern
        if entropy >= 4.3 and len(set(candidate)) >= 10:
            return True, f"Cadena con entropía criptográfica inusual ({entropy:.2f} bits) indicativa de credencial o hash expuesto", 8.0

    return False, "", 0.0
