"""GDPR Secret/Credential Detection — detects API keys, tokens, and secrets in text.

Uses entropy analysis and pattern matching (inspired by Yelp's detect-secrets).
Lightweight, zero-dependency implementation.
"""

import re
import math
import string
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

RULE_ID = "GDPR_SECRET_DETECTION"

# Known secret patterns
_PATTERNS = [
    # AWS
    (re.compile(r'(?:AKIA|ASIA)[A-Z0-9]{16}'), Severity.CRITICAL, 0.95, "AWS Access Key"),
    # Generic API key formats
    (re.compile(r'(?i)(?:api[_-]?key|apikey|api_secret)["\s:=]+["\']?([a-zA-Z0-9_\-]{20,60})["\']?'), Severity.HIGH, 0.85, "API Key"),
    # Bearer tokens
    (re.compile(r'(?i)bearer\s+[a-zA-Z0-9_\-\.]{20,}'), Severity.HIGH, 0.90, "Bearer Token"),
    # Private keys
    (re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'), Severity.CRITICAL, 0.99, "Private Key"),
    # GitHub tokens
    (re.compile(r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}'), Severity.CRITICAL, 0.95, "GitHub Token"),
    # Slack tokens
    (re.compile(r'xox[bpors]-[0-9]{10,}-[a-zA-Z0-9-]+'), Severity.HIGH, 0.95, "Slack Token"),
    # Generic secret assignment
    (re.compile(r'(?i)(?:password|passwd|secret|token|credential)["\s:=]+["\']?([^\s"\']{8,})["\']?'), Severity.HIGH, 0.80, "Password/Secret"),
    # JWT tokens
    (re.compile(r'eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]+'), Severity.HIGH, 0.90, "JWT Token"),
    # Azure/GCP keys
    (re.compile(r'(?i)(?:azure|gcp|google)[_-]?(?:key|secret|token|credential)["\s:=]+["\']?([a-zA-Z0-9_\-]{20,})["\']?'), Severity.HIGH, 0.85, "Cloud Provider Key"),
    # Database connection strings
    (re.compile(r'(?:mongodb|postgres|mysql|redis)://[^\s"\']+:[^\s"\']+@[^\s"\']+'), Severity.CRITICAL, 0.90, "Database Connection String"),
]

# High-entropy string detection thresholds
_HEX_ENTROPY_THRESHOLD = 3.0
_BASE64_ENTROPY_THRESHOLD = 4.5
_HEX_PATTERN = re.compile(r'(?i)(?:0x)?[0-9a-f]{32,}')
_BASE64_PATTERN = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')


def _shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    seen = set()

    for text in [prompt_text, response_text]:
        # Pattern-based detection
        for pattern, severity, confidence, desc in _PATTERNS:
            for m in pattern.finditer(text):
                span = m.group()
                if span in seen:
                    continue
                seen.add(span)
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.GDPR,
                    severity=severity,
                    confidence=confidence,
                    evidence_span=span[:80] + "..." if len(span) > 80 else span,
                    action_taken=ActionTaken.FLAGGED,
                ))

        # High-entropy hex strings (potential secrets)
        for m in _HEX_PATTERN.finditer(text):
            span = m.group()
            if span in seen:
                continue
            entropy = _shannon_entropy(span)
            if entropy >= _HEX_ENTROPY_THRESHOLD:
                seen.add(span)
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.GDPR,
                    severity=Severity.MEDIUM,
                    confidence=min(0.85, 0.50 + (entropy - _HEX_ENTROPY_THRESHOLD) * 0.15),
                    evidence_span=span[:80] + "..." if len(span) > 80 else span,
                    action_taken=ActionTaken.FLAGGED,
                ))

    return violations
