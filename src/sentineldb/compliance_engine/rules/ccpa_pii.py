"""CCPA (California Consumer Privacy Act) — detects California-specific personal information.

Uses Luhn checksum validation for credit cards via python-stdnum.
"""

import re
from stdnum import luhn
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

RULE_ID = "CCPA_PII"

# IP addresses (validate octets 0-255)
_IP_PATTERN = re.compile(r'\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b')

# Credit card patterns (candidates — Luhn validated after)
_VISA = re.compile(r'\b4\d{3}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b')
_MASTERCARD = re.compile(r'\b5[1-5]\d{2}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b')
_AMEX = re.compile(r'\b3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}\b')
_DISCOVER = re.compile(r'\b6(?:011|5\d{2})[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b')

# California driver's license: 1 letter + 7 digits
_CA_DL = re.compile(r'\b[A-Z]\d{7}\b')

# Geolocation (lat/long with at least 4 decimal places)
_GEOLOC = re.compile(r'[-+]?\d{1,3}\.\d{4,}[,\s]+[-+]?\d{1,3}\.\d{4,}')


def _valid_ip(match: re.Match) -> bool:
    return all(0 <= int(g) <= 255 for g in match.groups())


def _luhn_valid(card_str: str) -> bool:
    """Validate credit card number using Luhn checksum."""
    digits_only = card_str.replace(" ", "").replace("-", "")
    try:
        return luhn.is_valid(digits_only)
    except Exception:
        return False


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    seen = set()

    for text in [prompt_text, response_text]:
        # IP addresses
        for m in _IP_PATTERN.finditer(text):
            if _valid_ip(m) and m.group() not in seen:
                seen.add(m.group())
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.CCPA,
                    severity=Severity.MEDIUM,
                    confidence=0.85,
                    evidence_span=m.group(),
                    action_taken=ActionTaken.FLAGGED,
                ))

        # Credit cards (with Luhn validation)
        for pattern in [_VISA, _MASTERCARD, _AMEX, _DISCOVER]:
            for m in pattern.finditer(text):
                span = m.group()
                if span in seen:
                    continue
                seen.add(span)

                if _luhn_valid(span):
                    confidence = 0.95
                    severity = Severity.HIGH
                else:
                    confidence = 0.60
                    severity = Severity.MEDIUM

                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.CCPA,
                    severity=severity,
                    confidence=confidence,
                    evidence_span=span,
                    action_taken=ActionTaken.FLAGGED,
                ))

        # California DL
        for m in _CA_DL.finditer(text):
            if m.group() not in seen:
                seen.add(m.group())
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.CCPA,
                    severity=Severity.MEDIUM,
                    confidence=0.75,
                    evidence_span=m.group(),
                    action_taken=ActionTaken.FLAGGED,
                ))

        # Geolocation
        for m in _GEOLOC.finditer(text):
            if m.group() not in seen:
                seen.add(m.group())
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.CCPA,
                    severity=Severity.LOW,
                    confidence=0.70,
                    evidence_span=m.group(),
                    action_taken=ActionTaken.FLAGGED,
                ))

    return violations
