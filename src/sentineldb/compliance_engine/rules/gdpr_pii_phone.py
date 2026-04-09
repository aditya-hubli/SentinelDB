"""GDPR PII Phone detection — Google libphonenumber + regex fallback."""

import re
import phonenumbers
from phonenumbers import PhoneNumberMatcher
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

# Regex fallbacks for patterns PhoneNumberMatcher may skip (e.g. fictional numbers)
_FALLBACK_PATTERNS = [
    re.compile(r'\+\d{1,3}[\s-]?\d{4,14}'),       # E.164-like
    re.compile(r'\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}'),  # US format
]

# Default regions for PhoneNumberMatcher
_DEFAULT_REGIONS = ["US", "GB", "DE", "FR", "IN"]


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    seen = set()

    for text in [prompt_text, response_text]:
        # Phase 1: libphonenumber matcher (high-quality detection)
        for region in _DEFAULT_REGIONS:
            for match in PhoneNumberMatcher(text, region):
                raw = match.raw_string
                if raw in seen:
                    continue
                seen.add(raw)

                number = match.number
                if phonenumbers.is_valid_number(number):
                    confidence = 0.95
                else:
                    confidence = 0.80

                violations.append(ViolationObject(
                    rule_id="GDPR_PII_PHONE",
                    regulation=Regulation.GDPR,
                    severity=Severity.MEDIUM,
                    confidence=confidence,
                    evidence_span=raw,
                    action_taken=ActionTaken.FLAGGED,
                ))

        # Phase 2: Regex fallback for patterns the matcher skips
        for pattern in _FALLBACK_PATTERNS:
            for m in pattern.finditer(text):
                raw = m.group()
                if raw in seen:
                    continue

                # Try to parse and validate with phonenumbers
                try:
                    parsed = phonenumbers.parse(raw, "US")
                    if phonenumbers.is_valid_number(parsed):
                        confidence = 0.95
                    elif phonenumbers.is_possible_number(parsed):
                        confidence = 0.80
                    else:
                        confidence = 0.70
                except phonenumbers.NumberParseException:
                    confidence = 0.70

                seen.add(raw)
                violations.append(ViolationObject(
                    rule_id="GDPR_PII_PHONE",
                    regulation=Regulation.GDPR,
                    severity=Severity.MEDIUM,
                    confidence=confidence,
                    evidence_span=raw,
                    action_taken=ActionTaken.FLAGGED,
                ))

    return violations
