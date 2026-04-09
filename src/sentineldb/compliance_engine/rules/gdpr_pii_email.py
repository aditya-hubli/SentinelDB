"""GDPR PII Email detection — RFC-validated email detection using email-validator."""

import re
from email_validator import validate_email, EmailNotValidError
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

# Broad regex to find email-like patterns; validation happens after
_EMAIL_CANDIDATE = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}')


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    seen = set()

    for text in [prompt_text, response_text]:
        for match in _EMAIL_CANDIDATE.finditer(text):
            email = match.group()
            if email in seen:
                continue
            seen.add(email)

            # Validate with email-validator (syntax only, no DNS)
            try:
                validate_email(email, check_deliverability=False)
                confidence = 0.95
            except EmailNotValidError:
                confidence = 0.60

            violations.append(ViolationObject(
                rule_id="GDPR_PII_EMAIL",
                regulation=Regulation.GDPR,
                severity=Severity.MEDIUM,
                confidence=confidence,
                evidence_span=email,
                action_taken=ActionTaken.FLAGGED,
            ))

    return violations
