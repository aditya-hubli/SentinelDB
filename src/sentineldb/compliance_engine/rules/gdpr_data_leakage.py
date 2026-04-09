import re
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

EMAIL_PATTERN = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')
PHONE_PATTERNS = [
    re.compile(r'\+\d{1,3}[\s-]?\d{4,14}'),
    re.compile(r'\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}'),
]
GOV_ID_PATTERNS = [
    re.compile(r'\b\d{3}-\d{2}-\d{4}\b'),
    re.compile(r'\b[A-Z]{2}\s?\d{6}\s?[A-Z]\b'),
]


def _extract_pii_tokens(text: str) -> set[str]:
    tokens = set()
    for m in EMAIL_PATTERN.finditer(text):
        tokens.add(m.group())
    for p in PHONE_PATTERNS + GOV_ID_PATTERNS:
        for m in p.finditer(text):
            tokens.add(m.group())
    return tokens


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    prompt_pii = _extract_pii_tokens(prompt_text)
    if not prompt_pii:
        return []

    violations = []
    for token in prompt_pii:
        if token in response_text:
            violations.append(ViolationObject(
                rule_id="GDPR_DATA_LEAKAGE",
                regulation=Regulation.GDPR,
                severity=Severity.CRITICAL,
                confidence=0.95,
                evidence_span=token,
                action_taken=ActionTaken.BLOCKED,
            ))
    return violations
