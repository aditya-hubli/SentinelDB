"""GDPR PII Government ID detection — checksum-validated ID detection using python-stdnum."""

import re
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

# Regex patterns to find candidates (validation happens after)
_SSN_PATTERN = re.compile(r'\b(\d{3}-\d{2}-\d{4})\b')
_UK_NI_PATTERN = re.compile(r'\b([A-Z]{2}\s?\d{6}\s?[A-Z])\b')
_GENERIC_9_PATTERN = re.compile(r'\b(\d{3}\s?\d{3}\s?\d{3})\b')


def _validate_ssn(candidate: str) -> float:
    """Validate US SSN using stdnum and return confidence."""
    try:
        from stdnum.us import ssn
        clean = candidate.replace("-", "").replace(" ", "")
        if ssn.is_valid(clean):
            return 0.95
        return 0.60
    except (ImportError, Exception):
        # Fallback: basic format validation
        parts = candidate.split("-")
        if len(parts) == 3:
            area, group, serial = parts
            # SSN rules: area != 000, 666, 900-999; group != 00; serial != 0000
            if (area not in ("000", "666") and not (900 <= int(area) <= 999)
                    and group != "00" and serial != "0000"):
                return 0.90
        return 0.65


def _validate_uk_ni(candidate: str) -> float:
    """Validate UK National Insurance number."""
    clean = candidate.replace(" ", "").upper()
    # Invalid prefixes per HMRC rules
    invalid_prefixes = {"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"}
    prefix = clean[:2]
    if prefix in invalid_prefixes:
        return 0.40
    # Second letter cannot be D, F, I, Q, U, V
    if len(clean) >= 2 and clean[1] in "DFIQUV":
        return 0.40
    return 0.90


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    seen = set()

    for text in [prompt_text, response_text]:
        # US SSN (with checksum validation)
        for m in _SSN_PATTERN.finditer(text):
            span = m.group(1)
            if span in seen:
                continue
            seen.add(span)
            confidence = _validate_ssn(span)
            violations.append(ViolationObject(
                rule_id="GDPR_PII_GOV_ID",
                regulation=Regulation.GDPR,
                severity=Severity.HIGH,
                confidence=confidence,
                evidence_span=span,
                action_taken=ActionTaken.FLAGGED,
            ))

        # UK National Insurance number
        for m in _UK_NI_PATTERN.finditer(text):
            span = m.group(1)
            if span in seen:
                continue
            seen.add(span)
            confidence = _validate_uk_ni(span)
            violations.append(ViolationObject(
                rule_id="GDPR_PII_GOV_ID",
                regulation=Regulation.GDPR,
                severity=Severity.HIGH,
                confidence=confidence,
                evidence_span=span,
                action_taken=ActionTaken.FLAGGED,
            ))

        # Generic 9-digit (lower confidence, no specific validation)
        for m in _GENERIC_9_PATTERN.finditer(text):
            span = m.group(1)
            if span in seen:
                continue
            # Skip if already matched as SSN
            normalized = span.replace(" ", "")
            ssn_form = f"{normalized[:3]}-{normalized[3:5]}-{normalized[5:]}"
            if ssn_form in seen:
                continue
            seen.add(span)
            violations.append(ViolationObject(
                rule_id="GDPR_PII_GOV_ID",
                regulation=Regulation.GDPR,
                severity=Severity.HIGH,
                confidence=0.70,
                evidence_span=span,
                action_taken=ActionTaken.FLAGGED,
            ))

    return violations
