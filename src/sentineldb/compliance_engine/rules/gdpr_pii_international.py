"""International PII detection — European and global ID/phone formats.

Uses python-stdnum for IBAN validation and phonenumbers for EU phone validation.
"""

import re
import phonenumbers
from phonenumbers import PhoneNumberMatcher
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

RULE_ID = "GDPR_PII_INTERNATIONAL"

# French INSEE/SSN: 15 digits starting with 1 or 2
_FRENCH_INSEE = re.compile(r'\b[12]\s?\d{2}\s?\d{2}\s?\d{2}\s?\d{3}\s?\d{3}\s?\d{2}\b')

# Italian Codice Fiscale: 6 letters + 2 digits + 1 letter + 2 digits + 1 letter + 3 digits + 1 letter
_ITALIAN_CF = re.compile(r'\b[A-Z]{6}\d{2}[A-EHLMPR-T]\d{2}[A-Z]\d{3}[A-Z]\b')

# Spanish DNI (8 digits + letter) and NIE (X/Y/Z + 7 digits + letter)
_SPANISH_DNI = re.compile(r'\b\d{8}[A-Z]\b')
_SPANISH_NIE = re.compile(r'\b[XYZ]\d{7}[A-Z]\b')

# IBAN (2 letter country + 2 check digits + up to 30 alphanum)
_IBAN = re.compile(r'\b[A-Z]{2}\d{2}\s?[A-Z0-9]{4}(\s?\d{4}){2,7}\s?\d{1,4}\b')

# Passport (near context keyword)
_PASSPORT = re.compile(r'\bpassport[:\s#]*([A-Z0-9]{6,12})\b', re.IGNORECASE)

# EU phone regions for PhoneNumberMatcher
_EU_REGIONS = ["DE", "FR", "IT", "ES", "NL", "BE", "AT", "CH", "PL", "SE", "IN"]


def _validate_iban(candidate: str) -> float:
    """Validate IBAN using stdnum check digits."""
    try:
        from stdnum import iban
        clean = candidate.replace(" ", "")
        if iban.is_valid(clean):
            return 0.95
        return 0.60
    except (ImportError, Exception):
        return 0.80  # Fallback: format-only confidence


def _validate_spanish_dni(candidate: str) -> float:
    """Validate Spanish DNI letter against number."""
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    number_part = candidate[:-1]
    letter = candidate[-1]
    try:
        expected = letters[int(number_part) % 23]
        return 0.95 if letter == expected else 0.60
    except (ValueError, IndexError):
        return 0.60


def _validate_italian_cf(candidate: str) -> float:
    """Validate Italian Codice Fiscale check character."""
    try:
        from stdnum.it import codicefiscale
        if codicefiscale.is_valid(candidate):
            return 0.95
        return 0.60
    except (ImportError, Exception):
        return 0.80  # Fallback


# Static patterns with validators
_STATIC_PATTERNS = [
    (_FRENCH_INSEE, Severity.HIGH, 0.85, "French INSEE/SSN", None),
    (_ITALIAN_CF, Severity.HIGH, 0.85, "Italian Codice Fiscale", _validate_italian_cf),
    (_SPANISH_DNI, Severity.MEDIUM, 0.85, "Spanish DNI", _validate_spanish_dni),
    (_SPANISH_NIE, Severity.MEDIUM, 0.85, "Spanish NIE", None),
    (_IBAN, Severity.HIGH, 0.90, "IBAN", _validate_iban),
    (_PASSPORT, Severity.HIGH, 0.80, "Passport number", None),
]


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    seen = set()

    for text in [prompt_text, response_text]:
        # Static pattern matches with optional validation
        for pattern, severity, default_confidence, desc, validator in _STATIC_PATTERNS:
            for m in pattern.finditer(text):
                span = m.group()
                if span in seen:
                    continue
                seen.add(span)

                confidence = validator(span) if validator else default_confidence

                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.GDPR,
                    severity=severity,
                    confidence=confidence,
                    evidence_span=span,
                    action_taken=ActionTaken.FLAGGED,
                ))

        # EU phone numbers via libphonenumber
        for region in _EU_REGIONS:
            for match in PhoneNumberMatcher(text, region):
                raw = match.raw_string
                if raw in seen:
                    continue
                seen.add(raw)

                number = match.number
                if phonenumbers.is_valid_number(number):
                    confidence = 0.95
                elif phonenumbers.is_possible_number(number):
                    confidence = 0.80
                else:
                    confidence = 0.60

                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.GDPR,
                    severity=Severity.MEDIUM,
                    confidence=confidence,
                    evidence_span=raw,
                    action_taken=ActionTaken.FLAGGED,
                ))

    return violations
