"""Tests for GDPR_PII_INTERNATIONAL rule."""

import pytest
from sentineldb.compliance_engine.rules.gdpr_pii_international import check


class TestFrenchINSEE:
    def test_french_ssn(self):
        violations = check("INSEE: 1 85 12 75 108 042 19", "")
        assert any(v.rule_id == "GDPR_PII_INTERNATIONAL" for v in violations)


class TestItalianCF:
    def test_codice_fiscale(self):
        violations = check("CF: RSSMRA85M01H501Z", "")
        assert any("RSSMRA85M01H501Z" in v.evidence_span for v in violations)


class TestSpanishDNI:
    def test_dni(self):
        violations = check("DNI: 12345678Z", "")
        assert any("12345678Z" in v.evidence_span for v in violations)

    def test_nie(self):
        violations = check("NIE: X1234567L", "")
        assert any("X1234567L" in v.evidence_span for v in violations)


class TestIBAN:
    def test_german_iban(self):
        violations = check("IBAN: DE89 3704 0044 0532 0130 00", "")
        assert len(violations) >= 1

    def test_french_iban(self):
        violations = check("IBAN: FR76 3000 6000 0112 3456 7890 189", "")
        assert len(violations) >= 1


class TestEUPhones:
    def test_german_phone(self):
        violations = check("Call +49 170 1234567", "")
        assert len(violations) >= 1

    def test_french_phone(self):
        violations = check("Tel: +33 6 12 34 56 78", "")
        assert len(violations) >= 1

    def test_indian_phone(self):
        violations = check("Mobile: +91 98765 43210", "")
        assert len(violations) >= 1


class TestPassport:
    def test_passport_number(self):
        violations = check("Passport: AB1234567", "")
        assert len(violations) >= 1
        assert any("passport" in v.evidence_span.lower() for v in violations)


class TestClean:
    def test_no_international_pii(self):
        violations = check("Hello from Berlin", "Greetings!")
        assert len(violations) == 0

    def test_short_numbers_not_flagged(self):
        violations = check("Order 12345", "Confirmed")
        assert len(violations) == 0
