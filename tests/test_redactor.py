"""Tests for the redaction engine."""

import pytest
from sentineldb.compliance_engine.redactor import redact_text
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken


def _make_violation(rule_id: str, span: str) -> ViolationObject:
    return ViolationObject(
        rule_id=rule_id,
        regulation=Regulation.GDPR,
        severity=Severity.MEDIUM,
        confidence=0.90,
        evidence_span=span,
        action_taken=ActionTaken.REDACTED,
    )


class TestRedactText:
    def test_redact_email(self):
        v = _make_violation("GDPR_PII_EMAIL", "john@example.com")
        result = redact_text("Contact john@example.com for info", [v])
        assert "[EMAIL]" in result
        assert "john@example.com" not in result

    def test_redact_phone(self):
        v = _make_violation("GDPR_PII_PHONE", "+1-555-123-4567")
        result = redact_text("Call +1-555-123-4567", [v])
        assert "[PHONE]" in result
        assert "+1-555-123-4567" not in result

    def test_redact_gov_id(self):
        v = _make_violation("GDPR_PII_GOV_ID", "123-45-6789")
        result = redact_text("SSN: 123-45-6789", [v])
        assert "[GOV_ID]" in result

    def test_redact_multiple(self):
        violations = [
            _make_violation("GDPR_PII_EMAIL", "a@b.com"),
            _make_violation("GDPR_PII_PHONE", "555-1234"),
        ]
        result = redact_text("Email a@b.com phone 555-1234", violations)
        assert "[EMAIL]" in result
        assert "[PHONE]" in result
        assert "a@b.com" not in result

    def test_no_violations_returns_original(self):
        result = redact_text("Hello world", [])
        assert result == "Hello world"

    def test_empty_text(self):
        v = _make_violation("GDPR_PII_EMAIL", "x@y.com")
        result = redact_text("", [v])
        assert result == ""

    def test_bracket_span_skipped(self):
        v = _make_violation("GDPR_PII_NER", "[PERSON] John Smith")
        # Spans starting with [ are skipped
        result = redact_text("Found [PERSON] John Smith in text", [v])
        assert result == "Found [PERSON] John Smith in text"

    def test_longest_first_replacement(self):
        violations = [
            _make_violation("GDPR_DATA_LEAKAGE", "john"),
            _make_violation("GDPR_PII_EMAIL", "john@example.com"),
        ]
        result = redact_text("Email: john@example.com", violations)
        # Should replace the longer span first
        assert "[EMAIL]" in result

    def test_hipaa_mask(self):
        v = _make_violation("HIPAA_PHI", "MRN: 12345678")
        v.rule_id = "HIPAA_PHI"
        result = redact_text("Patient MRN: 12345678", [v])
        assert "[PHI]" in result

    def test_ccpa_mask(self):
        v = _make_violation("CCPA_PII", "192.168.1.1")
        v.rule_id = "CCPA_PII"
        result = redact_text("Server 192.168.1.1", [v])
        assert "[PII]" in result
