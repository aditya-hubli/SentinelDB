"""Tests for the NER-based PII detection rule (requires presidio-analyzer)."""

import pytest
from sentineldb.compliance_engine.rules.gdpr_pii_ner import check, PRESIDIO_AVAILABLE

pytestmark = pytest.mark.skipif(
    not PRESIDIO_AVAILABLE,
    reason="presidio-analyzer not installed",
)


class TestPersonDetection:
    def test_detects_person_name(self):
        violations = check("John Smith lives in town", "")
        assert any(v.evidence_span == "John Smith" for v in violations)

    def test_person_severity_is_medium(self):
        violations = check("Please contact Sarah Johnson", "")
        person_vs = [v for v in violations if "Sarah" in v.evidence_span or "Johnson" in v.evidence_span]
        assert all(v.severity.value == "medium" for v in person_vs)


class TestLocationDetection:
    def test_detects_location(self):
        violations = check("I traveled to New York last week", "")
        location_vs = [v for v in violations if "New York" in v.evidence_span]
        assert len(location_vs) >= 1


class TestCreditCardDetection:
    def test_detects_credit_card(self):
        violations = check("Card number: 4111 1111 1111 1111", "")
        cc_vs = [v for v in violations if v.severity.value == "high"]
        assert len(cc_vs) >= 1


class TestRuleMetadata:
    def test_rule_id(self):
        violations = check("John Smith from London", "")
        assert all(v.rule_id == "GDPR_PII_NER" for v in violations)

    def test_regulation_is_gdpr(self):
        violations = check("John Smith from London", "")
        assert all(v.regulation.value == "GDPR" for v in violations)

    def test_confidence_above_threshold(self):
        violations = check("Contact John Smith at his office", "")
        assert all(v.confidence >= 0.60 for v in violations)


class TestCleanInput:
    def test_no_pii(self):
        violations = check("The weather is sunny today", "Yes it is nice")
        # Filter out any low-confidence noise
        real_violations = [v for v in violations if v.confidence >= 0.7]
        assert len(real_violations) == 0


class TestDeduplication:
    def test_same_span_not_repeated(self):
        violations = check("John Smith said hello", "John Smith replied")
        john_violations = [v for v in violations if "John Smith" in v.evidence_span]
        assert len(john_violations) == 1


class TestFallback:
    def test_empty_text(self):
        violations = check("", "")
        assert violations == []

    def test_response_text_scanned(self):
        violations = check("Hi", "My name is Michael Jordan and I live in Chicago")
        assert len(violations) >= 1
