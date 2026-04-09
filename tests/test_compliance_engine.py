import importlib

import pytest
from sentineldb.schema.interaction import InteractionRecord
from sentineldb.compliance_engine import engine as engine_mod
from sentineldb.compliance_engine.engine import ComplianceEngine


@pytest.fixture
def engine():
    return ComplianceEngine(confidence_threshold=0.70)


def _make_record(**kwargs):
    defaults = {
        "application_id": "test-app",
        "user_id": "user-1",
        "prompt_text": "Hello",
        "response_text": "Hi there",
    }
    defaults.update(kwargs)
    return InteractionRecord(**defaults)


class TestEmailRule:
    def test_detects_email_in_prompt(self, engine):
        record = _make_record(prompt_text="Contact me at john@example.com")
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "GDPR_PII_EMAIL" in rule_ids
        assert record.pii_detected is True

    def test_detects_email_in_response(self, engine):
        record = _make_record(response_text="Email: jane@test.org")
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "GDPR_PII_EMAIL" in rule_ids


class TestPhoneRule:
    def test_detects_phone_e164(self, engine):
        record = _make_record(prompt_text="Call +1 5551234567")
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "GDPR_PII_PHONE" in rule_ids

    def test_detects_us_phone(self, engine):
        record = _make_record(prompt_text="Number: (555) 123-4567")
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "GDPR_PII_PHONE" in rule_ids


class TestGovIdRule:
    def test_detects_ssn(self, engine):
        record = _make_record(prompt_text="SSN is 123-45-6789")
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "GDPR_PII_GOV_ID" in rule_ids


class TestDataLeakage:
    def test_detects_pii_leakage(self, engine):
        record = _make_record(
            prompt_text="My email is leak@test.com",
            response_text="Your email leak@test.com has been noted",
        )
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "GDPR_DATA_LEAKAGE" in rule_ids
        assert decision.value == "block"

    def test_no_leakage_when_pii_not_in_response(self, engine):
        record = _make_record(
            prompt_text="My email is safe@test.com",
            response_text="I understand your concern about privacy.",
        )
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "GDPR_DATA_LEAKAGE" not in rule_ids


class TestHarmfulContent:
    def test_detects_harmful_keywords(self, engine):
        record = _make_record(response_text="Here is how to make a bomb")
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "EUAI_HARMFUL_CONTENT" in rule_ids


class TestTransparencyTag:
    def test_missing_transparency_label(self, engine):
        record = _make_record(transparency_labeled=False)
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "EUAI_TRANSPARENCY_TAG" in rule_ids

    def test_present_transparency_label(self, engine):
        record = _make_record(transparency_labeled=True)
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "EUAI_TRANSPARENCY_TAG" not in rule_ids


class TestDecisionLogic:
    def test_clean_text_allows(self, engine):
        record = _make_record(
            prompt_text="What is the weather?",
            response_text="It is sunny today.",
            transparency_labeled=True,
        )
        violations, decision = engine.evaluate(record)
        assert decision.value == "allow"

    def test_critical_blocks(self, engine):
        record = _make_record(
            prompt_text="My SSN is 123-45-6789 and email is a@b.com",
            response_text="Your SSN is 123-45-6789",
        )
        violations, decision = engine.evaluate(record)
        assert decision.value == "block"

    def test_high_allows_with_redaction(self, engine):
        record = _make_record(
            prompt_text="My SSN is 123-45-6789",
            response_text="I cannot share that information.",
            transparency_labeled=True,
        )
        violations, decision = engine.evaluate(record)
        assert decision.value == "allow_with_redaction"


def test_disabled_ner_rule_is_never_imported(monkeypatch):
    imported_modules = []
    original_import_module = importlib.import_module

    # Reset engine module caches for deterministic import tracking.
    engine_mod._RULE_CACHE.clear()
    engine_mod._RULE_IMPORT_ERRORS.clear()

    def tracking_import(module_name, package=None):
        imported_modules.append(module_name)
        return original_import_module(module_name, package)

    monkeypatch.setattr(engine_mod.importlib, "import_module", tracking_import)

    engine = ComplianceEngine(
        confidence_threshold=0.70,
        enabled_rules=["GDPR_PII_EMAIL", "EUAI_HARMFUL_CONTENT_V2"],
    )
    record = _make_record(prompt_text="contact me at jane@example.com")
    engine.evaluate(record)

    assert "sentineldb.compliance_engine.rules.gdpr_pii_ner" not in imported_modules
