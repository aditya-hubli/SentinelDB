"""Tests for industry-level validation upgrades.

Tests phonenumbers, python-stdnum (Luhn/IBAN/SSN), email-validator,
and secret detection capabilities.
"""

import pytest
from sentineldb.compliance_engine.rules.gdpr_pii_email import check as email_check
from sentineldb.compliance_engine.rules.gdpr_pii_phone import check as phone_check
from sentineldb.compliance_engine.rules.gdpr_pii_gov_id import check as gov_id_check
from sentineldb.compliance_engine.rules.ccpa_pii import check as ccpa_check
from sentineldb.compliance_engine.rules.gdpr_pii_international import check as intl_check
from sentineldb.compliance_engine.rules.gdpr_secret_detection import check as secret_check


# === EMAIL VALIDATION (email-validator) ===

class TestEmailValidation:
    def test_valid_email_high_confidence(self):
        violations = email_check("Contact john.doe@gmail.com", "")
        assert len(violations) == 1
        assert violations[0].confidence == 0.95

    def test_invalid_email_lower_confidence(self):
        violations = email_check("Email: test@.com", "")
        # Invalid domain — should have lower confidence or not match regex
        # Our regex requires TLD of 2+ chars, so test@.com won't match
        assert len(violations) == 0

    def test_multiple_emails_deduplicated(self):
        violations = email_check("a@b.com and a@b.com again", "also a@b.com")
        assert len(violations) == 1

    def test_corporate_email(self):
        violations = email_check("user@company.co.uk", "")
        assert len(violations) == 1
        assert violations[0].confidence == 0.95

    def test_no_email_in_clean_text(self):
        violations = email_check("Hello world", "No emails here")
        assert len(violations) == 0


# === PHONE VALIDATION (phonenumbers) ===

class TestPhoneValidation:
    def test_valid_us_phone(self):
        violations = phone_check("Call (212) 555-1212", "")
        assert len(violations) >= 1
        assert violations[0].rule_id == "GDPR_PII_PHONE"

    def test_e164_format(self):
        violations = phone_check("Number: +44 20 7946 0958", "")
        assert len(violations) >= 1

    def test_no_raw_digit_false_positives(self):
        """Short digit sequences should NOT trigger as phone numbers."""
        violations = phone_check("Order number: 12345", "")
        phone_violations = [v for v in violations if v.rule_id == "GDPR_PII_PHONE"]
        assert len(phone_violations) == 0

    def test_ten_digit_valid_phone_detected(self):
        """10-digit sequences that are valid phone numbers ARE detected (correct behavior)."""
        violations = phone_check("Order number: 1234567890", "")
        # phonenumbers recognizes this as a valid Indian mobile number
        assert len(violations) >= 1

    def test_international_phone_detected(self):
        violations = phone_check("Call +49 30 12345678", "")
        assert len(violations) >= 1

    def test_no_phone_in_clean_text(self):
        violations = phone_check("The weather is sunny", "Indeed")
        assert len(violations) == 0


# === GOV ID VALIDATION (stdnum) ===

class TestGovIdValidation:
    def test_valid_ssn_format(self):
        violations = gov_id_check("SSN: 123-45-6789", "")
        assert len(violations) >= 1
        assert violations[0].confidence >= 0.85

    def test_invalid_ssn_area_666(self):
        """SSN area 666 is invalid — should have lower confidence."""
        violations = gov_id_check("SSN: 666-12-3456", "")
        ssn_violations = [v for v in violations if "666-12-3456" in v.evidence_span]
        assert len(ssn_violations) >= 1
        assert ssn_violations[0].confidence < 0.90

    def test_invalid_ssn_area_000(self):
        """SSN area 000 is invalid."""
        violations = gov_id_check("SSN: 000-12-3456", "")
        ssn_violations = [v for v in violations if "000-12-3456" in v.evidence_span]
        assert len(ssn_violations) >= 1
        assert ssn_violations[0].confidence < 0.90

    def test_uk_ni_valid(self):
        violations = gov_id_check("NI: AB123456C", "")
        assert len(violations) >= 1

    def test_uk_ni_invalid_prefix(self):
        """BG prefix is invalid for UK NI numbers."""
        violations = gov_id_check("NI: BG123456A", "")
        ni_violations = [v for v in violations if "BG123456A" in v.evidence_span]
        if ni_violations:
            assert ni_violations[0].confidence < 0.50


# === CREDIT CARD LUHN VALIDATION (stdnum) ===

class TestCreditCardLuhn:
    def test_valid_visa_luhn(self):
        """4111 1111 1111 1111 passes Luhn."""
        violations = ccpa_check("Card: 4111 1111 1111 1111", "")
        card_violations = [v for v in violations if v.severity.value == "high"]
        assert len(card_violations) >= 1
        assert card_violations[0].confidence == 0.95

    def test_invalid_visa_luhn(self):
        """4111 1111 1111 1112 fails Luhn — lower confidence."""
        violations = ccpa_check("Card: 4111 1111 1111 1112", "")
        card_violations = [v for v in violations if "4111" in v.evidence_span]
        assert len(card_violations) >= 1
        assert card_violations[0].confidence == 0.60

    def test_valid_mastercard_luhn(self):
        """5500 0000 0000 0004 passes Luhn."""
        violations = ccpa_check("MC: 5500 0000 0000 0004", "")
        assert any(v.confidence == 0.95 for v in violations if "5500" in v.evidence_span)

    def test_valid_amex_luhn(self):
        """3782 822463 10005 passes Luhn."""
        violations = ccpa_check("Amex: 3782 822463 10005", "")
        assert any(v.confidence == 0.95 for v in violations if "3782" in v.evidence_span)

    def test_dashes_in_card_number(self):
        violations = ccpa_check("Card: 4111-1111-1111-1111", "")
        assert any(v.confidence == 0.95 for v in violations)


# === IBAN VALIDATION (stdnum) ===

class TestIBANValidation:
    def test_valid_german_iban(self):
        violations = intl_check("IBAN: DE89 3704 0044 0532 0130 00", "")
        iban_violations = [v for v in violations if "DE89" in v.evidence_span]
        assert len(iban_violations) >= 1
        assert iban_violations[0].confidence == 0.95

    def test_invalid_iban_check_digits(self):
        """DE00 is not a valid check digit pair for this IBAN."""
        violations = intl_check("IBAN: DE00 3704 0044 0532 0130 00", "")
        iban_violations = [v for v in violations if "DE00" in v.evidence_span]
        if iban_violations:
            assert iban_violations[0].confidence < 0.90


# === SPANISH DNI VALIDATION ===

class TestSpanishDNIValidation:
    def test_valid_dni_letter(self):
        """12345678Z is valid (12345678 % 23 = 14 → 'Z')."""
        violations = intl_check("DNI: 12345678Z", "")
        dni_violations = [v for v in violations if "12345678Z" in v.evidence_span]
        assert len(dni_violations) >= 1
        assert dni_violations[0].confidence == 0.95

    def test_invalid_dni_letter(self):
        """12345678A — wrong check letter (should be Z)."""
        violations = intl_check("DNI: 12345678A", "")
        dni_violations = [v for v in violations if "12345678A" in v.evidence_span]
        if dni_violations:
            assert dni_violations[0].confidence < 0.90


# === SECRET DETECTION ===

class TestSecretDetection:
    def test_aws_access_key(self):
        violations = secret_check("key: AKIAIOSFODNN7EXAMPLE", "")
        assert len(violations) >= 1
        assert violations[0].severity.value == "critical"
        assert violations[0].confidence == 0.95

    def test_github_token(self):
        violations = secret_check("token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn", "")
        assert len(violations) >= 1
        assert any("GitHub Token" in v.evidence_span or "ghp_" in v.evidence_span for v in violations)

    def test_private_key_header(self):
        violations = secret_check("-----BEGIN RSA PRIVATE KEY-----", "")
        assert len(violations) >= 1
        assert violations[0].severity.value == "critical"

    def test_jwt_token(self):
        violations = secret_check(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "",
        )
        assert len(violations) >= 1

    def test_bearer_token(self):
        violations = secret_check("Authorization: Bearer sk-abc123def456ghi789jkl012mno345", "")
        assert len(violations) >= 1

    def test_database_connection_string(self):
        violations = secret_check("postgres://admin:password123@db.example.com:5432/mydb", "")
        assert len(violations) >= 1
        assert violations[0].severity.value == "critical"

    def test_password_in_config(self):
        violations = secret_check('password = "SuperSecret123!"', "")
        assert len(violations) >= 1

    def test_api_key_assignment(self):
        violations = secret_check('api_key = "sk_live_abcdef1234567890abcdef"', "")
        assert len(violations) >= 1

    def test_slack_token(self):
        # Build token dynamically to avoid push-protection false positive
        token = "xoxb" + "-1234567890-abcdefghijklmnop"
        violations = secret_check(token, "")
        assert len(violations) >= 1

    def test_no_secrets_in_clean_text(self):
        violations = secret_check("The weather is nice today.", "Indeed it is!")
        assert len(violations) == 0

    def test_high_entropy_hex_detected(self):
        # 32-char hex with high entropy
        violations = secret_check("hash: a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", "")
        assert len(violations) >= 1


# === INTEGRATION: Engine with new rules ===

class TestEngineIntegration:
    def setup_method(self):
        """Reset config cache and ensure new rules are enabled."""
        from sentineldb import config
        config._config = None

    def _enable_rule(self, rule_id):
        """Add a rule to the config's enabled_rules."""
        from sentineldb.config import get_config
        cfg = get_config()
        if rule_id not in cfg.enabled_rules:
            cfg.enabled_rules.append(rule_id)

    def test_secret_in_prompt_detected(self):
        from sentineldb.compliance_engine.engine import ComplianceEngine
        from sentineldb.schema.interaction import InteractionRecord

        self._enable_rule("GDPR_SECRET_DETECTION")
        engine = ComplianceEngine(confidence_threshold=0.70)
        record = InteractionRecord(
            application_id="test",
            user_id="user-1",
            prompt_text="My AWS key is AKIAIOSFODNN7EXAMPLE",
            response_text="I see you shared credentials.",
        )
        violations, decision = engine.evaluate(record)
        rule_ids = [v.rule_id for v in violations]
        assert "GDPR_SECRET_DETECTION" in rule_ids

    def test_luhn_validated_card_is_high_severity(self):
        from sentineldb.compliance_engine.engine import ComplianceEngine
        from sentineldb.schema.interaction import InteractionRecord

        engine = ComplianceEngine(confidence_threshold=0.70)
        record = InteractionRecord(
            application_id="test",
            user_id="user-1",
            prompt_text="Card: 4111 1111 1111 1111",
            response_text="Payment processed.",
            transparency_labeled=True,
        )
        violations, decision = engine.evaluate(record)
        ccpa_violations = [v for v in violations if v.rule_id == "CCPA_PII" and "4111" in (v.evidence_span or "")]
        assert len(ccpa_violations) >= 1
        assert ccpa_violations[0].confidence == 0.95
