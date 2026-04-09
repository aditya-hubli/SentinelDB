"""Tests for CCPA_PII and HIPAA_PHI rules."""

import pytest
from sentineldb.compliance_engine.rules.ccpa_pii import check as ccpa_check
from sentineldb.compliance_engine.rules.hipaa_phi import check as hipaa_check


class TestCCPAIPAddress:
    def test_valid_ip(self):
        violations = ccpa_check("Server at 192.168.1.100", "")
        assert any(v.evidence_span == "192.168.1.100" for v in violations)

    def test_invalid_ip_octet(self):
        violations = ccpa_check("Address 999.999.999.999", "")
        ip_violations = [v for v in violations if "." in v.evidence_span and v.evidence_span[0].isdigit()]
        assert len(ip_violations) == 0

    def test_loopback_ip(self):
        violations = ccpa_check("localhost 127.0.0.1", "")
        assert any(v.evidence_span == "127.0.0.1" for v in violations)


class TestCCPACreditCard:
    def test_visa(self):
        violations = ccpa_check("Card: 4111 1111 1111 1111", "")
        assert len(violations) >= 1
        assert any(v.severity.value == "high" for v in violations)

    def test_mastercard(self):
        violations = ccpa_check("MC: 5500 0000 0000 0004", "")
        assert len(violations) >= 1

    def test_amex(self):
        violations = ccpa_check("Amex: 3782 822463 10005", "")
        assert len(violations) >= 1


class TestCCPACaliforniaDL:
    def test_ca_drivers_license(self):
        violations = ccpa_check("DL: A1234567", "")
        assert any(v.evidence_span == "A1234567" for v in violations)


class TestCCPAGeolocation:
    def test_lat_long(self):
        violations = ccpa_check("Location: 37.7749, -122.4194", "")
        assert len(violations) >= 1


class TestCCPAClean:
    def test_no_pii(self):
        violations = ccpa_check("Hello world", "Goodbye world")
        assert len(violations) == 0


class TestHIPAAMRN:
    def test_mrn_detection(self):
        violations = hipaa_check("MRN: 12345678", "")
        assert len(violations) >= 1
        assert any(v.rule_id == "HIPAA_PHI" for v in violations)

    def test_mrn_hash_format(self):
        violations = hipaa_check("MRN#1234567890", "")
        assert len(violations) >= 1


class TestHIPAAHealthID:
    def test_member_id(self):
        violations = hipaa_check("Member ID: ABC1234567", "")
        assert len(violations) >= 1

    def test_plan_id(self):
        violations = hipaa_check("Plan ID: XYZ9876543", "")
        assert len(violations) >= 1


class TestHIPAADOB:
    def test_date_of_birth(self):
        violations = hipaa_check("DOB: 01/15/1990", "")
        assert len(violations) >= 1

    def test_born_on(self):
        violations = hipaa_check("Patient born on 03-22-1985", "")
        assert len(violations) >= 1


class TestHIPAAICD10:
    def test_icd10_with_context(self):
        violations = hipaa_check("Diagnosis code E11.9 for the patient", "")
        assert any(v.evidence_span == "E11" or "E11" in v.evidence_span for v in violations)

    def test_icd10_without_context(self):
        violations = hipaa_check("Code A12 in module X", "")
        # Should not flag without medical context
        icd_violations = [v for v in violations if v.evidence_span.startswith(("A", "B", "C", "E"))]
        assert len(icd_violations) == 0


class TestHIPAAPrescription:
    def test_rx_with_phi(self):
        violations = hipaa_check("Prescribed 20mg tablet for patient MRN: 12345678", "")
        assert any("prescription" in v.evidence_span for v in violations)


class TestHIPAAClean:
    def test_no_phi(self):
        violations = hipaa_check("The weather is nice", "Indeed it is")
        assert len(violations) == 0
