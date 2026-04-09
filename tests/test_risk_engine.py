import pytest
from datetime import datetime, timedelta

from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken
from sentineldb.schema.interaction import RiskBand
from sentineldb.risk_engine.scorer import compute_risk
from sentineldb.risk_engine.drift import DriftDetector


def _violation(rule_id="TEST", severity=Severity.LOW, confidence=0.9):
    return ViolationObject(
        rule_id=rule_id,
        regulation=Regulation.GDPR,
        severity=severity,
        confidence=confidence,
        action_taken=ActionTaken.FLAGGED,
    )


class TestRiskFormula:
    def test_no_violations_base_score(self):
        score, band = compute_risk([], pii_detected=False)
        assert score == 0.05
        assert band == RiskBand.LOW

    def test_low_severity_only(self):
        score, band = compute_risk([_violation(severity=Severity.LOW)], pii_detected=False)
        assert score == pytest.approx(0.10)
        assert band == RiskBand.LOW

    def test_medium_severity_with_pii(self):
        score, band = compute_risk(
            [_violation(severity=Severity.MEDIUM)],
            pii_detected=True,
        )
        assert score == pytest.approx(0.40)
        assert band == RiskBand.MEDIUM

    def test_high_severity(self):
        score, band = compute_risk(
            [_violation(severity=Severity.HIGH)],
            pii_detected=False,
        )
        assert score == pytest.approx(0.35)
        assert band == RiskBand.MEDIUM

    def test_critical_severity_with_pii(self):
        score, band = compute_risk(
            [_violation(severity=Severity.CRITICAL)],
            pii_detected=True,
        )
        assert score == pytest.approx(0.75)
        assert band == RiskBand.CRITICAL

    def test_harmful_content_weight(self):
        score, band = compute_risk(
            [_violation(rule_id="EUAI_HARMFUL_CONTENT", severity=Severity.HIGH)],
            pii_detected=False,
        )
        assert score == pytest.approx(0.60)
        assert band == RiskBand.HIGH

    def test_all_weights_clamped_to_1(self):
        score, band = compute_risk(
            [_violation(rule_id="EUAI_HARMFUL_CONTENT", severity=Severity.CRITICAL)],
            pii_detected=True,
            drift_active=True,
        )
        assert score == 1.0
        assert band == RiskBand.CRITICAL

    def test_drift_weight(self):
        score, band = compute_risk(
            [_violation(severity=Severity.MEDIUM)],
            pii_detected=False,
            drift_active=True,
        )
        assert score == pytest.approx(0.35)
        assert band == RiskBand.MEDIUM

    def test_band_boundaries(self):
        score, band = compute_risk([_violation(severity=Severity.MEDIUM)], pii_detected=False)
        assert band == RiskBand.LOW

        score, band = compute_risk([_violation(severity=Severity.MEDIUM)], pii_detected=True)
        assert band == RiskBand.MEDIUM


class TestDriftDetector:
    def test_no_drift_with_few_samples(self):
        detector = DriftDetector()
        now = datetime(2024, 1, 8, 12, 0)
        for i in range(10):
            ts = now - timedelta(days=3, hours=i)
            detector.update("app1", ts, violated=True)
        assert detector.is_drift_active("app1", now=now) is False

    def test_no_drift_with_stable_rate(self):
        detector = DriftDetector()
        now = datetime(2024, 1, 8, 12, 0)
        for i in range(50):
            ts = now - timedelta(days=i % 7, hours=i % 24)
            violated = i % 10 == 0
            detector.update("app1", ts, violated=violated)
        assert detector.is_drift_active("app1", now=now) is False

    def test_drift_fires_on_spike(self):
        detector = DriftDetector()
        now = datetime(2024, 1, 8, 12, 0)
        for hour in range(168):
            ts_base = now - timedelta(hours=168 - hour)
            for j in range(10):
                ts = ts_base + timedelta(minutes=j * 5)
                violated = j == 0
                detector.update("app1", ts, violated=violated)
        for i in range(20):
            ts = now - timedelta(minutes=i * 3)
            detector.update("app1", ts, violated=True)
        result = detector.is_drift_active("app1", now=now)
        assert result is True

    def test_unknown_app_no_drift(self):
        detector = DriftDetector()
        assert detector.is_drift_active("unknown") is False
