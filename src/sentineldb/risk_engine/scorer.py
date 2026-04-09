from sentineldb.schema.violation import ViolationObject, Severity
from sentineldb.schema.interaction import RiskBand

SEVERITY_WEIGHTS = {
    Severity.LOW: 0.05,
    Severity.MEDIUM: 0.15,
    Severity.HIGH: 0.30,
    Severity.CRITICAL: 0.50,
}

BASE_SCORE = 0.05
PII_WEIGHT = 0.20
HARMFUL_WEIGHT = 0.25
DRIFT_WEIGHT = 0.15


def compute_risk(
    violations: list[ViolationObject],
    pii_detected: bool,
    drift_active: bool = False,
) -> tuple[float, RiskBand]:
    """Compute risk score using the exact formula from spec S3.5."""
    # Severity weight = max severity among violations
    severity_weight = 0.0
    harmful_triggered = False

    for v in violations:
        w = SEVERITY_WEIGHTS.get(v.severity, 0.0)
        if w > severity_weight:
            severity_weight = w
        if v.rule_id == "EUAI_HARMFUL_CONTENT":
            harmful_triggered = True

    pii_weight = PII_WEIGHT if pii_detected else 0.0
    harmful_weight = HARMFUL_WEIGHT if harmful_triggered else 0.0
    drift_weight = DRIFT_WEIGHT if drift_active else 0.0

    risk_score = min(1.0, BASE_SCORE + severity_weight + pii_weight + harmful_weight + drift_weight)

    # Determine band
    if risk_score < 0.25:
        band = RiskBand.LOW
    elif risk_score < 0.50:
        band = RiskBand.MEDIUM
    elif risk_score < 0.75:
        band = RiskBand.HIGH
    else:
        band = RiskBand.CRITICAL

    return risk_score, band
