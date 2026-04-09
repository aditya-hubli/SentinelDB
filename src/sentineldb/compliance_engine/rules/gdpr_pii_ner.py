"""NER-based PII detection using Microsoft Presidio (optional dependency).

Falls back to empty results if presidio-analyzer is not installed.
Install with: pip install presidio-analyzer presidio-anonymizer spacy
Then: python -m spacy download en_core_web_lg
"""

from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

RULE_ID = "GDPR_PII_NER"

try:
    from presidio_analyzer import AnalyzerEngine
    PRESIDIO_AVAILABLE = True
except ImportError:
    PRESIDIO_AVAILABLE = False

_analyzer = None

_ENTITY_SEVERITY = {
    "CREDIT_CARD": Severity.HIGH,
    "IBAN_CODE": Severity.HIGH,
    "US_BANK_NUMBER": Severity.HIGH,
    "PERSON": Severity.MEDIUM,
    "LOCATION": Severity.MEDIUM,
    "IP_ADDRESS": Severity.MEDIUM,
    "DATE_TIME": Severity.LOW,
    "MEDICAL_LICENSE": Severity.MEDIUM,
    "NRP": Severity.LOW,  # nationality/religious/political group
    "URL": Severity.LOW,
}

_SUPPORTED_ENTITIES = list(_ENTITY_SEVERITY.keys())
_MIN_SCORE = 0.60


def _get_analyzer():
    global _analyzer
    if _analyzer is None:
        _analyzer = AnalyzerEngine()
    return _analyzer


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    if not PRESIDIO_AVAILABLE:
        return []

    analyzer = _get_analyzer()
    violations = []
    seen = set()

    for text in [prompt_text, response_text]:
        if not text.strip():
            continue

        results = analyzer.analyze(
            text=text,
            entities=_SUPPORTED_ENTITIES,
            language="en",
        )

        for result in results:
            if result.score < _MIN_SCORE:
                continue

            span = text[result.start:result.end]
            if span in seen:
                continue
            seen.add(span)

            severity = _ENTITY_SEVERITY.get(result.entity_type, Severity.MEDIUM)

            violations.append(ViolationObject(
                rule_id=RULE_ID,
                regulation=Regulation.GDPR,
                severity=severity,
                confidence=round(result.score, 2),
                evidence_span=span,
                action_taken=ActionTaken.FLAGGED,
            ))

    return violations
