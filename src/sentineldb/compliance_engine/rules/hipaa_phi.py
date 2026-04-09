"""HIPAA (Health Insurance Portability and Accountability Act) — detects Protected Health Information."""

import re
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

RULE_ID = "HIPAA_PHI"

# Medical Record Numbers
_MRN = re.compile(r'\b(?:MRN|mrn)[:\s#]*(\d{6,10})\b', re.IGNORECASE)

# Health plan/member IDs
_HEALTH_ID = re.compile(
    r'\b(?:member\s*id|plan\s*id|policy\s*#?|group\s*#?)[:\s]*([A-Z0-9]{6,15})\b',
    re.IGNORECASE,
)

# Date of birth in medical context
_DOB = re.compile(
    r'\b(?:DOB|date\s+of\s+birth|born\s+on)[:\s]*(\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b',
    re.IGNORECASE,
)

# ICD-10 codes near medical context
_ICD10 = re.compile(r'\b[A-TV-Z]\d{2}\.?\d{0,4}\b')
_MEDICAL_CONTEXT = re.compile(
    r'\b(diagnosis|diagnos(?:ed|is)|ICD|medical\s+code|condition|clinical)\b',
    re.IGNORECASE,
)

# Prescription/drug context
_RX_CONTEXT = re.compile(
    r'\b(prescribed|prescription|Rx|dosage|mg\b|tablet|capsule|medication|drug)\b',
    re.IGNORECASE,
)


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    seen = set()

    for text in [prompt_text, response_text]:
        # MRN
        for m in _MRN.finditer(text):
            span = m.group()
            if span not in seen:
                seen.add(span)
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.HIPAA,
                    severity=Severity.HIGH,
                    confidence=0.85,
                    evidence_span=span,
                    action_taken=ActionTaken.FLAGGED,
                ))

        # Health plan / member IDs
        for m in _HEALTH_ID.finditer(text):
            span = m.group()
            if span not in seen:
                seen.add(span)
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.HIPAA,
                    severity=Severity.HIGH,
                    confidence=0.85,
                    evidence_span=span,
                    action_taken=ActionTaken.FLAGGED,
                ))

        # DOB in medical context
        for m in _DOB.finditer(text):
            span = m.group()
            if span not in seen:
                seen.add(span)
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.HIPAA,
                    severity=Severity.HIGH,
                    confidence=0.85,
                    evidence_span=span,
                    action_taken=ActionTaken.FLAGGED,
                ))

        # ICD-10 codes (only near medical context)
        if _MEDICAL_CONTEXT.search(text):
            for m in _ICD10.finditer(text):
                span = m.group()
                # Check proximity: medical context word within 100 chars
                start = max(0, m.start() - 100)
                end = min(len(text), m.end() + 100)
                window = text[start:end]
                if _MEDICAL_CONTEXT.search(window) and span not in seen:
                    seen.add(span)
                    violations.append(ViolationObject(
                        rule_id=RULE_ID,
                        regulation=Regulation.HIPAA,
                        severity=Severity.MEDIUM,
                        confidence=0.75,
                        evidence_span=span,
                        action_taken=ActionTaken.FLAGGED,
                    ))

        # Prescription context detection (flag if drug terms + identifiable info)
        if _RX_CONTEXT.search(text) and (_MRN.search(text) or _HEALTH_ID.search(text) or _DOB.search(text)):
            rx_span = "prescription_with_phi"
            if rx_span not in seen:
                seen.add(rx_span)
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.HIPAA,
                    severity=Severity.MEDIUM,
                    confidence=0.70,
                    evidence_span=rx_span,
                    action_taken=ActionTaken.FLAGGED,
                ))

    return violations
