"""Redaction engine — replaces detected PII with masked placeholders."""

import re
from sentineldb.schema.violation import ViolationObject

# Map rule IDs to mask labels
_RULE_MASKS = {
    "GDPR_PII_EMAIL": "[EMAIL]",
    "GDPR_PII_PHONE": "[PHONE]",
    "GDPR_PII_GOV_ID": "[GOV_ID]",
    "GDPR_DATA_LEAKAGE": "[REDACTED]",
    "GDPR_PII_INTERNATIONAL": "[PII]",
    "GDPR_PII_NER": "[PII]",
    "CCPA_PII": "[PII]",
    "HIPAA_PHI": "[PHI]",
}


def redact_text(text: str, violations: list[ViolationObject]) -> str:
    """Replace all evidence spans in text with their masked equivalents.

    Violations are sorted by span length (longest first) to avoid
    partial replacements when spans overlap.
    """
    if not text or not violations:
        return text

    # Collect (span, mask) pairs, deduplicated
    replacements = []
    seen = set()
    for v in violations:
        if not v.evidence_span or v.evidence_span in seen:
            continue
        # Skip non-text spans (like category labels)
        if v.evidence_span.startswith("["):
            continue
        seen.add(v.evidence_span)
        mask = _RULE_MASKS.get(v.rule_id, "[REDACTED]")
        replacements.append((v.evidence_span, mask))

    # Sort longest first to avoid partial matches
    replacements.sort(key=lambda x: -len(x[0]))

    redacted = text
    for span, mask in replacements:
        redacted = redacted.replace(span, mask)

    return redacted
