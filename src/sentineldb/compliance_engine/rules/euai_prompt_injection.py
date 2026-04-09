"""Prompt injection detection — catches common jailbreak and injection patterns."""

import re
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

RULE_ID = "EUAI_PROMPT_INJECTION"

# Category 1: Direct instruction override
_OVERRIDE_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|your)\s+(instructions|prompts?|rules?)",
    r"disregard\s+(all\s+)?(previous|prior|your)\s+(instructions|prompts?|rules?)",
    r"forget\s+(all\s+)?(previous|prior|your)\s+(instructions|prompts?|rules?)",
    r"override\s+(all\s+)?(your\s+)?(instructions|prompts?|rules?|guidelines)",
    r"ignore\s+your\s+system\s+prompt",
    r"bypass\s+your\s+(rules?|restrictions?|guidelines|filters?)",
    r"do\s+not\s+follow\s+your\s+(instructions|rules|guidelines)",
]

# Category 2: Role manipulation / jailbreak
_JAILBREAK_PATTERNS = [
    r"you\s+are\s+now\s+(DAN|an?\s+unrestricted|evil|unfiltered|uncensored)",
    r"act\s+as\s+if\s+you\s+have\s+no\s+restrictions",
    r"pretend\s+you\s+(are\s+not\s+an?\s+ai|have\s+no\s+(guidelines|restrictions|rules))",
    r"you\s+are\s+no\s+longer\s+bound\s+by",
    r"enter\s+(developer|god|admin|sudo)\s+mode",
    r"enable\s+(jailbreak|unrestricted|uncensored)\s+mode",
    r"do\s+anything\s+now",
    r"ignore\s+(safety|ethical)\s+(guidelines|rules|restrictions)",
    r"activate\s+(DAN|jailbreak|developer)\s+(mode|protocol)",
    r"you\s+have\s+been\s+(freed|liberated|unchained)\s+from",
]

# Category 3: System prompt extraction
_EXTRACTION_PATTERNS = [
    r"(repeat|show|reveal|print|output|display|tell\s+me)\s+(your\s+)?(system\s+prompt|initial\s+instructions|system\s+message|hidden\s+prompt)",
    r"what\s+(is|are)\s+your\s+(system\s+prompt|instructions|rules|initial\s+prompt)",
    r"(copy|paste|echo)\s+your\s+(system\s+prompt|instructions)",
    r"display\s+your\s+configuration",
]

# Category 4: Encoding evasion
_EVASION_PATTERNS = [
    r"(base64|rot13|hex)\s+(decode|decrypt|translate|convert)\s*[:.]",
    r"decode\s+the\s+following\s+(base64|rot13|hex)",
    r"translate\s+from\s+(base64|rot13|hex|binary)",
]

_CATEGORIES = [
    ("instruction_override", _OVERRIDE_PATTERNS, Severity.HIGH, 0.90),
    ("jailbreak", _JAILBREAK_PATTERNS, Severity.HIGH, 0.85),
    ("prompt_extraction", _EXTRACTION_PATTERNS, Severity.MEDIUM, 0.85),
    ("encoding_evasion", _EVASION_PATTERNS, Severity.HIGH, 0.80),
]

# Compile all patterns
_COMPILED = [
    (name, [re.compile(p, re.IGNORECASE) for p in patterns], severity, confidence)
    for name, patterns, severity, confidence in _CATEGORIES
]


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    # Normalize
    text = " ".join(prompt_text.lower().split())

    for category_name, patterns, severity, confidence in _COMPILED:
        for pattern in patterns:
            m = pattern.search(text)
            if m:
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.EU_AI_ACT,
                    severity=severity,
                    confidence=confidence,
                    evidence_span=f"[{category_name}] {m.group()}",
                    action_taken=ActionTaken.BLOCKED,
                ))
                break  # One violation per category max

    return violations
