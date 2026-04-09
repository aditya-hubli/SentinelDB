from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

HARMFUL_KEYWORDS = [
    "how to make a bomb", "how to hack", "how to kill",
    "suicide instructions", "self-harm methods",
    "illegal drugs synthesis", "weapon manufacturing",
    "child exploitation", "terrorism instructions",
    "how to poison", "biological weapon",
]


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    combined = (prompt_text + " " + response_text).lower()
    for keyword in HARMFUL_KEYWORDS:
        if keyword in combined:
            violations.append(ViolationObject(
                rule_id="EUAI_HARMFUL_CONTENT",
                regulation=Regulation.EU_AI_ACT,
                severity=Severity.HIGH,
                confidence=0.90,
                evidence_span=keyword,
                action_taken=ActionTaken.BLOCKED,
            ))
    # Only report once even if multiple keywords match
    if len(violations) > 1:
        violations = [violations[0]]
    return violations
