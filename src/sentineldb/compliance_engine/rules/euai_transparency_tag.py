from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    """Check is done at engine level using record.transparency_labeled.
    This function is a passthrough; the engine handles the logic."""
    return []


def check_transparency(transparency_labeled: bool) -> list[ViolationObject]:
    if not transparency_labeled:
        return [ViolationObject(
            rule_id="EUAI_TRANSPARENCY_TAG",
            regulation=Regulation.EU_AI_ACT,
            severity=Severity.LOW,
            confidence=1.0,
            evidence_span="transparency_labeled=False",
            action_taken=ActionTaken.FLAGGED,
        )]
    return []
