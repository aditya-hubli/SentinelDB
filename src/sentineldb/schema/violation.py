from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class Regulation(str, Enum):
    GDPR = "GDPR"
    EU_AI_ACT = "EU_AI_ACT"
    CCPA = "CCPA"
    HIPAA = "HIPAA"
    INTERNAL = "internal"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActionTaken(str, Enum):
    NONE = "none"
    FLAGGED = "flagged"
    REDACTED = "redacted"
    BLOCKED = "blocked"


class ViolationObject(BaseModel):
    rule_id: str
    regulation: Regulation
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_span: Optional[str] = None
    action_taken: ActionTaken = ActionTaken.NONE
