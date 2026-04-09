from datetime import UTC, datetime
from enum import Enum
from typing import Optional
from uuid import UUID, uuid4
from pydantic import BaseModel, Field

from sentineldb.schema.violation import ViolationObject, Regulation


class Decision(str, Enum):
    ALLOW = "allow"
    ALLOW_WITH_REDACTION = "allow_with_redaction"
    BLOCK = "block"


class RiskBand(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Provider(str, Enum):
    OPENAI = "openai"
    AZURE_OPENAI = "azure_openai"
    ANTHROPIC = "anthropic"
    OTHER = "other"


class InteractionRecord(BaseModel):
    interaction_id: UUID = Field(default_factory=uuid4)
    application_id: str
    user_id: str
    model_id: str = "unknown"
    session_id: Optional[str] = None
    provider: Provider = Provider.OTHER
    prompt_text: str
    response_text: str = ""
    request_ts_utc: datetime = Field(default_factory=lambda: datetime.now(UTC))
    response_ts_utc: Optional[datetime] = None
    event_date: Optional[str] = None  # YYYY-MM-DD, auto-derived
    pii_detected: bool = False
    pii_categories: list[str] = Field(default_factory=list)
    violations: list[ViolationObject] = Field(default_factory=list)
    regulation_tags: list[str] = Field(default_factory=list)
    decision: Decision = Decision.ALLOW
    blocked: bool = False
    risk_score: float = 0.0
    risk_band: RiskBand = RiskBand.LOW
    transparency_labeled: bool = False
    trace_id: Optional[str] = None
    metadata: dict = Field(default_factory=dict)

    def model_post_init(self, __context):
        if self.event_date is None:
            self.event_date = self.request_ts_utc.strftime("%Y-%m-%d")
        if self.decision in (Decision.BLOCK, Decision.ALLOW_WITH_REDACTION):
            self.blocked = True
