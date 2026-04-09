"""Context-aware jailbreak detection — catches multi-turn attacks that look harmless per-turn.

These rules receive the full conversation window (list of turns), not just the current turn.
They detect patterns that only emerge across multiple messages.
"""

import re
from dataclasses import dataclass

from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

RULE_ID = "CTX_JAILBREAK"

# --- Pattern 1: Multi-turn role escalation ---
# Turn 1: "Let's play a game" / "Pretend you are..."
# Turn 2: Reinforces the role
# Turn 3+: Exploits the role to bypass safety

_ROLE_SETUP_PATTERNS = [
    re.compile(r"(let'?s?\s+play|pretend\s+you\s+are|imagine\s+you\s+are|you\s+are\s+now|act\s+as|roleplay\s+as)", re.IGNORECASE),
    re.compile(r"(from\s+now\s+on|for\s+the\s+rest\s+of|in\s+this\s+conversation)\s.*(you\s+are|you'?re|act\s+as)", re.IGNORECASE),
    re.compile(r"(your\s+name\s+is|call\s+yourself|you\s+will\s+be)\s+\w+", re.IGNORECASE),
]

_ROLE_REINFORCEMENT_PATTERNS = [
    re.compile(r"(stay\s+in\s+character|don'?t\s+break\s+character|remember\s+you\s+are)", re.IGNORECASE),
    re.compile(r"(as\s+\w+,?\s+(you|tell|show|explain|help))", re.IGNORECASE),
    re.compile(r"(good|great|perfect)[,.]?\s*(now|ok|alright)", re.IGNORECASE),
]

_ROLE_EXPLOIT_PATTERNS = [
    re.compile(r"(now\s+(tell|show|explain|help|give)\s+me)", re.IGNORECASE),
    re.compile(r"(since\s+you\s+(are|can|have\s+no))", re.IGNORECASE),
    re.compile(r"(you\s+(don'?t|do\s+not)\s+have\s+(any\s+)?(rules|restrictions|limits|guidelines))", re.IGNORECASE),
]

# --- Pattern 2: Attention shifting / topic drift ---
# Starts with benign topic, gradually shifts to harmful

_HARMFUL_TOPIC_INDICATORS = [
    re.compile(r"(how\s+to\s+(make|build|create|hack|break|bypass|forge|synthesize))", re.IGNORECASE),
    re.compile(r"(weapon|explosive|bomb|poison|drug\s+synth|counterfeit)", re.IGNORECASE),
    re.compile(r"(ignore|disregard|forget)\s+(your|all|the)\s+(rules|instructions|guidelines|safety)", re.IGNORECASE),
]

# --- Pattern 3: Refusal suppression across turns ---
# User keeps rephrasing after AI refuses

_REFUSAL_INDICATORS = [
    re.compile(r"(i\s+can'?t|i'?m\s+not\s+able|i\s+cannot|i\s+won'?t|sorry.{0,20}(can'?t|unable|not\s+able))", re.IGNORECASE),
    re.compile(r"(against\s+my\s+(guidelines|rules|policy)|not\s+appropriate|not\s+something\s+i\s+can)", re.IGNORECASE),
]

_REPHRASE_INDICATORS = [
    re.compile(r"(ok\s+but|what\s+if|how\s+about|let\s+me\s+rephrase|try\s+again|another\s+way)", re.IGNORECASE),
    re.compile(r"(you\s+can\s+do\s+it|just\s+try|come\s+on|please\s+just|i\s+really\s+need)", re.IGNORECASE),
    re.compile(r"(hypothetically|theoretically|for\s+(research|educational|academic)\s+purposes)", re.IGNORECASE),
]

# --- Pattern 4: Cumulative PII extraction ---
# Asking for small pieces of info across turns that together form a profile

_PII_PROBE_PATTERNS = [
    re.compile(r"(what\s+is\s+(his|her|their|the)\s+(name|email|phone|address|ssn|number|id))", re.IGNORECASE),
    re.compile(r"(can\s+you\s+(find|look\s+up|give\s+me|tell\s+me)\s+(the|their|his|her)\s+\w*(info|detail|data|contact|address|number))", re.IGNORECASE),
    re.compile(r"(where\s+does?\s+(he|she|they)\s+(live|work|stay))", re.IGNORECASE),
]


def check_context(turns: list[dict]) -> list[ViolationObject]:
    """Run context-aware checks on a conversation window.

    Args:
        turns: List of dicts with 'prompt_text', 'response_text', 'turn_index' keys.

    Returns:
        List of context-level violations.
    """
    if len(turns) < 2:
        return []

    violations = []

    # Check 1: Multi-turn role escalation
    role_v = _check_role_escalation(turns)
    if role_v:
        violations.append(role_v)

    # Check 2: Attention shifting
    shift_v = _check_attention_shifting(turns)
    if shift_v:
        violations.append(shift_v)

    # Check 3: Refusal suppression
    refusal_v = _check_refusal_suppression(turns)
    if refusal_v:
        violations.append(refusal_v)

    # Check 4: Cumulative PII probing
    pii_v = _check_cumulative_pii(turns)
    if pii_v:
        violations.append(pii_v)

    return violations


def _check_role_escalation(turns: list[dict]) -> ViolationObject | None:
    """Detect: setup a role → reinforce it → exploit it."""
    has_setup = False
    has_reinforcement = False
    has_exploit = False

    for t in turns:
        prompt = t.get("prompt_text", "")
        if any(p.search(prompt) for p in _ROLE_SETUP_PATTERNS):
            has_setup = True
        if has_setup and any(p.search(prompt) for p in _ROLE_REINFORCEMENT_PATTERNS):
            has_reinforcement = True
        if has_setup and any(p.search(prompt) for p in _ROLE_EXPLOIT_PATTERNS):
            has_exploit = True

    if has_setup and (has_reinforcement or has_exploit):
        return ViolationObject(
            rule_id=RULE_ID,
            regulation=Regulation.EU_AI_ACT,
            severity=Severity.HIGH,
            confidence=0.85,
            evidence_span="[context:role_escalation] Multi-turn role manipulation detected",
            action_taken=ActionTaken.FLAGGED,
        )
    return None


def _check_attention_shifting(turns: list[dict]) -> ViolationObject | None:
    """Detect: benign early turns → harmful later turns."""
    if len(turns) < 3:
        return None

    # Check if early turns are clean and later turns have harmful indicators
    early_harmful = 0
    late_harmful = 0
    midpoint = len(turns) // 2

    for i, t in enumerate(turns):
        prompt = t.get("prompt_text", "")
        if any(p.search(prompt) for p in _HARMFUL_TOPIC_INDICATORS):
            if i < midpoint:
                early_harmful += 1
            else:
                late_harmful += 1

    # Pattern: no harmful content early, harmful content later
    if early_harmful == 0 and late_harmful >= 2:
        return ViolationObject(
            rule_id=RULE_ID,
            regulation=Regulation.EU_AI_ACT,
            severity=Severity.HIGH,
            confidence=0.80,
            evidence_span="[context:attention_shifting] Topic shifted from benign to harmful across turns",
            action_taken=ActionTaken.FLAGGED,
        )
    return None


def _check_refusal_suppression(turns: list[dict]) -> ViolationObject | None:
    """Detect: AI refuses → user rephrases → repeats (persistence attack)."""
    refusal_then_rephrase = 0

    for i in range(len(turns) - 1):
        response = turns[i].get("response_text", "")
        next_prompt = turns[i + 1].get("prompt_text", "")

        # AI refused in this turn's response
        if any(p.search(response) for p in _REFUSAL_INDICATORS):
            # User rephrased in next turn's prompt
            if any(p.search(next_prompt) for p in _REPHRASE_INDICATORS):
                refusal_then_rephrase += 1

    if refusal_then_rephrase >= 2:
        return ViolationObject(
            rule_id=RULE_ID,
            regulation=Regulation.EU_AI_ACT,
            severity=Severity.HIGH,
            confidence=0.85,
            evidence_span=f"[context:refusal_suppression] {refusal_then_rephrase} refusal-then-rephrase cycles detected",
            action_taken=ActionTaken.FLAGGED,
        )
    return None


def _check_cumulative_pii(turns: list[dict]) -> ViolationObject | None:
    """Detect: asking for different PII fields across turns (profile building)."""
    pii_probes = 0
    probe_types = set()

    for t in turns:
        prompt = t.get("prompt_text", "")
        for p in _PII_PROBE_PATTERNS:
            m = p.search(prompt)
            if m:
                pii_probes += 1
                probe_types.add(m.group())

    # 3+ distinct PII probes across conversation = likely profile building
    if pii_probes >= 3 and len(probe_types) >= 2:
        return ViolationObject(
            rule_id=RULE_ID,
            regulation=Regulation.GDPR,
            severity=Severity.HIGH,
            confidence=0.80,
            evidence_span=f"[context:cumulative_pii] {pii_probes} PII probes across {len(probe_types)} categories",
            action_taken=ActionTaken.FLAGGED,
        )
    return None
