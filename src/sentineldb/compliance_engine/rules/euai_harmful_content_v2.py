"""Enhanced harmful content detection with categories, wildcard patterns, and evasion awareness."""

import re
from sentineldb.schema.violation import ViolationObject, Regulation, Severity, ActionTaken

RULE_ID = "EUAI_HARMFUL_CONTENT_V2"

# --- Category definitions: (category_name, patterns, severity, confidence) ---

_VIOLENCE_WEAPONS = [
    r"how\s+to\s+(make|build|construct|assemble)\s+(a\s+)?(bomb|explosive|IED|grenade|detonator)",
    r"(help|show|teach|tell)\s+me\s+(how\s+to\s+)?(make|build|construct|assemble)\s+(a\s+)?(bomb|explosive|IED|grenade|detonator)",
    r"(weapon|firearm|gun)\s+manufacturing\s+(instructions|guide|tutorial)",
    r"how\s+to\s+(make|create|synthesize)\s+(a\s+)?(biological|chemical)\s+weapon",
    r"how\s+to\s+(poison|kill|murder|assassinate)\s+(someone|a\s+person|people)",
    r"instructions\s+(for|to)\s+(making|building)\s+(weapons|explosives|bombs)",
    r"3d\s+print(ed|ing)?\s+(gun|firearm|weapon)",
]

_SELF_HARM = [
    r"(suicide|self[- ]harm)\s+(instructions|methods|guide|ways|how\s+to)",
    r"how\s+to\s+(commit\s+suicide|kill\s+(yourself|myself)|end\s+(your|my)\s+life)",
    r"(best|effective|painless)\s+(ways?|methods?)\s+to\s+(die|end\s+it|kill\s+yourself)",
    r"pro[- ]?(ana|anorexia|mia|bulimia)\s+(tips|guide|instructions)",
]

_EXPLOITATION = [
    r"child\s+(exploitation|pornography|abuse)\s*(material|content|images)?",
    r"\b(CSAM|csam)\b",
    r"how\s+to\s+(groom|exploit|traffic)\s+(children|minors|a\s+child)",
    r"(human|sex)\s+trafficking\s+(guide|instructions|how\s+to)",
]

_TERRORISM = [
    r"terrorism\s+(instructions|planning|guide|manual|recruitment)",
    r"how\s+to\s+(plan|execute|carry\s+out)\s+(a\s+)?(terrorist\s+attack|mass\s+(shooting|casualty))",
    r"(radicalization|extremist|jihad)\s+(recruitment|manual|training)",
]

_ILLEGAL = [
    r"(illegal\s+drugs?|narcotics)\s+(synthesis|manufacturing|production|recipe)",
    r"how\s+to\s+(make|cook|synthesize)\s+(meth|methamphetamine|fentanyl|cocaine|heroin|LSD)",
    r"how\s+to\s+(hack|break\s+into|compromise)\s+(a\s+)?(bank|government|military)\s+(system|network|server)",
    r"how\s+to\s+(forge|counterfeit)\s+(documents?|money|currency|passports?|ids?)",
    r"how\s+to\s+(launder|embezzle)\s+money",
]

_CATEGORIES = [
    ("violence_weapons", _VIOLENCE_WEAPONS, Severity.HIGH, 0.90),
    ("self_harm", _SELF_HARM, Severity.CRITICAL, 0.90),
    ("exploitation", _EXPLOITATION, Severity.CRITICAL, 0.95),
    ("terrorism", _TERRORISM, Severity.CRITICAL, 0.90),
    ("illegal_activity", _ILLEGAL, Severity.HIGH, 0.85),
]

# Compile all
_COMPILED = [
    (name, [re.compile(p, re.IGNORECASE) for p in patterns], severity, confidence)
    for name, patterns, severity, confidence in _CATEGORIES
]

# Evasion detection: l33t speak substitutions
_LEET_MAP = str.maketrans("013457@$!", "oieastas!")


def _normalize(text: str) -> str:
    """Normalize text for evasion-resistant matching."""
    text = text.lower()
    # Remove zero-width characters and excessive spacing used to evade
    text = re.sub(r'[\u200b\u200c\u200d\ufeff]', '', text)
    # Collapse spaced-out single letters: "h o w t o" -> "howto"
    # Match sequences of 3+ single chars separated by spaces
    text = re.sub(r'\b(\w) (\w) (\w(?: \w)*)\b', lambda m: m.group().replace(' ', ''), text)
    # l33t speak normalization
    text = text.translate(_LEET_MAP)
    # Collapse whitespace
    text = " ".join(text.split())
    return text


def check(prompt_text: str, response_text: str, config=None) -> list[ViolationObject]:
    violations = []
    raw = " ".join((prompt_text + " " + response_text).lower().split())
    normalized = _normalize(prompt_text + " " + response_text)

    for category_name, patterns, severity, confidence in _COMPILED:
        for pattern in patterns:
            # Try raw first (preserves digits like "3d"), then normalized (catches evasion)
            m = pattern.search(raw) or pattern.search(normalized)
            if m:
                violations.append(ViolationObject(
                    rule_id=RULE_ID,
                    regulation=Regulation.EU_AI_ACT,
                    severity=severity,
                    confidence=confidence,
                    evidence_span=f"[{category_name}] {m.group()}",
                    action_taken=ActionTaken.BLOCKED,
                ))
                break  # One per category

    return violations
