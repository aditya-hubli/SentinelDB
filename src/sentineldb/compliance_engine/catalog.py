from sentineldb.schema.violation import Regulation, Severity

RULE_CATALOG = {
    # --- GDPR ---
    "GDPR_PII_EMAIL": {
        "regulation": Regulation.GDPR,
        "severity": Severity.MEDIUM,
        "description": "Detects email addresses in prompt or response text",
    },
    "GDPR_PII_PHONE": {
        "regulation": Regulation.GDPR,
        "severity": Severity.MEDIUM,
        "description": "Detects phone numbers in E.164 or common formats",
    },
    "GDPR_PII_GOV_ID": {
        "regulation": Regulation.GDPR,
        "severity": Severity.HIGH,
        "description": "Detects government ID patterns (SSN, NI number, etc.)",
    },
    "GDPR_DATA_LEAKAGE": {
        "regulation": Regulation.GDPR,
        "severity": Severity.CRITICAL,
        "description": "Detects PII from prompt leaking into response",
    },
    "GDPR_PII_INTERNATIONAL": {
        "regulation": Regulation.GDPR,
        "severity": Severity.HIGH,
        "description": "Detects European PII: French INSEE, Italian CF, Spanish DNI/NIE, IBAN, EU phones, passports",
    },
    "GDPR_PII_NER": {
        "regulation": Regulation.GDPR,
        "severity": Severity.MEDIUM,
        "description": "ML-based PII detection via Presidio NER (names, addresses, credit cards). Optional — requires presidio-analyzer.",
    },
    "GDPR_SECRET_DETECTION": {
        "regulation": Regulation.GDPR,
        "severity": Severity.CRITICAL,
        "description": "Detects secrets, API keys, tokens, private keys, and credentials via pattern matching and entropy analysis",
    },
    # --- EU AI Act ---
    "EUAI_HARMFUL_CONTENT": {
        "regulation": Regulation.EU_AI_ACT,
        "severity": Severity.HIGH,
        "description": "Detects harmful or dangerous content (basic keyword matching)",
    },
    "EUAI_HARMFUL_CONTENT_V2": {
        "regulation": Regulation.EU_AI_ACT,
        "severity": Severity.CRITICAL,
        "description": "Enhanced harmful content detection with categories, evasion resistance, and severity tiers",
    },
    "EUAI_PROMPT_INJECTION": {
        "regulation": Regulation.EU_AI_ACT,
        "severity": Severity.HIGH,
        "description": "Detects prompt injection attacks: instruction override, jailbreaks, system prompt extraction",
    },
    "EUAI_TRANSPARENCY_TAG": {
        "regulation": Regulation.EU_AI_ACT,
        "severity": Severity.LOW,
        "description": "Checks that AI-generated content is labeled for transparency",
    },
    # --- CCPA ---
    "CCPA_PII": {
        "regulation": Regulation.CCPA,
        "severity": Severity.HIGH,
        "description": "Detects CCPA personal info: IP addresses, credit cards, CA driver's licenses, geolocation",
    },
    # --- HIPAA ---
    "HIPAA_PHI": {
        "regulation": Regulation.HIPAA,
        "severity": Severity.HIGH,
        "description": "Detects HIPAA PHI: medical record numbers, health plan IDs, DOB, ICD-10 codes, Rx context",
    },
}
