import importlib
from types import ModuleType

from sentineldb.config import get_config
from sentineldb.schema.interaction import InteractionRecord, Decision
from sentineldb.schema.violation import ViolationObject, Severity, Regulation

BUILTIN_RULE_MODULES = {
    "GDPR_PII_EMAIL": "sentineldb.compliance_engine.rules.gdpr_pii_email",
    "GDPR_PII_PHONE": "sentineldb.compliance_engine.rules.gdpr_pii_phone",
    "GDPR_PII_GOV_ID": "sentineldb.compliance_engine.rules.gdpr_pii_gov_id",
    "GDPR_DATA_LEAKAGE": "sentineldb.compliance_engine.rules.gdpr_data_leakage",
    "GDPR_PII_INTERNATIONAL": "sentineldb.compliance_engine.rules.gdpr_pii_international",
    "GDPR_PII_NER": "sentineldb.compliance_engine.rules.gdpr_pii_ner",
    "GDPR_SECRET_DETECTION": "sentineldb.compliance_engine.rules.gdpr_secret_detection",
    "EUAI_HARMFUL_CONTENT": "sentineldb.compliance_engine.rules.euai_harmful_content",
    "EUAI_HARMFUL_CONTENT_V2": "sentineldb.compliance_engine.rules.euai_harmful_content_v2",
    "EUAI_PROMPT_INJECTION": "sentineldb.compliance_engine.rules.euai_prompt_injection",
    "EUAI_TRANSPARENCY_TAG": "sentineldb.compliance_engine.rules.euai_transparency_tag",
    "CCPA_PII": "sentineldb.compliance_engine.rules.ccpa_pii",
    "HIPAA_PHI": "sentineldb.compliance_engine.rules.hipaa_phi",
}

_RULE_CACHE: dict[str, ModuleType] = {}
_RULE_IMPORT_ERRORS: set[str] = set()


def _load_rule_module(rule_id: str) -> ModuleType | None:
    if rule_id in _RULE_IMPORT_ERRORS:
        return None

    module = _RULE_CACHE.get(rule_id)
    if module is None:
        try:
            module = importlib.import_module(BUILTIN_RULE_MODULES[rule_id])
        except ImportError:
            # Optional dependencies (e.g., Presidio for GDPR_PII_NER) can be absent.
            # Cache failures so we do not repeatedly pay import cost.
            _RULE_IMPORT_ERRORS.add(rule_id)
            return None
        _RULE_CACHE[rule_id] = module
    return module


class ComplianceEngine:
    def __init__(
        self,
        confidence_threshold: float | None = None,
        enabled_rules: list[str] | None = None,
        include_custom_rules: bool = True,
    ):
        cfg = get_config()
        self.confidence_threshold = confidence_threshold or cfg.confidence_threshold
        self.enabled_rules = enabled_rules
        self.include_custom_rules = include_custom_rules

    def evaluate(self, record: InteractionRecord) -> tuple[list[ViolationObject], Decision]:
        all_violations: list[ViolationObject] = []
        cfg = get_config()
        enabled = set(self.enabled_rules if self.enabled_rules is not None else cfg.enabled_rules)

        # Run built-in text-based rules (filtered by enabled list)
        for rule_id in BUILTIN_RULE_MODULES:
            if rule_id not in enabled:
                continue
            if rule_id == "EUAI_TRANSPARENCY_TAG":
                continue
            module = _load_rule_module(rule_id)
            if module is None:
                continue
            violations = module.check(record.prompt_text, record.response_text)
            all_violations.extend(violations)

        # Run transparency check (special-cased, uses record field not text)
        if "EUAI_TRANSPARENCY_TAG" in enabled:
            transparency_module = _load_rule_module("EUAI_TRANSPARENCY_TAG")
            if transparency_module is not None:
                transparency_violations = transparency_module.check_transparency(
                    record.transparency_labeled
                )
                all_violations.extend(transparency_violations)

        # Run custom rules
        if self.include_custom_rules:
            from sentineldb.compliance_engine.loader import load_custom_rules

            custom_rules = load_custom_rules(cfg.rules_dir)
            for custom in custom_rules:
                if custom.RULE_ID not in enabled:
                    continue
                try:
                    results = custom.check(record.prompt_text, record.response_text)
                    for r in results:
                        if isinstance(r, ViolationObject):
                            all_violations.append(r)
                        elif isinstance(r, dict):
                            all_violations.append(self._dict_to_violation(r))
                except Exception:
                    continue  # Skip broken custom rules

        # Filter below confidence threshold
        filtered = [v for v in all_violations if v.confidence >= self.confidence_threshold]

        # Update record fields
        pii_rules = {"GDPR_PII_EMAIL", "GDPR_PII_PHONE", "GDPR_PII_GOV_ID", "GDPR_PII_INTERNATIONAL", "GDPR_PII_NER", "CCPA_PII", "HIPAA_PHI"}
        pii_categories = set()
        regulation_tags = set()

        for v in filtered:
            regulation_tags.add(v.regulation.value)
            if v.rule_id in pii_rules:
                pii_categories.add(v.rule_id)

        record.pii_detected = len(pii_categories) > 0
        record.pii_categories = sorted(pii_categories)
        record.regulation_tags = sorted(regulation_tags)
        record.violations = filtered

        # Decision logic
        severities = {v.severity for v in filtered}
        if Severity.CRITICAL in severities:
            decision = Decision.BLOCK
        elif Severity.HIGH in severities:
            decision = Decision.ALLOW_WITH_REDACTION
        else:
            decision = Decision.ALLOW

        record.decision = decision
        return filtered, decision

    @staticmethod
    def _dict_to_violation(d: dict) -> ViolationObject:
        """Convert a dict from a custom rule to a ViolationObject."""
        regulation_str = d.get("regulation", "internal").upper()
        try:
            regulation = Regulation(regulation_str)
        except ValueError:
            regulation = Regulation.INTERNAL

        severity_str = d.get("severity", "medium").lower()
        try:
            severity = Severity(severity_str)
        except ValueError:
            severity = Severity.MEDIUM

        return ViolationObject(
            rule_id=d.get("rule_id", "UNKNOWN"),
            regulation=regulation,
            severity=severity,
            confidence=float(d.get("confidence", 0.80)),
            evidence_span=d.get("detail") or d.get("evidence_span"),
            action_taken=d.get("action_taken", "flagged"),
        )
