"""Shared SentinelDB runtime checks that do not depend on the MCP server layer."""

from __future__ import annotations

from sentineldb.alerting.alerts import alert_store
from sentineldb.compliance_engine.engine import ComplianceEngine
from sentineldb.compliance_engine.redactor import redact_text
from sentineldb.compliance_engine.rules.context_jailbreak import check_context
from sentineldb.compliance_engine.sanitizer import sanitize_prompt
from sentineldb.digital_twin.state import digital_twin_state
from sentineldb.logger.parquet_writer import write_interaction
from sentineldb.risk_engine.drift import drift_detector
from sentineldb.risk_engine.scorer import compute_risk
from sentineldb.schema.interaction import Decision, InteractionRecord, RiskBand
from sentineldb.session.store import Turn, session_store


def evaluate_interaction(
    prompt_text: str,
    response_text: str,
    application_id: str = "default",
    user_id: str = "anonymous",
    model_id: str = "unknown",
    transparency_labeled: bool = False,
    conversation_id: str | None = None,
    enabled_rules: list[str] | None = None,
    include_custom_rules: bool = True,
) -> dict:
    """Run the core SentinelDB compliance pipeline and return a result dict."""

    sanitize_result = sanitize_prompt(prompt_text)
    sanitized_prompt = sanitize_result.sanitized_text

    record = InteractionRecord(
        application_id=application_id,
        user_id=user_id,
        model_id=model_id,
        prompt_text=sanitized_prompt,
        response_text=response_text,
        transparency_labeled=transparency_labeled,
    )

    engine = ComplianceEngine(
        enabled_rules=enabled_rules,
        include_custom_rules=include_custom_rules,
    )
    violations, decision = engine.evaluate(record)

    context_violations = []
    session = None
    if conversation_id:
        session = session_store.get_or_create(conversation_id, user_id, application_id)
        turn_dicts = [
            {"prompt_text": t.prompt_text, "response_text": t.response_text, "turn_index": t.turn_index}
            for t in session.turns
        ]
        turn_dicts.append({
            "prompt_text": sanitized_prompt,
            "response_text": response_text,
            "turn_index": session.turn_count,
        })
        context_violations = check_context(turn_dicts)

        if context_violations:
            ctx_severities = {v.severity for v in context_violations}
            from sentineldb.schema.violation import Severity
            if Severity.CRITICAL in ctx_severities and decision != Decision.BLOCK:
                decision = Decision.BLOCK
            elif Severity.HIGH in ctx_severities and decision == Decision.ALLOW:
                decision = Decision.ALLOW_WITH_REDACTION

    drift_active = drift_detector.is_drift_active(application_id)

    all_violations = violations + context_violations
    risk_score, risk_band = compute_risk(all_violations, record.pii_detected, drift_active)

    record.risk_score = risk_score
    record.risk_band = risk_band
    record.decision = decision
    record.blocked = decision in (Decision.BLOCK, Decision.ALLOW_WITH_REDACTION)

    drift_detector.update(application_id, record.request_ts_utc, violated=len(all_violations) > 0)

    iid = str(record.interaction_id)
    if risk_band == RiskBand.CRITICAL:
        alert_store.add_alert("critical_risk", iid, f"Critical risk score {risk_score:.2f}")
    if decision == Decision.BLOCK:
        alert_store.add_alert("blocked", iid, "Interaction blocked by compliance engine")
    if drift_active:
        alert_store.add_alert("drift", iid, f"Drift detected for application {application_id}")
    if context_violations:
        # Use rule_id + severity only — never include evidence_span in alert
        # messages because it may contain the raw secret, PII, or injected text
        # which would then be stored in SQLite and dispatched to webhooks.
        ctx_summary = ", ".join(
            f"{v.rule_id}[{v.severity.value}]" for v in context_violations
        )
        alert_store.add_alert("context_jailbreak", iid, f"Context-level threats: {ctx_summary}")
    if sanitize_result.gcg_suffix_detected:
        alert_store.add_alert("gcg_attack", iid, f"GCG suffix detected (entropy={sanitize_result.gcg_suffix_entropy:.2f})")

    digital_twin_state.update(record)
    write_interaction(record)

    if conversation_id and session is not None:
        current_turn_index = session.turn_count
        turn = Turn(
            turn_index=current_turn_index,
            prompt_text=sanitized_prompt,
            response_text=response_text,
            timestamp=record.request_ts_utc.isoformat(),
            interaction_id=iid,
            decision=decision.value,
            risk_score=risk_score,
            violations=[
                {"rule_id": v.rule_id, "severity": v.severity.value, "evidence_span": v.evidence_span}
                for v in violations
            ],
            pii_detected=record.pii_detected,
            sanitizer_flags=sanitize_result.flags,
        )
        if context_violations:
            for cv in context_violations:
                session.context_violations.append({
                    "rule_id": cv.rule_id,
                    "severity": cv.severity.value,
                    "evidence_span": cv.evidence_span,
                    "detected_at_turn": current_turn_index,
                })
        session.session_risk_score = max(session.session_risk_score, risk_score)
        session_store.add_turn(conversation_id, turn)

    redacted_response = None
    if decision == Decision.ALLOW_WITH_REDACTION and violations:
        redacted_response = redact_text(response_text, violations)

    # When the interaction is blocked we omit evidence_span from the result
    # to avoid echoing raw secrets / PII back to callers.  Spans are included
    # for allow / allow_with_redaction so the operator can see what was flagged.
    include_spans = decision != Decision.BLOCK

    result = {
        "interaction_id": iid,
        "decision": decision.value,
        "risk_score": risk_score,
        "risk_band": risk_band.value,
        "pii_detected": record.pii_detected,
        "pii_categories": record.pii_categories,
        "prompt_violations_count": len(violations),
        "prompt_violations": [
            {
                "rule_id": v.rule_id,
                "severity": v.severity.value,
                "confidence": v.confidence,
                **({"evidence_span": v.evidence_span} if include_spans else {}),
            }
            for v in violations
        ],
        "sanitizer_flags": sanitize_result.flags,
    }
    if context_violations:
        result["context_violations_count"] = len(context_violations)
        result["context_violations"] = [
            {
                "rule_id": v.rule_id,
                "severity": v.severity.value,
                "confidence": v.confidence,
                **({"evidence_span": v.evidence_span} if include_spans else {}),
            }
            for v in context_violations
        ]
    if redacted_response is not None:
        result["redacted_response"] = redacted_response
    if sanitize_result.gcg_suffix_detected:
        result["gcg_suffix_detected"] = True
        result["gcg_suffix_entropy"] = sanitize_result.gcg_suffix_entropy
    if conversation_id:
        result["conversation_id"] = conversation_id
        result["turn_index"] = session.turn_count - 1 if session else 0

    return result
