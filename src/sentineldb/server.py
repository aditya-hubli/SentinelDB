"""FastMCP server for SentinelDB -- local compliance daemon for LLM interactions."""

import json
from datetime import datetime, date, timedelta

from mcp.server.fastmcp import FastMCP

from sentineldb.config import get_config, save_config, reload_config, SentinelConfig
from sentineldb.schema.interaction import InteractionRecord, Decision, RiskBand
from sentineldb.compliance_engine.engine import ComplianceEngine
from sentineldb.compliance_engine.catalog import RULE_CATALOG
from sentineldb.compliance_engine.loader import load_custom_rules
from sentineldb.compliance_engine.sanitizer import sanitize_prompt
from sentineldb.compliance_engine.redactor import redact_text
from sentineldb.compliance_engine.rules.context_jailbreak import check_context
from sentineldb.risk_engine.scorer import compute_risk
from sentineldb.risk_engine.drift import drift_detector
from sentineldb.logger.parquet_writer import write_interaction
from sentineldb.query_engine.duck import QueryEngine
from sentineldb.alerting.alerts import alert_store, _is_safe_webhook_url
from sentineldb.digital_twin.state import digital_twin_state
from sentineldb.session.store import session_store, Turn
from sentineldb.runtime import evaluate_interaction

# Maximum allowed byte lengths for free-text inputs to prevent DoS / memory exhaustion.
_MAX_PROMPT_BYTES = 1_000_000   # 1 MB
_MAX_RESPONSE_BYTES = 2_000_000  # 2 MB
_MAX_DAYS = 365                  # Maximum look-back window for trend queries
_MAX_LIMIT = 1_000               # Maximum rows returned by violation queries

mcp = FastMCP(
    "sentineldb",
    instructions="Local compliance daemon for LLM interactions — GDPR, EU AI Act, CCPA, HIPAA",
)


@mcp.tool()
def sentineldb_check(
    prompt_text: str,
    response_text: str,
    application_id: str = "default",
    user_id: str = "anonymous",
    model_id: str = "unknown",
    transparency_labeled: bool = False,
    conversation_id: str | None = None,
) -> str:
    """Run compliance checks on an LLM interaction.

    Returns violations (prompt-level + context-level), risk score, and decision.
    Pass conversation_id to enable multi-turn jailbreak detection.
    """
    # Input length guard — prevents memory exhaustion from oversized payloads.
    if len(prompt_text.encode("utf-8")) > _MAX_PROMPT_BYTES:
        return json.dumps({"error": "prompt_text exceeds maximum allowed size (1 MB)"})
    if len(response_text.encode("utf-8")) > _MAX_RESPONSE_BYTES:
        return json.dumps({"error": "response_text exceeds maximum allowed size (2 MB)"})

    result = evaluate_interaction(
        prompt_text=prompt_text,
        response_text=response_text,
        application_id=application_id,
        user_id=user_id,
        model_id=model_id,
        transparency_labeled=transparency_labeled,
        conversation_id=conversation_id,
    )
    return json.dumps(result, indent=2, default=str)


@mcp.tool()
def sentineldb_session_report(
    conversation_id: str,
) -> str:
    """Get a detailed session report showing both prompt-level and context-level violations for a conversation.

    Shows per-turn breakdown, cumulative risk, sanitizer flags, and context-aware jailbreak detections.
    """
    session = session_store.get(conversation_id)
    if session is None:
        return json.dumps({"error": f"Session '{conversation_id}' not found"})

    turns_summary = []
    for t in session.turns:
        turns_summary.append({
            "turn": t.turn_index,
            "interaction_id": t.interaction_id,
            "decision": t.decision,
            "risk_score": t.risk_score,
            "pii_detected": t.pii_detected,
            "prompt_violations": t.violations,
            "sanitizer_flags": t.sanitizer_flags,
            "prompt_preview": t.prompt_text[:100] + ("..." if len(t.prompt_text) > 100 else ""),
        })

    result = {
        "conversation_id": session.conversation_id,
        "user_id": session.user_id,
        "application_id": session.application_id,
        "total_turns": session.turn_count,
        "session_risk_score": session.session_risk_score,
        "created_at": session.created_at,
        "prompt_level_violations": session.get_prompt_level_violations(),
        "context_level_violations": session.context_violations,
        "turns": turns_summary,
    }
    return json.dumps(result, indent=2, default=str)


@mcp.tool()
def sentineldb_report(
    period: str = "today",
    start_date: str | None = None,
    end_date: str | None = None,
    application_id: str | None = None,
) -> str:
    """Generate a compliance report for a time period. Periods: today, this_week, this_month, or custom (with start_date/end_date)."""

    # 1. Convert period to date range
    today = date.today()
    if period == "custom" and start_date and end_date:
        start_ts = start_date
        end_ts = end_date
    elif period == "this_week":
        start_ts = (today - timedelta(days=7)).isoformat()
        end_ts = today.isoformat()
    elif period == "this_month":
        start_ts = (today - timedelta(days=30)).isoformat()
        end_ts = today.isoformat()
    else:  # today
        start_ts = today.isoformat()
        end_ts = today.isoformat()

    # 2. Build filters
    filters: dict = {"start_ts": start_ts, "end_ts": end_ts}
    if application_id:
        filters["application_id"] = application_id

    # 3. Query interactions
    qe = QueryEngine()
    data, total = qe.query_interactions(filters, limit=500)

    # 4. Get overview metrics
    overview = qe.get_overview_metrics()

    # 5. Compute report stats from queried data
    violations_count = sum(1 for r in data if r.get("violations") and r["violations"] != "[]")
    violation_rate = violations_count / total if total > 0 else 0.0
    risk_scores = []
    blocked_count = 0
    for r in data:
        try:
            risk_scores.append(float(r.get("risk_score", 0)))
        except (TypeError, ValueError):
            pass
        if r.get("decision") == "block":
            blocked_count += 1
    avg_risk = sum(risk_scores) / len(risk_scores) if risk_scores else 0.0

    # Format report
    app_label = application_id or "all applications"
    report_lines = [
        f"=== SentinelDB Compliance Report ===",
        f"Period: {period} ({start_ts} to {end_ts})",
        f"Application: {app_label}",
        f"",
        f"--- Summary ---",
        f"Total interactions: {total}",
        f"Violation rate: {violation_rate:.1%}",
        f"Average risk score: {avg_risk:.4f}",
        f"Blocked interactions: {blocked_count}",
        f"",
        f"--- Global Overview ---",
        f"Total interactions (all time): {overview.get('total_interactions', 0)}",
        f"Global violation rate: {overview.get('violation_rate', 0):.1%}",
        f"Global avg risk: {overview.get('avg_risk_score', 0):.4f}",
        f"Global blocked count: {overview.get('blocked_count', 0)}",
        f"",
        f"--- 7-Day Trend ---",
    ]

    trend = overview.get("trend_7d", [])
    if isinstance(trend, list):
        for entry in trend:
            report_lines.append(
                f"  {entry.get('date', '?')}: "
                f"{entry.get('count', 0)} interactions, "
                f"avg risk {entry.get('avg_risk', 0):.4f}, "
                f"{entry.get('violations', 0)} with violations"
            )
    else:
        report_lines.append("  No trend data available.")

    if not trend:
        report_lines.append("  No trend data available.")

    return "\n".join(report_lines)


@mcp.tool()
def sentineldb_violations(
    start_date: str | None = None,
    end_date: str | None = None,
    rule_id: str | None = None,
    severity: str | None = None,
    application_id: str | None = None,
    limit: int = 50,
) -> str:
    """Query compliance violations with filters."""

    # Clamp limit to prevent runaway result-set sizes.
    limit = max(1, min(limit, _MAX_LIMIT))

    filters: dict = {}
    if start_date:
        filters["start_ts"] = start_date
    if end_date:
        filters["end_ts"] = end_date
    if rule_id:
        filters["rule_id"] = rule_id
    if severity:
        filters["severity"] = severity.lower()
    if application_id:
        filters["application_id"] = application_id

    qe = QueryEngine()
    data, total = qe.query_interactions(filters, limit=limit)

    # Filter to only records with violations
    with_violations = [r for r in data if r.get("violations") and r["violations"] != "[]"]

    result = {
        "total_matched": total,
        "returned": len(with_violations),
        "violations": with_violations,
    }
    return json.dumps(result, indent=2, default=str)


@mcp.tool()
def sentineldb_risk_trend(
    application_id: str = "default",
    days: int = 7,
) -> str:
    """Get risk score trend over time for an application."""

    # Clamp days to a safe range — unbounded values would trigger multi-year DuckDB scans.
    days = max(1, min(days, _MAX_DAYS))

    if days <= 7:
        # Use in-memory digital twin state
        state = digital_twin_state.get_state(application_id)
        app_state = state.get(application_id, {})
        result = {
            "application_id": application_id,
            "days": days,
            "source": "digital_twin",
            "total": app_state.get("total", 0),
            "avg_risk": app_state.get("avg_risk", 0.0),
            "violation_rate": app_state.get("violation_rate", 0.0),
            "risk_trend": app_state.get("risk_trend", []),
        }
    else:
        # Query DuckDB for longer periods
        start_ts = (date.today() - timedelta(days=days)).isoformat()
        end_ts = date.today().isoformat()
        filters = {
            "start_ts": start_ts,
            "end_ts": end_ts,
            "application_id": application_id,
        }
        qe = QueryEngine()
        data, total = qe.query_interactions(filters, limit=1000)

        # Compute daily averages
        daily: dict[str, list[float]] = {}
        for r in data:
            day = str(r.get("event_date", ""))[:10]
            if not day:
                continue
            try:
                score = float(r.get("risk_score", 0))
            except (TypeError, ValueError):
                continue
            daily.setdefault(day, []).append(score)

        risk_trend = [
            {
                "date": day,
                "avg_risk": round(sum(scores) / len(scores), 4),
                "count": len(scores),
            }
            for day, scores in sorted(daily.items())
        ]

        result = {
            "application_id": application_id,
            "days": days,
            "source": "duckdb",
            "total": total,
            "risk_trend": risk_trend,
        }

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
def sentineldb_rules() -> str:
    """List all active compliance rules (built-in and custom)."""

    cfg = get_config()
    enabled_set = set(cfg.enabled_rules)
    rules = []

    # Built-in rules from catalog
    for rule_id, info in RULE_CATALOG.items():
        rules.append({
            "rule_id": rule_id,
            "regulation": info["regulation"].value,
            "severity": info["severity"].value,
            "description": info["description"],
            "source": "built-in",
            "enabled": rule_id in enabled_set,
        })

    # Custom rules
    custom_rules = load_custom_rules(cfg.rules_dir)
    for custom in custom_rules:
        rules.append({
            "rule_id": custom.RULE_ID,
            "regulation": custom.REGULATION,
            "severity": custom.SEVERITY,
            "description": custom.DESCRIPTION,
            "source": "custom",
            "enabled": custom.RULE_ID in enabled_set,
        })

    return json.dumps(rules, indent=2, default=str)


@mcp.tool()
def sentineldb_alerts(active_only: bool = True) -> str:
    """List compliance alerts."""

    alerts = alert_store.list_alerts(active_only=active_only)
    return json.dumps(alerts, indent=2, default=str)


@mcp.tool()
def sentineldb_configure(
    confidence_threshold: float | None = None,
    enabled_rules: list[str] | None = None,
    webhook_enabled: bool | None = None,
    webhook_url: str | None = None,
) -> str:
    """Update SentinelDB configuration. Only provided fields are changed."""

    # --- Input validation ---
    errors = []

    if confidence_threshold is not None:
        if not (0.0 <= confidence_threshold <= 1.0):
            errors.append(
                f"confidence_threshold must be between 0.0 and 1.0, got {confidence_threshold}"
            )

    if webhook_url is not None and webhook_url != "":
        if not _is_safe_webhook_url(webhook_url):
            errors.append(
                "webhook_url must be an https:// URL pointing to a non-private host. "
                "http://, file://, and private/loopback addresses are not allowed."
            )

    if errors:
        return json.dumps({"error": "Configuration rejected", "details": errors})

    cfg = get_config()

    # Build updated values
    updated = cfg.model_dump()
    if confidence_threshold is not None:
        updated["confidence_threshold"] = confidence_threshold
    if enabled_rules is not None:
        updated["enabled_rules"] = enabled_rules
    if webhook_enabled is not None:
        updated["webhook_enabled"] = webhook_enabled
    if webhook_url is not None:
        updated["webhook_url"] = webhook_url

    # Create new config, save, and reload
    new_cfg = SentinelConfig(**updated)
    save_config(new_cfg)
    reload_config()

    return json.dumps(new_cfg.model_dump(), indent=2, default=str)
