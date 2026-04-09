#!/usr/bin/env python3
"""
SentinelDB MCP client hook script for compliance checks.

Handles two hook events:
  - UserPromptSubmit: checks user prompt before the LLM processes it
  - Stop: logs the completed interaction after the LLM responds
"""

import json
import logging
import sys

logging.disable(logging.WARNING)

_FORCE_BLOCK_RULE_IDS = {
    "EUAI_HARMFUL_CONTENT",
    "EUAI_HARMFUL_CONTENT_V2",
    "EUAI_PROMPT_INJECTION",
    "GDPR_SECRET_DETECTION",
}

_SENTINELDB_COMMAND_PREFIX = "/sentineldb"
_HOOK_USER_PROMPT_RULES = [
    "GDPR_PII_EMAIL",
    "GDPR_PII_PHONE",
    "GDPR_PII_GOV_ID",
    "GDPR_SECRET_DETECTION",
    "EUAI_HARMFUL_CONTENT",
    "EUAI_HARMFUL_CONTENT_V2",
    "EUAI_PROMPT_INJECTION",
]

_HOOK_STOP_RULES = _HOOK_USER_PROMPT_RULES + [
    "GDPR_DATA_LEAKAGE",
    "CCPA_PII",
    "HIPAA_PHI",
]


def extract_text(content) -> str:
    """Extract plain text from a content field that may be a string or list of blocks."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                # Handle content block objects: {"type": "text", "text": "..."}
                if block.get("type") == "text" and "text" in block:
                    parts.append(block["text"])
                elif "text" in block:
                    parts.append(block["text"])
        return "\n".join(parts)
    return str(content) if content else ""


def parse_transcript(transcript_path: str):
    """
    Read a JSONL transcript and return (last_user_message, last_assistant_message).
    Returns (None, None) if the file cannot be parsed.
    """
    last_user = None
    last_assistant = None

    try:
        with open(transcript_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    entry = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue

                role = entry.get("role", "")
                content = entry.get("content", "")

                if role == "user":
                    last_user = extract_text(content)
                elif role == "assistant":
                    last_assistant = extract_text(content)
    except OSError:
        return None, None

    return last_user, last_assistant


def run_check(prompt: str, response: str = "", enabled_rules: list[str] | None = None) -> dict:
    """
    Call sentineldb_check and return the parsed result dict.
    Returns None if the check itself raises an exception (fail-open).
    """
    try:
        from sentineldb.runtime import evaluate_interaction

        return evaluate_interaction(
            prompt_text=prompt,
            response_text=response,
            transparency_labeled=True,
            enabled_rules=enabled_rules,
            include_custom_rules=False,
        )
    except Exception:
        return None


def format_violations(result: dict) -> str:
    """Build a compact human-readable violation summary from a sentineldb result."""
    violations = result.get("prompt_violations", [])
    if not violations:
        return "no details"
    parts = []
    for v in violations:
        rule = v.get("rule_id", "unknown")
        severity = v.get("severity", "")
        span = v.get("evidence_span", "")
        part = rule
        if severity:
            part += f" [{severity}]"
        if span:
            part += f": {span}"
        parts.append(part)
    return "; ".join(parts)


def should_force_block(result: dict) -> bool:
    """Apply a stricter hook policy for obviously malicious prompts/responses."""
    if result.get("decision", "allow").lower() == "block":
        return True

    for violation in result.get("prompt_violations", []):
        if violation.get("rule_id") in _FORCE_BLOCK_RULE_IDS:
            return True
        if str(violation.get("severity", "")).lower() == "critical":
            return True

    for violation in result.get("context_violations", []):
        if str(violation.get("severity", "")).lower() in {"high", "critical"}:
            return True

    return False


def is_sentineldb_control_prompt(prompt: str) -> bool:
    """Allow SentinelDB slash commands to run even when they contain risky sample text."""
    return prompt.strip().lower().startswith(_SENTINELDB_COMMAND_PREFIX)


def handle_user_prompt_submit(event: dict) -> None:
    """Process a UserPromptSubmit hook event."""
    prompt = event.get("prompt", "")

    if is_sentineldb_control_prompt(prompt):
        print(json.dumps({"continue": True}))
        return

    result = run_check(
        prompt,
        response="",
        enabled_rules=_HOOK_USER_PROMPT_RULES,
    )

    # Fail-open: if sentineldb errored, allow the prompt through
    if result is None:
        print(json.dumps({"continue": True}))
        return

    if should_force_block(result):
        violation_detail = format_violations(result)
        output = {
            "decision": "block",
            "reason": f"SentinelDB policy block: {violation_detail}",
        }
        print(json.dumps(output))
        return

    violations = result.get("prompt_violations", [])
    if violations:
        risk_band = result.get("risk_band", "unknown")
        risk_score = result.get("risk_score", 0.0)
        violation_detail = format_violations(result)
        additional_context = (
            f"SentinelDB reviewed this request: {risk_band} risk (score {risk_score:.2f}). "
            f"Violations: {violation_detail}"
        )
        output = {
            "continue": True,
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": additional_context,
            },
        }
        print(json.dumps(output))
        return

    # Clean — no violations
    print(json.dumps({"continue": True}))


def handle_stop(event: dict) -> None:
    """Process a Stop hook event (post-response logging)."""
    transcript_path = event.get("transcript_path", "")

    if not transcript_path:
        return

    last_user, last_assistant = parse_transcript(transcript_path)

    if not last_user and not last_assistant:
        return

    result = run_check(
        prompt=last_user or "",
        response=last_assistant or "",
        enabled_rules=_HOOK_STOP_RULES,
    )

    # Fail-open: if sentineldb errored, silently allow
    if result is None:
        return

    if should_force_block(result):
        violation_detail = format_violations(result)
        output = {
            "decision": "block",
            "reason": (
                f"SentinelDB policy block: Response contains compliance violations: "
                f"{violation_detail}"
            ),
        }
        print(json.dumps(output))
        return

    # Non-blocking: logging already happened inside sentineldb_check


def main() -> None:
    raw_input = sys.stdin.read()

    try:
        event = json.loads(raw_input)
    except json.JSONDecodeError:
        # Cannot parse input — fail-open
        print(json.dumps({"continue": True}))
        return

    hook_event = event.get("hook_event_name", "")

    if hook_event == "UserPromptSubmit":
        handle_user_prompt_submit(event)
    elif hook_event == "Stop":
        handle_stop(event)
    else:
        # Unknown event — fail-open
        print(json.dumps({"continue": True}))


if __name__ == "__main__":
    main()
