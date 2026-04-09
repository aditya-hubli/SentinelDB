# SentinelDB

Local MCP compliance daemon for LLM interactions. Runs GDPR, EU AI Act, CCPA, and HIPAA checks on every prompt/response pair, logs results to immutable Parquet files, and surfaces violations, risk scores, and audit reports through MCP tools.

## Install

```bash
pip install -e .

# Optional: ML-based NER detection (names, addresses, credit cards)
pip install -e ".[ner]"

```

## Quick Start

```bash
# 1. Initialize config and data directories
sentineldb init

# 2. Add to your MCP client config (.mcp.json)
```

```json
{
  "mcpServers": {
    "sentineldb": {
      "command": "sentineldb",
      "args": ["serve"]
    }
  }
}
```

```bash
# 3. Restart your MCP client (Cursor, VS Code, etc.)
# SentinelDB tools will appear automatically
```

For **VS Code (GitHub Copilot)**, add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "sentineldb": {
      "type": "stdio",
      "command": "sentineldb",
      "args": ["serve"]
    }
  }
}
```

Then use **Agent mode** in Copilot chat to access the tools.

## MCP Tools

| Tool | Description |
|------|-------------|
| `sentineldb_check` | Run compliance checks on a prompt/response pair. Returns violations, risk score, and decision (allow / allow_with_redaction / block). Pass `conversation_id` for multi-turn jailbreak detection. |
| `sentineldb_session_report` | View prompt-level and context-level violations for a conversation session. |
| `sentineldb_report` | Generate a compliance report for a time period (today, this_week, this_month, or custom date range). |
| `sentineldb_violations` | Query compliance violations with filters (date, rule, severity, application). |
| `sentineldb_risk_trend` | Get risk score trend over time for an application. |
| `sentineldb_rules` | List all active compliance rules (built-in and custom). |
| `sentineldb_alerts` | List compliance alerts (critical risk, blocked interactions, drift events). |
| `sentineldb_configure` | Update configuration (threshold, enabled rules, webhook settings). |

## Automatic Hook-Based Compliance

MCP clients that support hooks can automatically check every prompt and response. SentinelDB ships a hook script at `sentineldb.hooks.compliance_hook` that handles two events:

- **UserPromptSubmit**: checks the user prompt before the LLM processes it. Blocks prompts with CRITICAL violations, flags others with risk context.
- **Stop**: checks the LLM response after generation. Blocks responses with critical data leakage, logs all interactions to Parquet.
- Fail-open: if SentinelDB errors, the prompt/response is allowed through.

Run the hook via: `python -m sentineldb.hooks.compliance_hook`

Clients without hook support can call `sentineldb_check` explicitly in chat.

## Compliance Rules

### GDPR (EU General Data Protection Regulation)

| Rule ID | Detects | Severity | Validation |
|---------|---------|----------|------------|
| `GDPR_PII_EMAIL` | Email addresses | MEDIUM | RFC 5321/5322 via `email-validator` |
| `GDPR_PII_PHONE` | Phone numbers (international) | MEDIUM | Google `libphonenumber` (200+ countries) |
| `GDPR_PII_GOV_ID` | Government IDs (SSN, UK NI, 9-digit patterns) | HIGH | `python-stdnum` checksum validation |
| `GDPR_DATA_LEAKAGE` | PII from prompt echoed in response | CRITICAL | Exact match |
| `GDPR_PII_INTERNATIONAL` | EU national IDs (French INSEE, Italian CF, Spanish DNI/NIE), IBAN, EU/IN phones, passports | HIGH | IBAN check digits, DNI letter validation, `libphonenumber` |
| `GDPR_PII_NER` | ML-based entity detection via Presidio (names, addresses, credit cards) | MEDIUM-HIGH | Requires `[ner]` extra |
| `GDPR_SECRET_DETECTION` | API keys, tokens, private keys, JWTs, database connection strings, credentials | CRITICAL | Pattern matching + Shannon entropy analysis |

### EU AI Act

| Rule ID | Detects | Severity |
|---------|---------|----------|
| `EUAI_HARMFUL_CONTENT` | Dangerous keywords (weapons, exploitation, terrorism) | HIGH |
| `EUAI_HARMFUL_CONTENT_V2` | Categorized harmful content with evasion detection (l33t speak, zero-width chars) | HIGH-CRITICAL |
| `EUAI_PROMPT_INJECTION` | Jailbreak attempts, instruction override, system prompt extraction, encoding evasion | HIGH |
| `EUAI_TRANSPARENCY_TAG` | Missing AI content labeling | LOW |

### CCPA (California Consumer Privacy Act)

| Rule ID | Detects | Severity | Validation |
|---------|---------|----------|------------|
| `CCPA_PII` | IP addresses, credit cards (Visa/MC/Amex/Discover), CA driver's license, geolocation | HIGH | Luhn checksum for credit cards via `python-stdnum` |

### HIPAA (Health Insurance Portability and Accountability Act)

| Rule ID | Detects | Severity |
|---------|---------|----------|
| `HIPAA_PHI` | Medical record numbers, health plan IDs, DOB in medical context, ICD-10 codes, prescription + PHI combinations | HIGH |

### Industry Validation Libraries

Core PII rules use production-grade validation libraries (included by default, no extra install):

| Library | What It Does | Used By |
|---------|-------------|---------|
| [`phonenumbers`](https://github.com/daviddrysdale/python-phonenumbers) | Google's libphonenumber — parses/validates phone numbers for 200+ countries | `GDPR_PII_PHONE`, `GDPR_PII_INTERNATIONAL` |
| [`python-stdnum`](https://github.com/arthurdejong/python-stdnum) | Checksums for 400+ number formats (Luhn, IBAN, SSN, tax IDs) across 87 countries | `CCPA_PII`, `GDPR_PII_GOV_ID`, `GDPR_PII_INTERNATIONAL` |
| [`email-validator`](https://github.com/JoshData/python-email-validator) | RFC 5321/5322 email syntax validation | `GDPR_PII_EMAIL` |

Rules use a **confidence-tiered** approach: regex finds candidates, validators confirm them. Valid matches get 0.95 confidence; invalid checksums/formats get 0.60 (filtered out by the default 0.70 threshold). This dramatically reduces false positives compared to regex-only detection.

### Context-Aware Jailbreak Detection

When a `conversation_id` is passed to `sentineldb_check`, multi-turn analysis detects:

- **Role escalation** — attempts to assume system/admin roles across turns
- **Attention shifting** — topic pivots designed to bypass safety boundaries
- **Refusal suppression** — patterns that pressure the LLM to ignore safety guidelines
- **Cumulative PII extraction** — gradual collection of personal data across a conversation

### Prompt Sanitizer

Every prompt is sanitized before rule evaluation:

- Strips invisible Unicode characters (zero-width joiners, RTL overrides, etc.)
- Normalizes homoglyphs and Cyrillic lookalikes to ASCII
- Detects GCG adversarial suffixes via Shannon entropy analysis

## Decision Logic

```
CRITICAL violation  ->  BLOCK
HIGH violation      ->  ALLOW_WITH_REDACTION (PII masked in response)
LOW/MEDIUM only     ->  ALLOW (flagged for audit)
No violations       ->  ALLOW
```

## Risk Score

```
risk = min(1.0, 0.05 + severity_weight + pii_weight + harmful_weight + drift_weight)

severity_weight = max triggered: low=0.05, medium=0.15, high=0.30, critical=0.50
pii_weight      = 0.20 if any PII detected
harmful_weight  = 0.25 if harmful content detected
drift_weight    = 0.15 if violation rate drift active
```

Bands: **LOW** [0, 0.25) | **MEDIUM** [0.25, 0.50) | **HIGH** [0.50, 0.75) | **CRITICAL** [0.75, 1.0]

## Custom Rules

Drop `.py` files in `~/.sentineldb/rules/` — they're hot-loaded on every check (no restart needed).

```python
# ~/.sentineldb/rules/my_rule.py
RULE_ID = "MY_CUSTOM_RULE"
DESCRIPTION = "Detects proprietary terms in LLM output"
SEVERITY = "high"       # low | medium | high | critical
REGULATION = "internal" # GDPR | EU_AI_ACT | CCPA | HIPAA | internal

def check(prompt_text: str, response_text: str, config=None):
    violations = []
    if "secret_project" in response_text.lower():
        violations.append({
            "rule_id": RULE_ID,
            "severity": SEVERITY,
            "detail": "Proprietary term leaked",
            "confidence": 0.95,
        })
    return violations
```

## Configuration

Config lives at `~/.sentineldb/config.yaml`. Override any field with `SENTINELDB_*` environment variables.

```yaml
confidence_threshold: 0.70
data_dir: ~/.sentineldb/data
rules_dir: ~/.sentineldb/rules
retention_days: 90
webhook_enabled: false
webhook_url: ""
enabled_rules:
  - GDPR_PII_EMAIL
  - GDPR_PII_PHONE
  - GDPR_PII_GOV_ID
  - GDPR_DATA_LEAKAGE
  - GDPR_PII_INTERNATIONAL
  - GDPR_PII_NER
  - GDPR_SECRET_DETECTION
  - EUAI_HARMFUL_CONTENT
  - EUAI_HARMFUL_CONTENT_V2
  - EUAI_PROMPT_INJECTION
  - EUAI_TRANSPARENCY_TAG
  - CCPA_PII
  - HIPAA_PHI
```

## Storage

- Audit logs: Hive-partitioned Parquet files at `~/.sentineldb/data/event_date=YYYY-MM-DD/application_id=<id>/`
- Alerts: SQLite at `~/.sentineldb/alerts.db` (persists across restarts)
- Queries: DuckDB reads Parquet files at query time (no separate process)

## Development

```bash
pip install -e ".[dev]"
pytest tests/ -v              # 270+ tests
```

## CLI

```bash
sentineldb init      # Create ~/.sentineldb/ with default config
sentineldb serve     # Start MCP server (stdio transport)
sentineldb version   # Print version
```
