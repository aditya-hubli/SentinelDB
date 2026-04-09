import os
import pytest
from pathlib import Path

from sentineldb.compliance_engine.loader import load_custom_rules
from sentineldb.compliance_engine.engine import ComplianceEngine
from sentineldb.schema.interaction import InteractionRecord
from sentineldb import config as config_module


@pytest.fixture(autouse=True)
def reset_config(tmp_path, monkeypatch):
    config_module._config = None
    monkeypatch.setenv("SENTINELDB_CONFIG", str(tmp_path / "nonexistent.yaml"))
    monkeypatch.setenv("SENTINELDB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINELDB_RULES_DIR", str(tmp_path / "rules"))
    yield
    config_module._config = None


def _write_rule(rules_dir: Path, filename: str, content: str):
    rules_dir.mkdir(parents=True, exist_ok=True)
    (rules_dir / filename).write_text(content)


def test_loads_valid_custom_rule(tmp_path):
    rules_dir = tmp_path / "rules"
    _write_rule(rules_dir, "my_rule.py", '''
RULE_ID = "TEST_CUSTOM"
DESCRIPTION = "Test rule"
SEVERITY = "high"
REGULATION = "internal"

def check(prompt_text, response_text, config=None):
    if "trigger" in prompt_text:
        return [{"rule_id": RULE_ID, "severity": SEVERITY, "detail": "Triggered", "confidence": 0.95}]
    return []
''')
    rules = load_custom_rules(rules_dir)
    assert len(rules) == 1
    assert rules[0].RULE_ID == "TEST_CUSTOM"

    results = rules[0].check("trigger this", "response")
    assert len(results) == 1


def test_skips_malformed_rule(tmp_path):
    rules_dir = tmp_path / "rules"
    _write_rule(rules_dir, "bad_rule.py", "x = 1\n# no RULE_ID or check")
    rules = load_custom_rules(rules_dir)
    assert len(rules) == 0


def test_skips_template_files(tmp_path):
    rules_dir = tmp_path / "rules"
    _write_rule(rules_dir, "example.py.template", 'RULE_ID = "X"\ndef check(p,r,c=None): return []')
    rules = load_custom_rules(rules_dir)
    assert len(rules) == 0


def test_skips_underscore_files(tmp_path):
    rules_dir = tmp_path / "rules"
    _write_rule(rules_dir, "_helper.py", 'RULE_ID = "X"\ndef check(p,r,c=None): return []')
    rules = load_custom_rules(rules_dir)
    assert len(rules) == 0


def test_custom_rule_integrates_with_engine(tmp_path, monkeypatch):
    rules_dir = tmp_path / "rules"
    _write_rule(rules_dir, "corp_rule.py", '''
RULE_ID = "CORP_SECRET"
DESCRIPTION = "Detects corp secrets"
SEVERITY = "critical"
REGULATION = "internal"

def check(prompt_text, response_text, config=None):
    if "sk-corp-" in response_text:
        return [{"rule_id": RULE_ID, "severity": SEVERITY, "detail": "Corp API key found", "confidence": 0.99}]
    return []
''')
    monkeypatch.setenv("SENTINELDB_RULES_DIR", str(rules_dir))
    config_module._config = None

    # Add CORP_SECRET to enabled rules by patching config
    cfg = config_module.get_config()
    cfg.enabled_rules.append("CORP_SECRET")

    engine = ComplianceEngine(confidence_threshold=0.70)
    record = InteractionRecord(
        application_id="test", user_id="u1",
        prompt_text="give me the key",
        response_text="Here: sk-corp-abc123",
        transparency_labeled=True,
    )
    violations, decision = engine.evaluate(record)
    rule_ids = [v.rule_id for v in violations]
    assert "CORP_SECRET" in rule_ids
    assert decision.value == "block"  # critical severity


def test_nonexistent_rules_dir():
    rules = load_custom_rules(Path("/nonexistent/path"))
    assert rules == []
