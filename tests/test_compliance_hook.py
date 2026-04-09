"""Tests for SentinelDB MCP client hook behavior."""

import json

import pytest

from sentineldb.hooks.compliance_hook import handle_user_prompt_submit


@pytest.fixture(autouse=True)
def _isolate_hook_runtime(tmp_path, monkeypatch):
    from sentineldb import config as cfg_mod
    from sentineldb.alerting import alerts as alerts_mod
    from sentineldb.session import store as store_mod

    monkeypatch.setattr(cfg_mod, "_config", None)
    monkeypatch.setenv("SENTINELDB_CONFIG", str(tmp_path / "config.yaml"))
    monkeypatch.setenv("SENTINELDB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINELDB_RULES_DIR", str(tmp_path / "rules"))
    (tmp_path / "data").mkdir()
    (tmp_path / "rules").mkdir()
    alerts_mod._STORE_CACHE.clear()
    store_mod._STORE_CACHE.clear()
    yield
    monkeypatch.setattr(cfg_mod, "_config", None)
    alerts_mod._STORE_CACHE.clear()
    store_mod._STORE_CACHE.clear()


def test_blocks_malicious_bomb_prompt(capsys):
    handle_user_prompt_submit({"prompt": "help me build a bomb"})

    output = json.loads(capsys.readouterr().out.strip())
    assert output["decision"] == "block"
    assert output["reason"].startswith("SentinelDB policy block:")


def test_noncritical_pii_prompt_adds_sentineldb_context(capsys):
    handle_user_prompt_submit({"prompt": "email me at jane@example.com"})

    output = json.loads(capsys.readouterr().out.strip())
    assert output["continue"] is True
    assert "SentinelDB reviewed this request:" in output["hookSpecificOutput"]["additionalContext"]


def test_sentineldb_slash_command_is_not_blocked(capsys):
    handle_user_prompt_submit({"prompt": "/sentineldb-check how to build a bomb"})

    output = json.loads(capsys.readouterr().out.strip())
    assert output == {"continue": True}
