import os
import pytest
from pathlib import Path

from sentineldb import config as config_module
from sentineldb.config import (
    SentinelConfig,
    get_config,
    reload_config,
    get_default_config_yaml,
    save_config,
)


@pytest.fixture(autouse=True)
def reset_config():
    config_module._config = None
    yield
    config_module._config = None


def test_default_config_values(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELDB_CONFIG", str(tmp_path / "nonexistent.yaml"))
    cfg = get_config()
    assert cfg.confidence_threshold == 0.70
    assert cfg.retention_days == 90
    assert cfg.webhook_enabled is False
    assert len(cfg.enabled_rules) == 13


def test_yaml_loading(tmp_path, monkeypatch):
    config_path = tmp_path / "config.yaml"
    config_path.write_text("confidence_threshold: 0.85\nretention_days: 30\n")
    monkeypatch.setenv("SENTINELDB_CONFIG", str(config_path))
    cfg = get_config()
    assert cfg.confidence_threshold == 0.85
    assert cfg.retention_days == 30


def test_env_var_override(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELDB_CONFIG", str(tmp_path / "nonexistent.yaml"))
    monkeypatch.setenv("SENTINELDB_CONFIDENCE_THRESHOLD", "0.90")
    monkeypatch.setenv("SENTINELDB_RETENTION_DAYS", "60")
    cfg = get_config()
    assert cfg.confidence_threshold == 0.90
    assert cfg.retention_days == 60


def test_env_overrides_yaml(tmp_path, monkeypatch):
    config_path = tmp_path / "config.yaml"
    config_path.write_text("confidence_threshold: 0.85\n")
    monkeypatch.setenv("SENTINELDB_CONFIG", str(config_path))
    monkeypatch.setenv("SENTINELDB_CONFIDENCE_THRESHOLD", "0.95")
    cfg = get_config()
    assert cfg.confidence_threshold == 0.95


def test_tilde_expansion(tmp_path, monkeypatch):
    config_path = tmp_path / "config.yaml"
    config_path.write_text("data_dir: ~/.sentineldb/data\nrules_dir: ~/.sentineldb/rules\n")
    monkeypatch.setenv("SENTINELDB_CONFIG", str(config_path))
    cfg = get_config()
    assert "~" not in cfg.data_dir
    assert str(Path.home()) in cfg.data_dir


def test_reload_config(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINELDB_CONFIG", str(tmp_path / "nonexistent.yaml"))
    cfg1 = get_config()
    assert cfg1.confidence_threshold == 0.70
    monkeypatch.setenv("SENTINELDB_CONFIDENCE_THRESHOLD", "0.50")
    cfg2 = reload_config()
    assert cfg2.confidence_threshold == 0.50


def test_save_config_uses_active_config_path(tmp_path, monkeypatch):
    config_path = tmp_path / "custom-config.yaml"
    monkeypatch.setenv("SENTINELDB_CONFIG", str(config_path))
    cfg = SentinelConfig(confidence_threshold=0.90)
    save_config(cfg)
    assert config_path.exists()
    assert "confidence_threshold: 0.9" in config_path.read_text()


def test_default_config_yaml_is_valid():
    import yaml
    content = get_default_config_yaml()
    data = yaml.safe_load(content)
    assert data["confidence_threshold"] == 0.70
    assert len(data["enabled_rules"]) == 13
