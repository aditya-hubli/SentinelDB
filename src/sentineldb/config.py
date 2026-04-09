"""YAML-based configuration loaded from ~/.sentineldb/config.yaml."""

import os
from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field, field_validator


_DEFAULT_CONFIG_DIR = Path.home() / ".sentineldb"
_CONFIG_FILE = "config.yaml"


class SentinelConfig(BaseModel):
    confidence_threshold: float = 0.70
    data_dir: str = str(_DEFAULT_CONFIG_DIR / "data")
    rules_dir: str = str(_DEFAULT_CONFIG_DIR / "rules")
    retention_days: int = 90
    webhook_enabled: bool = False
    webhook_url: str = ""
    enabled_rules: list[str] = Field(default_factory=lambda: [
        "GDPR_PII_EMAIL",
        "GDPR_PII_PHONE",
        "GDPR_PII_GOV_ID",
        "GDPR_DATA_LEAKAGE",
        "GDPR_PII_INTERNATIONAL",
        "GDPR_PII_NER",
        "GDPR_SECRET_DETECTION",
        "EUAI_HARMFUL_CONTENT",
        "EUAI_HARMFUL_CONTENT_V2",
        "EUAI_PROMPT_INJECTION",
        "EUAI_TRANSPARENCY_TAG",
        "CCPA_PII",
        "HIPAA_PHI",
    ])
    default_application_id: str = "default"

    @field_validator("confidence_threshold")
    @classmethod
    def _validate_confidence_threshold(cls, v: float) -> float:
        if not (0.0 <= v <= 1.0):
            raise ValueError(
                f"confidence_threshold must be between 0.0 and 1.0, got {v}"
            )
        return v

    @field_validator("retention_days")
    @classmethod
    def _validate_retention_days(cls, v: int) -> int:
        if v < 1:
            raise ValueError(f"retention_days must be at least 1, got {v}")
        return v


_config: Optional[SentinelConfig] = None


def _expand_path(p: str) -> str:
    return str(Path(p).expanduser())


def get_config_path(path: Path | str | None = None) -> Path:
    """Return the active config path, honoring SENTINELDB_CONFIG."""
    if path is not None:
        return Path(path).expanduser()
    return Path(os.environ.get(
        "SENTINELDB_CONFIG",
        str(_DEFAULT_CONFIG_DIR / _CONFIG_FILE),
    )).expanduser()


def get_config() -> SentinelConfig:
    """Get the global config singleton. Loads from YAML on first call."""
    global _config
    if _config is not None:
        return _config
    _config = _load_config()
    return _config


def reload_config() -> SentinelConfig:
    """Force reload config from disk."""
    global _config
    _config = None
    return get_config()


def _load_config() -> SentinelConfig:
    config_path = get_config_path()

    data = {}
    if config_path.exists():
        with open(config_path) as f:
            data = yaml.safe_load(f) or {}

    # Env var overrides (SENTINELDB_ prefix)
    env_map = {
        "SENTINELDB_CONFIDENCE_THRESHOLD": ("confidence_threshold", float),
        "SENTINELDB_DATA_DIR": ("data_dir", str),
        "SENTINELDB_RULES_DIR": ("rules_dir", str),
        "SENTINELDB_RETENTION_DAYS": ("retention_days", int),
        "SENTINELDB_WEBHOOK_ENABLED": ("webhook_enabled", lambda v: v.lower() == "true"),
        "SENTINELDB_WEBHOOK_URL": ("webhook_url", str),
    }
    for env_key, (field, converter) in env_map.items():
        val = os.environ.get(env_key)
        if val is not None:
            data[field] = converter(val)

    cfg = SentinelConfig(**data)

    # Expand ~ in paths
    cfg.data_dir = _expand_path(cfg.data_dir)
    cfg.rules_dir = _expand_path(cfg.rules_dir)

    return cfg


def get_default_config_yaml() -> str:
    """Return the default config.yaml content for `sentineldb init`."""
    return """\
# SentinelDB Configuration
# See: https://github.com/sentineldb/sentineldb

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
default_application_id: default
"""


def save_config(cfg: SentinelConfig, path: Path | None = None) -> None:
    """Write config to YAML file."""
    path = get_config_path(path)
    data = cfg.model_dump()
    # Use ~ for home dir paths for readability
    home = str(Path.home())
    for key in ("data_dir", "rules_dir"):
        if data[key].startswith(home):
            data[key] = "~" + data[key][len(home):]
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        yaml.dump(data, f, default_flow_style=False, sort_keys=False)
