"""Alert store -- collects and manages alerts emitted during ingestion.

Supports webhook dispatch, acknowledgment, and filtering.
"""

import logging
import uuid
from datetime import datetime, UTC
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import httpx

from sentineldb.config import get_config

logger = logging.getLogger(__name__)


def _is_safe_webhook_url(url: str) -> bool:
    """Return True only if *url* is an https:// URL with a non-private hostname.

    Blocks:
    - http:// (unencrypted)
    - file://, ftp://, etc.
    - Loopback / link-local / private-range addresses (SSRF mitigation)
    - Empty strings
    """
    if not url:
        return False
    try:
        parsed = urlparse(url)
    except Exception:
        return False

    if parsed.scheme != "https":
        return False

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False

    # Block well-known SSRF targets
    _BLOCKED_HOSTNAMES = {
        "localhost",
        "metadata.google.internal",
    }
    if hostname in _BLOCKED_HOSTNAMES:
        return False

    # Block loopback and link-local
    import ipaddress
    try:
        addr = ipaddress.ip_address(hostname)
        if addr.is_loopback or addr.is_link_local or addr.is_private:
            return False
    except ValueError:
        pass  # Not an IP address — hostname-based check is sufficient

    return True


class AlertStore:
    """In-memory alert store for MVP."""

    def __init__(self):
        self._alerts: list[dict] = []

    def add_alert(self, alert_type: str, interaction_id: str, message: str) -> dict:
        alert = {
            "alert_id": str(uuid.uuid4()),
            "type": alert_type,
            "interaction_id": interaction_id,
            "detail": message,
            "timestamp": datetime.now(UTC).isoformat(),
            "acknowledged": False,
            "acknowledged_at": None,
            "acknowledged_by": None,
        }
        self._alerts.append(alert)

        # Fire webhook if enabled — SSRF guard enforced via _is_safe_webhook_url
        cfg = get_config()
        if cfg.webhook_enabled and _is_safe_webhook_url(cfg.webhook_url):
            try:
                httpx.post(cfg.webhook_url, json=alert, timeout=5.0)
            except Exception:
                pass  # Fire-and-forget
        elif cfg.webhook_enabled and cfg.webhook_url and not _is_safe_webhook_url(cfg.webhook_url):
            logger.warning(
                "Webhook dispatch skipped: URL failed SSRF safety check: %s",
                cfg.webhook_url,
            )

        return alert

    def list_alerts(self, active_only: bool = False) -> list[dict]:
        if active_only:
            return [a for a in self._alerts if not a["acknowledged"]]
        return list(self._alerts)

    def acknowledge(self, alert_id: str, acknowledged_by: str = "system") -> Optional[dict]:
        for alert in self._alerts:
            if alert["alert_id"] == alert_id:
                alert["acknowledged"] = True
                alert["acknowledged_at"] = datetime.now(UTC).isoformat()
                alert["acknowledged_by"] = acknowledged_by
                return alert
        return None

    def get_active_count(self) -> int:
        return sum(1 for a in self._alerts if not a["acknowledged"])

    def clear(self) -> None:
        self._alerts.clear()


_STORE_CACHE: dict[str, object] = {}


def _current_alert_db_path() -> Path:
    return Path(get_config().data_dir).parent / "alerts.db"


def _store_key() -> str:
    return str(_current_alert_db_path().resolve())


def _create_alert_store() -> AlertStore:
    try:
        from sentineldb.alerting.sqlite_store import SqliteAlertStore
        return SqliteAlertStore(db_path=_current_alert_db_path())
    except Exception as exc:
        logger.warning("Falling back to in-memory alert store: %s", exc)
        return AlertStore()


def _fallback_alert_store(key: str, existing: object) -> AlertStore:
    fallback = AlertStore()
    if hasattr(existing, "_alerts"):
        fallback._alerts = list(existing._alerts)
    _STORE_CACHE[key] = fallback
    return fallback


def get_alert_store() -> AlertStore:
    key = _store_key()
    store = _STORE_CACHE.get(key)
    if store is None:
        store = _create_alert_store()
        _STORE_CACHE[key] = store
    return store  # type: ignore[return-value]


class AlertStoreProxy:
    """Resolve the alert store lazily so config changes take effect."""

    def _call(self, method: str, *args, **kwargs):
        key = _store_key()
        store = get_alert_store()
        try:
            return getattr(store, method)(*args, **kwargs)
        except Exception as exc:
            logger.warning("Alert store method '%s' failed, falling back to in-memory: %s", method, exc)
            fallback = _fallback_alert_store(key, store)
            return getattr(fallback, method)(*args, **kwargs)

    def add_alert(self, alert_type: str, interaction_id: str, message: str) -> dict:
        return self._call("add_alert", alert_type, interaction_id, message)

    def list_alerts(self, active_only: bool = False) -> list[dict]:
        return self._call("list_alerts", active_only=active_only)

    def acknowledge(self, alert_id: str, acknowledged_by: str = "system") -> Optional[dict]:
        return self._call("acknowledge", alert_id, acknowledged_by=acknowledged_by)

    def get_active_count(self) -> int:
        return self._call("get_active_count")

    def clear(self) -> None:
        self._call("clear")


alert_store = AlertStoreProxy()
