"""Persistent alert store backed by SQLite at ~/.sentineldb/alerts.db."""

import logging
import sqlite3
import uuid
from datetime import datetime, UTC
from pathlib import Path
from typing import Optional

import httpx

from sentineldb.alerting.alerts import _is_safe_webhook_url
from sentineldb.config import get_config

logger = logging.getLogger(__name__)

_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    interaction_id TEXT NOT NULL,
    detail TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    acknowledged_at TEXT,
    acknowledged_by TEXT
)
"""


class SqliteAlertStore:
    """Persistent alert store using SQLite."""

    def __init__(self, db_path: str | Path | None = None):
        if db_path is None:
            db_path = Path(get_config().data_dir).parent / "alerts.db"
        self._db_path = str(db_path)
        self._ensure_table()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_table(self) -> None:
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(_CREATE_TABLE)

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

        with self._connect() as conn:
            conn.execute(
                "INSERT INTO alerts (alert_id, type, interaction_id, detail, timestamp) VALUES (?, ?, ?, ?, ?)",
                (alert["alert_id"], alert["type"], alert["interaction_id"], alert["detail"], alert["timestamp"]),
            )

        # Fire webhook if enabled — SSRF guard enforced via _is_safe_webhook_url
        cfg = get_config()
        if cfg.webhook_enabled and _is_safe_webhook_url(cfg.webhook_url):
            try:
                httpx.post(cfg.webhook_url, json=alert, timeout=5.0)
            except Exception:
                pass
        elif cfg.webhook_enabled and cfg.webhook_url and not _is_safe_webhook_url(cfg.webhook_url):
            logger.warning(
                "Webhook dispatch skipped: URL failed SSRF safety check: %s",
                cfg.webhook_url,
            )

        return alert

    def list_alerts(self, active_only: bool = False) -> list[dict]:
        with self._connect() as conn:
            if active_only:
                rows = conn.execute("SELECT * FROM alerts WHERE acknowledged = 0 ORDER BY timestamp DESC").fetchall()
            else:
                rows = conn.execute("SELECT * FROM alerts ORDER BY timestamp DESC").fetchall()
        return [self._row_to_dict(r) for r in rows]

    def acknowledge(self, alert_id: str, acknowledged_by: str = "system") -> Optional[dict]:
        now = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE alerts SET acknowledged = 1, acknowledged_at = ?, acknowledged_by = ? WHERE alert_id = ?",
                (now, acknowledged_by, alert_id),
            )
            row = conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def get_active_count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0").fetchone()
        return row[0]

    def clear(self) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM alerts")

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict:
        d = dict(row)
        d["acknowledged"] = bool(d["acknowledged"])
        return d
