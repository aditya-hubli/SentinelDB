"""Tests for the SQLite-backed alert store."""

import os
import tempfile
import pytest
from sentineldb.alerting.sqlite_store import SqliteAlertStore


@pytest.fixture
def store(tmp_path):
    db_path = tmp_path / "test_alerts.db"
    return SqliteAlertStore(db_path=db_path)


class TestSqliteAlertStore:
    def test_add_alert(self, store):
        alert = store.add_alert("critical_risk", "int-001", "Critical risk detected")
        assert alert["alert_id"]
        assert alert["type"] == "critical_risk"
        assert alert["interaction_id"] == "int-001"
        assert alert["detail"] == "Critical risk detected"
        assert alert["acknowledged"] is False

    def test_list_alerts(self, store):
        store.add_alert("test", "int-001", "Alert 1")
        store.add_alert("test", "int-002", "Alert 2")
        alerts = store.list_alerts()
        assert len(alerts) == 2

    def test_list_active_only(self, store):
        a1 = store.add_alert("test", "int-001", "Alert 1")
        store.add_alert("test", "int-002", "Alert 2")
        store.acknowledge(a1["alert_id"])
        active = store.list_alerts(active_only=True)
        assert len(active) == 1
        assert active[0]["interaction_id"] == "int-002"

    def test_acknowledge(self, store):
        alert = store.add_alert("test", "int-001", "Alert 1")
        result = store.acknowledge(alert["alert_id"], acknowledged_by="admin")
        assert result["acknowledged"] is True
        assert result["acknowledged_by"] == "admin"
        assert result["acknowledged_at"] is not None

    def test_acknowledge_nonexistent(self, store):
        result = store.acknowledge("nonexistent-id")
        assert result is None

    def test_get_active_count(self, store):
        store.add_alert("test", "int-001", "Alert 1")
        store.add_alert("test", "int-002", "Alert 2")
        assert store.get_active_count() == 2
        a = store.list_alerts()[0]
        store.acknowledge(a["alert_id"])
        assert store.get_active_count() == 1

    def test_clear(self, store):
        store.add_alert("test", "int-001", "Alert 1")
        store.add_alert("test", "int-002", "Alert 2")
        store.clear()
        assert len(store.list_alerts()) == 0

    def test_persistence(self, tmp_path):
        db_path = tmp_path / "persist_test.db"
        store1 = SqliteAlertStore(db_path=db_path)
        store1.add_alert("test", "int-001", "Persistent alert")
        del store1

        store2 = SqliteAlertStore(db_path=db_path)
        alerts = store2.list_alerts()
        assert len(alerts) == 1
        assert alerts[0]["detail"] == "Persistent alert"


def test_get_alert_store_uses_configured_data_dir(tmp_path, monkeypatch):
    from sentineldb import config as cfg_mod
    from sentineldb.alerting import alerts as alerts_module

    cfg_mod._config = None
    alerts_module._STORE_CACHE.clear()
    monkeypatch.setenv("SENTINELDB_CONFIG", str(tmp_path / "config.yaml"))
    monkeypatch.setenv("SENTINELDB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINELDB_RULES_DIR", str(tmp_path / "rules"))
    (tmp_path / "data").mkdir()
    (tmp_path / "rules").mkdir()

    store = alerts_module.get_alert_store()

    assert isinstance(store, SqliteAlertStore)
    assert store._db_path == str(tmp_path / "alerts.db")
