"""Tests for session/store.py — SessionStore and SqliteSessionStore."""

import pytest
from datetime import UTC, datetime
from pathlib import Path

from sentineldb.session.store import (
    Session,
    SessionStore,
    SqliteSessionStore,
    Turn,
    MAX_TURNS_PER_SESSION,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_turn(index: int = 0, violations: list[dict] | None = None) -> Turn:
    return Turn(
        turn_index=index,
        prompt_text=f"prompt {index}",
        response_text=f"response {index}",
        timestamp=datetime.now(UTC).isoformat(),
        interaction_id=f"iid-{index}",
        violations=violations or [],
    )


# ---------------------------------------------------------------------------
# In-memory SessionStore
# ---------------------------------------------------------------------------

class TestSessionStore:
    def setup_method(self):
        self.store = SessionStore()

    def test_get_or_create_new_session(self):
        """get_or_create should create a new Session for an unknown id."""
        session = self.store.get_or_create("conv-1", user_id="alice", application_id="app-a")
        assert isinstance(session, Session)
        assert session.conversation_id == "conv-1"
        assert session.user_id == "alice"
        assert session.application_id == "app-a"
        assert session.turn_count == 0

    def test_get_or_create_returns_existing_session(self):
        """Calling get_or_create twice with the same id returns the same object."""
        s1 = self.store.get_or_create("conv-2", user_id="bob")
        s1.session_risk_score = 0.42  # mutate to verify identity
        s2 = self.store.get_or_create("conv-2", user_id="bob")
        assert s1 is s2
        assert s2.session_risk_score == 0.42

    def test_add_turn_appends(self):
        """add_turn should append the turn to the session."""
        self.store.get_or_create("conv-3")
        self.store.add_turn("conv-3", _make_turn(0))
        self.store.add_turn("conv-3", _make_turn(1))
        session = self.store.get("conv-3")
        assert session.turn_count == 2
        assert session.turns[0].turn_index == 0
        assert session.turns[1].turn_index == 1

    def test_sliding_window_enforced(self):
        """Turns beyond MAX_TURNS_PER_SESSION are dropped from the front."""
        self.store.get_or_create("conv-4")
        for i in range(MAX_TURNS_PER_SESSION + 5):
            self.store.add_turn("conv-4", _make_turn(i))
        session = self.store.get("conv-4")
        assert len(session.turns) == MAX_TURNS_PER_SESSION
        # Oldest turns (index 0-4) should be gone; window starts at 5
        assert session.turns[0].turn_index == 5

    def test_get_returns_none_for_unknown_id(self):
        """get() on an unknown conversation_id returns None."""
        assert self.store.get("nonexistent-id") is None

    def test_list_sessions_no_filter(self):
        """list_sessions without filter returns all sessions."""
        self.store.get_or_create("c1", application_id="app-x")
        self.store.get_or_create("c2", application_id="app-y")
        results = self.store.list_sessions()
        ids = {r["conversation_id"] for r in results}
        assert {"c1", "c2"}.issubset(ids)

    def test_list_sessions_with_application_id_filter(self):
        """list_sessions(application_id=...) returns only matching sessions."""
        self.store.get_or_create("c3", application_id="my-app")
        self.store.get_or_create("c4", application_id="other-app")
        results = self.store.list_sessions(application_id="my-app")
        assert all(r["application_id"] == "my-app" for r in results)
        assert any(r["conversation_id"] == "c3" for r in results)
        assert not any(r["conversation_id"] == "c4" for r in results)

    def test_list_sessions_includes_turn_count(self):
        """list_sessions entries expose turn_count."""
        self.store.get_or_create("c5")
        self.store.add_turn("c5", _make_turn(0))
        self.store.add_turn("c5", _make_turn(1))
        result = next(r for r in self.store.list_sessions() if r["conversation_id"] == "c5")
        assert result["turn_count"] == 2


# ---------------------------------------------------------------------------
# Session.get_prompt_level_violations
# ---------------------------------------------------------------------------

class TestSessionViolationAggregation:
    def test_aggregates_violations_across_turns(self):
        """get_prompt_level_violations merges violations from all turns."""
        session = Session(conversation_id="s1", user_id="u", application_id="a")
        session.add_turn(_make_turn(0, violations=[{"rule_id": "GDPR_PII_EMAIL"}]))
        session.add_turn(_make_turn(1, violations=[{"rule_id": "HIPAA_PHI"}, {"rule_id": "CCPA_PII"}]))
        session.add_turn(_make_turn(2, violations=[]))

        all_v = session.get_prompt_level_violations()
        assert len(all_v) == 3
        rule_ids = [v["rule_id"] for v in all_v]
        assert "GDPR_PII_EMAIL" in rule_ids
        assert "HIPAA_PHI" in rule_ids
        assert "CCPA_PII" in rule_ids

    def test_each_violation_carries_turn_index_and_interaction_id(self):
        """Each aggregated violation should include turn_index and interaction_id."""
        session = Session(conversation_id="s2", user_id="u", application_id="a")
        session.add_turn(_make_turn(3, violations=[{"rule_id": "GDPR_PII_EMAIL"}]))
        v = session.get_prompt_level_violations()[0]
        assert v["turn_index"] == 3
        assert v["interaction_id"] == "iid-3"

    def test_empty_turns_returns_empty_list(self):
        session = Session(conversation_id="s3", user_id="u", application_id="a")
        assert session.get_prompt_level_violations() == []


# ---------------------------------------------------------------------------
# SqliteSessionStore — persistence
# ---------------------------------------------------------------------------

class TestSqliteSessionStore:
    def test_create_close_reopen_data_persists(self, tmp_path: Path):
        """Data written to SqliteSessionStore survives a close/reopen cycle."""
        db_path = tmp_path / "sessions.db"

        # Write session + turn
        store1 = SqliteSessionStore(db_path=db_path)
        store1.get_or_create("conv-sqlite-1", user_id="alice", application_id="app-z")
        store1.add_turn("conv-sqlite-1", _make_turn(0))
        store1.add_turn("conv-sqlite-1", _make_turn(1))
        del store1  # "close"

        # Reopen and verify
        store2 = SqliteSessionStore(db_path=db_path)
        session = store2.get("conv-sqlite-1")
        assert session is not None
        assert session.user_id == "alice"
        assert session.application_id == "app-z"
        assert session.turn_count == 2
        assert session.turns[0].turn_index == 0
        assert session.turns[1].turn_index == 1

    def test_multiple_sessions_persist(self, tmp_path: Path):
        """Multiple sessions all survive a reopen."""
        db_path = tmp_path / "sessions.db"

        store1 = SqliteSessionStore(db_path=db_path)
        store1.get_or_create("conv-a", application_id="alpha")
        store1.get_or_create("conv-b", application_id="beta")
        del store1

        store2 = SqliteSessionStore(db_path=db_path)
        assert store2.get("conv-a") is not None
        assert store2.get("conv-b") is not None
        assert store2.get("conv-c") is None

    def test_sliding_window_persisted_correctly(self, tmp_path: Path):
        """Sliding window state is correctly written and re-read from SQLite."""
        db_path = tmp_path / "sessions.db"

        store = SqliteSessionStore(db_path=db_path)
        store.get_or_create("conv-win")
        for i in range(MAX_TURNS_PER_SESSION + 3):
            store.add_turn("conv-win", _make_turn(i))

        # Reopen
        store2 = SqliteSessionStore(db_path=db_path)
        session = store2.get("conv-win")
        assert len(session.turns) == MAX_TURNS_PER_SESSION
        # The first kept turn should be index 3 (0-2 were evicted)
        assert session.turns[0].turn_index == 3

    def test_in_memory_store_get_returns_none_for_unknown(self, tmp_path: Path):
        """Ensure get() on SqliteSessionStore returns None for missing conv."""
        db_path = tmp_path / "empty.db"
        store = SqliteSessionStore(db_path=db_path)
        assert store.get("no-such-conv") is None


def test_get_session_store_uses_configured_data_dir(tmp_path, monkeypatch):
    from sentineldb import config as cfg_mod
    from sentineldb.session import store as store_module

    cfg_mod._config = None
    store_module._STORE_CACHE.clear()
    monkeypatch.setenv("SENTINELDB_CONFIG", str(tmp_path / "config.yaml"))
    monkeypatch.setenv("SENTINELDB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("SENTINELDB_RULES_DIR", str(tmp_path / "rules"))
    (tmp_path / "data").mkdir()
    (tmp_path / "rules").mkdir()

    store = store_module.get_session_store()

    assert isinstance(store, SqliteSessionStore)
    assert Path(store._db_path) == tmp_path / "sessions.db"
