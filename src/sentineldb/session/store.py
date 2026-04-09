"""Session store — tracks conversation history for context-aware compliance checks.

Maintains a sliding window of recent turns per conversation, enabling
multi-turn jailbreak detection, cumulative PII tracking, and session-level risk.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from dataclasses import dataclass, field, asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class Turn:
    """A single turn in a conversation."""
    turn_index: int
    prompt_text: str
    response_text: str
    timestamp: str
    interaction_id: str
    # Prompt-level results
    decision: str = "allow"
    risk_score: float = 0.0
    violations: list[dict] = field(default_factory=list)
    pii_detected: bool = False
    sanitizer_flags: list[str] = field(default_factory=list)


@dataclass
class Session:
    """A conversation session with sliding window of turns."""
    conversation_id: str
    user_id: str
    application_id: str
    turns: list[Turn] = field(default_factory=list)
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    # Context-level violations detected across turns
    context_violations: list[dict] = field(default_factory=list)
    session_risk_score: float = 0.0

    @property
    def turn_count(self) -> int:
        return len(self.turns)

    def add_turn(self, turn: Turn) -> None:
        self.turns.append(turn)

    def get_recent_turns(self, n: int = 10) -> list[Turn]:
        return self.turns[-n:]

    def get_all_prompt_text(self) -> str:
        """Concatenate all prompt texts for context analysis."""
        return "\n".join(t.prompt_text for t in self.turns)

    def get_all_response_text(self) -> str:
        return "\n".join(t.response_text for t in self.turns)

    def get_prompt_level_violations(self) -> list[dict]:
        """All violations from individual turn checks."""
        result = []
        for t in self.turns:
            for v in t.violations:
                result.append({**v, "turn_index": t.turn_index, "interaction_id": t.interaction_id})
        return result


MAX_TURNS_PER_SESSION = 50


class SessionStore:
    """In-memory session store with optional SQLite persistence."""

    def __init__(self):
        self._sessions: dict[str, Session] = {}

    def get_or_create(self, conversation_id: str, user_id: str = "anonymous",
                      application_id: str = "default") -> Session:
        if conversation_id not in self._sessions:
            self._sessions[conversation_id] = Session(
                conversation_id=conversation_id,
                user_id=user_id,
                application_id=application_id,
            )
        return self._sessions[conversation_id]

    def get(self, conversation_id: str) -> Optional[Session]:
        return self._sessions.get(conversation_id)

    def add_turn(self, conversation_id: str, turn: Turn) -> Session:
        session = self._sessions.get(conversation_id)
        if session is None:
            raise KeyError(f"Session {conversation_id} not found")
        session.add_turn(turn)
        # Enforce sliding window
        if len(session.turns) > MAX_TURNS_PER_SESSION:
            session.turns = session.turns[-MAX_TURNS_PER_SESSION:]
        return session

    def list_sessions(self, application_id: str | None = None) -> list[dict]:
        results = []
        for s in self._sessions.values():
            if application_id and s.application_id != application_id:
                continue
            results.append({
                "conversation_id": s.conversation_id,
                "user_id": s.user_id,
                "application_id": s.application_id,
                "turn_count": s.turn_count,
                "session_risk_score": s.session_risk_score,
                "context_violations": len(s.context_violations),
                "created_at": s.created_at,
            })
        return results

    def clear(self) -> None:
        self._sessions.clear()


class SqliteSessionStore(SessionStore):
    """Persistent session store backed by SQLite."""

    def __init__(self, db_path: str | Path | None = None):
        super().__init__()
        if db_path is None:
            from sentineldb.config import get_config
            db_path = Path(get_config().data_dir).parent / "sessions.db"
        self._db_path = str(db_path)
        self._ensure_table()
        self._load_all()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_table(self) -> None:
        Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    conversation_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    application_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    data TEXT NOT NULL
                )
            """)

    def _load_all(self) -> None:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM sessions").fetchall()
        for row in rows:
            data = json.loads(row["data"])
            turns = [Turn(**t) for t in data.get("turns", [])]
            session = Session(
                conversation_id=row["conversation_id"],
                user_id=row["user_id"],
                application_id=row["application_id"],
                turns=turns,
                created_at=row["created_at"],
                context_violations=data.get("context_violations", []),
                session_risk_score=data.get("session_risk_score", 0.0),
            )
            self._sessions[session.conversation_id] = session

    def _persist(self, session: Session) -> None:
        data = {
            "turns": [asdict(t) for t in session.turns],
            "context_violations": session.context_violations,
            "session_risk_score": session.session_risk_score,
        }
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO sessions (conversation_id, user_id, application_id, created_at, data) VALUES (?, ?, ?, ?, ?)",
                (session.conversation_id, session.user_id, session.application_id,
                 session.created_at, json.dumps(data, default=str)),
            )

    def get_or_create(self, conversation_id: str, user_id: str = "anonymous",
                      application_id: str = "default") -> Session:
        session = super().get_or_create(conversation_id, user_id, application_id)
        self._persist(session)
        return session

    def add_turn(self, conversation_id: str, turn: Turn) -> Session:
        session = super().add_turn(conversation_id, turn)
        self._persist(session)
        return session

    def clear(self) -> None:
        super().clear()
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions")


_STORE_CACHE: dict[str, SessionStore] = {}


def _current_session_db_path() -> Path:
    from sentineldb.config import get_config
    return Path(get_config().data_dir).parent / "sessions.db"


def _store_key() -> str:
    return str(_current_session_db_path().resolve())


def _create_session_store() -> SessionStore:
    try:
        return SqliteSessionStore(db_path=_current_session_db_path())
    except Exception as exc:
        logger.warning("Falling back to in-memory session store: %s", exc)
        return SessionStore()


def _fallback_session_store(key: str, existing: SessionStore) -> SessionStore:
    fallback = SessionStore()
    fallback._sessions = dict(existing._sessions)
    _STORE_CACHE[key] = fallback
    return fallback


def get_session_store() -> SessionStore:
    key = _store_key()
    store = _STORE_CACHE.get(key)
    if store is None:
        store = _create_session_store()
        _STORE_CACHE[key] = store
    return store


class SessionStoreProxy:
    """Resolve the backing session store lazily from the active config."""

    def _call(self, method: str, *args, **kwargs):
        key = _store_key()
        store = get_session_store()
        try:
            return getattr(store, method)(*args, **kwargs)
        except Exception as exc:
            logger.warning("Session store method '%s' failed, falling back to in-memory: %s", method, exc)
            fallback = _fallback_session_store(key, store)
            return getattr(fallback, method)(*args, **kwargs)

    def get_or_create(
        self,
        conversation_id: str,
        user_id: str = "anonymous",
        application_id: str = "default",
    ) -> Session:
        return self._call(
            "get_or_create",
            conversation_id,
            user_id=user_id,
            application_id=application_id,
        )

    def get(self, conversation_id: str) -> Optional[Session]:
        return self._call("get", conversation_id)

    def add_turn(self, conversation_id: str, turn: Turn) -> Session:
        return self._call("add_turn", conversation_id, turn)

    def list_sessions(self, application_id: str | None = None) -> list[dict]:
        return self._call("list_sessions", application_id=application_id)

    def clear(self) -> None:
        self._call("clear")


session_store = SessionStoreProxy()
