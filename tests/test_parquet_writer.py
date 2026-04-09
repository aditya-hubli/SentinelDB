import os
from pathlib import Path
import pytest

from sentineldb.schema.interaction import InteractionRecord
from sentineldb.logger.parquet_writer import write_interaction
from sentineldb import config as config_module


@pytest.fixture(autouse=True)
def temp_data_dir(tmp_path, monkeypatch):
    """Override config to use a temp directory."""
    data_dir = str(tmp_path / "data")
    # Reset config singleton and set env var to control data_dir
    config_module._config = None
    monkeypatch.setenv("SENTINELDB_DATA_DIR", data_dir)
    monkeypatch.setenv("SENTINELDB_CONFIG", str(tmp_path / "nonexistent.yaml"))
    yield tmp_path / "data"
    config_module._config = None


def _make_record(**kwargs):
    defaults = {
        "application_id": "test-app",
        "user_id": "user-1",
        "prompt_text": "Hello world",
        "response_text": "Hi there",
    }
    defaults.update(kwargs)
    return InteractionRecord(**defaults)


def test_write_creates_parquet_file(temp_data_dir):
    record = _make_record()
    path = write_interaction(record)
    assert path.exists()
    assert path.suffix == ".parquet"
    assert f"event_date={record.event_date}" in str(path)
    assert f"application_id={record.application_id}" in str(path)


def test_write_is_idempotent(temp_data_dir):
    record = _make_record()
    path1 = write_interaction(record)
    mtime1 = path1.stat().st_mtime
    path2 = write_interaction(record)
    mtime2 = path2.stat().st_mtime
    assert path1 == path2
    assert mtime1 == mtime2


def test_different_ids_create_different_files(temp_data_dir):
    r1 = _make_record()
    r2 = _make_record()
    p1 = write_interaction(r1)
    p2 = write_interaction(r2)
    assert p1 != p2
    assert p1.exists()
    assert p2.exists()
