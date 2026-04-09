import re
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from sentineldb.config import get_config
from sentineldb.schema.interaction import InteractionRecord

# Allow only characters that are safe in directory / file-name segments.
# Date partitions:  YYYY-MM-DD with valid month (01-12) and day (01-31)
# Application IDs:  alphanumeric, hyphens, underscores, dots  (max 128 chars)
# Interaction IDs:  UUID hex + hyphens  (fixed length)
_SAFE_DATE_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$")
_SAFE_APP_ID_RE = re.compile(r"^[a-zA-Z0-9_.\-]{1,128}$")
_SAFE_UUID_RE = re.compile(r"^[a-f0-9\-]{32,36}$")


def _sanitize_path_component(value: str, pattern: re.Pattern, label: str) -> str:
    """Raise ValueError if *value* does not match the expected safe pattern."""
    if not pattern.fullmatch(value):
        raise ValueError(
            f"Unsafe path component for {label!r}: {value!r} — "
            "must match pattern " + pattern.pattern
        )
    return value


def _record_to_table(record: InteractionRecord) -> pa.Table:
    """Convert an InteractionRecord to a single-row PyArrow table."""
    data = record.model_dump(mode="json")
    # Convert lists/dicts to strings for Parquet compatibility
    data["interaction_id"] = str(data["interaction_id"])
    data["violations"] = str(data["violations"])
    data["pii_categories"] = str(data["pii_categories"])
    data["regulation_tags"] = str(data["regulation_tags"])
    data["metadata"] = str(data["metadata"])

    arrays = {k: pa.array([v]) for k, v in data.items()}
    return pa.table(arrays)


def write_interaction(record: InteractionRecord) -> Path:
    """Write a single interaction record to a partitioned Parquet file.

    Returns the path to the written file.
    Idempotent: skips write if file already exists.

    Path traversal protection: application_id, event_date, and
    interaction_id are validated against strict allowlists before being
    used as path components.
    """
    data_dir = Path(get_config().data_dir).resolve()

    # Validate every user-supplied path component before touching the filesystem.
    safe_event_date = _sanitize_path_component(
        str(record.event_date), _SAFE_DATE_RE, "event_date"
    )
    safe_app_id = _sanitize_path_component(
        str(record.application_id), _SAFE_APP_ID_RE, "application_id"
    )
    safe_iid = _sanitize_path_component(
        str(record.interaction_id), _SAFE_UUID_RE, "interaction_id"
    )

    partition_dir = data_dir / f"event_date={safe_event_date}" / f"application_id={safe_app_id}"
    partition_dir.mkdir(parents=True, exist_ok=True)

    # Confirm the resolved directory is still inside data_dir (defense-in-depth).
    try:
        partition_dir.resolve().relative_to(data_dir)
    except ValueError:
        raise ValueError(
            f"Resolved partition path {partition_dir!r} escapes data_dir {data_dir!r}"
        )

    file_path = partition_dir / f"{safe_iid}.parquet"

    if file_path.exists():
        return file_path  # Idempotent: skip if already written

    table = _record_to_table(record)
    pq.write_table(table, str(file_path))
    return file_path


def interaction_exists(interaction_id: str, event_date: str, application_id: str) -> bool:
    """Check if an interaction file already exists."""
    data_dir = Path(get_config().data_dir).resolve()

    safe_event_date = _sanitize_path_component(event_date, _SAFE_DATE_RE, "event_date")
    safe_app_id = _sanitize_path_component(application_id, _SAFE_APP_ID_RE, "application_id")
    safe_iid = _sanitize_path_component(interaction_id, _SAFE_UUID_RE, "interaction_id")

    file_path = data_dir / f"event_date={safe_event_date}" / f"application_id={safe_app_id}" / f"{safe_iid}.parquet"
    return file_path.exists()
