import duckdb
import re
from pathlib import Path

from sentineldb.config import get_config


def _escape_single_quotes(value: str) -> str:
    """Escape single quotes in a string that will be embedded in a DuckDB SQL literal.

    DuckDB uses standard SQL escaping: a single quote is escaped as two single
    quotes ('').  This is only needed for the ``read_parquet(...)`` path
    argument which cannot be passed as a bind parameter in the DuckDB Python
    API.  All filter values are passed via parameterised ``?`` placeholders and
    are therefore safe regardless of content.
    """
    return value.replace("'", "''")


class QueryEngine:
    _DATE_ONLY_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")

    def _get_parquet_glob(self) -> str:
        return str(Path(get_config().data_dir) / "**" / "*.parquet")

    def _has_data(self) -> bool:
        """Check if any parquet files exist."""
        data_path = Path(get_config().data_dir)
        if not data_path.exists():
            return False
        return any(data_path.rglob("*.parquet"))

    @classmethod
    def _normalize_ts_filter(cls, value: str, *, is_end: bool) -> str:
        """Expand YYYY-MM-DD filters to full UTC day boundaries."""
        if cls._DATE_ONLY_PATTERN.fullmatch(value):
            suffix = "T23:59:59.999999Z" if is_end else "T00:00:00Z"
            return f"{value}{suffix}"
        return value

    def query_interactions(
        self, filters: dict, limit: int = 50, offset: int = 0
    ) -> tuple[list[dict], int]:
        if not self._has_data():
            return [], 0

        glob_path = _escape_single_quotes(self._get_parquet_glob())
        conn = duckdb.connect()

        where_clauses = []
        params = []

        if "start_ts" in filters:
            where_clauses.append("request_ts_utc >= ?")
            params.append(self._normalize_ts_filter(str(filters["start_ts"]), is_end=False))
        if "end_ts" in filters:
            where_clauses.append("request_ts_utc <= ?")
            params.append(self._normalize_ts_filter(str(filters["end_ts"]), is_end=True))
        if "application_id" in filters:
            where_clauses.append("application_id = ?")
            params.append(filters["application_id"])
        if "user_id" in filters:
            where_clauses.append("user_id = ?")
            params.append(filters["user_id"])
        if "risk_band" in filters:
            where_clauses.append("risk_band = ?")
            params.append(filters["risk_band"])
        if "regulation" in filters:
            where_clauses.append("regulation_tags LIKE ?")
            params.append(f"%{filters['regulation']}%")
        if "rule_id" in filters:
            where_clauses.append("violations LIKE ?")
            params.append(f"%{filters['rule_id']}%")
        if "severity" in filters:
            where_clauses.append("violations LIKE ?")
            params.append(f"%\'severity\': '{str(filters['severity']).lower()}'%")

        where_str = " AND ".join(where_clauses) if where_clauses else "1=1"

        # Count query — glob_path is escaped; all filter values use ? bind params.
        count_sql = f"SELECT COUNT(*) FROM read_parquet('{glob_path}', hive_partitioning=true) WHERE {where_str}"
        total = conn.execute(count_sql, params).fetchone()[0]

        # Data query
        data_sql = f"""
            SELECT * FROM read_parquet('{glob_path}', hive_partitioning=true)
            WHERE {where_str}
            ORDER BY request_ts_utc DESC
            LIMIT ? OFFSET ?
        """
        result = conn.execute(data_sql, params + [limit, offset])
        columns = [desc[0] for desc in result.description]
        rows = result.fetchall()

        data = []
        for row in rows:
            record = {}
            for col, val in zip(columns, row):
                record[col] = str(val) if val is not None else None
            data.append(record)

        conn.close()
        return data, total

    def get_overview_metrics(self) -> dict:
        if not self._has_data():
            return {
                "total_interactions": 0,
                "violation_rate": 0.0,
                "avg_risk_score": 0.0,
                "active_alerts": 0,
                "blocked_count": 0,
                "top_rules": [],
                "trend_7d": {},
            }

        glob_path = _escape_single_quotes(self._get_parquet_glob())
        conn = duckdb.connect()

        # Basic aggregates — glob_path is escaped, no user-supplied values here.
        stats = conn.execute(
            f"""
            SELECT
                COUNT(*) as total,
                AVG(risk_score) as avg_risk,
                SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END) as blocked,
                SUM(CASE WHEN violations != '[]' THEN 1 ELSE 0 END) as with_violations
            FROM read_parquet('{glob_path}', hive_partitioning=true)
        """
        ).fetchone()

        total = stats[0]
        avg_risk = float(stats[1]) if stats[1] else 0.0
        blocked = int(stats[2])
        with_violations = int(stats[3])
        violation_rate = with_violations / total if total > 0 else 0.0

        # 7-day trend
        try:
            trend_rows = conn.execute(
                f"""
                SELECT
                    event_date,
                    COUNT(*) as count,
                    AVG(risk_score) as avg_risk,
                    SUM(CASE WHEN violations != '[]' THEN 1 ELSE 0 END) as violations_count
                FROM read_parquet('{glob_path}', hive_partitioning=true)
                WHERE event_date >= CAST(CURRENT_DATE - INTERVAL '7 days' AS VARCHAR)
                GROUP BY event_date
                ORDER BY event_date
            """
            ).fetchall()
            trend = [
                {
                    "date": str(r[0]),
                    "count": r[1],
                    "avg_risk": float(r[2]),
                    "violations": r[3],
                }
                for r in trend_rows
            ]
        except Exception:
            trend = []

        conn.close()

        return {
            "total_interactions": total,
            "violation_rate": round(violation_rate, 4),
            "avg_risk_score": round(avg_risk, 4),
            "blocked_count": blocked,
            "top_rules": [],
            "trend_7d": trend,
        }
