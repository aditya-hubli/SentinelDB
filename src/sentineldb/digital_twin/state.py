"""Digital Twin state -- rolling 7-day per-app trend metrics."""

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Optional

from sentineldb.schema.interaction import InteractionRecord


class DigitalTwinState:
    """Rolling 7-day per-app metrics for digital twin view."""

    def __init__(self):
        self._records: dict[str, list[dict]] = defaultdict(list)

    def update(self, record: InteractionRecord) -> None:
        entry = {
            "interaction_id": str(record.interaction_id),
            "timestamp": record.request_ts_utc.isoformat(),
            "risk_score": record.risk_score,
            "risk_band": record.risk_band.value,
            "violations_count": len(record.violations),
            "decision": record.decision.value,
            "rule_ids": [v.rule_id for v in record.violations],
        }
        self._records[record.application_id].append(entry)

    def get_state(self, application_id: str | None = None) -> dict:
        now = datetime.now(UTC)
        cutoff = now - timedelta(days=7)

        apps = [application_id] if application_id else list(self._records.keys())
        result = {}

        for app_id in apps:
            records = self._records.get(app_id, [])
            recent = [r for r in records if r["timestamp"] >= cutoff.isoformat()]

            if not recent:
                result[app_id] = {
                    "total": 0,
                    "violation_rate": 0.0,
                    "avg_risk": 0.0,
                    "top_rules": [],
                    "risk_trend": [],
                }
                continue

            total = len(recent)
            with_violations = sum(1 for r in recent if r["violations_count"] > 0)
            avg_risk = sum(r["risk_score"] for r in recent) / total

            # Top rules
            rule_counts: dict[str, int] = defaultdict(int)
            for r in recent:
                for rule_id in r["rule_ids"]:
                    rule_counts[rule_id] += 1
            top_rules = sorted(rule_counts.items(), key=lambda x: -x[1])[:5]

            # Daily trend
            daily: dict[str, list[float]] = defaultdict(list)
            for r in recent:
                day = r["timestamp"][:10]
                daily[day].append(r["risk_score"])
            risk_trend = [
                {"date": day, "avg_risk": sum(scores) / len(scores), "count": len(scores)}
                for day, scores in sorted(daily.items())
            ]

            result[app_id] = {
                "total": total,
                "violation_rate": round(with_violations / total, 4),
                "avg_risk": round(avg_risk, 4),
                "top_rules": [{"rule_id": r, "count": c} for r, c in top_rules],
                "risk_trend": risk_trend,
            }

        return result

    # Backwards-compatible methods used by other code
    def get_app_summary(self, application_id: str) -> dict:
        state = self.get_state(application_id)
        return state.get(application_id, {"count": 0, "avg_risk": 0.0, "violation_rate": 0.0})

    def get_all_summaries(self) -> dict[str, dict]:
        return self.get_state()


# Global singleton
digital_twin_state = DigitalTwinState()
