import math
from collections import defaultdict
from datetime import UTC, datetime, timedelta


class DriftDetector:
    """3-sigma drift detector for violation rates per application.

    Baseline: 7-day violation rate.
    Current: 1-hour violation rate.
    Drift alert fires when current rate exceeds baseline mean + 3*sigma,
    and at least 30 samples exist in the baseline window.
    """

    def __init__(self):
        # {app_id: [(timestamp, violated: bool), ...]}
        self._events: dict[str, list[tuple[datetime, bool]]] = defaultdict(list)

    def update(self, application_id: str, event_ts: datetime, violated: bool) -> None:
        self._events[application_id].append((event_ts, violated))

    def is_drift_active(self, application_id: str, now: datetime | None = None) -> bool:
        if now is None:
            now = datetime.now(UTC)

        events = self._events.get(application_id, [])

        # Baseline window: last 7 days
        baseline_start = now - timedelta(days=7)
        baseline_events = [(ts, v) for ts, v in events if baseline_start <= ts <= now]

        if len(baseline_events) < 30:
            return False

        # Compute baseline hourly violation rates
        hourly_rates = self._compute_hourly_rates(baseline_events, baseline_start, now)

        if len(hourly_rates) < 2:
            return False

        mean = sum(hourly_rates) / len(hourly_rates)
        variance = sum((r - mean) ** 2 for r in hourly_rates) / len(hourly_rates)
        sigma = math.sqrt(variance)

        if sigma == 0:
            return False

        # Current rate: last 1 hour
        hour_start = now - timedelta(hours=1)
        hour_events = [(ts, v) for ts, v in events if hour_start <= ts <= now]

        if not hour_events:
            return False

        current_rate = sum(1 for _, v in hour_events if v) / len(hour_events)
        threshold = mean + 3 * sigma

        return current_rate > threshold

    def _compute_hourly_rates(self, events, start, end) -> list[float]:
        """Break events into 1-hour buckets and compute violation rate per bucket."""
        rates = []
        bucket_start = start
        while bucket_start < end:
            bucket_end = bucket_start + timedelta(hours=1)
            bucket = [(ts, v) for ts, v in events if bucket_start <= ts < bucket_end]
            if bucket:
                rate = sum(1 for _, v in bucket if v) / len(bucket)
                rates.append(rate)
            bucket_start = bucket_end
        return rates


# Global singleton for the MVP single-process deployment
drift_detector = DriftDetector()
