"""Rule-based detection of repeated failed logins.

Rule: if one IP address has THRESHOLD or more LOGIN_FAILED events
inside any WINDOW_MINUTES-minute period, raise ONE alert for that IP.
(Events exactly WINDOW_MINUTES apart still count as inside the window.)
"""
from collections import defaultdict
from datetime import datetime, timedelta

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def severity_for(failed_count):
    """Turn the number of failures into a severity label."""
    if failed_count >= 20:
        return "High"
    if failed_count >= 10:
        return "Medium"
    return "Low"


def detect_repeated_failures(events, threshold=5, window_minutes=10):
    """Return a list of alert dictionaries (strongest first)."""
    # Step 1: collect the failure times of every IP address
    failures_by_ip = defaultdict(list)
    for event in events:
        if event["type"] == "LOGIN_FAILED":
            failures_by_ip[event["ip"]].append(
                datetime.strptime(event["time"], TIME_FORMAT)
            )

    window = timedelta(minutes=window_minutes)
    alerts = []

    for ip, times in failures_by_ip.items():
        times.sort()

        # Step 2: slide a window over the sorted times and remember
        # the busiest window (most failures inside it).
        best_count, best_start, best_end = 0, None, None
        left = 0
        for right in range(len(times)):
            while times[right] - times[left] > window:
                left += 1                      # window too wide: drop the oldest failure
            count = right - left + 1
            if count > best_count:
                best_count, best_start, best_end = count, times[left], times[right]

        # Step 3: if the busiest window reaches the threshold, raise an alert
        if best_count >= threshold:
            alerts.append({
                "ip": ip,
                "failed_count": best_count,
                "first_seen": best_start.strftime(TIME_FORMAT),
                "last_seen": best_end.strftime(TIME_FORMAT),
                "severity": severity_for(best_count),
            })

    alerts.sort(key=lambda alert: (-alert["failed_count"], alert["ip"]))
    return alerts
