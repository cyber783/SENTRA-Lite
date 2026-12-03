"""Tracks failed admin logins and blocks an IP address after too many failures.

Rule: if one IP address makes LOCKOUT_THRESHOLD failed admin logins within
LOCKOUT_MINUTES minutes, further logins from that IP are refused until the
old failures are older than the window.
"""
from datetime import datetime, timedelta, timezone

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def _utc_now():
    return datetime.now(timezone.utc)


def record_attempt(conn, ip_address, username, success):
    """Save one admin login attempt (successful or not)."""
    with conn:
        conn.execute(
            "INSERT INTO login_attempts (ip_address, username_tried, success, attempted_at) "
            "VALUES (?, ?, ?, ?)",
            (ip_address, (username or "")[:50], 1 if success else 0,
             _utc_now().strftime(TIME_FORMAT)),
        )


def recent_failures(conn, ip_address, window_minutes):
    """Count failed logins from one IP inside the time window."""
    since = (_utc_now() - timedelta(minutes=window_minutes)).strftime(TIME_FORMAT)
    row = conn.execute(
        "SELECT COUNT(*) FROM login_attempts "
        "WHERE ip_address = ? AND success = 0 AND attempted_at >= ?",
        (ip_address, since),
    ).fetchone()
    return row[0]


def is_locked(conn, ip_address, threshold, window_minutes):
    """True when this IP has reached the failure limit inside the window."""
    return recent_failures(conn, ip_address, window_minutes) >= threshold


def suspicious_logins(conn, threshold, window_minutes):
    """List IPs that are currently locked, for the dashboard warning."""
    since = (_utc_now() - timedelta(minutes=window_minutes)).strftime(TIME_FORMAT)
    rows = conn.execute(
        "SELECT ip_address, COUNT(*) AS failures, MAX(attempted_at) AS last_try "
        "FROM login_attempts "
        "WHERE success = 0 AND attempted_at >= ? "
        "GROUP BY ip_address HAVING COUNT(*) >= ? "
        "ORDER BY failures DESC",
        (since, threshold),
    ).fetchall()
    return [dict(row) for row in rows]