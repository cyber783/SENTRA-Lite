"""All database reading and writing for the app lives here.

Every query uses ? placeholders (parameterized queries), so user input is
never glued into SQL text.
"""

ALERT_STATUSES = ("Open", "Reviewed", "Closed")


# ---------- Writing ----------
def store_analysis(conn, admin_id, original_name, stored_name, events, invalid_count, alerts):
    """Save one uploaded file, its events and its alerts in ONE transaction.

    If anything fails, nothing is saved (the `with conn:` block rolls back).
    Returns the new file_id.
    """
    with conn:
        cursor = conn.execute(
            "INSERT INTO log_files "
            "(original_name, stored_name, uploaded_by, valid_lines, invalid_lines) "
            "VALUES (?, ?, ?, ?, ?)",
            (original_name, stored_name, admin_id, len(events), invalid_count),
        )
        file_id = cursor.lastrowid

        conn.executemany(
            "INSERT INTO log_events (file_id, event_time, event_type, username, ip_address) "
            "VALUES (?, ?, ?, ?, ?)",
            [(file_id, e["time"], e["type"], e["user"], e["ip"]) for e in events],
        )
        conn.executemany(
            "INSERT INTO alerts "
            "(file_id, ip_address, failed_count, first_seen, last_seen, severity) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [(file_id, a["ip"], a["failed_count"], a["first_seen"], a["last_seen"], a["severity"])
             for a in alerts],
        )
    return file_id


def update_alert_status(conn, alert_id, status):
    """Change an alert's status. Returns how many rows changed (0 or 1)."""
    if status not in ALERT_STATUSES:
        return 0
    with conn:
        cursor = conn.execute(
            "UPDATE alerts SET status = ? WHERE alert_id = ?", (status, alert_id)
        )
    return cursor.rowcount


def delete_file(conn, file_id):
    """Delete a file record (its events and alerts go with it).

    Returns the stored file name so the caller can remove the file from disk,
    or None if the file_id does not exist.
    """
    row = conn.execute(
        "SELECT stored_name FROM log_files WHERE file_id = ?", (file_id,)
    ).fetchone()
    if row is None:
        return None
    with conn:
        conn.execute("DELETE FROM log_files WHERE file_id = ?", (file_id,))
    return row["stored_name"]


# ---------- Reading ----------
def list_files(conn, limit=20):
    rows = conn.execute(
        "SELECT f.file_id, f.original_name, f.uploaded_at, f.valid_lines, f.invalid_lines, "
        "       a.username AS uploaded_by, "
        "       (SELECT COUNT(*) FROM alerts al WHERE al.file_id = f.file_id) AS alert_count "
        "FROM log_files f JOIN admins a ON a.admin_id = f.uploaded_by "
        "ORDER BY f.file_id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def list_alerts(conn, status=None):
    """List alerts (High severity first). `status` filters if it is a valid status."""
    sql = (
        "SELECT a.alert_id, a.ip_address, a.failed_count, a.first_seen, a.last_seen, "
        "       a.severity, a.status, f.original_name "
        "FROM alerts a JOIN log_files f ON f.file_id = a.file_id"
    )
    params = ()
    if status in ALERT_STATUSES:
        sql += " WHERE a.status = ?"
        params = (status,)
    sql += (
        " ORDER BY CASE a.severity WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END,"
        " a.alert_id DESC LIMIT 200"
    )
    return [dict(row) for row in conn.execute(sql, params).fetchall()]


def alert_status_counts(conn):
    """Return {'All': n, 'Open': n, 'Reviewed': n, 'Closed': n}."""
    counts = {"All": 0, "Open": 0, "Reviewed": 0, "Closed": 0}
    for row in conn.execute("SELECT status, COUNT(*) AS n FROM alerts GROUP BY status"):
        counts[row["status"]] = row["n"]
        counts["All"] += row["n"]
    return counts


def get_dashboard_data(conn):
    """Collect everything the dashboard page needs."""
    totals = conn.execute(
        "SELECT COUNT(*) AS total, "
        "       COALESCE(SUM(CASE WHEN event_type = 'LOGIN_FAILED'  THEN 1 ELSE 0 END), 0) AS failed, "
        "       COALESCE(SUM(CASE WHEN event_type = 'LOGIN_SUCCESS' THEN 1 ELSE 0 END), 0) AS success, "
        "       COUNT(DISTINCT ip_address) AS unique_ips "
        "FROM log_events"
    ).fetchone()
    open_alerts = conn.execute(
        "SELECT COUNT(*) FROM alerts WHERE status = 'Open'"
    ).fetchone()[0]
    file_count = conn.execute("SELECT COUNT(*) FROM log_files").fetchone()[0]

    top_ips = conn.execute(
        "SELECT ip_address, COUNT(*) AS failures FROM log_events "
        "WHERE event_type = 'LOGIN_FAILED' "
        "GROUP BY ip_address ORDER BY failures DESC, ip_address LIMIT 5"
    ).fetchall()

    # last 24 hour-buckets that have events (event_time looks like 'YYYY-MM-DD HH:MM:SS',
    # so the first 13 characters are 'YYYY-MM-DD HH')
    timeline = conn.execute(
        "SELECT substr(event_time, 1, 13) AS bucket, "
        "       SUM(CASE WHEN event_type = 'LOGIN_FAILED'  THEN 1 ELSE 0 END) AS failed, "
        "       SUM(CASE WHEN event_type = 'LOGIN_SUCCESS' THEN 1 ELSE 0 END) AS success "
        "FROM log_events GROUP BY bucket ORDER BY bucket DESC LIMIT 24"
    ).fetchall()
    timeline = list(reversed(timeline))

    recent_alerts = conn.execute(
        "SELECT alert_id, ip_address, failed_count, severity, status, first_seen "
        "FROM alerts ORDER BY alert_id DESC LIMIT 5"
    ).fetchall()

    total = totals["total"]
    failure_rate = round(100.0 * totals["failed"] / total, 1) if total else 0

    return {
        "stats": {
            "total": total,
            "failed": totals["failed"],
            "success": totals["success"],
            "unique_ips": totals["unique_ips"],
            "open_alerts": open_alerts,
            "files": file_count,
            "failure_rate": failure_rate,
        },
        "chart": {
            "success": totals["success"],
            "failed": totals["failed"],
            "top_ips": {
                "labels": [row["ip_address"] for row in top_ips],
                "counts": [row["failures"] for row in top_ips],
            },
            "timeline": {
                "labels": [row["bucket"] + ":00" for row in timeline],
                "failed": [row["failed"] for row in timeline],
                "success": [row["success"] for row in timeline],
            },
        },
        "recent_alerts": [dict(row) for row in recent_alerts],
    }
