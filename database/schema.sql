CREATE TABLE IF NOT EXISTS admins (
    admin_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS log_files (
    file_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    original_name TEXT    NOT NULL,
    stored_name   TEXT    NOT NULL UNIQUE,
    uploaded_by   INTEGER NOT NULL,
    uploaded_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    valid_lines   INTEGER NOT NULL DEFAULT 0,
    invalid_lines INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (uploaded_by) REFERENCES admins (admin_id)
);

CREATE TABLE IF NOT EXISTS log_events (
    event_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id    INTEGER NOT NULL,
    event_time TEXT    NOT NULL,
    event_type TEXT    NOT NULL
               CHECK (event_type IN ('LOGIN_SUCCESS', 'LOGIN_FAILED')),
    username   TEXT    NOT NULL,
    ip_address TEXT    NOT NULL,
    FOREIGN KEY (file_id) REFERENCES log_files (file_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id      INTEGER NOT NULL,
    ip_address   TEXT    NOT NULL,
    failed_count INTEGER NOT NULL,
    first_seen   TEXT    NOT NULL,
    last_seen    TEXT    NOT NULL,
    severity     TEXT    NOT NULL CHECK (severity IN ('Low', 'Medium', 'High')),
    status       TEXT    NOT NULL DEFAULT 'Open'
                 CHECK (status IN ('Open', 'Reviewed', 'Closed')),
    created_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (file_id) REFERENCES log_files (file_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_file ON log_events (file_id);
CREATE INDEX IF NOT EXISTS idx_events_ip   ON log_events (ip_address);



CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address     TEXT    NOT NULL,
    username_tried TEXT    NOT NULL,
    success        INTEGER NOT NULL CHECK (success IN (0, 1)),
    attempted_at   TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attempts_ip ON login_attempts (ip_address, attempted_at);