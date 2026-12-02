"""Reads security log text and turns each valid line into an event.

Log format (one event per line, fields separated by |):

    2026-12-01 10:15:32 | LOGIN_FAILED | user=admin | ip=192.0.2.10

Blank lines and lines starting with # are ignored.
Every other line must pass ALL checks below, or it is counted as invalid.
"""
import ipaddress
import re
from datetime import datetime

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
ALLOWED_EVENT_TYPES = ("LOGIN_SUCCESS", "LOGIN_FAILED")
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.@-]{1,50}")


def parse_line(line):
    """Check one log line.

    Returns (event, None) when the line is valid,
    or (None, reason) when it is not.
    """
    parts = [part.strip() for part in line.split("|")]
    if len(parts) != 4:
        return None, "needs 4 fields separated by |"
    time_text, event_type, user_part, ip_part = parts

    # 1. timestamp must be a real date and time
    try:
        moment = datetime.strptime(time_text, TIME_FORMAT)
    except ValueError:
        return None, "invalid timestamp"

    # 2. event type must be one we know
    if event_type not in ALLOWED_EVENT_TYPES:
        return None, "unknown event type"

    # 3. username: user=<letters, digits, _ . @ ->
    if not user_part.startswith("user="):
        return None, "missing user="
    username = user_part[len("user="):]
    if not USERNAME_PATTERN.fullmatch(username):
        return None, "invalid username"

    # 4. IP address must be a real IPv4 or IPv6 address
    if not ip_part.startswith("ip="):
        return None, "missing ip="
    try:
        address = ipaddress.ip_address(ip_part[len("ip="):])
    except ValueError:
        return None, "invalid IP address"

    event = {
        "time": moment.strftime(TIME_FORMAT),   # always zero-padded, so text sorts correctly
        "type": event_type,
        "user": username,
        "ip": str(address),
    }
    return event, None


def parse_log_text(text):
    """Parse a whole log file.

    Returns (events, invalid) where
      events  = list of valid event dictionaries
      invalid = list of (line_number, reason) for lines that failed
    """
    events = []
    invalid = []
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        event, reason = parse_line(line)
        if event is None:
            invalid.append((number, reason))
        else:
            events.append(event)
    return events, invalid
