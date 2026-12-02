"""Creates SYNTHETIC demo logs for SENTRA Lite.

Everything here is made up: the user names are invented and the IP addresses
come from ranges reserved for documentation (192.0.2.x, 198.51.100.x, 203.0.113.x)
or from private office ranges (10.0.x.x). No real person or system is involved.

Run from the project root:   python sample_logs/generate_sample_logs.py
It writes two files next to this script:
    sample_attack.log   normal traffic + 3 attackers + a few deliberately bad lines
    sample_normal.log   normal traffic only (should create 0 alerts)
"""
import os
import random
from datetime import datetime, timedelta

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
HERE = os.path.dirname(os.path.abspath(__file__))

# each office user always logs in from the same private IP address
OFFICE_USERS = {
    "riya": "10.0.0.11", "arjun": "10.0.0.12", "meera": "10.0.0.13",
    "kabir": "10.0.0.14", "sana": "10.0.0.15", "dev": "10.0.0.16",
    "ananya": "10.0.0.17", "rohan": "10.0.0.18",
}


def make_line(moment, kind, user, ip):
    return "{} | {:<13} | user={} | ip={}".format(moment.strftime(TIME_FORMAT), kind, user, ip)


def normal_traffic(rng, day):
    """About 120 ordinary events spread over a working day (mostly successful)."""
    start = datetime.strptime(day + " 08:00:00", TIME_FORMAT)
    events = []
    for _ in range(120):
        moment = start + timedelta(seconds=rng.randint(0, 10 * 3600))
        user = rng.choice(list(OFFICE_USERS))
        kind = "LOGIN_FAILED" if rng.random() < 0.06 else "LOGIN_SUCCESS"
        events.append((moment, make_line(moment, kind, user, OFFICE_USERS[user])))
    return events


def burst(day, clock, ip, users, count, gap_seconds):
    """`count` failed logins from one IP, one every `gap_seconds` seconds."""
    first = datetime.strptime(day + " " + clock, TIME_FORMAT)
    events = []
    for i in range(count):
        moment = first + timedelta(seconds=i * gap_seconds)
        events.append((moment, make_line(moment, "LOGIN_FAILED", users[i % len(users)], ip)))
    return events


def write_log(path, title, events, extra_lines=()):
    events.sort(key=lambda pair: pair[0])
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("# SENTRA Lite synthetic demo log - {}\n".format(title))
        f.write("# All names and IP addresses are fictional.\n")
        for _, text in events:
            f.write(text + "\n")
        for text in extra_lines:
            f.write(text + "\n")


def main():
    rng = random.Random(2026)        # fixed seed: the same files every time
    day = "2026-12-01"

    # ----- file 1: normal traffic only -----
    write_log(os.path.join(HERE, "sample_normal.log"),
              "normal traffic only", normal_traffic(rng, day))

    # ----- file 2: normal traffic + attackers -----
    events = normal_traffic(rng, day)
    events += burst(day, "02:14:10", "192.0.2.77", ["admin", "root", "administrator"], 22, 21)   # High
    events += burst(day, "03:40:00", "203.0.113.45", ["admin", "backup"], 12, 30)               # Medium
    events += burst(day, "05:05:00", "198.51.100.23", ["admin"], 6, 40)                         # Low
    events += burst(day, "06:10:00", "192.0.2.99", ["admin"], 4, 60)                            # below threshold
    events += burst(day, "07:00:00", "198.51.100.200", ["admin"], 5, 8 * 60)                    # too slow to count

    bad_lines = [
        "# The next 4 lines are deliberately malformed to demonstrate validation.",
        "2026-13-45 10:00:00 | LOGIN_FAILED | user=bob | ip=192.0.2.5",
        "2026-12-01 10:00:00 | LOGIN_RETRY | user=bob | ip=192.0.2.5",
        "2026-12-01 10:00:00 | LOGIN_FAILED | user=bob | ip=999.1.1.1",
        "this line is not a log entry",
    ]
    write_log(os.path.join(HERE, "sample_attack.log"),
              "normal traffic plus attacks", events, bad_lines)
    print("Created sample_normal.log and sample_attack.log in", HERE)


if __name__ == "__main__":
    main()
