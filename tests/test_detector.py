import unittest
from datetime import datetime, timedelta

from services.detector import TIME_FORMAT, detect_repeated_failures, severity_for


def failures(ip, start, count, gap_seconds, kind="LOGIN_FAILED"):
    """Build `count` events from one IP, one every `gap_seconds` seconds."""
    first = datetime.strptime(start, TIME_FORMAT)
    return [
        {"time": (first + timedelta(seconds=i * gap_seconds)).strftime(TIME_FORMAT),
         "type": kind, "user": "admin", "ip": ip}
        for i in range(count)
    ]


class DetectorTests(unittest.TestCase):
    def test_five_failures_in_one_minute_raise_an_alert(self):
        alerts = detect_repeated_failures(failures("192.0.2.1", "2026-12-01 10:00:00", 5, 10))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "192.0.2.1")
        self.assertEqual(alerts[0]["failed_count"], 5)
        self.assertEqual(alerts[0]["first_seen"], "2026-12-01 10:00:00")
        self.assertEqual(alerts[0]["last_seen"], "2026-12-01 10:00:40")
        self.assertEqual(alerts[0]["severity"], "Low")

    def test_four_failures_are_not_enough(self):
        self.assertEqual(detect_repeated_failures(failures("192.0.2.1", "2026-12-01 10:00:00", 4, 10)), [])

    def test_failures_spread_too_far_apart_do_not_count(self):
        # 5 failures, one every 8 minutes -> never more than 2 inside any 10-minute window
        self.assertEqual(detect_repeated_failures(failures("192.0.2.1", "2026-12-01 10:00:00", 5, 8 * 60)), [])

    def test_window_edge_is_inclusive(self):
        # 5 failures exactly 2.5 minutes apart: first and last are exactly 10 minutes apart
        alerts = detect_repeated_failures(failures("192.0.2.1", "2026-12-01 10:00:00", 5, 150))
        self.assertEqual(len(alerts), 1)

    def test_just_outside_the_window_is_not_counted(self):
        # first and last are 10 minutes and 4 seconds apart
        alerts = detect_repeated_failures(failures("192.0.2.1", "2026-12-01 10:00:00", 5, 151))
        self.assertEqual(alerts, [])

    def test_successful_logins_are_ignored(self):
        events = failures("192.0.2.1", "2026-12-01 10:00:00", 10, 5, kind="LOGIN_SUCCESS")
        self.assertEqual(detect_repeated_failures(events), [])

    def test_each_ip_is_judged_separately(self):
        events = (failures("192.0.2.1", "2026-12-01 10:00:00", 3, 10)
                  + failures("192.0.2.2", "2026-12-01 10:00:00", 3, 10))
        # 6 failures in total, but only 3 per IP
        self.assertEqual(detect_repeated_failures(events), [])

    def test_unsorted_input_is_handled(self):
        events = failures("192.0.2.1", "2026-12-01 10:00:00", 6, 10)
        events.reverse()
        alerts = detect_repeated_failures(events)
        self.assertEqual(alerts[0]["failed_count"], 6)
        self.assertEqual(alerts[0]["first_seen"], "2026-12-01 10:00:00")

    def test_busiest_window_is_reported(self):
        events = (failures("192.0.2.1", "2026-12-01 08:00:00", 5, 10)       # 5 early
                  + failures("192.0.2.1", "2026-12-01 14:00:00", 9, 10))    # 9 later
        alerts = detect_repeated_failures(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["failed_count"], 9)
        self.assertEqual(alerts[0]["first_seen"], "2026-12-01 14:00:00")

    def test_strongest_alert_comes_first(self):
        events = (failures("192.0.2.1", "2026-12-01 10:00:00", 6, 10)
                  + failures("192.0.2.2", "2026-12-01 10:00:00", 12, 10))
        self.assertEqual([a["ip"] for a in detect_repeated_failures(events)],
                         ["192.0.2.2", "192.0.2.1"])

    def test_custom_threshold_and_window(self):
        events = failures("192.0.2.1", "2026-12-01 10:00:00", 3, 10)
        self.assertEqual(len(detect_repeated_failures(events, threshold=3, window_minutes=1)), 1)
        self.assertEqual(detect_repeated_failures(events, threshold=4, window_minutes=1), [])

    def test_no_events(self):
        self.assertEqual(detect_repeated_failures([]), [])


class SeverityTests(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(severity_for(5), "Low")
        self.assertEqual(severity_for(9), "Low")
        self.assertEqual(severity_for(10), "Medium")
        self.assertEqual(severity_for(19), "Medium")
        self.assertEqual(severity_for(20), "High")
        self.assertEqual(severity_for(500), "High")


if __name__ == "__main__":
    unittest.main()
