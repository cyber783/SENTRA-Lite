import unittest

from services.log_parser import parse_line, parse_log_text


class ParseLineTests(unittest.TestCase):
    def test_valid_line(self):
        event, reason = parse_line("2026-12-01 10:15:32 | LOGIN_FAILED | user=admin | ip=192.0.2.10")
        self.assertIsNone(reason)
        self.assertEqual(event, {
            "time": "2026-12-01 10:15:32", "type": "LOGIN_FAILED",
            "user": "admin", "ip": "192.0.2.10",
        })

    def test_extra_spaces_are_allowed(self):
        event, reason = parse_line("2026-12-01 10:15:32|LOGIN_SUCCESS|   user=riya  |ip=10.0.0.25")
        self.assertIsNone(reason)
        self.assertEqual(event["type"], "LOGIN_SUCCESS")

    def test_timestamp_is_normalised(self):
        event, _ = parse_line("2026-12-1 9:05:03 | LOGIN_FAILED | user=a | ip=192.0.2.1")
        self.assertEqual(event["time"], "2026-12-01 09:05:03")

    def test_ipv6_is_accepted(self):
        event, reason = parse_line("2026-12-01 10:00:00 | LOGIN_FAILED | user=a | ip=2001:db8::1")
        self.assertIsNone(reason)
        self.assertEqual(event["ip"], "2001:db8::1")

    def test_bad_timestamp(self):
        self.assertEqual(parse_line("2026-13-45 10:00:00 | LOGIN_FAILED | user=a | ip=192.0.2.1")[1],
                         "invalid timestamp")
        self.assertEqual(parse_line("yesterday | LOGIN_FAILED | user=a | ip=192.0.2.1")[1],
                         "invalid timestamp")

    def test_unknown_event_type(self):
        self.assertEqual(parse_line("2026-12-01 10:00:00 | LOGIN_RETRY | user=a | ip=192.0.2.1")[1],
                         "unknown event type")

    def test_bad_ip(self):
        for bad in ("999.1.1.1", "not-an-ip", "192.0.2", ""):
            line = "2026-12-01 10:00:00 | LOGIN_FAILED | user=a | ip=" + bad
            self.assertEqual(parse_line(line)[1], "invalid IP address", bad)

    def test_wrong_number_of_fields(self):
        self.assertEqual(parse_line("this is not a log line")[1], "needs 4 fields separated by |")
        self.assertEqual(parse_line("a | b | c | d | e")[1], "needs 4 fields separated by |")

    def test_missing_labels(self):
        self.assertEqual(parse_line("2026-12-01 10:00:00 | LOGIN_FAILED | admin | ip=192.0.2.1")[1],
                         "missing user=")
        self.assertEqual(parse_line("2026-12-01 10:00:00 | LOGIN_FAILED | user=a | 192.0.2.1")[1],
                         "missing ip=")

    def test_dangerous_usernames_are_rejected(self):
        for bad in ("' OR '1'='1", "a b", "<script>", "x" * 51, ""):
            line = "2026-12-01 10:00:00 | LOGIN_FAILED | user=" + bad + " | ip=192.0.2.1"
            event, reason = parse_line(line)
            self.assertIsNone(event, bad)
            self.assertEqual(reason, "invalid username", bad)


class ParseLogTextTests(unittest.TestCase):
    def test_comments_and_blank_lines_are_skipped(self):
        text = (
            "# header comment\n"
            "\n"
            "2026-12-01 10:00:00 | LOGIN_FAILED | user=a | ip=192.0.2.1\n"
            "   \n"
            "2026-12-01 10:00:05 | LOGIN_SUCCESS | user=b | ip=192.0.2.2\n"
        )
        events, invalid = parse_log_text(text)
        self.assertEqual(len(events), 2)
        self.assertEqual(invalid, [])

    def test_invalid_lines_are_reported_with_line_numbers(self):
        text = (
            "2026-12-01 10:00:00 | LOGIN_FAILED | user=a | ip=192.0.2.1\n"
            "garbage\n"
            "2026-12-01 10:00:05 | LOGIN_SUCCESS | user=b | ip=999.0.0.1\n"
        )
        events, invalid = parse_log_text(text)
        self.assertEqual(len(events), 1)
        self.assertEqual([number for number, _ in invalid], [2, 3])

    def test_windows_line_endings(self):
        text = ("2026-12-01 10:00:00 | LOGIN_FAILED | user=a | ip=192.0.2.1\r\n"
                "2026-12-01 10:00:05 | LOGIN_FAILED | user=a | ip=192.0.2.1\r\n")
        events, invalid = parse_log_text(text)
        self.assertEqual(len(events), 2)
        self.assertEqual(invalid, [])

    def test_empty_text(self):
        self.assertEqual(parse_log_text(""), ([], []))


if __name__ == "__main__":
    unittest.main()
