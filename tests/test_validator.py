import unittest

from services.upload_validator import validate_upload

ALLOWED = (".log", ".txt")
ONE_MB = 1024 * 1024
GOOD_LINE = b"2026-12-01 10:00:00 | LOGIN_FAILED | user=a | ip=192.0.2.1\n"


def check(filename, raw, max_bytes=ONE_MB, max_lines=100):
    return validate_upload(filename, raw, ALLOWED, max_bytes, max_lines)


class ValidatorTests(unittest.TestCase):
    def test_good_file(self):
        text, error = check("server.log", GOOD_LINE)
        self.assertIsNone(error)
        self.assertIn("LOGIN_FAILED", text)

    def test_txt_and_uppercase_extension(self):
        self.assertIsNone(check("server.txt", GOOD_LINE)[1])
        self.assertIsNone(check("SERVER.LOG", GOOD_LINE)[1])

    def test_no_file_name(self):
        self.assertIn("choose a file", check("", GOOD_LINE)[1])

    def test_wrong_extensions_are_rejected(self):
        for name in ("run.exe", "page.html", "script.py", "archive.zip", "noextension", "evil.log.exe"):
            text, error = check(name, GOOD_LINE)
            self.assertIsNone(text, name)
            self.assertIn("Only .log and .txt", error, name)

    def test_empty_file(self):
        self.assertIn("empty", check("a.log", b"")[1])

    def test_too_large(self):
        error = check("a.log", b"x" * 20, max_bytes=10)[1]
        self.assertIn("too large", error)

    def test_not_utf8(self):
        self.assertIn("UTF-8", check("a.log", b"\xff\xfe\xfa\x80 not text")[1])

    def test_binary_data(self):
        self.assertIn("binary", check("a.log", b"abc\x00def")[1])

    def test_too_many_lines(self):
        error = check("a.log", GOOD_LINE * 150, max_lines=100)[1]
        self.assertIn("too many lines", error)

    def test_windows_notepad_bom_is_removed(self):
        text, error = check("a.log", b"\xef\xbb\xbf" + GOOD_LINE)
        self.assertIsNone(error)
        self.assertTrue(text.startswith("2026"))


if __name__ == "__main__":
    unittest.main()
