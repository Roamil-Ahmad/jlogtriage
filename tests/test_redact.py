"""Tests for secret redaction."""

from __future__ import annotations

import unittest

from jlogtriage.redact import redact_line


class RedactTests(unittest.TestCase):
    def test_password_equals(self) -> None:
        out = redact_line("login password=SuperSecret123 ok")
        self.assertIn("***REDACTED***", out)
        self.assertNotIn("SuperSecret123", out)

    def test_jdbc_password(self) -> None:
        line = "url=jdbc:postgresql://db:5432/app?user=app&password=dbpass"
        out = redact_line(line)
        self.assertIn("***REDACTED***", out)
        self.assertNotIn("dbpass", out)

    def test_bearer_token(self) -> None:
        out = redact_line("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake")
        self.assertIn("***REDACTED***", out)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake", out)

    def test_api_key(self) -> None:
        out = redact_line("api_key=abcd1234")
        self.assertNotIn("abcd1234", out)


if __name__ == "__main__":
    unittest.main()
