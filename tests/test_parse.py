"""Tests for log parsing and stack grouping."""

from __future__ import annotations

import gzip
import tempfile
import unittest
from pathlib import Path

from jlogtriage.parse import iter_events_from_lines, iter_events_from_path

FIXTURES = Path(__file__).parent / "fixtures"


class ParseTests(unittest.TestCase):
    def test_groups_stack_trace(self) -> None:
        lines = [
            "2026-12-05 10:00:00.000 ERROR [t] boom",
            "java.net.SocketTimeoutException: Read timed out",
            "\tat com.example.Client.call(Client.java:10)",
            "\tat com.example.Servlet.doPost(Servlet.java:20)",
            "2026-12-05 10:00:01.000 INFO [t] next",
        ]
        events = list(iter_events_from_lines(lines, source="t.log"))
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].level, "ERROR")
        self.assertIn("SocketTimeoutException", events[0].text)
        self.assertIn("at com.example.Client.call", events[0].text)
        self.assertEqual(events[1].level, "INFO")

    def test_tomcat_fixture(self) -> None:
        events = list(iter_events_from_path(FIXTURES / "tomcat_catalina.log"))
        self.assertGreaterEqual(len(events), 3)
        joined = "\n".join(e.text for e in events)
        self.assertIn("SocketTimeoutException", joined)
        # Bearer token must be redacted during parse
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake", joined)
        self.assertIn("***REDACTED***", joined)

    def test_gzip(self) -> None:
        raw = (FIXTURES / "tomcat_catalina.log").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            gz_path = Path(tmp) / "sample.log.gz"
            with gzip.open(gz_path, "wb") as fh:
                fh.write(raw)
            events = list(iter_events_from_path(gz_path))
        self.assertGreaterEqual(len(events), 3)


if __name__ == "__main__":
    unittest.main()
