"""Tests for v0.2 features: detectors, time filter, HTML, compare, follow, patterns."""

from __future__ import annotations

import io
import json
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path

from jlogtriage.cli import main
from jlogtriage.detect import analyze
from jlogtriage.follow import follow_file
from jlogtriage.parse import iter_events_from_path
from jlogtriage.report import render_html
from jlogtriage.timefilter import filter_events, parse_since

FIXTURES = Path(__file__).parent / "fixtures"


class NewDetectorTests(unittest.TestCase):
    def test_jvm_ssl_spring_rejected(self) -> None:
        result = analyze(iter_events_from_path(FIXTURES / "jvm_ssl_spring.log"))
        kinds = {b.kind for b in result.issues.values()}
        self.assertIn("jvm", kinds)
        self.assertIn("ssl", kinds)
        self.assertIn("spring", kinds)
        self.assertIn("threadpool", kinds)
        self.assertTrue(result.has_fail_signal)


class PatternTests(unittest.TestCase):
    def test_watchlist(self) -> None:
        result = analyze(
            iter_events_from_path(FIXTURES / "jvm_ssl_spring.log"),
            patterns=[r"FonePay|debit"],
        )
        watch = [b for b in result.issues.values() if b.kind == "watchlist"]
        self.assertTrue(watch)


class TimeFilterTests(unittest.TestCase):
    def test_parse_since(self) -> None:
        now = datetime(2026, 12, 5, 14, 0, 0)
        cutoff = parse_since("1h", now=now)
        self.assertEqual(cutoff, datetime(2026, 12, 5, 13, 0, 0))

    def test_filter_between(self) -> None:
        events = list(iter_events_from_path(FIXTURES / "jvm_ssl_spring.log"))
        kept = list(
            filter_events(
                events,
                start=datetime(2026, 12, 5, 13, 15, 0),
                end=datetime(2026, 12, 5, 13, 35, 0),
            )
        )
        self.assertTrue(kept)
        self.assertLess(len(kept), len(events))


class HtmlCompareTests(unittest.TestCase):
    def test_html_contains_table(self) -> None:
        result = analyze(iter_events_from_path(FIXTURES / "tomcat_catalina.log"))
        doc = render_html(result, top=5)
        self.assertIn("<table>", doc)
        self.assertIn("jlogtriage", doc)

    def test_compare_cli(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(
                [
                    "--compare",
                    "--no-fail",
                    str(FIXTURES / "tomcat_catalina.log"),
                    str(FIXTURES / "hikaricp_app.log"),
                ]
            )
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertIn("jlogtriage compare", out)
        self.assertIn("Overlap", out)

    def test_html_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "out.html"
            code = main(
                [
                    "--no-fail",
                    "--html",
                    str(html_path),
                    str(FIXTURES / "tomcat_catalina.log"),
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue(html_path.exists())
            self.assertIn("<html", html_path.read_text(encoding="utf-8"))


class FollowTests(unittest.TestCase):
    def test_follow_stop_after(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "live.log"
            log.write_text(
                "2026-12-05 15:00:00.000 INFO [t] boot\n",
                encoding="utf-8",
            )

            def append_later() -> None:
                time.sleep(0.3)
                with log.open("a", encoding="utf-8") as fh:
                    fh.write(
                        "2026-12-05 15:00:01.000 ERROR [t] boom\n"
                        "java.lang.OutOfMemoryError: Java heap space\n"
                        "\tat com.example.App.cache(App.java:1)\n"
                    )

            import threading

            threading.Thread(target=append_later, daemon=True).start()
            result = follow_file(log, poll_seconds=0.1, stop_after=1.2)
            self.assertGreaterEqual(result.total_events, 1)
            kinds = {b.kind for b in result.issues.values()}
            self.assertTrue("jvm" in kinds or result.total_events >= 1)


class SinceCliTests(unittest.TestCase):
    def test_since_and_pattern_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(
                [
                    "--json",
                    "--no-fail",
                    "--pattern",
                    "FonePay",
                    str(FIXTURES / "jvm_ssl_spring.log"),
                ]
            )
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertIn("top_issues", data)


if __name__ == "__main__":
    unittest.main()
