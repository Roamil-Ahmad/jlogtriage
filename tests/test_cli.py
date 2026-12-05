"""CLI smoke tests."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from jlogtriage.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


class CliTests(unittest.TestCase):
    def test_text_report_fail_exit(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([str(FIXTURES / "hikaricp_app.log")])
        self.assertEqual(code, 1)
        out = buf.getvalue()
        self.assertIn("jlogtriage report", out)
        self.assertIn("hikaricp", out.lower())

    def test_json_and_no_fail(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(
                ["--json", "--no-fail", "--top", "5", str(FIXTURES / "tomcat_catalina.log")]
            )
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertIn("total_events", data)
        self.assertIn("top_issues", data)
        self.assertTrue(data["has_fail_signal"])

    def test_missing_file(self) -> None:
        code = main(["does-not-exist-xyz.log"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
