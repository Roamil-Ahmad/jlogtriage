"""Tests for detectors and grouping."""

from __future__ import annotations

import unittest
from pathlib import Path

from jlogtriage.detect import analyze
from jlogtriage.parse import iter_events_from_path

FIXTURES = Path(__file__).parent / "fixtures"


class DetectTests(unittest.TestCase):
    def test_hikaricp_fixture(self) -> None:
        result = analyze(iter_events_from_path(FIXTURES / "hikaricp_app.log"))
        self.assertTrue(result.has_fail_signal)
        kinds = {b.kind for b in result.issues.values()}
        self.assertIn("hikaricp", kinds)
        self.assertIn("timeout", kinds)
        hikari = [b for b in result.issues.values() if b.kind == "hikaricp"]
        self.assertTrue(any(b.count >= 1 for b in hikari))
        self.assertTrue(
            any(b.pool_name and "springHikariCP2" in b.pool_name for b in hikari)
            or any("springHikariCP2" in b.fingerprint for b in hikari)
        )
        # Secrets must not appear in samples
        for b in result.issues.values():
            self.assertNotIn("SuperSecret123", b.sample)
            self.assertNotIn("dbpass", b.sample)

    def test_tomcat_timeouts_grouped(self) -> None:
        result = analyze(iter_events_from_path(FIXTURES / "tomcat_catalina.log"))
        self.assertTrue(result.has_fail_signal)
        timeouts = [b for b in result.issues.values() if b.kind == "timeout"]
        self.assertTrue(timeouts)
        self.assertGreaterEqual(sum(b.count for b in timeouts), 2)
        exceptions = [b for b in result.issues.values() if b.kind == "exception"]
        self.assertTrue(any("SocketTimeoutException" in b.fingerprint for b in exceptions))

    def test_wildfly_deploy(self) -> None:
        result = analyze(iter_events_from_path(FIXTURES / "wildfly_server.log"))
        self.assertTrue(result.has_fail_signal)
        deploy = [b for b in result.issues.values() if b.kind == "deploy"]
        self.assertTrue(deploy)


if __name__ == "__main__":
    unittest.main()
