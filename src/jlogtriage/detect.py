"""Detectors: exception fingerprints, timeouts, HikariCP, deploy failures."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from jlogtriage.parse import LogEvent

_EXCEPTION_HEADER = re.compile(
    r"^(?:Caused by:\s*)?"
    r"(?P<cls>(?:[\w$]+\.)+[A-Z][\w$]*(?:Exception|Error|Throwable))"
    r"(?::\s*(?P<msg>.*))?$"
)

_APP_FRAME = re.compile(
    r"^\s+at\s+(?P<frame>(?!java\.|javax\.|jakarta\.|sun\.|jdk\.|org\.jboss\.|"
    r"org\.wildfly\.|org\.apache\.catalina\.|org\.apache\.tomcat\.|"
    r"org\.springframework\.|org\.hibernate\.|com\.zaxxer\.hikari\.)"
    r"[\w.$]+)\("
)

_ANY_FRAME = re.compile(r"^\s+at\s+(?P<frame>[\w.$]+)\(")

_TIMEOUT = re.compile(
    r"(?i)SocketTimeoutException|Read timed out|request timed out|"
    r"Connection timed out|connect timed out"
)

_HIKARI = re.compile(
    r"(?i)SQLTransientConnectionException|"
    r"Connection is not available,\s*request timed out after|"
    r"Connection leak detection|"
    r"Apparent connection leak|"
    r"ProxyLeakTask|"
    r"leakDetectionThreshold"
)

_HIKARI_POOL = re.compile(
    r"(?i)(?:HikariPool-|pool\s+['\"]?)([A-Za-z0-9_.-]+)"
)

_DEPLOY = re.compile(
    r"(?i)WFLYSRV\d+|DEPLOYMENTS IN ERROR|"
    r"FAIL - Application(?: at context path)?|"
    r"Deployment.*failed"
)

_SEVERE_LEVELS = frozenset({"ERROR", "SEVERE", "FATAL"})


@dataclass
class IssueBucket:
    """Grouped issue with occurrence metadata."""

    kind: str
    fingerprint: str
    count: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    sample: str = ""
    pool_name: str | None = None
    sources: Counter[str] = field(default_factory=Counter)

    def bump(self, event: LogEvent) -> None:
        self.count += 1
        ts = event.timestamp
        if ts:
            if self.first_seen is None or ts < self.first_seen:
                self.first_seen = ts
            if self.last_seen is None or ts > self.last_seen:
                self.last_seen = ts
        if not self.sample:
            self.sample = event.lines[0][:240] if event.lines else event.message[:240]
        if event.source:
            self.sources[event.source] += 1


@dataclass
class TriageResult:
    """Full triage summary for a set of events."""

    total_events: int = 0
    level_counts: Counter[str] = field(default_factory=Counter)
    issues: dict[str, IssueBucket] = field(default_factory=dict)
    has_fail_signal: bool = False

    def sorted_issues(self, top: int | None = None) -> list[IssueBucket]:
        items = sorted(self.issues.values(), key=lambda b: (-b.count, b.fingerprint))
        if top is not None:
            return items[:top]
        return items


def _exception_fingerprint(event: LogEvent) -> str | None:
    cls: str | None = None
    msg_snip = ""
    # Prefer the deepest "Caused by" (root cause); else the first exception header.
    for line in event.lines:
        stripped = line.strip()
        m = _EXCEPTION_HEADER.match(stripped)
        if not m:
            continue
        if cls is None or stripped.startswith("Caused by:"):
            cls = m.group("cls")
            raw_msg = (m.group("msg") or "").strip()
            msg_snip = re.sub(r"\d+", "N", raw_msg)[:80]
    if not cls:
        return None

    frame = None
    for line in event.lines:
        am = _APP_FRAME.match(line)
        if am:
            frame = am.group("frame")
            break
    if frame is None:
        for line in event.lines:
            am = _ANY_FRAME.match(line)
            if am:
                frame = am.group("frame")
                break

    if frame:
        return f"{cls} @ {frame}"
    if msg_snip:
        return f"{cls}: {msg_snip}"
    return cls


def _ensure(
    result: TriageResult,
    kind: str,
    fingerprint: str,
    event: LogEvent,
    *,
    pool_name: str | None = None,
) -> None:
    key = f"{kind}|{fingerprint}"
    bucket = result.issues.get(key)
    if bucket is None:
        bucket = IssueBucket(kind=kind, fingerprint=fingerprint, pool_name=pool_name)
        result.issues[key] = bucket
    elif pool_name and not bucket.pool_name:
        bucket.pool_name = pool_name
    bucket.bump(event)


def analyze(events: Iterable[LogEvent]) -> TriageResult:
    """Run all detectors over *events* and return a TriageResult."""
    result = TriageResult()

    for event in events:
        result.total_events += 1
        if event.level:
            result.level_counts[event.level] += 1
            if event.level in _SEVERE_LEVELS:
                result.has_fail_signal = True

        text = event.text

        fp = _exception_fingerprint(event)
        if fp:
            _ensure(result, "exception", fp, event)

        if _TIMEOUT.search(text):
            result.has_fail_signal = True
            label = "timeout"
            m = _TIMEOUT.search(text)
            assert m is not None
            _ensure(result, "timeout", m.group(0), event)

        if _HIKARI.search(text):
            result.has_fail_signal = True
            pool: str | None = None
            pm = _HIKARI_POOL.search(text)
            if pm:
                pool = pm.group(1)
            label = f"HikariCP pool issue"
            if pool:
                label = f"HikariCP pool issue ({pool})"
            _ensure(result, "hikaricp", label, event, pool_name=pool)

        if _DEPLOY.search(text):
            result.has_fail_signal = True
            dm = _DEPLOY.search(text)
            assert dm is not None
            _ensure(result, "deploy", dm.group(0)[:120], event)

        # Count severe lines that never produced an exception fingerprint
        if event.level in _SEVERE_LEVELS and not fp:
            snip = re.sub(r"\d+", "N", event.message)[:100]
            _ensure(result, "error", snip or event.level, event)

    return result
