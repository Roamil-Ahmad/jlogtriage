"""Detectors: exceptions, timeouts, HikariCP, deploy, JVM, SSL, Spring, watchlist."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Sequence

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

_OOM_GC = re.compile(
    r"(?i)OutOfMemoryError|java\.lang\.OutOfMemoryError|"
    r"GC overhead limit exceeded|"
    r"Java heap space|"
    r"Metaspace|"
    r"unable to create new native thread|"
    r"humongous allocation|"
    r"Full GC \(Allocation Failure\)|"
    r"to-space exhausted"
)

_SSL = re.compile(
    r"(?i)SSLHandshakeException|PKIX path building failed|"
    r"sun\.security\.validator\.ValidatorException|"
    r"javax\.net\.ssl\.SSLException|"
    r"handshake_failure|"
    r"certificate_unknown|"
    r"No name matching .* found|"
    r"unable to find valid certification path"
)

_REJECTED = re.compile(
    r"(?i)RejectedExecutionException|"
    r"Task .* rejected from|"
    r"ThreadPoolExecutor.*rejected"
)

_SPRING_FAIL = re.compile(
    r"(?i)APPLICATION FAILED TO START|"
    r"Error starting ApplicationContext|"
    r"Failed to configure a DataSource|"
    r"Web server failed to start|"
    r"The Tomcat connector configured to listen on port .* failed to start"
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
    label: str = ""

    def sorted_issues(self, top: int | None = None) -> list[IssueBucket]:
        items = sorted(self.issues.values(), key=lambda b: (-b.count, b.fingerprint))
        if top is not None:
            return items[:top]
        return items

    def merge_from(self, other: TriageResult) -> None:
        """Merge another result into this one (for follow mode)."""
        self.total_events += other.total_events
        self.level_counts.update(other.level_counts)
        self.has_fail_signal = self.has_fail_signal or other.has_fail_signal
        for key, bucket in other.issues.items():
            existing = self.issues.get(key)
            if existing is None:
                self.issues[key] = IssueBucket(
                    kind=bucket.kind,
                    fingerprint=bucket.fingerprint,
                    count=bucket.count,
                    first_seen=bucket.first_seen,
                    last_seen=bucket.last_seen,
                    sample=bucket.sample,
                    pool_name=bucket.pool_name,
                    sources=Counter(bucket.sources),
                )
            else:
                existing.count += bucket.count
                if bucket.first_seen and (
                    existing.first_seen is None or bucket.first_seen < existing.first_seen
                ):
                    existing.first_seen = bucket.first_seen
                if bucket.last_seen and (
                    existing.last_seen is None or bucket.last_seen > existing.last_seen
                ):
                    existing.last_seen = bucket.last_seen
                if not existing.sample and bucket.sample:
                    existing.sample = bucket.sample
                if bucket.pool_name and not existing.pool_name:
                    existing.pool_name = bucket.pool_name
                existing.sources.update(bucket.sources)


def _exception_fingerprint(event: LogEvent) -> str | None:
    cls: str | None = None
    msg_snip = ""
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


def analyze(
    events: Iterable[LogEvent],
    *,
    patterns: Sequence[str] | None = None,
) -> TriageResult:
    """Run all detectors over *events* and return a TriageResult."""
    result = TriageResult()
    compiled: list[re.Pattern[str]] = []
    for pat in patterns or ():
        compiled.append(re.compile(pat, re.IGNORECASE))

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
            m = _TIMEOUT.search(text)
            assert m is not None
            _ensure(result, "timeout", m.group(0), event)

        if _HIKARI.search(text):
            result.has_fail_signal = True
            pool: str | None = None
            pm = _HIKARI_POOL.search(text)
            if pm:
                pool = pm.group(1)
            label = "HikariCP pool issue"
            if pool:
                label = f"HikariCP pool issue ({pool})"
            _ensure(result, "hikaricp", label, event, pool_name=pool)

        if _DEPLOY.search(text):
            result.has_fail_signal = True
            dm = _DEPLOY.search(text)
            assert dm is not None
            _ensure(result, "deploy", dm.group(0)[:120], event)

        if _OOM_GC.search(text):
            result.has_fail_signal = True
            om = _OOM_GC.search(text)
            assert om is not None
            _ensure(result, "jvm", om.group(0)[:120], event)

        if _SSL.search(text):
            result.has_fail_signal = True
            sm = _SSL.search(text)
            assert sm is not None
            _ensure(result, "ssl", sm.group(0)[:120], event)

        if _REJECTED.search(text):
            result.has_fail_signal = True
            rm = _REJECTED.search(text)
            assert rm is not None
            _ensure(result, "threadpool", rm.group(0)[:120], event)

        if _SPRING_FAIL.search(text):
            result.has_fail_signal = True
            sp = _SPRING_FAIL.search(text)
            assert sp is not None
            _ensure(result, "spring", sp.group(0)[:120], event)

        for cre in compiled:
            wm = cre.search(text)
            if wm:
                _ensure(result, "watchlist", wm.group(0)[:120], event)

        if event.level in _SEVERE_LEVELS and not fp:
            snip = re.sub(r"\d+", "N", event.message)[:100]
            _ensure(result, "error", snip or event.level, event)

    return result
