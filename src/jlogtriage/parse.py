"""Parse Tomcat, WildFly/JBoss, and generic Java log lines into events."""

from __future__ import annotations

import gzip
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator, TextIO

from jlogtriage.redact import redact_line

# Common timestamp prefixes (ISO-ish, JUL, WildFly bracket form).
_TIMESTAMP = re.compile(
    r"""^(?:
        (?P<iso>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?)
      | (?P<jul>\w{3}\s+\d{1,2},\s+\d{4}\s+\d{1,2}:\d{2}:\d{2}\s*(?:AM|PM)?)
      | (?P<wf>\[\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\])
    )""",
    re.VERBOSE | re.IGNORECASE,
)

_LEVEL = re.compile(
    r"\b(?P<level>ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE|FATAL|SEVERE|FINE(?:R|ST)?)\b"
)

# Start of a Java exception header (optionally "Caused by: ").
_EXCEPTION_HEADER = re.compile(
    r"^(?:Caused by:\s*)?"
    r"(?P<cls>(?:[\w$]+\.)+[A-Z][\w$]*(?:Exception|Error|Throwable))"
    r"(?::\s*(?P<msg>.*))?$"
)

_STACK_FRAME = re.compile(r"^\s+(?:at\s+|\.\.\.\s+\d+\s+more)")

_CONTINUATION = re.compile(r"^\s+")


@dataclass
class LogEvent:
    """One logical log event (header line + optional stack / continuation)."""

    timestamp: str | None
    level: str | None
    message: str
    lines: list[str] = field(default_factory=list)
    source: str = ""
    line_no: int = 0

    @property
    def text(self) -> str:
        return "\n".join(self.lines) if self.lines else self.message


def _open_path(path: Path) -> TextIO:
    if str(path) == "-":
        return sys.stdin
    if path.suffix == ".gz" or path.name.endswith(".log.gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def _is_new_event(line: str) -> bool:
    """Return True if *line* starts a new log record (not a stack continuation)."""
    if not line.strip():
        return False
    if _STACK_FRAME.match(line):
        return False
    # Bare exception / "Caused by" lines belong to the current event.
    if _EXCEPTION_HEADER.match(line.strip()):
        return False
    if _TIMESTAMP.match(line):
        return True
    # Bare level at start (some JUL / custom layouts)
    if re.match(r"^(ERROR|WARN(?:ING)?|FATAL|SEVERE|INFO|DEBUG)\b", line):
        return True
    return False


def _parse_header(line: str) -> tuple[str | None, str | None, str]:
    timestamp: str | None = None
    rest = line
    m = _TIMESTAMP.match(line)
    if m:
        timestamp = next(g for g in m.groups() if g)
        rest = line[m.end() :].lstrip(" -[]")

    level: str | None = None
    lm = _LEVEL.search(line)
    if lm:
        level = lm.group("level").upper()
        if level == "WARNING":
            level = "WARN"

    return timestamp, level, rest.strip() or line.strip()


def iter_events_from_lines(
    lines: Iterable[str],
    *,
    source: str = "",
) -> Iterator[LogEvent]:
    """Yield LogEvent objects from an iterable of raw lines."""
    current: LogEvent | None = None
    line_no = 0

    def flush() -> Iterator[LogEvent]:
        nonlocal current
        if current is not None:
            yield current
            current = None

    for raw in lines:
        line_no += 1
        line = redact_line(raw.rstrip("\n\r"))
        if not line.strip() and current is None:
            continue

        if current is None:
            ts, level, msg = _parse_header(line)
            current = LogEvent(
                timestamp=ts,
                level=level,
                message=msg,
                lines=[line],
                source=source,
                line_no=line_no,
            )
            continue

        if (
            _STACK_FRAME.match(line)
            or _EXCEPTION_HEADER.match(line.strip())
            or (_CONTINUATION.match(line) and not _is_new_event(line))
        ):
            current.lines.append(line)
            continue

        if _is_new_event(line):
            yield from flush()
            ts, level, msg = _parse_header(line)
            current = LogEvent(
                timestamp=ts,
                level=level,
                message=msg,
                lines=[line],
                source=source,
                line_no=line_no,
            )
            continue

        # Soft continuation (wrapped message without indent)
        current.lines.append(line)

    yield from flush()


def iter_events_from_path(path: Path | str) -> Iterator[LogEvent]:
    """Open a log path (or '-' for stdin) and yield events."""
    p = Path(path) if path != "-" else Path("-")
    source = str(path)
    handle = _open_path(p if path != "-" else Path("-"))
    close = handle is not sys.stdin
    try:
        yield from iter_events_from_lines(handle, source=source)
    finally:
        if close:
            handle.close()


def iter_events_from_paths(paths: Iterable[str]) -> Iterator[LogEvent]:
    """Yield events from multiple paths in order."""
    for path in paths:
        yield from iter_events_from_path(path)
