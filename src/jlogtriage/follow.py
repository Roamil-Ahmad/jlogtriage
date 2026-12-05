"""Live follow mode — poll a growing log file like tail -f."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from pathlib import Path

from jlogtriage.detect import TriageResult, analyze
from jlogtriage.parse import iter_events_from_lines


def follow_file(
    path: str | Path,
    *,
    patterns: Sequence[str] | None = None,
    poll_seconds: float = 1.0,
    on_update: Callable[[TriageResult, TriageResult], None] | None = None,
    stop_after: float | None = None,
) -> TriageResult:
    """Follow *path*, merging triage results as new lines arrive.

    ``on_update(cumulative, delta)`` is called whenever new events are analyzed.
    ``stop_after`` is seconds (for tests); ``None`` means run until interrupted.
    """
    p = Path(path)
    cumulative = TriageResult(label=str(path))
    position = 0
    started = time.monotonic()

    if p.exists():
        raw = p.read_bytes()
        position = len(raw)
        text = raw.decode("utf-8", errors="replace")
        events = list(iter_events_from_lines(text.splitlines(), source=str(path)))
        delta = analyze(events, patterns=patterns)
        cumulative.merge_from(delta)
        if on_update and delta.total_events:
            on_update(cumulative, delta)

    while True:
        if stop_after is not None and (time.monotonic() - started) >= stop_after:
            break
        time.sleep(poll_seconds)
        if not p.exists():
            continue
        with p.open("rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            if size < position:
                position = 0
            if size == position:
                continue
            fh.seek(position)
            chunk = fh.read()
            position = fh.tell()
        decoded = chunk.decode("utf-8", errors="replace")
        if not decoded.strip():
            continue
        events = list(iter_events_from_lines(decoded.splitlines(), source=str(path)))
        delta = analyze(events, patterns=patterns)
        if delta.total_events == 0:
            continue
        cumulative.merge_from(delta)
        if on_update:
            on_update(cumulative, delta)

    return cumulative
