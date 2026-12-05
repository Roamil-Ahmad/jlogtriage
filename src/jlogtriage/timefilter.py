"""Time-window helpers for --since and --between."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Iterable, Iterator

from jlogtriage.parse import LogEvent

_SINCE = re.compile(
    r"^\s*(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>s|sec|secs|second|seconds|"
    r"m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days)\s*$",
    re.IGNORECASE,
)

_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%d-%b-%Y %H:%M:%S.%f",
    "%b %d, %Y %I:%M:%S %p",
    "%b %d, %Y %H:%M:%S",
)


def parse_since(value: str, *, now: datetime | None = None) -> datetime:
    """Parse a relative duration like ``1h``, ``30m``, ``2d`` into a cutoff datetime."""
    m = _SINCE.match(value)
    if not m:
        raise ValueError(
            f"invalid --since value {value!r}; use e.g. 30m, 1h, 2d"
        )
    amount = float(m.group("num"))
    unit = m.group("unit").lower()
    if unit.startswith("s"):
        delta = timedelta(seconds=amount)
    elif unit.startswith("m"):
        delta = timedelta(minutes=amount)
    elif unit.startswith("h"):
        delta = timedelta(hours=amount)
    else:
        delta = timedelta(days=amount)
    base = now or datetime.now(timezone.utc).replace(tzinfo=None)
    return base - delta


def parse_timestamp(raw: str | None) -> datetime | None:
    """Best-effort parse of a log timestamp string."""
    if not raw:
        return None
    text = raw.strip().strip("[]")
    text = text.replace(",", ".")
    # Collapse multiple spaces (JUL style)
    text = re.sub(r"\s+", " ", text)
    # Drop trailing timezone abbreviations we do not parse
    text = re.sub(r"\s+(UTC|GMT|[A-Z]{2,5})$", "", text)
    for fmt in _TS_FORMATS:
        try:
            # Handle single-digit day in JUL by padding via dateutil-less trick
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    # Try padding day for "Dec 5, 2026 ..."
    m = re.match(
        r"^([A-Za-z]{3}) (\d), (\d{4} .*)$",
        text,
    )
    if m:
        padded = f"{m.group(1)} 0{m.group(2)}, {m.group(3)}"
        return parse_timestamp(padded)
    return None


def parse_boundary(value: str) -> datetime:
    """Parse an absolute boundary for --between."""
    dt = parse_timestamp(value)
    if dt is None:
        # Allow date-only
        for fmt in ("%Y-%m-%d", "%Y/%m/%d"):
            try:
                return datetime.strptime(value.strip(), fmt)
            except ValueError:
                continue
        raise ValueError(
            f"invalid datetime {value!r}; use YYYY-MM-DD HH:MM:SS"
        )
    return dt


def filter_events(
    events: Iterable[LogEvent],
    *,
    since: datetime | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
) -> Iterator[LogEvent]:
    """Yield events that fall inside the requested time window.

    Events without a parseable timestamp are kept (safer for mixed layouts).
    """
    for event in events:
        dt = parse_timestamp(event.timestamp)
        if dt is None:
            yield event
            continue
        if since is not None and dt < since:
            continue
        if start is not None and dt < start:
            continue
        if end is not None and dt > end:
            continue
        yield event
