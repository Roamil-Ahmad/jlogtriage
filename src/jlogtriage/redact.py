"""Secret redaction for log lines before reporting."""

from __future__ import annotations

import re

# Patterns replace the sensitive value, keeping a recognizable key prefix.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)(password\s*[=:]\s*)([^\s,;\"']+)",
        ),
        r"\1***REDACTED***",
    ),
    (
        re.compile(
            r"(?i)(pwd\s*[=:]\s*)([^\s,;\"']+)",
        ),
        r"\1***REDACTED***",
    ),
    (
        re.compile(
            r"(?i)((?:jdbc:|user(?:name)?\s*[=:]\s*)[^\s]*?[;&?]password=)([^&\s,\"']+)",
        ),
        r"\1***REDACTED***",
    ),
    (
        re.compile(
            r"(?i)(Authorization:\s*(?:Basic|Bearer)\s+)(\S+)",
        ),
        r"\1***REDACTED***",
    ),
    (
        re.compile(
            r"(?i)(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)",
        ),
        r"\1***REDACTED***",
    ),
    (
        re.compile(
            r"(?i)((?:api[_-]?key|access[_-]?token|secret)\s*[=:]\s*)([^\s,;\"']+)",
        ),
        r"\1***REDACTED***",
    ),
]


def redact_line(line: str) -> str:
    """Return *line* with known secret patterns replaced."""
    out = line
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out
