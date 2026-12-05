"""Text and JSON report rendering."""

from __future__ import annotations

import json
from typing import Any

from jlogtriage.detect import IssueBucket, TriageResult


def _issue_dict(bucket: IssueBucket) -> dict[str, Any]:
    return {
        "kind": bucket.kind,
        "fingerprint": bucket.fingerprint,
        "count": bucket.count,
        "first_seen": bucket.first_seen,
        "last_seen": bucket.last_seen,
        "pool_name": bucket.pool_name,
        "sample": bucket.sample,
        "sources": dict(bucket.sources),
    }


def to_dict(result: TriageResult, *, top: int = 10) -> dict[str, Any]:
    return {
        "total_events": result.total_events,
        "level_counts": dict(result.level_counts),
        "has_fail_signal": result.has_fail_signal,
        "top_issues": [_issue_dict(b) for b in result.sorted_issues(top)],
    }


def render_json(result: TriageResult, *, top: int = 10) -> str:
    return json.dumps(to_dict(result, top=top), indent=2, ensure_ascii=False)


def render_text(result: TriageResult, *, top: int = 10) -> str:
    lines: list[str] = []
    lines.append("jlogtriage report")
    lines.append("=" * 60)
    lines.append(f"Events scanned : {result.total_events}")
    if result.level_counts:
        levels = ", ".join(
            f"{k}={v}" for k, v in sorted(result.level_counts.items(), key=lambda x: -x[1])
        )
        lines.append(f"Levels         : {levels}")
    else:
        lines.append("Levels         : (none detected)")
    lines.append(f"Fail signal    : {'yes' if result.has_fail_signal else 'no'}")
    lines.append("")
    lines.append(f"Top {top} issues")
    lines.append("-" * 60)

    issues = result.sorted_issues(top)
    if not issues:
        lines.append("(no grouped issues)")
    else:
        for i, bucket in enumerate(issues, 1):
            pool = f" pool={bucket.pool_name}" if bucket.pool_name else ""
            lines.append(
                f"{i:>2}. [{bucket.kind}] x{bucket.count}{pool}  {bucket.fingerprint}"
            )
            when = []
            if bucket.first_seen:
                when.append(f"first={bucket.first_seen}")
            if bucket.last_seen:
                when.append(f"last={bucket.last_seen}")
            if when:
                lines.append(f"    {' | '.join(when)}")
            if bucket.sample:
                lines.append(f"    sample: {bucket.sample}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"
