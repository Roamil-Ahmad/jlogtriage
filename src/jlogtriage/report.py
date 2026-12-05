"""Text, JSON, HTML, and compare report rendering."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Sequence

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
        "label": result.label,
        "total_events": result.total_events,
        "level_counts": dict(result.level_counts),
        "has_fail_signal": result.has_fail_signal,
        "top_issues": [_issue_dict(b) for b in result.sorted_issues(top)],
    }


def render_json(result: TriageResult, *, top: int = 10) -> str:
    return json.dumps(to_dict(result, top=top), indent=2, ensure_ascii=False)


def render_text(result: TriageResult, *, top: int = 10) -> str:
    lines: list[str] = []
    title = "jlogtriage report" + (f" — {result.label}" if result.label else "")
    lines.append(title)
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


def _issue_rows_html(result: TriageResult, *, top: int) -> str:
    issues = result.sorted_issues(top)
    if not issues:
        return "<tr><td colspan='5'>(no grouped issues)</td></tr>"
    rows: list[str] = []
    for bucket in issues:
        rows.append(
            "<tr>"
            f"<td>{html.escape(bucket.kind)}</td>"
            f"<td>{bucket.count}</td>"
            f"<td>{html.escape(bucket.fingerprint)}</td>"
            f"<td>{html.escape(bucket.first_seen or '')}<br>"
            f"{html.escape(bucket.last_seen or '')}</td>"
            f"<td><code>{html.escape(bucket.sample)}</code></td>"
            "</tr>"
        )
    return "\n".join(rows)


def render_html(result: TriageResult, *, top: int = 10, title: str | None = None) -> str:
    """Self-contained HTML report (no external assets)."""
    heading = title or (result.label and f"jlogtriage — {result.label}") or "jlogtriage report"
    levels = ", ".join(
        f"{k}={v}" for k, v in sorted(result.level_counts.items(), key=lambda x: -x[1])
    ) or "(none)"
    fail = "yes" if result.has_fail_signal else "no"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{html.escape(heading)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: ui-sans-serif, system-ui, sans-serif; margin: 2rem; line-height: 1.45; }}
  h1 {{ font-size: 1.4rem; margin-bottom: .25rem; }}
  .meta {{ color: #666; margin-bottom: 1.25rem; }}
  table {{ border-collapse: collapse; width: 100%; font-size: .92rem; }}
  th, td {{ border-bottom: 1px solid #ccc; padding: .55rem .4rem; text-align: left; vertical-align: top; }}
  th {{ font-size: .8rem; text-transform: uppercase; letter-spacing: .03em; }}
  code {{ font-size: .8rem; word-break: break-word; }}
  .fail-yes {{ color: #b00020; font-weight: 600; }}
  .fail-no {{ color: #0a7a32; font-weight: 600; }}
</style>
</head>
<body>
  <h1>{html.escape(heading)}</h1>
  <p class="meta">
    Events: {result.total_events} · Levels: {html.escape(levels)} ·
    Fail signal: <span class="fail-{'yes' if result.has_fail_signal else 'no'}">{fail}</span>
  </p>
  <table>
    <thead>
      <tr><th>Kind</th><th>Count</th><th>Fingerprint</th><th>First / Last</th><th>Sample</th></tr>
    </thead>
    <tbody>
      {_issue_rows_html(result, top=top)}
    </tbody>
  </table>
  <p class="meta" style="margin-top:1.5rem">Generated by jlogtriage</p>
</body>
</html>
"""


def render_compare_text(results: Sequence[TriageResult], *, top: int = 10) -> str:
    """Side-by-side style text report for multiple sources."""
    lines: list[str] = ["jlogtriage compare", "=" * 60, ""]
    for result in results:
        label = result.label or "(unnamed)"
        lines.append(f"## {label}")
        lines.append(f"events={result.total_events}  fail={'yes' if result.has_fail_signal else 'no'}")
        for i, bucket in enumerate(result.sorted_issues(top), 1):
            lines.append(
                f"  {i}. [{bucket.kind}] x{bucket.count}  {bucket.fingerprint}"
            )
        lines.append("")

    # Shared fingerprints across sources
    by_fp: dict[str, dict[str, int]] = {}
    for result in results:
        label = result.label or "(unnamed)"
        for bucket in result.sorted_issues(None):
            key = f"{bucket.kind}|{bucket.fingerprint}"
            by_fp.setdefault(key, {})[label] = bucket.count
    shared = {k: v for k, v in by_fp.items() if len(v) > 1}
    lines.append("## Overlap (same fingerprint in 2+ sources)")
    lines.append("-" * 60)
    if not shared:
        lines.append("(none)")
    else:
        for key, counts in sorted(
            shared.items(), key=lambda kv: -sum(kv[1].values())
        )[:top]:
            kind, fp = key.split("|", 1)
            detail = ", ".join(f"{src}=x{n}" for src, n in sorted(counts.items()))
            lines.append(f"  [{kind}] {fp}  ({detail})")
    lines.append("")
    return "\n".join(lines)


def render_compare_html(results: Sequence[TriageResult], *, top: int = 10) -> str:
    sections: list[str] = []
    for result in results:
        sections.append(
            f"<section><h2>{html.escape(result.label or '(unnamed)')}</h2>"
            f"<p class='meta'>events={result.total_events} · "
            f"fail={'yes' if result.has_fail_signal else 'no'}</p>"
            f"<table><thead><tr><th>Kind</th><th>Count</th><th>Fingerprint</th>"
            f"<th>First / Last</th><th>Sample</th></tr></thead>"
            f"<tbody>{_issue_rows_html(result, top=top)}</tbody></table></section>"
        )
    body = "\n".join(sections)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>jlogtriage compare</title>
<style>
  body {{ font-family: ui-sans-serif, system-ui, sans-serif; margin: 2rem; }}
  section {{ margin-bottom: 2rem; }}
  table {{ border-collapse: collapse; width: 100%; font-size: .92rem; }}
  th, td {{ border-bottom: 1px solid #ccc; padding: .5rem .35rem; text-align: left; vertical-align: top; }}
  code {{ font-size: .8rem; word-break: break-word; }}
  .meta {{ color: #666; }}
</style>
</head>
<body>
  <h1>jlogtriage compare</h1>
  {body}
</body>
</html>
"""


def write_html(path: str | Path, content: str) -> None:
    Path(path).write_text(content, encoding="utf-8")
