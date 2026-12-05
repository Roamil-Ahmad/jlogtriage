"""Command-line entry point for jlogtriage."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from jlogtriage import __version__
from jlogtriage.detect import analyze
from jlogtriage.follow import follow_file
from jlogtriage.parse import iter_events_from_path, iter_events_from_paths
from jlogtriage.report import (
    render_compare_html,
    render_compare_text,
    render_html,
    render_json,
    render_text,
    write_html,
)
from jlogtriage.timefilter import filter_events, parse_boundary, parse_since


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jlogtriage",
        description=(
            "Triage Tomcat, WildFly/JBoss, and Java app logs: "
            "group exceptions, flag HikariCP / JVM / SSL issues, redact secrets."
        ),
    )
    p.add_argument(
        "paths",
        nargs="*",
        help="Log files (.log, .out, .gz). Use - for stdin. Default: stdin.",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON instead of a human-readable summary.",
    )
    p.add_argument(
        "--html",
        metavar="FILE",
        help="Write a self-contained HTML report to FILE.",
    )
    p.add_argument(
        "--top",
        type=int,
        default=10,
        metavar="N",
        help="Show top N issues (default: 10).",
    )
    p.add_argument(
        "--since",
        metavar="DURATION",
        help="Only events newer than a relative duration (e.g. 30m, 1h, 2d).",
    )
    p.add_argument(
        "--between",
        nargs=2,
        metavar=("START", "END"),
        help="Only events between START and END (YYYY-MM-DD[ HH:MM:SS]).",
    )
    p.add_argument(
        "--pattern",
        action="append",
        default=[],
        metavar="REGEX",
        help="Watchlist regex (repeatable). Matches become kind=watchlist.",
    )
    p.add_argument(
        "--compare",
        action="store_true",
        help="Analyze each file separately and show a side-by-side compare.",
    )
    p.add_argument(
        "--follow",
        action="store_true",
        help="Follow a single growing log file (tail -f style). Ctrl+C to stop.",
    )
    p.add_argument(
        "--poll",
        type=float,
        default=1.0,
        metavar="SEC",
        help="Follow poll interval in seconds (default: 1.0).",
    )
    p.add_argument(
        "--no-fail",
        action="store_true",
        help="Always exit 0 (disable CI fail-on-signal).",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return p


def _apply_time_filter(events, args):
    since = parse_since(args.since) if args.since else None
    start = end = None
    if args.between:
        start = parse_boundary(args.between[0])
        end = parse_boundary(args.between[1])
    if since is None and start is None and end is None:
        return events
    return filter_events(events, since=since, start=start, end=end)


def _emit(result, args, *, compare_results=None) -> None:
    if compare_results is not None:
        if args.json:
            import json

            payload = {
                "sources": [
                    {
                        "label": r.label,
                        "total_events": r.total_events,
                        "has_fail_signal": r.has_fail_signal,
                        "top_issues": [
                            {
                                "kind": b.kind,
                                "fingerprint": b.fingerprint,
                                "count": b.count,
                            }
                            for b in r.sorted_issues(args.top)
                        ],
                    }
                    for r in compare_results
                ]
            }
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            sys.stdout.write(render_compare_text(compare_results, top=args.top))
        if args.html:
            write_html(args.html, render_compare_html(compare_results, top=args.top))
            print(f"jlogtriage: wrote HTML compare to {args.html}", file=sys.stderr)
        return

    if args.json:
        out = render_json(result, top=args.top)
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    else:
        sys.stdout.write(render_text(result, top=args.top))
    if args.html:
        write_html(args.html, render_html(result, top=args.top))
        print(f"jlogtriage: wrote HTML report to {args.html}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    paths = args.paths or ["-"]

    try:
        if args.since:
            parse_since(args.since)
        if args.between:
            parse_boundary(args.between[0])
            parse_boundary(args.between[1])
    except ValueError as exc:
        print(f"jlogtriage: {exc}", file=sys.stderr)
        return 2

    for path in paths:
        if path == "-":
            continue
        if not Path(path).exists():
            print(f"jlogtriage: file not found: {path}", file=sys.stderr)
            return 2

    if args.follow:
        if len(paths) != 1 or paths[0] == "-":
            print(
                "jlogtriage: --follow requires exactly one on-disk log file",
                file=sys.stderr,
            )
            return 2
        if args.compare:
            print("jlogtriage: --follow and --compare cannot be combined", file=sys.stderr)
            return 2

        def on_update(cumulative, delta) -> None:
            sys.stdout.write("\n--- update ---\n")
            sys.stdout.write(render_text(cumulative, top=args.top))
            sys.stdout.flush()
            if args.html:
                write_html(args.html, render_html(cumulative, top=args.top))

        try:
            result = follow_file(
                paths[0],
                patterns=args.pattern,
                poll_seconds=args.poll,
                on_update=on_update,
            )
        except KeyboardInterrupt:
            print("\njlogtriage: follow stopped", file=sys.stderr)
            return 0 if args.no_fail else 0
        if args.no_fail:
            return 0
        return 1 if result.has_fail_signal else 0

    if args.compare:
        if len(paths) < 2:
            print("jlogtriage: --compare needs at least two log files", file=sys.stderr)
            return 2
        results = []
        for path in paths:
            events = _apply_time_filter(iter_events_from_path(path), args)
            result = analyze(events, patterns=args.pattern)
            result.label = path
            results.append(result)
        _emit(None, args, compare_results=results)
        if args.no_fail:
            return 0
        return 1 if any(r.has_fail_signal for r in results) else 0

    events = _apply_time_filter(iter_events_from_paths(paths), args)
    result = analyze(events, patterns=args.pattern)
    if len(paths) == 1:
        result.label = paths[0]
    _emit(result, args)

    if args.no_fail:
        return 0
    return 1 if result.has_fail_signal else 0


if __name__ == "__main__":
    raise SystemExit(main())
