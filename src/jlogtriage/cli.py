"""Command-line entry point for jlogtriage."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from jlogtriage import __version__
from jlogtriage.detect import analyze
from jlogtriage.parse import iter_events_from_paths
from jlogtriage.report import render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="jlogtriage",
        description=(
            "Triage Tomcat, WildFly/JBoss, and Java app logs: "
            "group exceptions, flag HikariCP pool timeouts, redact secrets."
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
        "--top",
        type=int,
        default=10,
        metavar="N",
        help="Show top N issues (default: 10).",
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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    paths = args.paths or ["-"]

    for path in paths:
        if path == "-":
            continue
        if not Path(path).exists():
            print(f"jlogtriage: file not found: {path}", file=sys.stderr)
            return 2

    events = iter_events_from_paths(paths)
    result = analyze(events)

    if args.json:
        out = render_json(result, top=args.top)
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    else:
        sys.stdout.write(render_text(result, top=args.top))

    if args.no_fail:
        return 0
    return 1 if result.has_fail_signal else 0


if __name__ == "__main__":
    raise SystemExit(main())
