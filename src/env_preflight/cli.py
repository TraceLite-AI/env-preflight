"""CLI entry point for env-preflight."""
from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .probe import render_compact, render_markdown, scan_environment
from .shadow import shadow_verify


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="env-preflight",
        description="Zero-dependency pre-flight OS reconnaissance & shadow verification for coding agents.",
    )
    sub = ap.add_subparsers(dest="cmd")

    p_scan = sub.add_parser("scan", help="Scan host OS constraints (diff against standard greenhouse defaults)")
    p_scan.add_argument("--cwd", default=None, help="Workspace directory to inspect (default: current directory)")
    p_scan.add_argument("--format", choices=("compact", "markdown", "json"), default="compact")
    p_scan.add_argument("--include-info", action="store_true", help="Include INFO-level facts in compact output")
    p_scan.add_argument("--strict", action="store_true", help="Exit with code 2 if any CRITICAL/WARN anomaly is found")

    p_sh = sub.add_parser("shadow", help="Run pre-finish shadow verification under production constraints")
    p_sh.add_argument("--cmd", dest="run_cmd", default=None, help="Entry command to execute in shadow context")
    p_sh.add_argument("--artifacts", nargs="*", default=[], help="Generated output files/dirs to verify permissions")
    p_sh.add_argument("--scripts", nargs="*", default=[], help="Shell scripts to statically check for hygiene/noclobber")
    p_sh.add_argument("--cwd", default=None, help="Workspace directory")
    p_sh.add_argument("--minimal-path", action="store_true", help="Execute --cmd with cron-like PATH=/usr/bin:/bin")
    p_sh.add_argument("--foreign-cwd", action="store_true", help="Execute --cmd from /tmp instead of workspace")
    p_sh.add_argument("--timeout", type=int, default=60)
    p_sh.add_argument("--format", choices=("compact", "json"), default="compact")

    # Default to `scan` if called with no subcommand
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])
    if args.cmd in (None, "scan"):
        cwd = getattr(args, "cwd", None)
        fmt = getattr(args, "format", "compact")
        include_info = getattr(args, "include_info", False)
        strict = getattr(args, "strict", False)
        rep = scan_environment(cwd=cwd)
        if fmt == "json":
            print(rep.to_json())
        elif fmt == "markdown":
            print(render_markdown(rep))
        else:
            print(render_compact(rep, include_info=include_info))
        if strict and rep.has_anomalies():
            return 2
        return 0

    if args.cmd == "shadow":
        rep = shadow_verify(
            command=args.run_cmd,
            artifacts=args.artifacts,
            scripts=args.scripts,
            cwd=args.cwd,
            test_minimal_path=args.minimal_path,
            test_foreign_cwd=args.foreign_cwd,
            timeout=args.timeout,
        )
        if args.format == "json":
            print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(rep.to_compact())
        return 0 if rep.passed else 1

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
