"""Command-line interface."""
import argparse
import json
import sys
from collections import Counter

from . import __version__
from .allowlist import apply_allowlist, parse_allowlist
from .detector import scan
from .parser import FORMATS, parse_file

SEV_ORDER = {"low": 0, "medium": 1, "high": 2}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="weblog-detector",
        description="Find web attacks (SQLi, XSS, traversal, null byte, ...) in access logs.")
    ap.add_argument("logfile", help="access log: combined or Caddy JSON ('-' for stdin)")
    ap.add_argument("--format", choices=FORMATS, default="auto",
                    help="log format (default: detect from each line)")
    ap.add_argument("--min-severity", choices=SEV_ORDER, default="low")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--threshold", type=int, default=5,
                    help="failed logins from one IP before brute-force alert (default 5)")
    ap.add_argument("--window", type=int, default=60,
                    help="seconds in which those failed logins must happen (default 60)")
    ap.add_argument("--allow", metavar="FILE",
                    help="exceptions file: lines such as 'ip=203.0.113.5 path=/health'")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)

    exceptions = []
    if args.allow:
        try:
            with open(args.allow, encoding="utf-8-sig") as allow_file:
                exceptions = parse_allowlist(allow_file)
        except (OSError, ValueError) as error:
            ap.error(str(error))   # exit code 2: never run with a broken allowlist

    handle = sys.stdin if args.logfile == "-" else open(args.logfile, encoding="utf-8", errors="replace")
    with handle:
        findings = scan(parse_file(handle, args.format), args.threshold, args.window)

    total = len(findings)
    findings = apply_allowlist(findings, exceptions)
    hidden = total - len(findings)

    floor = SEV_ORDER[args.min_severity]
    findings = [f for f in findings if SEV_ORDER[f.severity] >= floor]

    if args.json:
        print(json.dumps([f.__dict__ for f in findings], ensure_ascii=False, indent=2))
    else:
        for f in findings:
            print(f"[{f.severity.upper():6}] line {f.line_no:<4} {f.rule_id:<14} "
                  f"{f.cwe:<8} {f.outcome:<10} {f.ip}  {f.request[:90]}")
        print(f"\n{len(findings)} finding(s)", end="")
        if findings:
            by = Counter(f.rule_id for f in findings)
            print(": " + ", ".join(f"{k}={v}" for k, v in by.most_common()), end="")
        print()
        if findings:
            results = Counter(f.outcome for f in findings)
            print("by outcome: " + ", ".join(f"{k}={v}" for k, v in results.most_common()))
        if hidden:
            print(f"{hidden} hidden by allowlist")
    # exit code 1 if anything high-severity: handy for CI / scripts
    return 1 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
