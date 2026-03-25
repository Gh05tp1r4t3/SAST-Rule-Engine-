"""
CLI entry point for the SAST Rule Engine.

Usage examples:
  python cli.py sample_vulns/vuln_demo.py
  python cli.py src/ --format html --output report.html
  python cli.py src/ --format json --output report.json
  python cli.py src/ --format text
"""

import argparse
import sys
from pathlib import Path

from scanner.engine import scan_file, scan_directory, compute_summary
from scanner.rules.base import Severity
from reporters.json_reporter import generate_json_report
from reporters.html_reporter import generate_html_report

# ANSI colours for terminal output
_COLORS = {
    Severity.CRITICAL: "\033[91m",  # bright red
    Severity.HIGH:     "\033[93m",  # yellow
    Severity.MEDIUM:   "\033[94m",  # blue
    Severity.LOW:      "\033[92m",  # green
}
_RESET = "\033[0m"
_BOLD  = "\033[1m"


def print_text_report(findings, summary):
    sep = "-" * 72
    print()
    for f in sorted(findings, key=lambda x: list(Severity).index(x.severity)):
        clr = _COLORS.get(f.severity, "")
        print(sep)
        print(f"{clr}{_BOLD}[{f.severity.value.upper()}]{_RESET}  Rule ID: {f.rule_id}")
        print(f"  File/Location : {f.file_path}:{f.line_number}")
        print(f"  Vulnerable    : {f.vulnerable_code.strip()}")
        print(f"  Issue         : {f.message}")
        print(f"  OWASP         : {f.owasp_category}")
        print(f"  Fix           : {f.remediation}")
        if f.false_positive_note:
            print(f"  ⚠  Note       : {f.false_positive_note}")
    print(sep)
    print()

    # Summary
    print(f"{_BOLD}── Scan Summary ──────────────────────────────────────────────────{_RESET}")
    print(f"  Total Findings : {summary['total_findings']}")
    print(f"  {_COLORS[Severity.CRITICAL]}Critical : {summary['critical']}{_RESET}")
    print(f"  {_COLORS[Severity.HIGH]}High     : {summary['high']}{_RESET}")
    print(f"  {_COLORS[Severity.MEDIUM]}Medium   : {summary['medium']}{_RESET}")
    print(f"  {_COLORS[Severity.LOW]}Low      : {summary['low']}{_RESET}")

    risk = summary["overall_risk"]
    if risk == "CLEAN":
        print(f"\n  ✅  {_BOLD}Overall Risk: CLEAN — No vulnerabilities detected.{_RESET}")
    else:
        clr = _COLORS.get(
            {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
             "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}.get(risk, Severity.LOW), ""
        )
        print(f"\n  {clr}{_BOLD}Overall Risk: {risk}{_RESET}")

        if findings:
            top = sorted(findings, key=lambda x: list(Severity).index(x.severity))[0]
            print(f"\n  Top Priority Fix: [{top.rule_id}] {top.message}")
            print(f"    → {top.remediation.splitlines()[0]}")
    print()


def main():
    parser = argparse.ArgumentParser(
        prog="sast",
        description="SAST Rule Engine — OWASP Top 10 vulnerability scanner for Python & JavaScript",
    )
    parser.add_argument("target", help="File or directory to scan")
    parser.add_argument(
        "--format", choices=["text", "json", "html"], default="text",
        help="Output format (default: text)"
    )
    parser.add_argument("--output", "-o", metavar="FILE", help="Write report to this file")
    parser.add_argument(
        "--skip-demos", action="store_true",
        help="Skip files named test_*, _test*, or vuln_demo*"
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    args = parser.parse_args()

    if args.no_color:
        for k in _COLORS:
            _COLORS[k] = ""
        globals()["_RESET"] = ""
        globals()["_BOLD"] = ""

    target = Path(args.target)
    if not target.exists():
        print(f"[ERROR] Path not found: {target}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Scanning: {target.resolve()}")
    if target.is_dir():
        findings = scan_directory(str(target), skip_demo_files=args.skip_demos)
    else:
        findings = scan_file(str(target), skip_demo_files=args.skip_demos)

    summary = compute_summary(findings)

    if args.format == "json":
        result = generate_json_report(findings, output_path=args.output)
        if not args.output:
            print(result)
    elif args.format == "html":
        generate_html_report(findings, output_path=args.output)
        if not args.output:
            print("[!] Use --output <file.html> to save the HTML report.")
    else:
        print_text_report(findings, summary)
        if args.output:
            # Still write a text version
            from io import StringIO
            import contextlib
            buf = StringIO()
            with contextlib.redirect_stdout(buf):
                print_text_report(findings, summary)
            Path(args.output).write_text(buf.getvalue(), encoding="utf-8")
            print(f"[+] Text report written to: {args.output}")

    # Exit with non-zero if critical/high findings found
    if summary["critical"] > 0 or summary["high"] > 0:
        sys.exit(2)


if __name__ == "__main__":
    main()
