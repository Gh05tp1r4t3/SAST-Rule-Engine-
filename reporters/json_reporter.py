"""
JSON reporter — outputs findings as structured JSON.
"""

import json
from scanner.engine import compute_summary
from scanner.rules.base import Finding


def generate_json_report(findings: list[Finding], output_path: str | None = None) -> str:
    """
    Build a JSON report string.  Optionally write to output_path.
    Returns the JSON string.
    """
    summary = compute_summary(findings)
    report = {
        "scan_summary": summary,
        "findings": [f.to_dict() for f in findings],
    }
    json_str = json.dumps(report, indent=2)

    if output_path:
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(json_str)
        print(f"[+] JSON report written to: {output_path}")

    return json_str
