"""
HTML reporter — generates a self-contained, styled HTML report.
"""

import html
from scanner.engine import compute_summary
from scanner.rules.base import Finding, Severity

_SEVERITY_COLORS = {
    Severity.CRITICAL: ("#ff4d4d", "#fff0f0"),
    Severity.HIGH: ("#ff8c00", "#fff8f0"),
    Severity.MEDIUM: ("#2e86de", "#f0f8ff"),
    Severity.LOW: ("#27ae60", "#f0fff4"),
}

_CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
    font-family: 'Segoe UI', system-ui, sans-serif;
    background: #0f1117;
    color: #e0e0e8;
    min-height: 100vh;
    padding: 0 0 60px 0;
}
header {
    background: linear-gradient(135deg, #1a1d2e 0%, #12151f 100%);
    border-bottom: 1px solid #2a2d3e;
    padding: 32px 48px;
}
header h1 { font-size: 2rem; font-weight: 700; color: #a78bfa; letter-spacing: -0.5px; }
header p  { color: #8888aa; margin-top: 4px; font-size: 0.9rem; }
.container { max-width: 1100px; margin: 40px auto; padding: 0 24px; }
.summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 16px;
    margin-bottom: 40px;
}
.card {
    background: #1a1d2e;
    border: 1px solid #2a2d3e;
    border-radius: 12px;
    padding: 20px 24px;
    text-align: center;
}
.card .count { font-size: 2.4rem; font-weight: 800; }
.card .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 1px; color: #8888aa; margin-top: 4px; }
.card.critical .count { color: #ff4d4d; }
.card.high     .count { color: #ff8c00; }
.card.medium   .count { color: #3b9eff; }
.card.low      .count { color: #27ae60; }
.card.risk     .count { font-size: 1.5rem; }
.card.risk.CRITICAL .count { color: #ff4d4d; }
.card.risk.HIGH     .count { color: #ff8c00; }
.card.risk.MEDIUM   .count { color: #3b9eff; }
.card.risk.LOW      .count { color: #27ae60; }
.card.risk.CLEAN    .count { color: #27ae60; }
h2 { font-size: 1.2rem; font-weight: 600; color: #c4b5fd; margin-bottom: 16px; }
table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
thead tr { background: #1a1d2e; }
th { padding: 12px 14px; text-align: left; color: #8888aa; font-weight: 600;
     text-transform: uppercase; letter-spacing: 0.5px; border-bottom: 2px solid #2a2d3e; }
tbody tr { border-bottom: 1px solid #1f2235; transition: background 0.15s; }
tbody tr:hover { background: #1a1d2e; }
td { padding: 11px 14px; vertical-align: top; }
code {
    font-family: 'Cascadia Code', 'Fira Code', monospace;
    font-size: 0.8rem;
    background: #0d0f1c;
    padding: 3px 7px;
    border-radius: 4px;
    color: #f8c8ff;
    display: inline-block;
    max-width: 320px;
    overflow-x: auto;
    white-space: nowrap;
}
.badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: 0.72rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    white-space: nowrap;
}
.badge.Critical { background: #3d0000; color: #ff6b6b; border: 1px solid #ff4d4d; }
.badge.High     { background: #3d1a00; color: #ffa040; border: 1px solid #ff8c00; }
.badge.Medium   { background: #002040; color: #5aabff; border: 1px solid #3b9eff; }
.badge.Low      { background: #003020; color: #4cd98e; border: 1px solid #27ae60; }
.owasp { color: #8888aa; font-size: 0.78rem; }
.location { font-family: monospace; color: #aaa0d8; font-size: 0.8rem; }
.clean-banner {
    background: #003020; border: 1px solid #27ae60; border-radius: 12px;
    padding: 32px; text-align: center; color: #4cd98e;
    font-size: 1.2rem; font-weight: 600; margin-top: 24px;
}
"""

def _severity_badge(sev: Severity) -> str:
    return f'<span class="badge {sev.value}">{sev.value}</span>'


def generate_html_report(findings: list[Finding], output_path: str | None = None) -> str:
    summary = compute_summary(findings)
    risk = summary["overall_risk"]

    rows = ""
    for f in sorted(findings, key=lambda x: list(Severity).index(x.severity)):
        loc = html.escape(f.file_path + ":" + str(f.line_number))
        code_snip = html.escape(f.vulnerable_code.strip())
        msg = html.escape(f.message)
        owasp = html.escape(f.owasp_category)
        fp_note = f'<br><small style="color:#888">⚠ {html.escape(f.false_positive_note)}</small>' if f.false_positive_note else ""
        rows += f"""
        <tr>
          <td class="location">{loc}</td>
          <td><code title="{code_snip}">{code_snip[:80]}{'…' if len(code_snip) > 80 else ''}</code></td>
          <td><code style="color:#88ccff">{html.escape(f.rule_id)}</code></td>
          <td>{msg}{fp_note}</td>
          <td>{_severity_badge(f.severity)}</td>
          <td class="owasp">{owasp}</td>
        </tr>"""

    table_or_clean = (
        f"""<table>
          <thead>
            <tr>
              <th>Location</th><th>Vulnerable Code</th><th>Rule ID</th>
              <th>Issue</th><th>Severity</th><th>OWASP Category</th>
            </tr>
          </thead>
          <tbody>{rows}</tbody>
        </table>"""
        if findings
        else '<div class="clean-banner">✅ No vulnerabilities detected. Code passed all SAST rules.</div>'
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SAST Report</title>
  <style>{_CSS}</style>
</head>
<body>
  <header>
    <h1>🔍 SAST Security Report</h1>
    <p>Static Application Security Testing — OWASP Top 10 (2021)</p>
  </header>
  <div class="container">
    <div class="summary-grid">
      <div class="card critical"><div class="count">{summary['critical']}</div><div class="label">Critical</div></div>
      <div class="card high">   <div class="count">{summary['high']}</div>   <div class="label">High</div></div>
      <div class="card medium"> <div class="count">{summary['medium']}</div> <div class="label">Medium</div></div>
      <div class="card low">    <div class="count">{summary['low']}</div>    <div class="label">Low</div></div>
      <div class="card risk {risk}"><div class="count">{risk}</div><div class="label">Overall Risk</div></div>
    </div>
    <h2>Findings ({summary['total_findings']} total)</h2>
    {table_or_clean}
  </div>
</body>
</html>"""

    if output_path:
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write(html_doc)
        print(f"[+] HTML report written to: {output_path}")

    return html_doc
