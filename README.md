# SAST Rule Engine

A lightweight, zero-dependency\* Static Application Security Testing (SAST) tool that detects **OWASP Top 10 (2021)** vulnerabilities in Python and JavaScript source code.

> \* Only `pyyaml` is required if you run the `yaml.load()` demo; the scanner itself uses Python stdlib only.

---

## Features

| Category | Coverage |
|---|---|
| **A01 – Broken Access Control** | `assert` for auth, commented-out auth bypass |
| **A02 – Cryptographic Failures** | MD5, SHA-1, insecure random, plain HTTP, hardcoded secrets |
| **A03 – Injection** | SQL injection, command injection, `eval()` |
| **A05 – Security Misconfiguration** | DEBUG=True, wildcard ALLOWED_HOSTS, hardcoded Django secret |
| **A08 – Insecure Deserialization** | `pickle.loads()`, `yaml.load()` without SafeLoader |
| **A09 – Logging & Monitoring** | Passwords/tokens printed to stdout |

Output formats: **terminal (coloured text)**, **JSON**, **HTML** (self-contained dark-themed report)

---

## Quick Start

```bash
# Install optional dependency (only needed for the YAML demo)
pip install -r requirements.txt

# Scan the demo file — text output
python cli.py sample_vulns/vuln_demo.py

# Scan a whole directory
python cli.py src/

# Generate HTML report
python cli.py sample_vulns/ --format html --output report.html

# Generate JSON report
python cli.py sample_vulns/ --format json --output report.json
```

---

## Project Layout

```
SAST Rule Engine/
├── cli.py                        # Entry point (argparse)
├── requirements.txt
│
├── scanner/
│   ├── engine.py                 # File walker + scan loop
│   └── rules/
│       ├── base.py               # BaseRule, Finding, Severity
│       ├── injection.py          # INJ-001/002/003
│       ├── secrets.py            # SEC-001/002/003/004
│       └── insecure_funcs.py     # SER, CRYPT, CONF, LOG, ACL rules
│
├── reporters/
│   ├── html_reporter.py          # Self-contained HTML report
│   └── json_reporter.py          # Structured JSON report
│
└── sample_vulns/
    ├── vuln_demo.py              # Python — one of each vulnerability
    └── vuln_demo.js              # JavaScript — one of each vulnerability
```

---

## Rule IDs

| Rule ID | Severity | Description |
|---|---|---|
| INJ-001 | 🔴 Critical | SQL Injection |
| INJ-002 | 🔴 Critical | Command Injection |
| INJ-003 | 🟠 High | eval() with dynamic argument |
| SEC-001 | 🔴 Critical | Hardcoded password |
| SEC-002 | 🔴 Critical | Hardcoded API key / token |
| SEC-003 | 🔵 Medium | Plain HTTP URL |
| SEC-004 | 🔴 Critical | Hardcoded Django SECRET_KEY |
| SER-001 | 🟠 High | pickle.loads() — insecure deserialization |
| SER-002 | 🟠 High | yaml.load() without SafeLoader |
| CRYPT-001 | 🟠 High | MD5 hashing |
| CRYPT-002 | 🟠 High | SHA-1 hashing |
| CRYPT-003 | 🔵 Medium | Insecure random for security values |
| CONF-001 | 🔵 Medium | Debug mode / wildcard ALLOWED_HOSTS |
| LOG-001 | 🟢 Low | Sensitive data logged to stdout |
| ACL-001 | 🟢 Low | assert for access control / disabled auth comment |

---

## Adding a New Rule

1. Create (or extend) a file in `scanner/rules/`.
2. Subclass `BaseRule` and implement `analyze(file_path, source_lines) -> list[Finding]`.
3. Add an instance to `ALL_RULES` in `scanner/engine.py`.

```python
from .base import BaseRule, Finding, Severity

class MyRule(BaseRule):
    rule_id = "CUSTOM-001"
    severity = Severity.HIGH
    owasp_category = "A03:2021 – Injection"

    def analyze(self, file_path, source_lines):
        findings = []
        for i, line in enumerate(source_lines, 1):
            if "dangerous_call(" in line:
                findings.append(self._make_finding(
                    file_path, i, line,
                    "Dangerous call detected.",
                    "Use safe_call() instead.",
                ))
        return findings
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan complete, no Critical or High findings |
| `2` | One or more Critical or High findings found |
| `1` | Fatal error (path not found, etc.) |
