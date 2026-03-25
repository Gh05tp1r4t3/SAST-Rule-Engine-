"""
SAST Engine — walks file tree, applies rules, collects findings.
"""

import os
from pathlib import Path
from typing import Optional

from .rules.base import Finding, Severity
from .rules.injection import SQLInjectionRule, CommandInjectionRule, EvalInjectionRule
from .rules.secrets import (
    HardcodedPasswordRule,
    HardcodedAPIKeyRule,
    InsecureHTTPRule,
    HardcodedDjangoSecretKeyRule,
)
from .rules.insecure_funcs import (
    PickleRule,
    UnsafeYAMLRule,
    MD5Rule,
    SHA1Rule,
    InsecureRandomRule,
    DebugModeRule,
    SensitiveLoggingRule,
    BrokenAccessControlRule,
)

# All rules, ordered by severity (critical first)
ALL_RULES = [
    SQLInjectionRule(),
    CommandInjectionRule(),
    HardcodedPasswordRule(),
    HardcodedAPIKeyRule(),
    HardcodedDjangoSecretKeyRule(),
    EvalInjectionRule(),
    PickleRule(),
    UnsafeYAMLRule(),
    SHA1Rule(),
    MD5Rule(),
    InsecureRandomRule(),
    DebugModeRule(),
    InsecureHTTPRule(),
    SensitiveLoggingRule(),
    BrokenAccessControlRule(),
]

SUPPORTED_EXTENSIONS = {".py", ".js"}

# Files / dirs to skip
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".tox", "dist", "build"}
DEMO_SKIP_PREFIXES = ("test_", "_test", "vuln_demo")  # skip obvious vuln demos unless explicitly targeted


def _is_test_or_demo(file_path: str) -> bool:
    name = Path(file_path).stem.lower()
    return any(name.startswith(p) for p in DEMO_SKIP_PREFIXES)


def scan_file(
    file_path: str,
    rules=None,
    skip_demo_files: bool = False,
) -> list[Finding]:
    """Scan a single file with the given (or all) rules."""
    if rules is None:
        rules = ALL_RULES

    path = Path(file_path)
    if path.suffix not in SUPPORTED_EXTENSIONS:
        return []

    if skip_demo_files and _is_test_or_demo(file_path):
        return []

    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        print(f"[WARN] Cannot read {file_path}: {e}")
        return []

    source_lines = source.splitlines()
    findings: list[Finding] = []

    for rule in rules:
        ext = path.suffix
        if ext not in rule.supported_extensions:
            continue
        try:
            findings.extend(rule.analyze(str(file_path), source_lines))
        except Exception as e:
            print(f"[WARN] Rule {rule.rule_id} failed on {file_path}: {e}")

    return findings


def scan_directory(
    directory: str,
    rules=None,
    skip_demo_files: bool = False,
    exclude_dirs: Optional[set] = None,
) -> list[Finding]:
    """Recursively scan a directory and return all findings."""
    if exclude_dirs is None:
        exclude_dirs = SKIP_DIRS

    all_findings: list[Finding] = []
    root = Path(directory)

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune directories we should skip
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs]

        for filename in filenames:
            file_path = os.path.join(dirpath, filename)
            all_findings.extend(scan_file(file_path, rules=rules, skip_demo_files=skip_demo_files))

    return all_findings


def compute_summary(findings: list[Finding]) -> dict:
    """Compute a summary dict from a list of findings."""
    counts = {Severity.CRITICAL: 0, Severity.HIGH: 0, Severity.MEDIUM: 0, Severity.LOW: 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    total = len(findings)
    if counts[Severity.CRITICAL] > 0:
        risk = "CRITICAL"
    elif counts[Severity.HIGH] > 0:
        risk = "HIGH"
    elif counts[Severity.MEDIUM] > 0:
        risk = "MEDIUM"
    elif counts[Severity.LOW] > 0:
        risk = "LOW"
    else:
        risk = "CLEAN"

    return {
        "total_findings": total,
        "critical": counts[Severity.CRITICAL],
        "high": counts[Severity.HIGH],
        "medium": counts[Severity.MEDIUM],
        "low": counts[Severity.LOW],
        "overall_risk": risk,
    }
