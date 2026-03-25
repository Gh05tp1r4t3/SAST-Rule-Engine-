"""
Injection rules — A03:2021 Injection
Covers: SQL injection, command injection, eval() with non-literal args.
"""

import re
from .base import BaseRule, Finding, Severity


class SQLInjectionRule(BaseRule):
    rule_id = "INJ-001"
    severity = Severity.CRITICAL
    owasp_category = "A03:2021 – Injection"
    description = "SQL query built using string formatting with potential user input"

    # Patterns that suggest a SQL string being built unsafely
    _SQL_KEYWORDS = re.compile(
        r"(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|FROM|WHERE|INTO)", re.IGNORECASE
    )
    _UNSAFE_FORMAT = re.compile(
        r"""(
            %\s*\w+           |   # %-formatting: query % var
            \.format\s*\(     |   # .format()
            f["']             |   # f-string starting
            \+\s*\w           |   # string concatenation
            \+\s*["']             # concat with literal
        )""",
        re.VERBOSE,
    )
    # The execute/query call wrappers
    _EXECUTE_CALL = re.compile(
        r"\.(execute|query|raw|filter_extra|extra)\s*\(", re.IGNORECASE
    )

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            has_execute = self._EXECUTE_CALL.search(line)
            has_sql = self._SQL_KEYWORDS.search(line)
            has_format = self._UNSAFE_FORMAT.search(line)

            # Pattern 1: execute/query call with embedded SQL + unsafe formatting
            if has_execute and has_format and has_sql:
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "SQL query constructed with string formatting — potential SQL injection.",
                        "Use parameterized queries:\n"
                        "  cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
                    )
                )
                continue

            # Pattern 2: Variable assigned an f-string / .format() containing SQL keyword
            if has_sql and has_format and ("=" in line or "query" in line.lower() or "sql" in line.lower()):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "SQL query string built using unsafe formatting — potential SQL injection.",
                        "Build queries with placeholders only:\n"
                        '  query = "SELECT * FROM users WHERE email = %s"\n'
                        "  cursor.execute(query, (email,))",
                    )
                )
        return findings


class CommandInjectionRule(BaseRule):
    rule_id = "INJ-002"
    severity = Severity.CRITICAL
    owasp_category = "A03:2021 – Injection"
    description = "Shell command executed with user-controlled input"

    _PATTERNS = [
        re.compile(r"os\.system\s*\("),
        re.compile(r"subprocess\.(call|run|Popen|check_output|check_call)\s*\(.*shell\s*=\s*True"),
        re.compile(r"commands\.getoutput\s*\("),
        re.compile(r"exec\s*\("),          # JS exec / Python exec
        re.compile(r"child_process\.(exec|execSync|spawn|spawnSync)\s*\("),  # JS
    ]

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            for pattern in self._PATTERNS:
                if pattern.search(line):
                    findings.append(
                        self._make_finding(
                            file_path, i, line,
                            "Shell command execution with potential user-controlled input — command injection risk.",
                            "Avoid shell=True; use argument lists:\n"
                            "  subprocess.run(['ls', user_dir], shell=False, check=True)\n"
                            "Or use shlex.quote() to sanitize input.",
                        )
                    )
                    break
        return findings


class EvalInjectionRule(BaseRule):
    rule_id = "INJ-003"
    severity = Severity.HIGH
    owasp_category = "A03:2021 – Injection"
    description = "eval() called with a non-constant argument"

    _EVAL_PATTERN = re.compile(r"\beval\s*\(")
    # Safe: eval("literal string") with no variable inside
    _SAFE_EVAL = re.compile(r"""eval\s*\(\s*["'][^"']*["']\s*\)""")

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            if self._EVAL_PATTERN.search(line) and not self._SAFE_EVAL.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "eval() called with a dynamic argument — arbitrary code execution risk.",
                        "Replace eval() with safer alternatives:\n"
                        "  # Python: use ast.literal_eval() for data, or restructure logic\n"
                        "  import ast; value = ast.literal_eval(user_input)",
                    )
                )
        return findings
