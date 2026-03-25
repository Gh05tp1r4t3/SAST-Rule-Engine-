"""
Secrets / Cryptographic Failure rules — A02:2021 Cryptographic Failures
Covers: hardcoded passwords, API keys, secret keys, insecure URLs.
"""

import re
from .base import BaseRule, Finding, Severity


class HardcodedPasswordRule(BaseRule):
    rule_id = "SEC-001"
    severity = Severity.CRITICAL
    owasp_category = "A02:2021 – Cryptographic Failures"
    description = "Hardcoded password or credential in source code"

    _PATTERN = re.compile(
        r"""(?xi)
        (password|passwd|pwd|pass|secret|credential|auth_pass)\s*
        [=:]\s*
        ["'][^"']{3,}["']          # at least 3-char literal value
        """,
        re.IGNORECASE,
    )
    _EXCLUSIONS = re.compile(r"(placeholder|changeme|your.*here|example|dummy|<.*>)", re.IGNORECASE)

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            m = self._PATTERN.search(line)
            if m and not self._EXCLUSIONS.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "Hardcoded credential found in source code — exposure in version control.",
                        "Store credentials in environment variables or a secrets manager:\n"
                        "  import os\n"
                        "  password = os.environ['DB_PASSWORD']",
                    )
                )
        return findings


class HardcodedAPIKeyRule(BaseRule):
    rule_id = "SEC-002"
    severity = Severity.CRITICAL
    owasp_category = "A02:2021 – Cryptographic Failures"
    description = "Hardcoded API key or token in source code"

    _PATTERN = re.compile(
        r"""(?xi)
        (api_key|apikey|api_secret|token|access_key|secret_key|auth_token|client_secret)\s*
        [=:]\s*
        ["'][A-Za-z0-9+/=_\-]{20,}["']   # 20+ char high-entropy literal
        """,
        re.IGNORECASE,
    )

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            if self._PATTERN.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "Hardcoded API key or secret token detected — high risk of credential leakage.",
                        "Move secrets to environment variables or a vault:\n"
                        "  api_key = os.environ.get('STRIPE_API_KEY')",
                    )
                )
        return findings


class InsecureHTTPRule(BaseRule):
    rule_id = "SEC-003"
    severity = Severity.MEDIUM
    owasp_category = "A02:2021 – Cryptographic Failures"
    description = "Plain HTTP URL used (data transmitted unencrypted)"

    _PATTERN = re.compile(r"""["']http://(?!localhost|127\.0\.0\.1)[^"']+["']""")

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            if self._PATTERN.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "Non-TLS HTTP URL found — data is transmitted without encryption.",
                        "Replace http:// with https:// for all external endpoints.",
                    )
                )
        return findings


class HardcodedDjangoSecretKeyRule(BaseRule):
    rule_id = "SEC-004"
    severity = Severity.CRITICAL
    owasp_category = "A05:2021 – Security Misconfiguration"
    description = "Django SECRET_KEY hardcoded in settings"

    _PATTERN = re.compile(r"""SECRET_KEY\s*=\s*["'][^"']{10,}["']""")

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            if self._PATTERN.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "Django SECRET_KEY is hardcoded — exposes session signing and CSRF protection.",
                        "Load from environment:\n"
                        "  SECRET_KEY = os.environ['DJANGO_SECRET_KEY']",
                    )
                )
        return findings
