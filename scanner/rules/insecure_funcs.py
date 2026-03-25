"""
Insecure function / crypto rules.
Covers: pickle, weak hashing (MD5/SHA1), insecure random, YAML, debug mode, logging, access control.
"""

import re
from .base import BaseRule, Finding, Severity


class PickleRule(BaseRule):
    rule_id = "SER-001"
    severity = Severity.HIGH
    owasp_category = "A08:2021 – Software and Data Integrity Failures"
    description = "Insecure deserialization via pickle"

    _PATTERN = re.compile(r"\bpickle\.(loads?|Unpickler)\s*\(")

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            if self._PATTERN.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "pickle.load/loads() deserializes arbitrary Python objects — can execute attacker-controlled code.",
                        "Use safer serialization formats:\n"
                        "  import json; data = json.loads(serialized)\n"
                        "  # or use hmac-signed pickle only from trusted sources",
                    )
                )
        return findings


class UnsafeYAMLRule(BaseRule):
    rule_id = "SER-002"
    severity = Severity.HIGH
    owasp_category = "A08:2021 – Software and Data Integrity Failures"
    description = "yaml.load() without SafeLoader — arbitrary code execution"

    _UNSAFE = re.compile(r"\byaml\.load\s*\(")
    _SAFE = re.compile(r"Loader\s*=\s*yaml\.(SafeLoader|safe_load)")

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            if self._UNSAFE.search(line) and not self._SAFE.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "yaml.load() without SafeLoader allows arbitrary Python object instantiation.",
                        "Use safe loader:\n"
                        "  yaml.safe_load(data)\n"
                        "  # or: yaml.load(data, Loader=yaml.SafeLoader)",
                    )
                )
        return findings


class MD5Rule(BaseRule):
    rule_id = "CRYPT-001"
    severity = Severity.HIGH
    owasp_category = "A02:2021 – Cryptographic Failures"
    description = "MD5 used for hashing (cryptographically broken)"

    _PY = re.compile(r"hashlib\.md5\s*\(")
    _JS = re.compile(r"""createHash\s*\(\s*['"]md5['"]\s*\)""", re.IGNORECASE)

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            context_lower = line.lower()
            near_password = any(kw in context_lower for kw in ("password", "passwd", "secret", "token", "auth"))
            if self._PY.search(line) or self._JS.search(line):
                note = None if near_password else "potential false positive — verify if used for auth/password context"
                sev = Severity.HIGH if near_password else Severity.MEDIUM
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=sev,
                        owasp_category=self.owasp_category,
                        file_path=file_path,
                        line_number=i,
                        vulnerable_code=line,
                        message="MD5 is cryptographically broken and unsuitable for security-sensitive hashing.",
                        remediation=(
                            "Use SHA-256 or bcrypt/argon2 for passwords:\n"
                            "  hashlib.sha256(data).hexdigest()\n"
                            "  # For passwords: use bcrypt or argon2-cffi"
                        ),
                        false_positive_note=note,
                    )
                )
        return findings


class SHA1Rule(BaseRule):
    rule_id = "CRYPT-002"
    severity = Severity.HIGH
    owasp_category = "A02:2021 – Cryptographic Failures"
    description = "SHA-1 used for security-sensitive hashing (collision-vulnerable)"

    _PY = re.compile(r"hashlib\.sha1\s*\(")
    _JS = re.compile(r"""createHash\s*\(\s*['"]sha1['"]\s*\)""", re.IGNORECASE)

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            if self._PY.search(line) or self._JS.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "SHA-1 has known collision vulnerabilities and must not be used for security hashing.",
                        "Use SHA-256 or SHA-3:\n"
                        "  hashlib.sha256(data).hexdigest()",
                    )
                )
        return findings


class InsecureRandomRule(BaseRule):
    rule_id = "CRYPT-003"
    severity = Severity.MEDIUM
    owasp_category = "A02:2021 – Cryptographic Failures"
    description = "Non-cryptographic random used for security tokens"

    _PY = re.compile(r"\brandom\.(random|randint|choice|randrange|uniform)\s*\(")
    _JS = re.compile(r"\bMath\.random\s*\(\s*\)")

    # Keywords nearby that indicate security context
    _SECURITY_CONTEXT = re.compile(r"(token|secret|key|nonce|salt|otp|session|auth|csrf)", re.IGNORECASE)

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            if (self._PY.search(line) or self._JS.search(line)):
                # Look at surrounding lines for security context
                context_window = source_lines[max(0, i - 3): i + 2]
                context_text = " ".join(context_window)
                if self._SECURITY_CONTEXT.search(context_text):
                    findings.append(
                        self._make_finding(
                            file_path, i, line,
                            "Non-cryptographic RNG used in a security context — predictable values.",
                            "Use secrets module (Python) or crypto.randomBytes (Node.js):\n"
                            "  import secrets; token = secrets.token_hex(32)\n"
                            "  // JS: require('crypto').randomBytes(32).toString('hex')",
                        )
                    )
                else:
                    findings.append(
                        self._make_finding(
                            file_path, i, line,
                            "Non-cryptographic RNG detected — potential issue if used for security values.",
                            "If used for tokens/secrets, replace with:\n"
                            "  import secrets; token = secrets.token_hex(32)",
                            false_positive_note="potential false positive — verify this value is not used as a security token",
                        )
                    )
        return findings


class DebugModeRule(BaseRule):
    rule_id = "CONF-001"
    severity = Severity.MEDIUM
    owasp_category = "A05:2021 – Security Misconfiguration"
    description = "Debug mode enabled in web framework"

    _PATTERNS = [
        re.compile(r"\bDEBUG\s*=\s*True\b"),
        re.compile(r"app\.run\s*\(.*debug\s*=\s*True"),
        re.compile(r"ALLOWED_HOSTS\s*=\s*\[.*\*.*\]"),
    ]

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            for pattern in self._PATTERNS:
                if pattern.search(line):
                    findings.append(
                        self._make_finding(
                            file_path, i, line,
                            "Debug mode or wildcard host configuration detected — leaks stack traces and internal data.",
                            "Disable debug in production:\n"
                            "  DEBUG = os.environ.get('DEBUG', 'False') == 'True'\n"
                            "  ALLOWED_HOSTS = ['yourdomain.com']",
                        )
                    )
                    break
        return findings


class SensitiveLoggingRule(BaseRule):
    rule_id = "LOG-001"
    severity = Severity.LOW
    owasp_category = "A09:2021 – Security Logging and Monitoring Failures"
    description = "Sensitive data (password/token) logged to stdout"

    _PATTERNS = [
        re.compile(r"""(print|console\.log)\s*\(.*?(password|passwd|secret|token|api_key|credential)""", re.IGNORECASE),
        re.compile(r"""logging\.(info|debug|warning|error)\s*\(.*?(password|passwd|secret|token)""", re.IGNORECASE),
    ]

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            for pattern in self._PATTERNS:
                if pattern.search(line):
                    findings.append(
                        self._make_finding(
                            file_path, i, line,
                            "Sensitive credential or token written to logs/stdout — visible in log aggregators.",
                            "Remove sensitive data from logs:\n"
                            "  logging.info(f'Login attempt for user: {username}')  # omit password",
                        )
                    )
                    break
        return findings


class BrokenAccessControlRule(BaseRule):
    rule_id = "ACL-001"
    severity = Severity.LOW
    owasp_category = "A01:2021 – Broken Access Control"
    description = "assert statement used for authentication/authorization"

    _ASSERT_AUTH = re.compile(r"\bassert\s+.*?(is_admin|is_staff|is_authenticated|has_perm|role|admin)", re.IGNORECASE)
    _DISABLED_AUTH = re.compile(r"#.*?(auth.*disabled|TODO.*add.*auth|skip.*auth|bypass.*auth)", re.IGNORECASE)

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        findings = []
        for i, line in enumerate(source_lines, start=1):
            if self._ASSERT_AUTH.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "assert used for access control — disabled by Python's -O optimisation flag.",
                        "Replace with an explicit check:\n"
                        "  if not user.is_admin:\n"
                        "      raise PermissionError('Admin access required')",
                    )
                )
            elif self._DISABLED_AUTH.search(line):
                findings.append(
                    self._make_finding(
                        file_path, i, line,
                        "Comment suggests authentication is disabled or incomplete.",
                        "Ensure authentication checks are implemented and not bypassed.",
                    )
                )
        return findings
