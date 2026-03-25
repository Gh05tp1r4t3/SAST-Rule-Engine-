"""
Base classes for SAST rules and findings.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    owasp_category: str
    file_path: str
    line_number: int
    vulnerable_code: str
    message: str
    remediation: str
    false_positive_note: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "owasp_category": self.owasp_category,
            "location": f"{self.file_path}:{self.line_number}",
            "vulnerable_code": self.vulnerable_code.strip(),
            "message": self.message,
            "remediation": self.remediation,
            **({"false_positive_note": self.false_positive_note} if self.false_positive_note else {}),
        }


class BaseRule:
    """Abstract base class for all SAST rules."""

    rule_id: str = "BASE-000"
    severity: Severity = Severity.LOW
    owasp_category: str = ""
    description: str = ""
    supported_extensions: list[str] = [".py", ".js"]

    def analyze(self, file_path: str, source_lines: list[str]) -> list[Finding]:
        """
        Scan source lines and return a list of Findings.
        Subclasses must implement this method.
        """
        raise NotImplementedError

    def _make_finding(
        self,
        file_path: str,
        line_number: int,
        vulnerable_code: str,
        message: str,
        remediation: str,
        false_positive_note: Optional[str] = None,
    ) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            severity=self.severity,
            owasp_category=self.owasp_category,
            file_path=file_path,
            line_number=line_number,
            vulnerable_code=vulnerable_code,
            message=message,
            remediation=remediation,
            false_positive_note=false_positive_note,
        )
