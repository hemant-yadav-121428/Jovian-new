import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, Field

class VulnerabilitySeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class CodeLocation(BaseModel):
    file_path: str
    start_line: int
    end_line: int
    start_col: Optional[int] = None
    end_col: Optional[int] = None
    context: Optional[str] = None

    def is_connected_to(self, other: 'CodeLocation') -> bool:
        """
        Check if two code locations are connected
        """
        if self.file_path != other.file_path:
            return False
        return abs(self.start_line - other.start_line) <= 10

class Vulnerability(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    type: str
    severity: VulnerabilitySeverity
    location: CodeLocation
    description: str
    impact: str
    remediation: str
    cwe_id: str
    owasp_category: str
    cvss_score: float
    references: List[str]
    proof_of_concept: str
    secure_code_example: str
    review_status: str = Field(
        default="Not_Started",
        pattern="^(Not_Started|Need_Investigation|Not_Applicable|Mitigated)$"
    )
    comment: str

class VulnerabilityChain(BaseModel):
    vulnerabilities: List[Vulnerability]
    combined_severity: VulnerabilitySeverity
    attack_path: str
    likelihood: float
    prerequisites: List[str]
    mitigation_priority: int

class Summary(BaseModel):
    total_vulnerabilities: int
    severity_counts: Dict[str, int]
    risk_score: Optional[str] = None
    overall_risk: Optional[str] = None
    most_critical_finding: Optional[str] = None
    mitigation_priorities: Optional[List[str]] = None

class VulnerabilityReport(BaseModel):
    timestamp: datetime
    file_name: Optional[str] = None
    repository_url: Optional[str] = None
    branch: Optional[str] = None
    vulnerabilities: List[Vulnerability]
    chained_vulnerabilities: List[VulnerabilityChain]
    summary: Optional[Summary] = None

    def calculate_summary(self) -> None:
        """
        Only calculates and updates total_vulnerabilities and severity_counts.
        Keeps existing AI-generated values for overall_risk, most_critical_finding, and mitigation_priorities.
        """
        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }

        for v in self.vulnerabilities:
            severity_counts[v.severity.value] += 1

        total = len(self.vulnerabilities)

        if self.summary:
            self.summary.total_vulnerabilities = total
            self.summary.severity_counts = severity_counts
        else:
            self.summary = Summary(
                total_vulnerabilities=total,
                severity_counts=severity_counts,
                risk_score=None,
                overall_risk=None,
                most_critical_finding=None,
                mitigation_priorities=None
            )



    def calculate_risk_score(self) -> None:
        """
        Calculate overall risk score based on vulnerability severity and chains
        """
        severity_weights = {
            VulnerabilitySeverity.CRITICAL: 10,
            VulnerabilitySeverity.HIGH: 8,
            VulnerabilitySeverity.MEDIUM: 5,
            VulnerabilitySeverity.LOW: 2,
            VulnerabilitySeverity.INFO: 1
        }
        base_score = sum(severity_weights[v.severity] for v in self.vulnerabilities)
        chain_multiplier = 1 + (len(self.chained_vulnerabilities) * 0.1)
        self.summary.risk_score = round(base_score * chain_multiplier, 2)

    def add_summary(self,analysis_result):
        """
        Add other summery details.
        """
        summarry = analysis_result.get('summary')
        self.summary.overall_risk=summarry['overall_risk']
        self.summary.most_critical_finding=summarry['most_critical_finding']
        self.summary.mitigation_priorities=summarry['mitigation_priorities']
