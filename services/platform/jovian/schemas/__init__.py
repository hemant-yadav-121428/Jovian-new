"""Request and response models for the HTTP API."""
import uuid
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, HttpUrl, SecretStr, field_validator

from jovian.models.enums import Engine, FindingStatus, Role, ScanStatus, ScanTrigger, Severity

T = TypeVar("T")


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page(BaseModel, Generic[T]):  # noqa: UP046 — explicit Generic keeps pydantic schema names stable
    items: list[T]
    total: int
    page: int
    size: int


# --------------------------------------------------------------------------- auth
class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=256)
    full_name: str | None = Field(default=None, max_length=200)

    @field_validator("email")
    @classmethod
    def lower(cls, v: str) -> str:
        return v.lower()


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=256)

    @field_validator("email")
    @classmethod
    def lower(cls, v: str) -> str:
        return v.lower()


class MembershipOut(ORM):
    organization_id: uuid.UUID
    organization_name: str
    role: Role


class UserOut(ORM):
    id: uuid.UUID
    email: str
    full_name: str | None
    email_verified: bool
    created_at: datetime


class MeOut(BaseModel):
    user: UserOut
    memberships: list[MembershipOut]


class AuthOut(BaseModel):
    user: UserOut
    access_token_expires_at: datetime


# --------------------------------------------------------------------------- team
class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str | None
    role: Role
    joined_at: datetime


class MemberUpdate(BaseModel):
    role: Role


class InviteIn(BaseModel):
    email: EmailStr
    role: Role = Role.MEMBER

    @field_validator("email")
    @classmethod
    def lower(cls, v: str) -> str:
        return v.lower()


class InviteOut(ORM):
    id: uuid.UUID
    organization_id: uuid.UUID
    email: str
    role: Role
    created_at: datetime
    expires_at: datetime
    accepted_at: datetime | None
    revoked_at: datetime | None


class InviteCreated(InviteOut):
    # The secret link token: returned once, never stored in plain text.
    token: str


class InviteAcceptIn(BaseModel):
    token: str = Field(min_length=20, max_length=200)


# --------------------------------------------------------------------------- orgs & projects
class OrganizationOut(ORM):
    id: uuid.UUID
    name: str
    slug: str
    role: Role


class ProjectIn(BaseModel):
    organization_id: uuid.UUID
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    repo_url: HttpUrl | None = None
    default_branch: str | None = Field(default=None, max_length=200)
    target_url: HttpUrl | None = None


class LicensePolicyIn(BaseModel):
    denied_categories: list[str] = Field(default_factory=list, max_length=20)
    denied_licenses: list[str] = Field(default_factory=list, max_length=200)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    repo_url: HttpUrl | None = None
    default_branch: str | None = Field(default=None, max_length=200)
    target_url: HttpUrl | None = None
    license_policy: LicensePolicyIn | None = None


class ProjectOut(ORM):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: str | None
    repo_url: str | None
    default_branch: str | None
    target_url: str | None
    license_policy: dict[str, Any] | None
    created_at: datetime
    updated_at: datetime


# --------------------------------------------------------------------------- scans
class ScanIn(BaseModel):
    engine: Engine
    # For engines that scan code: {"source": {"type": "repo", "url"?, "branch"?}}
    # or {"source": {"type": "upload", "upload_id": "..."}}. Defaults to the project's repo.
    config: dict[str, Any] = Field(default_factory=dict)
    # Write-only token for private repositories. Never stored in the database or returned.
    access_token: SecretStr | None = Field(default=None, max_length=1000)
    # DAST only, write-only: headers sent with every request (e.g. Authorization, Cookie)
    # to scan behind a login. Held for one use in Redis; never stored or returned.
    auth_headers: dict[str, SecretStr] | None = Field(default=None, max_length=10)


class DomainIn(BaseModel):
    domain: str = Field(min_length=3, max_length=253)


class DomainVerifyIn(BaseModel):
    method: str | None = Field(default=None, pattern="^(dns|http)$")


class DomainOut(ORM):
    id: uuid.UUID
    organization_id: uuid.UUID
    domain: str
    method: str | None
    verified_at: datetime | None
    last_checked_at: datetime | None
    last_error: str | None
    created_at: datetime
    verified: bool = False
    # How to prove ownership (only shown to admins, who can act on it).
    instructions: dict[str, Any] | None = None


class ThreatModelIn(BaseModel):
    model: dict[str, Any]
    note: str | None = Field(default=None, max_length=500)


class ThreatModelVersionOut(ORM):
    version: int
    source: str
    note: str | None
    scan_id: uuid.UUID | None
    created_at: datetime


class ThreatModelOut(ThreatModelVersionOut):
    model: dict[str, Any]
    diagram_mermaid: str


class UploadOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    filename: str
    size_bytes: int
    sha256: str
    created_at: datetime


class ScanOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    engine: Engine
    status: ScanStatus
    trigger: ScanTrigger
    progress: int
    status_message: str | None
    error: str | None
    cancel_requested: bool
    config: dict[str, Any]
    summary: dict[str, Any]
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class RetestIn(BaseModel):
    """What a retest can't take from the earlier scan, because it is never stored."""

    access_token: SecretStr | None = Field(default=None, max_length=1000)
    auth_headers: dict[str, SecretStr] | None = Field(default=None, max_length=10)
    upload_id: uuid.UUID | None = None  # the fixed code, if the project is scanned from ZIPs


class RetestRun(BaseModel):
    scan_id: uuid.UUID
    status: ScanStatus
    result: Literal["still_present", "changed", "not_found", "inconclusive"] | None
    detail: str | None
    created_at: datetime
    finished_at: datetime | None


class RetestInfo(BaseModel):
    possible: bool
    reason: str | None  # why not, if it isn't
    needs: list[Literal["upload", "login"]]
    mode: str | None
    max_minutes: int | None
    history: list[RetestRun]


# --------------------------------------------------------------------------- findings
class FindingOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    engine: Engine
    rule_id: str
    title: str
    description: str | None
    severity: Severity
    cvss: float | None
    cwe: list[str]
    owasp: list[str]
    location: dict[str, Any]
    evidence: str | None
    remediation: str | None
    # Engine details, e.g. fixed_version, purl, epss, epss_percentile, kev, kev_details
    extra: dict[str, Any]
    fingerprint: str
    status: FindingStatus
    status_reason: str | None
    assignee_id: uuid.UUID | None
    first_seen_at: datetime
    last_seen_at: datetime
    fixed_at: datetime | None


class ThreatEvidence(BaseModel):
    id: uuid.UUID
    title: str
    engine: Engine
    where: str
    suspected: bool


class Requirement(BaseModel):
    id: str
    level: int
    text: str


class ThreatCheck(BaseModel):
    id: uuid.UUID  # the threat's finding
    title: str
    threat_type: str
    severity: Severity
    # found: a scanner found this kind of issue; suspected: only the logic review did; not_found: a scan that can
    # see it ran and found nothing; not_tested: no such scan has run; manual: no scan can see it
    state: Literal["found", "suspected", "not_found", "not_tested", "manual"]
    evidence: list[ThreatEvidence]
    evidence_count: int
    tested_by: list[str]
    could_be_tested_by: list[str]
    requirements: list[Requirement]
    test: str


class ModelFact(BaseModel):
    result: Literal["confirmed", "mismatch", "missing"]
    element: str | None
    source: str
    text: str


class ThreatModelVerification(BaseModel):
    version: int
    asvs_version: str
    threats: list[ThreatCheck]
    facts: list[ModelFact]
    has_sbom: bool
    has_website_scan: bool


class PriorityReason(BaseModel):
    text: str
    effect: Literal["up", "down", "info"]  # raised, lowered or only explained the score


class PriorityIssue(BaseModel):
    """One piece of work in the "fix these first" list (one or more findings)."""

    id: uuid.UUID  # the primary finding
    title: str
    action: str | None  # e.g. "Upgrade lodash from 4.17.4 to 4.17.21"
    score: int  # 0-100
    severity: Severity
    engines: list[Engine]
    where: str
    locations: list[str]
    count: int
    kev: bool
    reasons: list[PriorityReason]
    finding_ids: list[uuid.UUID]


class PrioritiesOut(BaseModel):
    issues: list[PriorityIssue]
    total_issues: int
    total_findings: int


class FindingUpdate(BaseModel):
    status: FindingStatus | None = None
    status_reason: str | None = Field(default=None, max_length=5000)
    assignee_id: uuid.UUID | None = None

    @field_validator("status")
    @classmethod
    def no_manual_fixed(cls, v: FindingStatus | None) -> FindingStatus | None:
        # "fixed" is set by a rescan that no longer sees the issue, not by hand.
        if v == FindingStatus.FIXED:
            raise ValueError("status 'fixed' is set automatically by a rescan")
        return v
