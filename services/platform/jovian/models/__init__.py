"""SQLAlchemy models. Importing this package registers every table on ``Base.metadata``."""
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy import Enum as SAEnum
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from jovian.db import Base, IdMixin, TimestampMixin
from jovian.models.enums import (
    Engine,
    FindingStatus,
    Role,
    ScanStatus,
    ScanTrigger,
    Severity,
)


def _enum(cls):
    # VARCHAR + CHECK constraint instead of a native PG enum: adding values needs no type migration.
    return SAEnum(
        cls,
        native_enum=False,
        length=32,
        values_callable=lambda e: [m.value for m in e],
        validate_strings=True,
        create_constraint=True,
    )


def _fk(target: str, ondelete: str = "CASCADE", nullable: bool = False, index: bool = True):
    return mapped_column(
        UUID(as_uuid=True), ForeignKey(target, ondelete=ondelete), nullable=nullable, index=index
    )


# --------------------------------------------------------------------------- identity
class User(IdMixin, TimestampMixin, Base):
    __tablename__ = "users"

    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False)  # stored lower-case
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str | None] = mapped_column(String(200))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    memberships: Mapped[list["Membership"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class Organization(IdMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)

    memberships: Mapped[list["Membership"]] = relationship(back_populates="organization", cascade="all, delete-orphan")


class Membership(IdMixin, TimestampMixin, Base):
    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("user_id", "organization_id", name="user_org"),)

    user_id: Mapped[uuid.UUID] = _fk("users.id")
    organization_id: Mapped[uuid.UUID] = _fk("organizations.id")
    role: Mapped[Role] = mapped_column(_enum(Role), nullable=False)

    user: Mapped[User] = relationship(back_populates="memberships")
    organization: Mapped[Organization] = relationship(back_populates="memberships")


class OrgInvite(IdMixin, Base):
    """Invitation to join an organization. Only a SHA-256 of the token is stored."""

    __tablename__ = "org_invites"

    organization_id: Mapped[uuid.UUID] = _fk("organizations.id")
    email: Mapped[str] = mapped_column(String(320), nullable=False)  # lower-case
    role: Mapped[Role] = mapped_column(_enum(Role), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_by_id: Mapped[uuid.UUID | None] = _fk("users.id", ondelete="SET NULL", nullable=True, index=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AuthSession(IdMixin, Base):
    """A refresh-token session. Only a SHA-256 of the token is stored."""

    __tablename__ = "auth_sessions"

    user_id: Mapped[uuid.UUID] = _fk("users.id")
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    replaced_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    user_agent: Mapped[str | None] = mapped_column(String(400))
    ip_address: Mapped[str | None] = mapped_column(String(64))


# --------------------------------------------------------------------------- projects & scans
class Project(IdMixin, TimestampMixin, Base):
    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="org_name"),)

    organization_id: Mapped[uuid.UUID] = _fk("organizations.id")
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    repo_url: Mapped[str | None] = mapped_column(String(1000))
    default_branch: Mapped[str | None] = mapped_column(String(200))
    target_url: Mapped[str | None] = mapped_column(String(1000))
    # Dependency-licence policy: {"denied_categories": [...], "denied_licenses": [...]}. Null = no policy.
    license_policy: Mapped[dict[str, Any] | None] = mapped_column(JSONB)


class ThreatModel(IdMixin, Base):
    """A version of a project's architecture model (from AI extraction or a user edit)."""

    __tablename__ = "threat_models"
    __table_args__ = (UniqueConstraint("project_id", "version", name="project_version"),)

    project_id: Mapped[uuid.UUID] = _fk("projects.id")
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    source: Mapped[str] = mapped_column(String(10), nullable=False)  # "ai" | "user"
    model: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    scan_id: Mapped[uuid.UUID | None] = _fk("scans.id", ondelete="SET NULL", nullable=True, index=False)
    created_by_id: Mapped[uuid.UUID | None] = _fk("users.id", ondelete="SET NULL", nullable=True, index=False)
    note: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class VerifiedDomain(IdMixin, TimestampMixin, Base):
    """A domain an organization has proved it controls; DAST may only scan verified targets."""

    __tablename__ = "verified_domains"
    __table_args__ = (UniqueConstraint("organization_id", "domain", name="org_domain"),)

    organization_id: Mapped[uuid.UUID] = _fk("organizations.id")
    domain: Mapped[str] = mapped_column(String(253), nullable=False)  # lower-case, no scheme/port
    token: Mapped[str] = mapped_column(String(100), nullable=False)
    method: Mapped[str | None] = mapped_column(String(10))  # "dns" (covers subdomains) | "http" (exact host)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(String(500))
    created_by_id: Mapped[uuid.UUID | None] = _fk("users.id", ondelete="SET NULL", nullable=True)


class Upload(IdMixin, Base):
    """A ZIP of source code uploaded for scanning. The file lives in ``upload_dir``."""

    __tablename__ = "uploads"

    project_id: Mapped[uuid.UUID] = _fk("projects.id")
    uploaded_by_id: Mapped[uuid.UUID | None] = _fk("users.id", ondelete="SET NULL", nullable=True)
    filename: Mapped[str] = mapped_column(String(300), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    storage_name: Mapped[str] = mapped_column(String(100), nullable=False)  # file name inside upload_dir
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class Scan(IdMixin, TimestampMixin, Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scans_project_created", "project_id", "created_at"),)

    project_id: Mapped[uuid.UUID] = _fk("projects.id")
    engine: Mapped[Engine] = mapped_column(_enum(Engine), nullable=False)
    status: Mapped[ScanStatus] = mapped_column(_enum(ScanStatus), default=ScanStatus.QUEUED, nullable=False)
    trigger: Mapped[ScanTrigger] = mapped_column(_enum(ScanTrigger), default=ScanTrigger.MANUAL, nullable=False)
    requested_by_id: Mapped[uuid.UUID | None] = _fk("users.id", ondelete="SET NULL", nullable=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status_message: Mapped[str | None] = mapped_column(String(500))
    error: Mapped[str | None] = mapped_column(Text)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # {"total": n, "new": n, "fixed": n, "by_severity": {...}}
    summary: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    # Engine output kept for debugging / re-processing (SBOM, raw JSON, ...)
    artifacts: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)


class Finding(IdMixin, TimestampMixin, Base):
    """One issue in a project, deduplicated across scans by ``fingerprint``."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("project_id", "fingerprint", name="project_fingerprint"),
        Index("ix_findings_project_status_severity", "project_id", "status", "severity"),
    )

    project_id: Mapped[uuid.UUID] = _fk("projects.id")
    engine: Mapped[Engine] = mapped_column(_enum(Engine), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(300), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(_enum(Severity), nullable=False)
    cvss: Mapped[float | None] = mapped_column(Float)
    cwe: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    owasp: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    # {"kind": "file", "path", "line_start", "line_end"} | {"kind": "url", "method", "url", "parameter"}
    # | {"kind": "package", "ecosystem", "name", "version"} | {"kind": "component", "name"}
    location: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    evidence: Mapped[str | None] = mapped_column(Text)
    remediation: Mapped[str | None] = mapped_column(Text)
    extra: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[FindingStatus] = mapped_column(_enum(FindingStatus), default=FindingStatus.OPEN, nullable=False)
    status_reason: Mapped[str | None] = mapped_column(Text)
    assignee_id: Mapped[uuid.UUID | None] = _fk("users.id", ondelete="SET NULL", nullable=True)

    first_seen_scan_id: Mapped[uuid.UUID | None] = _fk("scans.id", ondelete="SET NULL", nullable=True, index=False)
    last_seen_scan_id: Mapped[uuid.UUID | None] = _fk("scans.id", ondelete="SET NULL", nullable=True, index=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    fixed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ScanFinding(Base):
    """Which findings a scan observed, and whether they were new — powers "12 new, 3 fixed"."""

    __tablename__ = "scan_findings"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    is_new: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


# --------------------------------------------------------------------------- audit & usage
class AuditEvent(IdMixin, Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_org_created", "organization_id", "created_at"),)

    organization_id: Mapped[uuid.UUID | None] = _fk("organizations.id", ondelete="SET NULL", nullable=True, index=False)
    actor_id: Mapped[uuid.UUID | None] = _fk("users.id", ondelete="SET NULL", nullable=True)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(50))
    target_id: Mapped[str | None] = mapped_column(String(64))
    data: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class AIUsage(IdMixin, Base):
    __tablename__ = "ai_usage"

    organization_id: Mapped[uuid.UUID | None] = _fk("organizations.id", ondelete="SET NULL", nullable=True)
    scan_id: Mapped[uuid.UUID | None] = _fk("scans.id", ondelete="SET NULL", nullable=True)
    purpose: Mapped[str] = mapped_column(String(100), nullable=False)
    prompt_version: Mapped[str | None] = mapped_column(String(50))
    model: Mapped[str] = mapped_column(String(200), nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cost_usd: Mapped[float | None] = mapped_column(Numeric(12, 6))
    cached: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


__all__ = [
    "AIUsage",
    "AuditEvent",
    "AuthSession",
    "Finding",
    "Membership",
    "OrgInvite",
    "Organization",
    "Project",
    "Scan",
    "ScanFinding",
    "ThreatModel",
    "Upload",
    "User",
    "VerifiedDomain",
]
