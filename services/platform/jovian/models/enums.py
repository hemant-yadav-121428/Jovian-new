import enum


class Role(enum.StrEnum):
    """Organization roles, lowest to highest privilege."""

    VIEWER = "viewer"
    MEMBER = "member"
    ADMIN = "admin"
    OWNER = "owner"

    @property
    def rank(self) -> int:
        return list(Role).index(self)

    def at_least(self, other: "Role") -> bool:
        return self.rank >= other.rank


class Engine(enum.StrEnum):
    SAST = "sast"
    SCA = "sca"
    DAST = "dast"
    THREAT_MODEL = "threat_model"
    LOGIC = "logic"  # AI logic/access-control review (findings marked "suspected")
    DEMO = "demo"  # built-in scanner used to exercise the pipeline


class ScanStatus(enum.StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def is_terminal(self) -> bool:
        return self in (ScanStatus.SUCCEEDED, ScanStatus.FAILED, ScanStatus.CANCELLED)


class ScanTrigger(enum.StrEnum):
    MANUAL = "manual"
    API = "api"
    SCHEDULE = "schedule"
    PULL_REQUEST = "pull_request"


class Severity(enum.StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(enum.StrEnum):
    OPEN = "open"
    TRIAGED = "triaged"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    FIXED = "fixed"


# Findings in these states are "active": a rescan that no longer sees them marks them fixed.
ACTIVE_FINDING_STATUSES = (FindingStatus.OPEN, FindingStatus.TRIAGED)
