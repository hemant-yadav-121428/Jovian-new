"""The logic-flaw catalogue and the shape the AI must return.

These are application-logic and access-control bugs that pattern scanners miss because they depend on
intent, not syntax: who is allowed to do what, which object belongs to whom, which fields a user may set.
Each flaw the AI reports is validated against this catalogue and mapped to a CWE; anything off-catalogue
or without a real file location is dropped.
"""
from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

# flaw_type -> (human label, CWE). Deliberately focused on logic/authorization, not injection (SAST's job).
CATALOGUE: dict[str, tuple[str, str]] = {
    "broken-object-level-authorization": ("Broken object-level authorization (IDOR)", "CWE-639"),
    "missing-function-level-authorization": ("Missing function-level authorization", "CWE-862"),
    "broken-authentication": ("Broken authentication", "CWE-287"),
    "mass-assignment": ("Mass assignment", "CWE-915"),
    "cross-site-request-forgery": ("Cross-site request forgery (CSRF)", "CWE-352"),
    "open-redirect": ("Open redirect", "CWE-601"),
    "business-logic-bypass": ("Business-logic bypass", "CWE-840"),
    "privilege-escalation": ("Privilege escalation", "CWE-269"),
    "insecure-password-reset": ("Insecure password reset / account recovery", "CWE-640"),
    "missing-rate-limiting": ("Missing rate limiting on a sensitive action", "CWE-307"),
    "sensitive-data-in-response": ("Sensitive data exposed in a response", "CWE-213"),
    "race-condition": ("Race condition / TOCTOU on a sensitive action", "CWE-367"),
    "improper-session-handling": ("Improper session handling", "CWE-384"),
}

SEVERITIES = ("low", "medium", "high", "critical")
CONFIDENCES = ("low", "medium", "high")


class LogicFlaw(BaseModel):
    flaw_type: str
    title: str = Field(min_length=1, max_length=300)
    file: str = Field(min_length=1, max_length=500)
    line: int | None = None
    severity: str
    confidence: str
    evidence: str = Field(default="", max_length=2000)  # the code that shows it, or where to look
    rationale: str = Field(min_length=1, max_length=3000)  # why this is exploitable
    fix: str = Field(default="", max_length=3000)
    threat_type: str | None = None  # related threat-model threat_type, if any
    code_line: str = ""  # the real line the evidence was found on; always set by us, never by the model

    @field_validator("flaw_type")
    @classmethod
    def known_type(cls, v: str) -> str:
        if v not in CATALOGUE:
            raise ValueError(f"unknown flaw_type {v!r}")
        return v

    @field_validator("severity")
    @classmethod
    def known_severity(cls, v: str) -> str:
        v = str(v).lower()
        if v not in SEVERITIES:
            raise ValueError("bad severity")
        return v

    @field_validator("confidence")
    @classmethod
    def known_confidence(cls, v: str) -> str:
        v = str(v).lower()
        if v not in CONFIDENCES:
            raise ValueError("bad confidence")
        return v

    @property
    def cwe(self) -> str:
        return CATALOGUE[self.flaw_type][1]

    @property
    def label(self) -> str:
        return CATALOGUE[self.flaw_type][0]
