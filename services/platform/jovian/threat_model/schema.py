"""Architecture model and threat catalogue for threat modeling.

The model is what the AI extracts from code and what a user can edit; threats are
generated from it. Threats must come from the fixed catalogue below so that the same
weakness on the same element gets the same identity on every run.
"""
import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

ComponentType = Literal[
    "user", "web_app", "mobile_app", "api", "service", "worker", "database", "cache", "queue",
    "storage", "identity_provider", "external_service", "admin_interface", "other",
]
DataKind = Literal["credentials", "tokens", "pii", "payment", "health", "secrets", "business", "public", "logs"]
Level = Literal["low", "medium", "high"]


def slug(value: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")[:64]
    return s or "x"


class Component(BaseModel):
    id: str
    name: str = Field(min_length=1, max_length=120)
    type: ComponentType
    technology: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    handles_sensitive_data: bool = False

    @field_validator("id")
    @classmethod
    def valid_id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("id must be lower-case letters, digits and dashes")
        return v


class DataFlow(BaseModel):
    id: str
    source: str
    target: str
    label: str = Field(min_length=1, max_length=200)
    protocol: str | None = Field(default=None, max_length=40)
    data: list[DataKind] = Field(default_factory=list)
    authenticated: bool | None = None  # None = unknown from the code
    encrypted: bool | None = None

    @field_validator("id")
    @classmethod
    def valid_id(cls, v: str) -> str:
        if not _ID.match(v):
            raise ValueError("id must be lower-case letters, digits and dashes")
        return v


class TrustBoundary(BaseModel):
    id: str
    name: str = Field(min_length=1, max_length=120)
    components: list[str] = Field(default_factory=list)


class ArchitectureModel(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    summary: str = Field(default="", max_length=3000)
    components: list[Component] = Field(min_length=1, max_length=80)
    flows: list[DataFlow] = Field(default_factory=list, max_length=200)
    boundaries: list[TrustBoundary] = Field(default_factory=list, max_length=30)
    assumptions: list[str] = Field(default_factory=list, max_length=30)

    @model_validator(mode="after")
    def references_exist(self) -> "ArchitectureModel":
        ids = [c.id for c in self.components]
        if len(ids) != len(set(ids)):
            raise ValueError("component ids must be unique")
        flow_ids = [f.id for f in self.flows]
        if len(flow_ids) != len(set(flow_ids)):
            raise ValueError("flow ids must be unique")
        known = set(ids)
        for f in self.flows:
            for end in (f.source, f.target):
                if end not in known:
                    raise ValueError(f"flow '{f.id}' refers to unknown component '{end}'")
        for b in self.boundaries:
            for c in b.components:
                if c not in known:
                    raise ValueError(f"boundary '{b.id}' refers to unknown component '{c}'")
        return self

    def element_ids(self) -> set[str]:
        return {c.id for c in self.components} | {f.id for f in self.flows}

    def boundary_of(self, component_id: str) -> str | None:
        return next((b.id for b in self.boundaries if component_id in b.components), None)


# --------------------------------------------------------------------------- threat catalogue
STRIDE = {
    "spoofing": "Spoofing",
    "tampering": "Tampering",
    "repudiation": "Repudiation",
    "information_disclosure": "Information Disclosure",
    "denial_of_service": "Denial of Service",
    "elevation_of_privilege": "Elevation of Privilege",
}

# threat_type -> (STRIDE category, CWE)
CATALOGUE: dict[str, tuple[str, str]] = {
    "missing-authentication": ("spoofing", "CWE-306"),
    "weak-authentication": ("spoofing", "CWE-287"),
    "credential-theft": ("spoofing", "CWE-522"),
    "session-hijacking": ("spoofing", "CWE-384"),
    "service-impersonation": ("spoofing", "CWE-290"),
    "cross-site-request-forgery": ("spoofing", "CWE-352"),
    "open-redirect": ("spoofing", "CWE-601"),
    "injection": ("tampering", "CWE-74"),
    "cross-site-scripting": ("tampering", "CWE-79"),
    "unvalidated-input": ("tampering", "CWE-20"),
    "data-tampering-in-transit": ("tampering", "CWE-345"),
    "insecure-deserialization": ("tampering", "CWE-502"),
    "mass-assignment": ("tampering", "CWE-915"),
    "supply-chain-compromise": ("tampering", "CWE-1357"),
    "insufficient-logging": ("repudiation", "CWE-778"),
    "log-tampering": ("repudiation", "CWE-117"),
    "missing-audit-trail": ("repudiation", "CWE-778"),
    "sensitive-data-exposure": ("information_disclosure", "CWE-200"),
    "unencrypted-transit": ("information_disclosure", "CWE-319"),
    "unencrypted-at-rest": ("information_disclosure", "CWE-311"),
    "secrets-exposure": ("information_disclosure", "CWE-798"),
    "weak-password-storage": ("information_disclosure", "CWE-916"),
    "verbose-errors": ("information_disclosure", "CWE-209"),
    "insecure-direct-object-reference": ("information_disclosure", "CWE-639"),
    "resource-exhaustion": ("denial_of_service", "CWE-400"),
    "missing-rate-limiting": ("denial_of_service", "CWE-770"),
    "single-point-of-failure": ("denial_of_service", "CWE-400"),
    "broken-access-control": ("elevation_of_privilege", "CWE-284"),
    "privilege-escalation": ("elevation_of_privilege", "CWE-269"),
    "remote-code-execution": ("elevation_of_privilege", "CWE-94"),
    "server-side-request-forgery": ("elevation_of_privilege", "CWE-918"),
    "security-misconfiguration": ("elevation_of_privilege", "CWE-16"),
}


class Threat(BaseModel):
    threat_type: str
    elements: list[str] = Field(min_length=1, max_length=3)
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=10, max_length=3000)
    likelihood: Level
    impact: Level
    mitigations: list[str] = Field(default_factory=list, max_length=8)

    @field_validator("threat_type")
    @classmethod
    def in_catalogue(cls, v: str) -> str:
        if v not in CATALOGUE:
            raise ValueError(f"unknown threat_type '{v}'")
        return v

    @property
    def stride(self) -> str:
        return CATALOGUE[self.threat_type][0]

    @property
    def cwe(self) -> str:
        return CATALOGUE[self.threat_type][1]
