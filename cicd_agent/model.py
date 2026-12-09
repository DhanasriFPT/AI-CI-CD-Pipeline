"""Shared data model for scanning, planning, generation and validation."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Status(str, Enum):
    CONFIRMED = "CONFIRMED"
    INFERRED = "INFERRED"
    NOT_FOUND = "NOT FOUND"
    REQUIRES_USER_INPUT = "REQUIRES USER INPUT"


class Evidence(BaseModel):
    file: str
    line: int | None = None
    detail: str = ""

    def __str__(self) -> str:
        loc = f"{self.file}:{self.line}" if self.line else self.file
        return f"{loc} ({self.detail})" if self.detail else loc


class Finding(BaseModel):
    area: str
    value: str
    status: Status
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[Evidence] = Field(default_factory=list)
    component: str | None = None


class CommandKind(str, Enum):
    INSTALL = "install"
    FORMAT = "format"
    LINT = "lint"
    TYPECHECK = "typecheck"
    UNIT_TEST = "unit_test"
    INTEGRATION_TEST = "integration_test"
    E2E_TEST = "e2e_test"
    BUILD = "build"


class Command(BaseModel):
    kind: CommandKind
    run: str
    working_dir: str = "."
    status: Status
    confidence: float
    evidence: list[Evidence] = Field(default_factory=list)


class Component(BaseModel):
    """One buildable unit (a package.json, a pyproject, a pom.xml ...)."""

    name: str
    path: str  # posix path relative to repo root; "." for root
    ecosystem: str  # node | python | java | dotnet
    role: str = "unknown"  # frontend | backend | library | unknown
    frameworks: list[str] = Field(default_factory=list)
    test_frameworks: list[str] = Field(default_factory=list)
    language: str = ""
    runtime: str = ""
    runtime_version: str | None = None
    runtime_version_status: Status = Status.REQUIRES_USER_INPUT
    package_manager: str | None = None
    lockfile: str | None = None
    commands: dict[CommandKind, Command] = Field(default_factory=dict)
    artifact_paths: list[str] = Field(default_factory=list)
    dockerfile: str | None = None
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class ExistingPipeline(BaseModel):
    provider: str
    path: str
    summary: dict[str, Any] = Field(default_factory=dict)


class SecretHit(BaseModel):
    """A possible secret in the repository. The value is never stored."""

    file: str
    line: int
    rule: str
    masked: str


class RepoProfile(BaseModel):
    root: str
    name: str
    files_scanned: int = 0
    components: list[Component] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    existing_pipelines: list[ExistingPipeline] = Field(default_factory=list)
    dockerfiles: list[str] = Field(default_factory=list)
    compose_files: list[str] = Field(default_factory=list)
    kubernetes_manifests: list[str] = Field(default_factory=list)
    helm_charts: list[str] = Field(default_factory=list)
    terraform_dirs: list[str] = Field(default_factory=list)
    databases: list[Finding] = Field(default_factory=list)
    migrations: list[str] = Field(default_factory=list)
    env_templates: dict[str, list[str]] = Field(default_factory=dict)  # file -> key names
    secret_hits: list[SecretHit] = Field(default_factory=list)
    monorepo: bool = False
    warnings: list[str] = Field(default_factory=list)
    corrections: list[dict[str, Any]] = Field(default_factory=list)
    # Set when the repository was given as a URL and cloned: host, scm, owner, repo, ref, url.
    source: dict[str, Any] | None = None

    def component(self, name: str) -> Component | None:
        return next((c for c in self.components if c.name == name), None)
