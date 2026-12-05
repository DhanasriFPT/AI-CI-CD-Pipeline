"""User requirements and the provider-neutral pipeline plan."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .model import CommandKind, Evidence

ALL_DEPLOYMENT_TARGETS = {
    "kubernetes", "azure-app-service", "azure-container-apps", "aws-ecs", "aws-eks", "aks", "gke",
}
SECURITY_SCANS = {
    "dependency-review": "GitHub dependency-review-action on pull requests (official GitHub action)",
    "codeql": "GitHub CodeQL static analysis (official GitHub action)",
    "sast": "GitLab SAST (official Jobs/SAST.gitlab-ci.yml template)",
    "secret-detection": "GitLab Secret Detection (official Jobs/Secret-Detection.gitlab-ci.yml template)",
    "dependency-audit": "Package-manager audit (npm/yarn/pnpm audit; pip-audit for Python)",
    "container-scan": "Container image scan (GitHub/Azure/Jenkins/Bitbucket: Trivy before push; GitLab: Container-Scanning "
                      "template)",
}

# What each implemented provider can generate. Anything absent is refused, never approximated.
PROVIDER_CAPABILITIES: dict[str, dict] = {
    "github-actions": {
        "scans": ["dependency-review", "codeql", "dependency-audit", "container-scan"],
        "default_scans": ["dependency-review", "codeql"],
        "deployment_targets": {
            "kubernetes": "Kubernetes via kubectl (any conformant cluster: AKS, EKS, GKE, self-managed) using a "
                          "kubeconfig secret",
            "azure-app-service": "Azure App Service for Containers via azure/login (OIDC) + azure/webapps-deploy",
        },
        "registries": {"ghcr": "GitHub Container Registry (ghcr.io, authenticated with GITHUB_TOKEN)"},
    },
    "gitlab-ci": {
        "scans": ["sast", "secret-detection", "dependency-audit", "container-scan"],
        "default_scans": ["sast", "secret-detection"],
        "deployment_targets": {
            "kubernetes": "Kubernetes via kubectl (any conformant cluster) using a File-type KUBE_CONFIG CI/CD variable",
        },
        "registries": {"gitlab": "GitLab Container Registry ($CI_REGISTRY_IMAGE, authenticated with the job token)"},
    },
    "azure-pipelines": {
        "scans": ["dependency-audit", "container-scan"],
        "default_scans": ["dependency-audit"],
        "deployment_targets": {
            "kubernetes": "Kubernetes via kubectl on a Microsoft-hosted agent, using a base64 kubeconfig secret "
                          "from a per-environment variable group",
        },
        "registries": {"acr": "Azure Container Registry (docker login with a repository-scoped token or service "
                              "principal: ACR_LOGIN_SERVER, ACR_USERNAME, ACR_PASSWORD)"},
    },
    "jenkins": {
        "scans": ["dependency-audit", "container-scan"],
        "default_scans": ["dependency-audit"],
        "deployment_targets": {
            "kubernetes": "Kubernetes via kubectl on a Jenkins agent, using a per-environment kubeconfig File "
                          "credential",
        },
        "registries": {"docker-registry": "Any Docker (OCI) registry: host from the REGISTRY_HOST environment "
                                          "variable, login with a Jenkins username/password credential"},
    },
    "bitbucket-pipelines": {
        "scans": ["dependency-audit", "container-scan"],
        "default_scans": ["dependency-audit"],
        "deployment_targets": {
            "kubernetes": "Kubernetes via kubectl in a deployment step, using a base64 kubeconfig secured "
                          "deployment variable of each Bitbucket deployment environment",
        },
        "registries": {"docker-registry": "Any Docker (OCI) registry: REGISTRY_HOST, REGISTRY_USERNAME and the "
                                          "secured REGISTRY_PASSWORD repository variables"},
    },    "circleci": {
        "scans": ["dependency-audit", "container-scan"],
        "default_scans": ["dependency-audit"],
        "deployment_targets": {
            "kubernetes": "Kubernetes via kubectl in a deploy job, using a base64 kubeconfig from a per-environment "
                          "CircleCI context",
        },
        "registries": {"docker-registry": "Any Docker (OCI) registry: REGISTRY_HOST, REGISTRY_USERNAME and "
                                          "REGISTRY_PASSWORD in a CircleCI context"},
    },
}

# Backwards-compatible views for GitHub Actions.
IMPLEMENTED_DEPLOYMENT_TARGETS = PROVIDER_CAPABILITIES["github-actions"]["deployment_targets"]
IMPLEMENTED_REGISTRIES = PROVIDER_CAPABILITIES["github-actions"]["registries"]
DEFAULT_SCANS = PROVIDER_CAPABILITIES["github-actions"]["default_scans"]
KNOWN_BUT_NOT_IMPLEMENTED_TARGETS = ALL_DEPLOYMENT_TARGETS - set(IMPLEMENTED_DEPLOYMENT_TARGETS)


def capabilities(provider: str) -> dict:
    return PROVIDER_CAPABILITIES.get(provider, {"scans": [], "default_scans": [], "deployment_targets": {},
                                                "registries": {}})


class Tier(str, Enum):
    DEVELOPMENT = "development"
    STAGING = "staging"
    PRODUCTION = "production"


TIER_ORDER = {Tier.DEVELOPMENT: 0, Tier.STAGING: 1, Tier.PRODUCTION: 2}


class EnvironmentSpec(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    tier: Tier
    requires_approval: bool = False

    @model_validator(mode="after")
    def _prod_needs_approval(self):
        # Non-negotiable: production always requires human approval.
        if self.tier == Tier.PRODUCTION:
            self.requires_approval = True
        return self


class Requirements(BaseModel):
    provider: str = "github-actions"
    pipeline_name: str = Field(default="ci", pattern=r"^[a-z0-9][a-z0-9-]{0,40}$")
    default_branch: str = Field(default="main", pattern=r"^[A-Za-z0-9._/-]{1,100}$")
    components: list[str] | None = None  # subset of detected components; None = all
    environments: list[EnvironmentSpec] = Field(default_factory=list)
    deployment_target: str | None = None
    registry: str | None = None
    deployment_strategy: Literal["rolling", "none"] = "none"
    rollback_strategy: Literal["manual-redeploy-previous", "none"] = "manual-redeploy-previous"
    run_integration_tests: bool = True
    run_e2e_tests: bool = False
    security_scans: list[str] | None = None  # None = the provider's defaults
    notification: Literal["slack", "none"] = "none"
    jira_issue_key: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]+-\d+$")

    @field_validator("security_scans")
    @classmethod
    def _known_scans(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        unknown = set(v) - set(SECURITY_SCANS)
        if unknown:
            raise ValueError(f"Unknown security scans: {sorted(unknown)}")
        return sorted(set(v), key=list(SECURITY_SCANS).index)

    def scans(self) -> list[str]:
        return list(self.security_scans) if self.security_scans is not None else \
            list(capabilities(self.provider)["default_scans"])


class StageCommand(BaseModel):
    run: str
    working_dir: str = "."
    kind: CommandKind | None = None
    evidence: list[Evidence] = Field(default_factory=list)
    origin: Literal["repository", "user", "tool"] = "repository"


class Stage(BaseModel):
    id: str
    name: str
    category: Literal["quality", "test", "security", "build", "package", "deploy", "verify", "notify"]
    purpose: str
    reason: str
    component: str | None = None
    ecosystem: str | None = None
    commands: list[StageCommand] = Field(default_factory=list)
    needs: list[str] = Field(default_factory=list)
    mandatory: bool = True
    optional_recommendation: bool = False
    trigger: Literal["all", "pull_request", "default_branch_push"] = "all"
    environment: str | None = None
    environment_tier: Tier | None = None
    approval_required: bool = False
    artifacts_in: list[str] = Field(default_factory=list)
    artifacts_out: list[str] = Field(default_factory=list)
    reports: list[str] = Field(default_factory=list)
    secrets: list[str] = Field(default_factory=list)
    variables: list[str] = Field(default_factory=list)
    permissions: dict[str, str] = Field(default_factory=dict)
    timeout_minutes: int = 15
    retry: str = "None. Failures must be investigated, not retried."
    failure_behavior: str = "Fails the workflow and blocks all dependent stages."
    security_notes: list[str] = Field(default_factory=list)
    extra: dict = Field(default_factory=dict)


class SecretRequirement(BaseModel):
    name: str
    kind: Literal["secret", "variable"]
    scope: str  # "repository" or environment name
    purpose: str
    used_by: list[str] = Field(default_factory=list)


class PipelinePlan(BaseModel):
    repository: str
    provider: str
    requirements: Requirements
    stages: list[Stage]
    required: list[SecretRequirement] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    blocking_issues: list[str] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)

    def stage(self, sid: str) -> Stage | None:
        return next((s for s in self.stages if s.id == sid), None)
