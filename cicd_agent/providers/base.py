"""Provider adapter interface. Each CI/CD provider implements this independently."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Literal

from pydantic import BaseModel, Field

from ..model import RepoProfile
from ..plan import PipelinePlan


class Issue(BaseModel):
    severity: Literal["error", "warning", "info"]
    category: Literal["structure", "schema", "repository", "security", "workflow", "placeholder"]
    rule: str
    message: str
    location: str | None = None


class GeneratedPipeline(BaseModel):
    provider: str
    path: str  # repository-relative output path
    content: str
    plan: PipelinePlan
    generator_version: str


class Mapping(BaseModel):
    name: str
    provider_construct: str
    details: dict[str, Any] = Field(default_factory=dict)


class ProviderNotImplemented(NotImplementedError):
    pass


class UnknownProvider(ValueError):
    pass


class PipelineProvider(ABC):
    id: str
    display_name: str
    implemented: bool = True

    @abstractmethod
    def output_path(self, plan: PipelinePlan) -> str: ...

    @abstractmethod
    def generate_pipeline(self, plan: PipelinePlan, profile: RepoProfile) -> GeneratedPipeline: ...

    @abstractmethod
    def validate_syntax(self, content: str) -> list[Issue]: ...

    @abstractmethod
    def parse(self, content: str) -> Any: ...

    @abstractmethod
    def map_secrets(self, plan: PipelinePlan) -> list[Mapping]: ...

    @abstractmethod
    def map_environments(self, plan: PipelinePlan) -> list[Mapping]: ...

    @abstractmethod
    def map_approvals(self, plan: PipelinePlan) -> list[Mapping]: ...

    @abstractmethod
    def map_caching(self, plan: PipelinePlan) -> list[Mapping]: ...

    @abstractmethod
    def map_artifacts(self, plan: PipelinePlan) -> list[Mapping]: ...


class PlannedProvider(PipelineProvider):
    """A provider whose adapter slot exists but whose generator is not implemented.

    It refuses every operation instead of producing unvalidated output.
    """

    implemented = False

    def __init__(self, pid: str, name: str, output: str):
        self.id, self.display_name, self._output = pid, name, output

    def _refuse(self, *_a, **_k):
        raise ProviderNotImplemented(
            f"{self.display_name} generation is not implemented yet. Only implemented providers can be "
            "used; see `cicd-agent providers`.")

    def output_path(self, plan):  # noqa: D401
        return self._output

    generate_pipeline = validate_syntax = parse = _refuse
    map_secrets = map_environments = map_approvals = map_caching = map_artifacts = _refuse
