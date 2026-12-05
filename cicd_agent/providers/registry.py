"""Provider registry. Add a provider by registering a PipelineProvider instance."""

from __future__ import annotations

from .base import PipelineProvider, PlannedProvider, ProviderNotImplemented, UnknownProvider  # noqa: F401

_REGISTRY: dict[str, PipelineProvider] = {}


def register(p: PipelineProvider) -> None:
    _REGISTRY[p.id] = p


def get(pid: str, *, require_implemented: bool = True) -> PipelineProvider:
    if pid not in _REGISTRY:
        raise UnknownProvider(f"Unknown CI/CD provider '{pid}'. Known: {', '.join(sorted(_REGISTRY))}.")
    p = _REGISTRY[pid]
    if require_implemented and not p.implemented:
        raise ProviderNotImplemented(f"{p.display_name} generation is not implemented yet.")
    return p


def all_providers() -> list[PipelineProvider]:
    return list(_REGISTRY.values())


def _bootstrap() -> None:
    from .github_actions import GitHubActionsProvider
    from .azure_pipelines import AzurePipelinesProvider
    from .gitlab_ci import GitLabCIProvider
    from .bitbucket_pipelines import BitbucketPipelinesProvider
    from .jenkins import JenkinsProvider
    from .circleci import CircleCIProvider
    register(GitHubActionsProvider())
    register(GitLabCIProvider())
    register(AzurePipelinesProvider())
    register(JenkinsProvider())
    register(BitbucketPipelinesProvider())
    register(CircleCIProvider())


_bootstrap()
