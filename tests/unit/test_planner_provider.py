"""Unit tests: planner decisions and GitHub Actions adapter output."""

from __future__ import annotations

import re

import pytest

from cicd_agent.detectors import analyze
from cicd_agent.plan import EnvironmentSpec, Requirements, Tier
from cicd_agent.planner import build_plan
from cicd_agent.providers import ProviderNotImplemented, UnknownProvider, registry
from cicd_agent.yamlutil import DuplicateKeyError, strict_load

GHA = registry.get("github-actions")


def deploy_req(**kw) -> Requirements:
    base = dict(environments=[EnvironmentSpec(name="staging", tier="staging"),
                              EnvironmentSpec(name="production", tier="production")],
                deployment_target="kubernetes", registry="ghcr", deployment_strategy="rolling")
    base.update(kw)
    return Requirements(**base)


@pytest.fixture
def mono(fixture_path):
    return analyze(fixture_path("react-fastapi-monorepo"))[0]


def test_plan_commands_trace_to_repository_evidence(mono):
    plan = build_plan(mono, Requirements())
    for st in plan.stages:
        for c in st.commands:
            if c.origin == "repository":
                assert c.evidence, f"{st.id}: repository command without evidence: {c.run}"
            else:
                assert c.origin in ("tool", "user")


def test_production_always_requires_approval():
    env = EnvironmentSpec(name="prod", tier="production", requires_approval=False)
    assert env.requires_approval is True


def test_missing_deployment_target_blocks(mono):
    plan = build_plan(mono, Requirements(environments=[EnvironmentSpec(name="staging", tier="staging")],
                                         registry="ghcr", deployment_strategy="rolling"))
    assert any("deployment target is missing" in b for b in plan.blocking_issues)
    assert not any(s.category == "deploy" for s in plan.stages)


def test_unimplemented_target_is_not_claimed(mono):
    plan = build_plan(mono, deploy_req(deployment_target="aws-ecs"))
    assert any("not implemented" in b for b in plan.blocking_issues)


def test_environment_order_enforced(mono):
    plan = build_plan(mono, deploy_req(environments=[EnvironmentSpec(name="production", tier="production"),
                                                     EnvironmentSpec(name="staging", tier="staging")]))
    assert any("ordered" in b for b in plan.blocking_issues)


def test_missing_registry_blocks(mono):
    plan = build_plan(mono, deploy_req(registry=None))
    assert any("registry" in b for b in plan.blocking_issues)


def test_no_tests_produces_warning_not_fabricated_stage(fixture_path):
    plan = build_plan(analyze(fixture_path("no-tests"))[0], Requirements())
    assert not any(s.category == "test" for s in plan.stages)
    assert any("no unit test command" in w for w in plan.warnings)


def test_unknown_runtime_version_becomes_required_variable(fixture_path):
    plan = build_plan(analyze(fixture_path("multi-service"))[0], Requirements())
    names = {r.name for r in plan.required}
    assert "SERVICES_API_NODE_VERSION" in names and "PNPM_VERSION" in names


# ------------------------------------------------------------------ adapter output
def test_generated_workflow_is_hardened(mono):
    plan = build_plan(mono, deploy_req(notification="slack"))
    gen = GHA.generate_pipeline(plan, mono)
    assert gen.path == ".github/workflows/ci.yml"
    wf = strict_load(gen.content)
    assert wf["permissions"] == {"contents": "read"}
    assert "pull_request_target" not in wf["on"]
    for line in gen.content.splitlines():
        if "uses:" in line:
            assert re.search(r"@[0-9a-f]{40} # v\d", line), line
    jobs = wf["jobs"]
    prod = jobs["deploy-production"]
    assert prod["environment"]["name"] == "production"
    assert "refs/heads/main" in prod["if"] and "github.event_name == 'push'" in prod["if"]
    assert "deploy-staging" in prod["needs"]
    for gate in ("frontend-unit-tests", "backend-unit-tests", "frontend-build", "backend-quality"):
        assert gate in prod["needs"]
    for jid, job in jobs.items():
        if "secrets." in str(job).replace("secrets.GITHUB_TOKEN", ""):
            assert "github.event_name == 'push'" in job.get("if", ""), jid
    assert "${{ secrets.KUBE_CONFIG }}" in gen.content and "kubeconfig" in gen.content.lower()
    assert all("timeout-minutes" in j for j in jobs.values())


def test_azure_app_service_uses_oidc(fixture_path):
    p = analyze(fixture_path("spring-boot-app"))[0]
    plan = build_plan(p, deploy_req(deployment_target="azure-app-service",
                                    environments=[EnvironmentSpec(name="production", tier="production")]))
    wf = strict_load(GHA.generate_pipeline(plan, p).content)
    job = wf["jobs"]["deploy-production"]
    assert job["permissions"]["id-token"] == "write"
    assert "client-secret" not in str(job)


def test_provider_mappings(mono):
    plan = build_plan(mono, deploy_req())
    secrets = {m.name: m for m in GHA.map_secrets(plan)}
    assert secrets["KUBE_CONFIG"].provider_construct == "${{ secrets.KUBE_CONFIG }}"
    assert [m.name for m in GHA.map_approvals(plan)] == ["production"]
    assert GHA.map_caching(plan) and GHA.map_artifacts(plan) and GHA.map_environments(plan)


def test_invalid_and_unimplemented_providers():
    with pytest.raises(UnknownProvider):
        registry.get("travis")
    assert registry.get("gitlab-ci").id == "gitlab-ci"
    assert registry.get("azure-pipelines").id == "azure-pipelines"
    assert registry.get("jenkins").id == "jenkins"
    assert registry.get("bitbucket-pipelines").id == "bitbucket-pipelines"
    assert registry.get("circleci").id == "circleci"
    assert all(p.implemented for p in registry.all_providers())


def test_planned_provider_slot_refuses_everything(monkeypatch):
    # Every shipped provider is implemented; the planned-provider mechanism must still refuse to generate.
    from cicd_agent.providers.base import PlannedProvider
    monkeypatch.setitem(registry._REGISTRY, "planned-ci", PlannedProvider("planned-ci", "Planned CI", "ci.yml"))
    with pytest.raises(ProviderNotImplemented):
        registry.get("planned-ci")
    with pytest.raises(ProviderNotImplemented):
        registry.get("planned-ci", require_implemented=False).generate_pipeline(None, None)


def test_strict_yaml_rejects_duplicate_keys_and_keeps_on():
    with pytest.raises(DuplicateKeyError):
        strict_load("a: 1\na: 2\n")
    assert "on" in strict_load("on: push\n")
