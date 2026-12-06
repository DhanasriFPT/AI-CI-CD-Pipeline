"""Integration: analyze -> plan -> generate -> validate -> save for CircleCI on every fixture."""

from __future__ import annotations

import pytest

from cicd_agent.corrections import Correction
from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.service import AgentService, ApprovalError
from tests.conftest import snapshot

pytestmark = pytest.mark.integration

# Fixtures that declare every runtime version (CircleCI job images cannot come from variables).
DECLARED = ["react-vite", "fastapi-service", "react-fastapi-monorepo", "spring-boot-app", "dotnet-api"]
# Fixtures without a declared runtime version: generation is blocked until the user supplies it.
UNDECLARED = {"existing-pipeline": ["svc"], "no-tests": ["notests"], "no-lockfile": ["nolock"],
              "fake-secrets": ["root"], "multi-service": ["services-api", "services-web"]}
VERSION = {"existing-pipeline": "20", "no-tests": "20", "no-lockfile": "20", "fake-secrets": "3.12",
           "multi-service": "22"}


def cd_req() -> Requirements:
    return Requirements(provider="circleci", deployment_target="kubernetes", registry="docker-registry",
                        deployment_strategy="rolling", notification="slack",
                        security_scans=["dependency-audit", "container-scan"],
                        environments=[EnvironmentSpec(name="staging", tier="staging"),
                                      EnvironmentSpec(name="production", tier="production")])


def assert_valid(res):
    assert res.pipeline is not None, res.plan.blocking_issues
    assert res.pipeline.path == ".circleci/config.yml"
    assert res.validation.status in ("VALID", "VALID WITH WARNINGS"), \
        [i for i in res.validation.issues if i.severity == "error"]
    assert res.validation.levels["structure_validated"] == "PASSED"
    assert res.validation.levels["commands_validated_against_repository"] == "PASSED"
    assert res.validation.levels["pipeline_executed"].startswith("NOT EXECUTED")


@pytest.mark.parametrize("name", DECLARED)
def test_circleci_ci_generation_is_structurally_valid(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    before = snapshot(repo)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="circleci"))
    assert_valid(res)
    svc.save_candidate(res, str(repo))
    assert snapshot(repo) == before, "the analysed repository must not be modified"


@pytest.mark.parametrize("name", sorted(UNDECLARED))
def test_undeclared_runtime_blocks_until_corrected(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="circleci"))
    assert res.pipeline is None and any("cannot come from a variable" in b for b in res.plan.blocking_issues)
    fixes = [Correction(component=c, field="runtime_version", value=VERSION[name]) for c in UNDECLARED[name]]
    profile, inv = svc.analyze(str(repo), corrections=fixes)
    assert_valid(svc.generate(profile, inv, Requirements(provider="circleci")))


@pytest.mark.parametrize("name", ["react-fastapi-monorepo", "spring-boot-app"])
def test_circleci_cd_generation_with_kubernetes(name, repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy(name)))
    res = svc.generate(profile, inv, cd_req())
    assert res.pipeline is not None, res.plan.blocking_issues
    assert res.validation.status == "VALID WITH WARNINGS", \
        [i for i in res.validation.issues if i.severity == "error"]
    assert {"KUBE_CONFIG", "REGISTRY_PASSWORD", "SLACK_WEBHOOK_URL"} <= set(res.validation.required_secrets)
    assert {"REGISTRY_HOST", "REGISTRY_USERNAME", "K8S_NAMESPACE", "HEALTHCHECK_URL"} <= \
        set(res.validation.required_variables)
    assert res.validation.levels["deployment_executed"].startswith("NOT EXECUTED")
    rules = {i.rule for i in res.validation.warnings}
    assert "approval-configured-outside-yaml" in rules
    assert rules <= {"approval-configured-outside-yaml", "plan-warning"}, rules


def test_existing_circleci_config_is_not_overwritten(repo_copy, tmp_path):
    repo = repo_copy("fastapi-service")
    original = ("version: 2.1\njobs:\n  test:\n    docker: [{image: python:3.12}]\n    steps: [checkout, "
                "{run: pytest}]\nworkflows:\n  main:\n    jobs: [test]\n")
    (repo / ".circleci").mkdir()
    (repo / ".circleci" / "config.yml").write_text(original)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    assert "CircleCI" in {e.provider for e in profile.existing_pipelines}
    res = svc.generate(profile, inv, Requirements(provider="circleci"))
    assert res.existing_file and res.diff and "-    steps: [checkout, {run: pytest}]" in res.diff
    run = svc.save_candidate(res, str(repo))
    with pytest.raises(ApprovalError):
        svc.install(run.run_id, approved_by="reviewer", approve=True)
    assert (repo / ".circleci" / "config.yml").read_text() == original
    svc.install(run.run_id, approved_by="reviewer", approve=True, overwrite_existing_approved=True)
    assert (tmp_path / "state" / "backups" / run.run_id / ".circleci" / "config.yml").read_text() == original


def test_circleci_fake_secrets_never_reach_pipeline(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    repo = repo_copy("fake-secrets")
    profile, inv = svc.analyze(str(repo), corrections=[Correction(component="root", field="runtime_version",
                                                                  value="3.12")])
    res = svc.generate(profile, inv, Requirements(provider="circleci"))
    assert "AKIAIOSFODNN7EXAMPLE" not in res.pipeline.content
    assert "Pr0dPassw0rd9" not in (tmp_path / "state" / "audit.jsonl").read_text()


def test_circleci_blocks_unsupported_inputs(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("dotnet-api")))
    res = svc.generate(profile, inv, cd_req())
    assert res.pipeline is None and any("Dockerfile" in b for b in res.plan.blocking_issues)
    profile, inv = svc.analyze(str(repo_copy("unsupported-go")))
    assert svc.generate(profile, inv, Requirements(provider="circleci")).pipeline is None
