"""Integration: analyze -> plan -> generate -> validate -> save for GitLab CI/CD on every fixture."""

from __future__ import annotations

import pytest

from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.service import AgentService, ApprovalError
from tests.conftest import snapshot

pytestmark = pytest.mark.integration

FIXTURES = ["react-vite", "fastapi-service", "react-fastapi-monorepo", "spring-boot-app", "dotnet-api",
            "existing-pipeline", "no-tests", "no-lockfile", "fake-secrets", "multi-service"]


@pytest.mark.parametrize("name", FIXTURES)
def test_gitlab_ci_generation_is_structurally_valid(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    before = snapshot(repo)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="gitlab-ci",
                                                  security_scans=["sast", "secret-detection", "dependency-audit"]))
    assert res.pipeline is not None, res.plan.blocking_issues
    assert res.pipeline.path == ".gitlab-ci.yml"
    assert res.validation.status in ("VALID", "VALID WITH WARNINGS"), \
        [i for i in res.validation.issues if i.severity == "error"]
    assert res.validation.levels["structure_validated"] == "PASSED"
    assert res.validation.levels["commands_validated_against_repository"] == "PASSED"
    assert res.validation.levels["pipeline_executed"].startswith("NOT EXECUTED")
    svc.save_candidate(res, str(repo))
    assert snapshot(repo) == before, "the analysed repository must not be modified"


@pytest.mark.parametrize("name", ["react-fastapi-monorepo", "spring-boot-app", "multi-service"])
def test_gitlab_cd_generation_with_kubernetes(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    req = Requirements(provider="gitlab-ci", deployment_target="kubernetes", registry="gitlab",
                       deployment_strategy="rolling", notification="slack",
                       security_scans=["sast", "secret-detection", "dependency-audit", "container-scan"],
                       environments=[EnvironmentSpec(name="staging", tier="staging"),
                                     EnvironmentSpec(name="production", tier="production")])
    res = svc.generate(profile, inv, req)
    assert res.pipeline is not None, res.plan.blocking_issues
    assert res.validation.status in ("VALID", "VALID WITH WARNINGS"), \
        [i for i in res.validation.issues if i.severity == "error"]
    assert "KUBE_CONFIG" in {s["name"] for s in res.secrets}
    assert res.validation.levels["deployment_executed"].startswith("NOT EXECUTED")


def test_existing_gitlab_pipeline_is_not_overwritten(repo_copy, tmp_path):
    repo = repo_copy("fastapi-service")
    original = "stages: [test]\nunit:\n  stage: test\n  script: [pytest]\n"
    (repo / ".gitlab-ci.yml").write_text(original)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="gitlab-ci"))
    assert res.existing_file and res.diff and "-unit:" in res.diff
    run = svc.save_candidate(res, str(repo))
    with pytest.raises(ApprovalError):
        svc.install(run.run_id, approved_by="reviewer", approve=True)
    assert (repo / ".gitlab-ci.yml").read_text() == original
    svc.install(run.run_id, approved_by="reviewer", approve=True, overwrite_existing_approved=True)
    assert (tmp_path / "state" / "backups" / run.run_id / ".gitlab-ci.yml").read_text() == original
    assert (repo / ".gitlab-ci.yml").read_text() == res.pipeline.content


def test_gitlab_fake_secrets_never_reach_pipeline(repo_copy, tmp_path):
    repo = repo_copy("fake-secrets")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="gitlab-ci"))
    assert "AKIAIOSFODNN7EXAMPLE" not in res.pipeline.content
    assert "Pr0dPassw0rd9" not in (tmp_path / "state" / "audit.jsonl").read_text()


def test_gitlab_deploy_without_dockerfile_blocks(repo_copy, tmp_path):
    repo = repo_copy("dotnet-api")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="gitlab-ci", deployment_target="kubernetes",
                                                  registry="gitlab", deployment_strategy="rolling",
                                                  environments=[EnvironmentSpec(name="staging", tier="staging")]))
    assert res.pipeline is None and any("Dockerfile" in b for b in res.plan.blocking_issues)


def test_gitlab_unsupported_stack_blocks(repo_copy, tmp_path):
    repo = repo_copy("unsupported-go")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="gitlab-ci"))
    assert res.pipeline is None and res.plan.blocking_issues
