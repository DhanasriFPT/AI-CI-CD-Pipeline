"""Integration: analyze -> plan -> generate -> validate -> save for Jenkins (declarative Jenkinsfile) on every fixture."""

from __future__ import annotations

import pytest

from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.service import AgentService, ApprovalError
from tests.conftest import snapshot

pytestmark = pytest.mark.integration

FIXTURES = ["react-vite", "fastapi-service", "react-fastapi-monorepo", "spring-boot-app", "dotnet-api",
            "existing-pipeline", "no-tests", "no-lockfile", "fake-secrets", "multi-service"]


def cd_req() -> Requirements:
    return Requirements(provider="jenkins", deployment_target="kubernetes", registry="docker-registry",
                        deployment_strategy="rolling", notification="slack",
                        security_scans=["dependency-audit", "container-scan"],
                        environments=[EnvironmentSpec(name="staging", tier="staging"),
                                      EnvironmentSpec(name="production", tier="production")])


@pytest.mark.parametrize("name", FIXTURES)
def test_jenkins_ci_generation_is_structurally_valid(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    before = snapshot(repo)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="jenkins"))
    assert res.pipeline is not None, res.plan.blocking_issues
    assert res.pipeline.path == "Jenkinsfile"
    assert res.validation.status in ("VALID", "VALID WITH WARNINGS"), \
        [i for i in res.validation.issues if i.severity == "error"]
    assert res.validation.levels["structure_validated"] == "PASSED"
    assert res.validation.levels["commands_validated_against_repository"] == "PASSED"
    assert res.validation.levels["pipeline_executed"].startswith("NOT EXECUTED")
    svc.save_candidate(res, str(repo))
    assert snapshot(repo) == before, "the analysed repository must not be modified"


@pytest.mark.parametrize("name", ["react-fastapi-monorepo", "spring-boot-app", "multi-service"])
def test_jenkins_cd_generation_with_kubernetes(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, cd_req())
    assert res.pipeline is not None, res.plan.blocking_issues
    assert res.validation.status == "VALID WITH WARNINGS", \
        [i for i in res.validation.issues if i.severity == "error"]
    assert {"KUBE_CONFIG", "REGISTRY_CREDENTIALS"} <= {s["name"] for s in res.secrets}
    assert {"ci-staging-kube-config", "ci-production-kube-config", "ci-registry-credentials",
            "ci-slack-webhook-url"} <= set(res.validation.required_secrets)
    assert {"REGISTRY_HOST", "MANUAL_APPROVERS_PRODUCTION", "K8S_NAMESPACE_STAGING"} <= \
        set(res.validation.required_variables)
    assert res.validation.levels["deployment_executed"].startswith("NOT EXECUTED")
    rules = {i.rule for i in res.validation.warnings}
    assert "approval-configured-outside-jenkinsfile" in rules
    assert rules <= {"approval-configured-outside-jenkinsfile", "plan-warning"}, rules


def test_existing_jenkinsfile_is_not_overwritten(repo_copy, tmp_path):
    repo = repo_copy("fastapi-service")
    original = "pipeline {\n    agent any\n    stages {\n        stage('t') { steps { sh 'pytest' } }\n    }\n}\n"
    (repo / "Jenkinsfile").write_text(original)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    assert "Jenkins" in {e.provider for e in profile.existing_pipelines}
    res = svc.generate(profile, inv, Requirements(provider="jenkins"))
    assert res.existing_file and res.diff and "-        stage('t') { steps { sh 'pytest' } }" in res.diff
    run = svc.save_candidate(res, str(repo))
    with pytest.raises(ApprovalError):
        svc.install(run.run_id, approved_by="reviewer", approve=True)
    assert (repo / "Jenkinsfile").read_text() == original
    svc.install(run.run_id, approved_by="reviewer", approve=True, overwrite_existing_approved=True)
    assert (tmp_path / "state" / "backups" / run.run_id / "Jenkinsfile").read_text() == original


def test_jenkins_fake_secrets_never_reach_pipeline(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fake-secrets")))
    res = svc.generate(profile, inv, Requirements(provider="jenkins"))
    assert "AKIAIOSFODNN7EXAMPLE" not in res.pipeline.content
    assert "Pr0dPassw0rd9" not in (tmp_path / "state" / "audit.jsonl").read_text()


def test_jenkins_blocks_unsupported_inputs(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("dotnet-api")))
    res = svc.generate(profile, inv, cd_req())
    assert res.pipeline is None and any("Dockerfile" in b for b in res.plan.blocking_issues)
    profile, inv = svc.analyze(str(repo_copy("unsupported-go")))
    assert svc.generate(profile, inv, Requirements(provider="jenkins")).pipeline is None
    profile, inv = svc.analyze(str(repo_copy("react-fastapi-monorepo")))
    res = svc.generate(profile, inv, Requirements(provider="jenkins", run_e2e_tests=True))
    assert res.pipeline is None and any("Playwright" in b for b in res.plan.blocking_issues)


def test_dotnet_tests_build_in_their_own_job(repo_copy, tmp_path):
    """Each CI job starts from a clean workspace: the test command must not assume an earlier build."""
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("dotnet-api")))
    for provider in ("jenkins", "github-actions", "gitlab-ci", "azure-pipelines"):
        content = svc.generate(profile, inv, Requirements(provider=provider)).pipeline.content
        assert "dotnet test" in content and "--no-build" not in content, provider
