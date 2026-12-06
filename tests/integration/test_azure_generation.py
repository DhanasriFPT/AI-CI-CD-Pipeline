"""Integration: analyze -> plan -> generate -> validate -> save for Azure DevOps Pipelines on every fixture."""

from __future__ import annotations

import pytest

from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.service import AgentService, ApprovalError
from tests.conftest import snapshot

pytestmark = pytest.mark.integration

FIXTURES = ["react-vite", "fastapi-service", "react-fastapi-monorepo", "spring-boot-app", "dotnet-api",
            "existing-pipeline", "no-tests", "no-lockfile", "fake-secrets", "multi-service"]


def cd_req() -> Requirements:
    return Requirements(provider="azure-pipelines", deployment_target="kubernetes", registry="acr",
                        deployment_strategy="rolling", notification="slack",
                        security_scans=["dependency-audit", "container-scan"],
                        environments=[EnvironmentSpec(name="staging", tier="staging"),
                                      EnvironmentSpec(name="production", tier="production")])


@pytest.mark.parametrize("name", FIXTURES)
def test_azure_ci_generation_is_structurally_valid(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    before = snapshot(repo)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="azure-pipelines"))
    assert res.pipeline is not None, res.plan.blocking_issues
    assert res.pipeline.path == "azure-pipelines.yml"
    assert res.validation.status in ("VALID", "VALID WITH WARNINGS"), \
        [i for i in res.validation.issues if i.severity == "error"]
    assert res.validation.levels["structure_validated"] == "PASSED"
    assert res.validation.levels["commands_validated_against_repository"] == "PASSED"
    assert res.validation.levels["pipeline_executed"].startswith("NOT EXECUTED")
    svc.save_candidate(res, str(repo))
    assert snapshot(repo) == before, "the analysed repository must not be modified"


@pytest.mark.parametrize("name", ["react-fastapi-monorepo", "spring-boot-app", "multi-service"])
def test_azure_cd_generation_with_kubernetes(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, cd_req())
    assert res.pipeline is not None, res.plan.blocking_issues
    assert res.validation.status == "VALID WITH WARNINGS", \
        [i for i in res.validation.issues if i.severity == "error"]
    assert {"KUBE_CONFIG", "ACR_PASSWORD"} <= {s["name"] for s in res.secrets}
    assert {"KUBE_CONFIG", "ACR_PASSWORD", "SLACK_WEBHOOK_URL"} <= set(res.validation.required_secrets)
    assert "MANUAL_APPROVERS" in res.validation.required_variables
    assert res.validation.levels["deployment_executed"].startswith("NOT EXECUTED")


def test_java_image_downloads_published_build_output(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("spring-boot-app")))
    res = svc.generate(profile, inv, cd_req())
    assert "DownloadPipelineArtifact@2" in res.pipeline.content
    assert not any(i.rule == "unknown-artifact" for i in res.validation.issues)


def test_existing_azure_pipeline_is_not_overwritten(repo_copy, tmp_path):
    repo = repo_copy("fastapi-service")
    original = "trigger: [main]\npool:\n  vmImage: ubuntu-24.04\nsteps:\n  - script: pytest\n"
    (repo / "azure-pipelines.yml").write_text(original)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="azure-pipelines"))
    assert res.existing_file and res.diff and "-  - script: pytest" in res.diff
    run = svc.save_candidate(res, str(repo))
    with pytest.raises(ApprovalError):
        svc.install(run.run_id, approved_by="reviewer", approve=True)
    assert (repo / "azure-pipelines.yml").read_text() == original
    svc.install(run.run_id, approved_by="reviewer", approve=True, overwrite_existing_approved=True)
    assert (tmp_path / "state" / "backups" / run.run_id / "azure-pipelines.yml").read_text() == original


def test_azure_fake_secrets_never_reach_pipeline(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fake-secrets")))
    res = svc.generate(profile, inv, Requirements(provider="azure-pipelines"))
    assert "AKIAIOSFODNN7EXAMPLE" not in res.pipeline.content
    assert "Pr0dPassw0rd9" not in (tmp_path / "state" / "audit.jsonl").read_text()


def test_azure_blocks_unsupported_inputs(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("dotnet-api")))
    res = svc.generate(profile, inv, cd_req())
    assert res.pipeline is None and any("Dockerfile" in b for b in res.plan.blocking_issues)
    profile, inv = svc.analyze(str(repo_copy("unsupported-go")))
    assert svc.generate(profile, inv, Requirements(provider="azure-pipelines")).pipeline is None
