"""Integration: full analyze -> plan -> generate -> validate -> save on every fixture."""

from __future__ import annotations

import pytest

from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.service import AgentService, ApprovalError
from tests.conftest import snapshot

pytestmark = pytest.mark.integration

FIXTURES = ["react-vite", "fastapi-service", "react-fastapi-monorepo", "spring-boot-app", "dotnet-api",
            "existing-pipeline", "no-tests", "no-lockfile", "fake-secrets", "multi-service"]


@pytest.mark.parametrize("name", FIXTURES)
def test_ci_generation_is_structurally_valid(name, repo_copy, tmp_path):
    repo = repo_copy(name)
    before = snapshot(repo)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(security_scans=["dependency-review", "codeql", "dependency-audit"]))
    assert res.validation is not None
    assert res.validation.status in ("VALID", "VALID WITH WARNINGS"), \
        [i for i in res.validation.issues if i.severity == "error"]
    assert res.validation.levels["structure_validated"] == "PASSED"
    assert res.validation.levels["commands_validated_against_repository"] == "PASSED"
    run = svc.save_candidate(res, str(repo))
    assert snapshot(repo) == before, "the analysed repository must not be modified"
    assert svc.candidate_content(run.run_id) == res.pipeline.content


def test_fake_secrets_never_reach_pipeline_or_audit(repo_copy, tmp_path):
    repo = repo_copy("fake-secrets")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements())
    assert "AKIAIOSFODNN7EXAMPLE" not in res.pipeline.content
    audit_text = (tmp_path / "state" / "audit.jsonl").read_text()
    assert "AKIAIOSFODNN7EXAMPLE" not in audit_text and "Pr0dPassw0rd9" not in audit_text


def test_existing_pipeline_conflict_is_not_overwritten(repo_copy, tmp_path):
    repo = repo_copy("existing-pipeline")
    original = (repo / ".github/workflows/ci.yml").read_text()
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements())
    assert res.existing_file and res.diff and "-      - uses: actions/checkout@v4" in res.diff
    run = svc.save_candidate(res, str(repo))
    with pytest.raises(ApprovalError):
        svc.install(run.run_id, approved_by="reviewer", approve=True)
    assert (repo / ".github/workflows/ci.yml").read_text() == original
    # Explicitly approved overwrite keeps a backup.
    svc.install(run.run_id, approved_by="reviewer", approve=True, overwrite_existing_approved=True)
    backup = tmp_path / "state" / "backups" / run.run_id / ".github/workflows/ci.yml"
    assert backup.read_text() == original


def test_install_requires_approval(repo_copy, tmp_path):
    repo = repo_copy("react-vite")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements()), str(repo))
    with pytest.raises(ApprovalError):
        svc.install(run.run_id, approved_by="", approve=True)
    with pytest.raises(ApprovalError):
        svc.install(run.run_id, approved_by="lead", approve=False)
    assert not (repo / ".github").exists()


def test_deployment_pipelines(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    for name, target in [("react-fastapi-monorepo", "kubernetes"), ("spring-boot-app", "azure-app-service")]:
        profile, inv = svc.analyze(str(repo_copy(name)))
        req = Requirements(environments=[EnvironmentSpec(name="staging", tier="staging"),
                                         EnvironmentSpec(name="production", tier="production")],
                           deployment_target=target, registry="ghcr", deployment_strategy="rolling",
                           security_scans=["dependency-review", "codeql", "container-scan"], notification="slack")
        res = svc.generate(profile, inv, req)
        assert res.validation.status == "VALID WITH WARNINGS", [i for i in res.validation.issues
                                                                 if i.severity == "error"]
        assert any(i.rule == "approval-configured-outside-yaml" for i in res.validation.issues)


def test_audit_events_have_no_secret_values(repo_copy, tmp_path):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("react-vite")))
    svc.save_candidate(svc.generate(profile, inv, Requirements()), profile.root)
    events = [e["event"] for e in svc.audit.entries()]
    assert events == ["repository_analyzed", "pipeline_generated", "candidate_saved"]
    e = svc.audit.entries()[1]
    assert {"user", "repository", "timestamp", "provider", "generated_file", "pipeline_version",
            "validation_result", "security_warnings"} <= set(e)
