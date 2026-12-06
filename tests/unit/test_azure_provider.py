"""Unit tests: Azure DevOps Pipelines adapter (generation decisions and provider mappings)."""

from __future__ import annotations

import re

import pytest

from cicd_agent.detectors import analyze
from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.planner import build_plan
from cicd_agent.providers import registry
from cicd_agent.validator_azure import jobs_of, stages_of, steps_of
from cicd_agent.yamlutil import strict_load

AZ = registry.get("azure-pipelines")
PUSH = ("eq(variables['Build.SourceBranch'], 'refs/heads/main'), "
        "in(variables['Build.Reason'], 'IndividualCI', 'BatchedCI')")


def az_req(**kw) -> Requirements:
    base = dict(provider="azure-pipelines",
                environments=[EnvironmentSpec(name="staging", tier="staging"),
                              EnvironmentSpec(name="production", tier="production")],
                deployment_target="kubernetes", registry="acr", deployment_strategy="rolling",
                security_scans=["dependency-audit", "container-scan"], notification="slack")
    base.update(kw)
    return Requirements(**base)


@pytest.fixture
def mono(fixture_path):
    return analyze(fixture_path("react-fastapi-monorepo"))[0]


@pytest.fixture
def generated(mono):
    plan = build_plan(mono, az_req())
    assert not plan.blocking_issues, plan.blocking_issues
    gen = AZ.generate_pipeline(plan, mono)
    return plan, gen, strict_load(gen.content)


def stage(doc, sid):
    return next(s for s in doc["stages"] if s["stage"] == sid)


def test_output_path_triggers_and_pool(generated):
    _, gen, doc = generated
    assert gen.path == "azure-pipelines.yml"
    assert doc["trigger"]["branches"]["include"] == ["main"] and doc["pr"]["branches"]["include"] == ["main"]
    assert doc["pool"] == {"vmImage": "ubuntu-24.04"}
    assert "&id" not in gen.content and "*id" not in gen.content, "Azure rejects YAML anchors/aliases"


def test_ci_stage_holds_every_gate_and_deploys_depend_on_it(generated):
    _, _, doc = generated
    ci_jobs = {j["job"] for j in stage(doc, "ci")["jobs"]}
    assert {"frontend_quality", "backend_unit_tests", "backend_dependency_audit", "backend_image"} <= ci_jobs
    assert stage(doc, "deploy_staging")["dependsOn"] == ["ci"]
    assert stage(doc, "deploy_production")["dependsOn"] == ["ci", "deploy_staging"]


def test_every_agent_job_has_timeout_and_tasks_are_versioned(generated):
    _, _, doc = generated
    for st in stages_of(doc):
        for job in jobs_of(st):
            if job.get("pool") != "server":
                assert "timeoutInMinutes" in job, job
            for step in steps_of(job):
                if "task" in step:
                    assert re.search(r"@\d+$", step["task"]), step


def test_production_gate(generated):
    _, _, doc = generated
    prod = stage(doc, "deploy_production")
    assert prod["condition"] == f"and(succeeded(), {PUSH})"
    assert prod["lockBehavior"] == "sequential"
    assert prod["variables"] == [{"group": "ci-production"}]
    gate, deploy = prod["jobs"]
    assert gate["pool"] == "server"
    mv = gate["steps"][0]
    assert mv["task"] == "ManualValidation@1"
    assert mv["inputs"]["allowApproversToApproveTheirOwnRuns"] is False and mv["inputs"]["onTimeout"] == "reject"
    assert mv["inputs"]["approvers"] == "$(MANUAL_APPROVERS)"
    assert deploy["deployment"] == "deploy_production" and deploy["environment"] == "production"
    assert deploy["dependsOn"] == gate["job"]
    staging = stage(doc, "deploy_staging")
    assert all("pool" not in j for j in staging["jobs"]), "staging has no manual gate"


def test_secrets_are_mapped_per_step_and_only_on_default_branch_pushes(generated):
    _, gen, doc = generated
    for st in stages_of(doc):
        for job in jobs_of(st):
            for step in steps_of(job):
                env = step.get("env") or {}
                if any("$(" in str(v) for v in env.values()):
                    conds = [st.get("condition"), job.get("condition"), step.get("condition")]
                    assert any(c and PUSH in c for c in conds), step.get("displayName")
                script = step.get("bash") or ""
                for secret in ("KUBE_CONFIG", "ACR_PASSWORD", "SLACK_WEBHOOK_URL"):
                    assert f"$({secret})" not in script, "secrets must not be expanded into script text"
    push = next(s for s in stage(doc, "ci")["jobs"][-1]["steps"] if s.get("displayName", "").startswith("Push"))
    assert push["env"] == {"ACR_PASSWORD": "$(ACR_PASSWORD)"} and "--password-stdin" in push["bash"]


def test_multiline_scripts_fail_fast_and_guard_unset_secrets(generated):
    _, _, doc = generated
    for st in stages_of(doc):
        for job in jobs_of(st):
            for step in steps_of(job):
                script = step.get("bash") or ""
                if "\n" in script:
                    assert script.startswith("set -euo pipefail"), step.get("displayName")
    deploy = stage(doc, "deploy_staging")["jobs"][0]
    script = steps_of(deploy)[1]["bash"]
    assert 'case "${KUBE_CONFIG:-}" in ""|"$("*)' in script  # an undefined secret arrives as literal $(NAME)
    assert 'base64 -d > "$KUBECONFIG"' in script and "umask 077" in script and 'rm -f "$KUBECONFIG"' in script


def test_trivy_is_digest_pinned_and_runs_before_push(generated):
    _, _, doc = generated
    steps = stage(doc, "ci")["jobs"][-1]["steps"]
    names = [s.get("displayName", "") for s in steps]
    assert names.index("Scan image (Trivy, fail on HIGH/CRITICAL)") < names.index("Push image (default branch only)")
    scan = steps[names.index("Scan image (Trivy, fail on HIGH/CRITICAL)")]["bash"]
    assert re.search(r"aquasec/trivy:0\.77\.0@sha256:[0-9a-f]{64}", scan) and "--exit-code 1" in scan


def test_rollback_and_notifications_only_on_default_branch(generated):
    _, _, doc = generated
    assert stage(doc, "rollback_guidance")["condition"] == f"and(failed(), {PUSH})"
    assert stage(doc, "notify_slack_success")["condition"] == f"and(succeeded(), {PUSH})"
    assert stage(doc, "notify_slack_failure")["condition"] == f"and(failed(), {PUSH})"


def test_cache_key_uses_lockfile(generated):
    _, _, doc = generated
    cache = next(s for s in stage(doc, "ci")["jobs"][0]["steps"] if s.get("task") == "Cache@2")
    assert cache["inputs"]["key"].endswith("| frontend/package-lock.json")


def test_unsupported_target_registry_and_scans_block(mono):
    assert any("azure-app-service" in b for b in build_plan(mono, az_req(deployment_target="azure-app-service")).blocking_issues)
    assert any("ghcr" in b for b in build_plan(mono, az_req(registry="ghcr")).blocking_issues)
    assert any("codeql" in b for b in build_plan(mono, az_req(security_scans=["codeql"])).blocking_issues)


def test_default_scans_and_required_values(mono):
    plan = build_plan(mono, Requirements(provider="azure-pipelines"))
    ids = {s.id for s in plan.stages}
    assert "backend-dependency-audit" in ids and "codeql" not in ids
    plan = build_plan(mono, az_req())
    req = {(r.name, r.scope): r.kind for r in plan.required}
    assert req[("ACR_PASSWORD", "repository")] == "secret" and req[("ACR_LOGIN_SERVER", "repository")] == "variable"
    assert req[("MANUAL_APPROVERS", "production")] == "variable"
    assert ("MANUAL_APPROVERS", "staging") not in req


def test_mappings(generated):
    plan, _, _ = generated
    secrets = {(m.name, m.details["scope"]): m for m in AZ.map_secrets(plan)}
    kube = secrets[("KUBE_CONFIG", "production")]
    assert "ci-production" in kube.details["configure_at"] and "base64" in kube.details["format"]
    assert [m.name for m in AZ.map_approvals(plan)] == ["production"]
    assert {m.name for m in AZ.map_environments(plan)} == {"staging", "production"}
    assert AZ.map_caching(plan) and AZ.map_artifacts(plan)


def test_validate_syntax_reports_service_validation_not_run(generated):
    _, gen, _ = generated
    issues = AZ.validate_syntax(gen.content)
    assert not [i for i in issues if i.severity == "error"]
    assert any(i.rule == "azure-validation-not-run" for i in issues)


def test_schema_reports_specific_task_input_errors():
    bad = ("steps:\n  - task: DownloadPipelineArtifact@2\n    inputs:\n      artifact: x\n      bogus: y\n")
    issues = [i for i in AZ.validate_syntax(bad) if i.severity == "error"]
    assert issues and all("AndroidBuild" not in i.message for i in issues)
    assert any("bogus" in i.message for i in issues)
