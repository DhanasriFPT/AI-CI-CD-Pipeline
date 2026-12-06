"""Unit tests: Bitbucket Pipelines adapter (generation decisions and provider mappings)."""

from __future__ import annotations

import re

import pytest

from cicd_agent.corrections import Correction, apply
from cicd_agent.detectors import analyze
from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.planner import build_plan
from cicd_agent.providers import registry
from cicd_agent.validator_bitbucket import all_steps, commands, is_deploy
from cicd_agent.yamlutil import strict_load

BB = registry.get("bitbucket-pipelines")
SECRETS = ("REGISTRY_PASSWORD", "KUBE_CONFIG", "SLACK_WEBHOOK_URL")


def bb_req(**kw) -> Requirements:
    base = dict(provider="bitbucket-pipelines",
                environments=[EnvironmentSpec(name="staging", tier="staging"),
                              EnvironmentSpec(name="production", tier="production")],
                deployment_target="kubernetes", registry="docker-registry", deployment_strategy="rolling",
                security_scans=["dependency-audit", "container-scan"], notification="slack")
    base.update(kw)
    return Requirements(**base)


@pytest.fixture
def mono(fixture_path):
    return analyze(fixture_path("react-fastapi-monorepo"))[0]


@pytest.fixture
def generated(mono):
    plan = build_plan(mono, bb_req())
    assert not plan.blocking_issues, plan.blocking_issues
    gen = BB.generate_pipeline(plan, mono)
    return plan, gen, strict_load(gen.content)


def main_steps(doc):
    return [r for r in all_steps(doc) if r.pipeline == "branches.main"]


def pr_steps(doc):
    return [r for r in all_steps(doc) if r.pipeline == "pull-requests.**"]


def test_output_path_and_pipelines(generated):
    _, gen, doc = generated
    assert gen.path == "bitbucket-pipelines.yml"
    assert set(doc["pipelines"]) == {"pull-requests", "branches"}
    assert list(doc["pipelines"]["branches"]) == ["main"] and list(doc["pipelines"]["pull-requests"]) == ["**"]
    assert "default" not in doc["pipelines"], "no pipeline for arbitrary branch pushes"
    assert "&id" not in gen.content


def test_every_step_has_pinned_image_and_max_time(generated):
    _, _, doc = generated
    for ref in all_steps(doc):
        assert re.search(r"@sha256:[0-9a-f]{64}$", ref.step["image"]), ref.loc
        assert isinstance(ref.step["max-time"], int), ref.loc


def test_pull_request_pipeline_never_uses_secrets_or_deploys(generated):
    _, _, doc = generated
    for ref in pr_steps(doc):
        text = "\n".join(commands(ref.step) + commands(ref.step, "after-script"))
        assert not any(s in text for s in SECRETS), ref.name
        assert not is_deploy(ref) and "docker push" not in text and "after-script" not in ref.step
    image = next(r for r in pr_steps(doc) if "container image" in r.name)
    assert image.name.endswith("(build, scan)")


def test_main_pipeline_order_and_gates(generated):
    _, _, doc = generated
    items = doc["pipelines"]["branches"]["main"]
    assert [list(i)[0] for i in items[:3]] == ["parallel", "parallel", "parallel"]
    assert all(i["parallel"]["fail-fast"] is True for i in items[:3])
    names = [i["step"]["name"] for i in items[3:]]
    assert names[-3:] == ["Deploy to staging", "Deploy to production", "Notify Slack (success)"]


def test_image_is_scanned_before_push(generated):
    _, _, doc = generated
    step = next(r.step for r in main_steps(doc) if "container image" in r.name)
    script = step["script"]
    scan = next(i for i, c in enumerate(script) if "trivy" in c)
    push = next(i for i, c in enumerate(script) if "docker push" in c)
    assert scan < push and step["services"] == ["docker"]
    assert re.search(r"aquasec/trivy:0\.77\.0@sha256:[0-9a-f]{64} image --input /scan/backend\.tar --exit-code 1",
                     script[scan])
    assert '-v "$BITBUCKET_CLONE_DIR/.image-scan:/scan"' in script[scan]
    assert "--password-stdin" in script[push] and script[push].startswith("set -eu")


def test_deploy_steps(generated):
    _, _, doc = generated
    staging, prod = [r.step for r in main_steps(doc) if r.step.get("deployment")]
    assert staging["deployment"] == "staging" and "trigger" not in staging
    assert prod["deployment"] == "production" and prod["trigger"] == "manual"
    for s in (staging, prod):
        assert s["artifacts"] == {"download": False}
        body = s["script"][1]
        assert body.startswith("set -eu") and "umask 077" in body and 'base64 -d > "$KUBECONFIG"' in body
        assert "trap 'rm -f \"$KUBECONFIG\"' EXIT" in body
        assert "no automatic rollback was performed" in s["after-script"][0]
        assert "kubectl" not in s["after-script"][0], "after-script must never deploy"


def test_caches_keyed_on_lockfiles(generated):
    _, _, doc = generated
    caches = doc["definitions"]["caches"]
    assert caches["frontend-npm"] == {"key": {"files": ["frontend/package-lock.json"]}, "path": "~/.npm"}
    assert caches["backend-pip"]["key"]["files"] == ["backend/requirements.txt"]


def test_failure_notifications_only_in_main_pipeline(generated):
    _, _, doc = generated
    for ref in main_steps(doc):
        if ref.step["name"] != "Notify Slack (success)":
            assert 'BITBUCKET_EXIT_CODE:-0}" -ne 0' in ref.step["after-script"][0], ref.name


def test_java_build_output_reaches_image_step(fixture_path):
    profile = analyze(fixture_path("spring-boot-app"))[0]
    doc = strict_load(BB.generate_pipeline(build_plan(profile, bb_req()), profile).content)
    build = next(r for r in main_steps(doc) if r.name.endswith(": build"))
    assert build.step["artifacts"] == ["target/*.jar"]
    image = next(r for r in main_steps(doc) if "container image" in r.name)
    assert image.position > build.position  # artifacts of earlier steps are downloaded automatically


def test_undeclared_runtime_version_blocks_and_correction_unblocks(fixture_path):
    profile = analyze(fixture_path("multi-service"))[0]
    plan = build_plan(profile, Requirements(provider="bitbucket-pipelines"))
    assert any("cannot come from a variable" in b for b in plan.blocking_issues)
    fixed = apply(profile, [Correction(component="services-api", field="runtime_version", value="22"),
                            Correction(component="services-web", field="runtime_version", value="22")])
    plan = build_plan(fixed, Requirements(provider="bitbucket-pipelines"))
    assert not plan.blocking_issues, plan.blocking_issues
    assert "image: node:22@sha256:" in BB.generate_pipeline(plan, fixed).content


def test_unsupported_target_registry_and_scans_block(mono):
    assert any("azure-app-service" in b for b in
               build_plan(mono, bb_req(deployment_target="azure-app-service")).blocking_issues)
    assert any("ghcr" in b for b in build_plan(mono, bb_req(registry="ghcr")).blocking_issues)
    assert any("codeql" in b for b in build_plan(mono, bb_req(security_scans=["codeql"])).blocking_issues)


def test_required_values(mono):
    req = {(r.name, r.scope): r.kind for r in build_plan(mono, bb_req()).required}
    assert req[("REGISTRY_PASSWORD", "repository")] == "secret"
    assert req[("REGISTRY_USERNAME", "repository")] == "variable" and ("REGISTRY_CREDENTIALS", "repository") not in req
    assert req[("KUBE_CONFIG", "production")] == "secret"
    assert ("MANUAL_APPROVERS", "production") not in req


def test_mappings(generated):
    plan, _, _ = generated
    secrets = {(m.name, m.details["scope"]): m for m in BB.map_secrets(plan)}
    kube = secrets[("KUBE_CONFIG", "production")]
    assert "Deployments > production" in kube.details["configure_at"] and kube.details["secured"]
    assert "pull-request" in secrets[("REGISTRY_PASSWORD", "repository")].details["visible_to"]
    assert [m.name for m in BB.map_approvals(plan)] == ["production"]
    assert {m.name for m in BB.map_environments(plan)} == {"staging", "production"}
    assert BB.map_caching(plan) and BB.map_artifacts(plan)


def test_validate_syntax(generated):
    _, gen, _ = generated
    issues = BB.validate_syntax(gen.content)
    assert not [i for i in issues if i.severity == "error"]
    assert any(i.rule == "bitbucket-validation-not-run" for i in issues)
    bad = "pipelines:\n  default:\n    - step:\n        script: [echo hi]\n        max-time: soon\n        triger: manual\n"
    rules = {i.rule for i in BB.validate_syntax(bad) if i.severity == "error"}
    assert {"bitbucket-pipelines-schema", "unknown-key"} <= rules
