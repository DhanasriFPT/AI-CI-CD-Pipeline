"""Unit tests: CircleCI adapter (generation decisions and provider mappings)."""

from __future__ import annotations

import re

import pytest

from cicd_agent.corrections import Correction, apply
from cicd_agent.detectors import analyze
from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.planner import build_plan
from cicd_agent.providers import registry
from cicd_agent.validator_circleci import ancestors, by_workflow, is_deploy, job_uses
from cicd_agent.yamlutil import strict_load

CI = registry.get("circleci")
SECRETS = ("REGISTRY_PASSWORD", "KUBE_CONFIG", "SLACK_WEBHOOK_URL")
PINNED = re.compile(r"@sha256:[0-9a-f]{64}$")


def ci_req(**kw) -> Requirements:
    base = dict(provider="circleci",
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
    plan = build_plan(mono, ci_req())
    assert not plan.blocking_issues, plan.blocking_issues
    gen = CI.generate_pipeline(plan, mono)
    return plan, gen, strict_load(gen.content)


def wf(doc, name):
    return by_workflow(job_uses(doc))[name]


def test_output_path_version_and_workflows(generated):
    _, gen, doc = generated
    assert gen.path == ".circleci/config.yml"
    assert doc["version"] == 2.1 and set(doc["workflows"]) == {"ci", "ci-cd"}
    on_main = {"equal": ["main", "<< pipeline.git.branch >>"]}
    assert doc["workflows"]["ci-cd"]["when"] == on_main
    assert doc["workflows"]["ci"]["when"] == {"not": on_main}
    assert "orbs" not in doc and "&id" not in gen.content


def test_every_image_is_digest_pinned(generated):
    _, gen, doc = generated
    for name, job in doc["jobs"].items():
        assert PINNED.search(job["docker"][0]["image"]), name
    assert re.search(r"aquasec/trivy:0\.77\.0@sha256:[0-9a-f]{64} image --input /tmp/backend\.tar --exit-code 1",
                     gen.content)


def test_branch_workflow_has_no_context_secret_push_or_deploy(generated):
    _, _, doc = generated
    for u in wf(doc, "ci").values():
        text = u.text()
        assert not u.contexts and not is_deploy(u), u.name
        assert not any(s in text for s in SECRETS), u.name
        assert "docker push" not in text and "docker login" not in text
    image = wf(doc, "ci")["backend-image"]
    assert "trivy" in image.text() and "docker build" in image.text()


def test_default_branch_workflow_contexts_are_least_privilege(generated):
    _, _, doc = generated
    cd = wf(doc, "ci-cd")
    assert cd["backend-image"].contexts == ["react-fastapi-monorepo-registry", "react-fastapi-monorepo-notify"]
    assert cd["frontend-quality"].contexts == ["react-fastapi-monorepo-notify"]
    assert cd["deploy-staging"].contexts[0] == "react-fastapi-monorepo-deploy-staging"
    assert cd["deploy-production"].contexts[0] == "react-fastapi-monorepo-deploy-production"
    for name, u in cd.items():
        if "registry" in " ".join(u.contexts):
            assert name.endswith("-image"), name


def test_image_is_scanned_before_push_and_push_only_on_default_branch(generated):
    _, _, doc = generated
    runs = [r.command for r in wf(doc, "ci-cd")["backend-image"].runs]
    scan = next(i for i, c in enumerate(runs) if "trivy" in c)
    push = next(i for i, c in enumerate(runs) if "docker push" in c)
    assert scan < push and runs[push].startswith("set -eu") and "--password-stdin" in runs[push]
    assert "docker cp" in runs[scan] and "-v " not in runs[scan], "remote Docker cannot mount volumes"
    assert doc["jobs"]["backend-image"]["parameters"]["push"]["default"] is False


def test_deploys_wait_for_every_gate_and_production_for_approval(generated):
    _, _, doc = generated
    cd = wf(doc, "ci-cd")
    gates = {n for n, u in cd.items() if u.type == "build" and not is_deploy(u) and n != "notify-slack"}
    assert gates <= ancestors(cd, "deploy-staging")
    prod = ancestors(cd, "deploy-production")
    assert {"hold-production", "deploy-staging"} <= prod and cd["hold-production"].type == "approval"
    assert cd["deploy-production"].requires == [("hold-production", ["success"])]
    assert "deploy-production" in ancestors(cd, "notify-slack")


def test_deploy_job(generated):
    _, _, doc = generated
    job = doc["jobs"]["deploy-production"]
    assert job["docker"][0]["image"].startswith("cimg/deploy:2026.11@sha256:")
    assert "checkout" not in job["steps"]
    body = job["steps"][0]["run"]["command"]
    assert body.startswith("set -eu") and "umask 077" in body and 'base64 -d > "$KUBECONFIG"' in body
    assert "trap 'rm -f \"$KUBECONFIG\"' EXIT" in body
    after = [s["run"] for s in job["steps"][1:]]
    assert all(r["when"] == "on_fail" and "kubectl" not in r["command"] for r in after)
    assert "no automatic rollback was performed" in after[0]["command"]


def test_caches_keyed_on_lockfile_checksums(generated):
    _, _, doc = generated
    steps = doc["jobs"]["frontend-quality"]["steps"]
    restore = next(s["restore_cache"] for s in steps if isinstance(s, dict) and "restore_cache" in s)
    save = next(s["save_cache"] for s in steps if isinstance(s, dict) and "save_cache" in s)
    assert restore["keys"] == ['v1-frontend-npm-{{ checksum "frontend/package-lock.json" }}']
    assert save["key"] == restore["keys"][0] and save["paths"] == ["~/.npm"]


def test_failure_notifications_only_in_default_branch_workflow(generated):
    _, _, doc = generated
    assert not any("SLACK_WEBHOOK_URL" in u.text() for u in wf(doc, "ci").values())
    for name, u in wf(doc, "ci-cd").items():
        if name != "notify-slack" and u.type == "build":
            assert any(r.when == "on_fail" and "SLACK_WEBHOOK_URL" in r.command for r in u.runs), name


def test_java_jar_reaches_image_job_through_workspace(fixture_path):
    profile = analyze(fixture_path("spring-boot-app"))[0]
    doc = strict_load(CI.generate_pipeline(build_plan(profile, ci_req()), profile).content)
    build = doc["jobs"]["orders-build"]
    assert build["docker"][0]["image"].startswith("cimg/openjdk:21.0@sha256:")
    assert {"persist_to_workspace": {"root": ".", "paths": ["target/*.jar"]}} in build["steps"]
    assert {"attach_workspace": {"at": "."}} in doc["jobs"]["orders-image"]["steps"]
    assert "orders-build" in ancestors(wf(doc, "ci-cd"), "orders-image")


def test_dotnet_installs_ssh_client_before_checkout(fixture_path):
    profile = analyze(fixture_path("dotnet-api"))[0]
    doc = strict_load(CI.generate_pipeline(build_plan(profile, Requirements(provider="circleci")), profile).content)
    steps = doc["jobs"]["shop-build"]["steps"]
    assert "openssh-client" in steps[0]["run"]["command"] and steps[1] == "checkout"


def test_undeclared_runtime_version_blocks_and_correction_unblocks(fixture_path):
    profile = analyze(fixture_path("multi-service"))[0]
    plan = build_plan(profile, Requirements(provider="circleci"))
    assert any("CircleCI job images cannot come from a variable" in b for b in plan.blocking_issues)
    fixed = apply(profile, [Correction(component="services-api", field="runtime_version", value="22"),
                            Correction(component="services-web", field="runtime_version", value="22")])
    plan = build_plan(fixed, Requirements(provider="circleci"))
    assert not plan.blocking_issues, plan.blocking_issues
    assert "image: node:22@sha256:" in CI.generate_pipeline(plan, fixed).content


def test_unsupported_target_registry_and_scans_block(mono):
    assert any("azure-app-service" in b for b in
               build_plan(mono, ci_req(deployment_target="azure-app-service")).blocking_issues)
    assert any("ghcr" in b for b in build_plan(mono, ci_req(registry="ghcr")).blocking_issues)
    assert any("codeql" in b for b in build_plan(mono, ci_req(security_scans=["codeql"])).blocking_issues)


def test_required_values(mono):
    req = {(r.name, r.scope): r.kind for r in build_plan(mono, ci_req()).required}
    assert req[("REGISTRY_PASSWORD", "repository")] == "secret"
    assert req[("REGISTRY_USERNAME", "repository")] == "variable"
    assert req[("KUBE_CONFIG", "production")] == "secret"
    assert req[("REGISTRY_HOST", "production")] == "variable"
    assert ("MANUAL_APPROVERS", "production") not in req


def test_header_lists_contexts_without_values(generated):
    _, gen, _ = generated
    head = gen.content.split("version:", 1)[0]
    assert "react-fastapi-monorepo-deploy-production: KUBE_CONFIG (base64 kubeconfig)" in head
    assert 'pipeline.git.branch == "main"' in head and "security group" in head


def test_mappings(generated):
    plan, _, _ = generated
    secrets = {(m.name, m.details["scope"]): m for m in CI.map_secrets(plan)}
    assert secrets[("KUBE_CONFIG", "production")].details["configure_at"] == \
        "context react-fastapi-monorepo-deploy-production"
    assert secrets[("REGISTRY_PASSWORD", "repository")].details["configure_at"] == \
        "context react-fastapi-monorepo-registry"
    assert [m.name for m in CI.map_approvals(plan)] == ["production"]
    assert {m.name for m in CI.map_environments(plan)} == {"staging", "production"}
    assert CI.map_caching(plan) and CI.map_artifacts(plan)


def test_validate_syntax(generated):
    _, gen, _ = generated
    issues = CI.validate_syntax(gen.content)
    assert not [i for i in issues if i.severity == "error"], [i for i in issues if i.severity == "error"]
    assert any(i.rule == "circleci-validation-not-run" for i in issues)
    bad = ("version: 2.1\njobs:\n  a:\n    docker: [{image: node:22}]\n    steps: [checkout]\n    timeout: 5\n"
           "workflows:\n  w:\n    jobs: [a, b]\n    bogus: 1\nfoo: 1\n")
    rules = {i.rule for i in CI.validate_syntax(bad) if i.severity == "error"}
    assert {"circleci-schema", "unknown-key", "unknown-job"} <= rules
