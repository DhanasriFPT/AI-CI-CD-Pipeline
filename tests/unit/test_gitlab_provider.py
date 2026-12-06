"""Unit tests: GitLab CI/CD adapter (generation decisions and provider mappings)."""

from __future__ import annotations

import re

import pytest

from cicd_agent.detectors import analyze
from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.planner import build_plan
from cicd_agent.providers import registry
from cicd_agent.validator_gitlab import jobs_of
from cicd_agent.yamlutil import strict_load

GL = registry.get("gitlab-ci")
BRANCH_RULE = '$CI_COMMIT_BRANCH == "main" && $CI_PIPELINE_SOURCE == "push"'


def gl_req(**kw) -> Requirements:
    base = dict(provider="gitlab-ci",
                environments=[EnvironmentSpec(name="staging", tier="staging"),
                              EnvironmentSpec(name="production", tier="production")],
                deployment_target="kubernetes", registry="gitlab", deployment_strategy="rolling",
                security_scans=["sast", "secret-detection", "dependency-audit", "container-scan"])
    base.update(kw)
    return Requirements(**base)


@pytest.fixture
def mono(fixture_path):
    return analyze(fixture_path("react-fastapi-monorepo"))[0]


@pytest.fixture
def generated(mono):
    plan = build_plan(mono, gl_req())
    assert not plan.blocking_issues, plan.blocking_issues
    gen = GL.generate_pipeline(plan, mono)
    return plan, gen, strict_load(gen.content)


def test_output_path_and_header(generated):
    _, gen, _ = generated
    assert gen.path == ".gitlab-ci.yml"
    assert gen.content.startswith("#")


def test_templates_and_workflow_rules(generated):
    _, _, doc = generated
    templates = {i["template"] for i in doc["include"]}
    assert {"Jobs/SAST.gitlab-ci.yml", "Jobs/Secret-Detection.gitlab-ci.yml",
            "Jobs/Container-Scanning.gitlab-ci.yml"} <= templates
    rules = doc["workflow"]["rules"]
    assert any("merge_request_event" in r.get("if", "") for r in rules)
    # Branch pipelines with an open MR are suppressed (no duplicate pipelines).
    assert any(r.get("when") == "never" for r in rules)


def test_every_job_has_timeout_and_known_stage(generated):
    _, _, doc = generated
    for jid, job in jobs_of(doc).items():
        assert "timeout" in job or "timeout" in doc.get("default", {}), jid
        if "stage" in job:
            assert job["stage"] in doc["stages"], jid


def test_production_is_manual_blocking_and_serialised(generated):
    _, _, doc = generated
    prod = doc["deploy-production"]
    assert prod["environment"]["deployment_tier"] == "production"
    assert prod["rules"] == [{"if": BRANCH_RULE, "when": "manual"}]
    assert prod.get("allow_failure") is not True  # manual jobs in rules block later stages by default
    assert "manual_confirmation" in prod
    assert prod["resource_group"] == "production" and prod["interruptible"] is False and prod["retry"] == 0
    assert "needs" not in prod, "deploy waits for every earlier stage"
    assert doc["stages"].index("deploy-staging") < doc["stages"].index("deploy-production")


def test_secret_jobs_run_only_on_default_branch_push(generated):
    _, _, doc = generated
    for jid, job in jobs_of(doc).items():
        text = str(job)
        if "KUBE_CONFIG" in text or "CI_REGISTRY_PASSWORD" in text and "docker push" not in text:
            assert job["rules"][0]["if"] == BRANCH_RULE, jid
    # The image job builds on MRs but only logs in/pushes on the default branch.
    script = "\n".join(doc["backend-image"]["script"])
    assert 'if [ "$CI_COMMIT_BRANCH" = "main" ] && [ "$CI_PIPELINE_SOURCE" = "push" ]' in script
    assert "--password-stdin" in script and "$CI_REGISTRY_PASSWORD" not in script.split("printf")[0]


def test_required_variable_check_does_not_exit_early(generated):
    _, _, doc = generated
    first = doc["deploy-staging"]["script"][0]
    assert 'exit "$missing"' not in first and "exit 0" not in first
    assert 'if [ "$missing" -ne 0 ]; then exit 1; fi' in first


def test_images_are_commit_sha_tagged_and_scanned(generated):
    _, _, doc = generated
    assert "$CI_REGISTRY_IMAGE/backend:$CI_COMMIT_SHA" in "\n".join(doc["backend-image"]["script"])
    scan = doc["backend-container-scan"]
    assert scan["extends"] == "container_scanning" and scan["needs"] == ["backend-image"]
    assert doc["container_scanning"]["rules"] == [{"when": "never"}]


def test_no_hardcoded_targets(generated):
    _, gen, _ = generated
    for invented in ("kubectl config use-context", "registry.gitlab.com/", "https://"):
        assert invented not in gen.content.replace("https://docs.gitlab.com", "")


def test_unsupported_target_registry_and_scans_block(mono):
    plan = build_plan(mono, gl_req(deployment_target="azure-app-service"))
    assert any("azure-app-service" in b for b in plan.blocking_issues)
    plan = build_plan(mono, gl_req(registry="ghcr"))
    assert any("ghcr" in b for b in plan.blocking_issues)
    plan = build_plan(mono, gl_req(security_scans=["dependency-review"]))
    assert any("dependency-review" in b for b in plan.blocking_issues)


def test_default_scans_follow_provider(mono):
    plan = build_plan(mono, Requirements(provider="gitlab-ci"))
    ids = {s.id for s in plan.stages}
    assert {"sast", "secret-detection"} <= ids and "codeql" not in ids


def test_mappings(generated):
    plan, _, _ = generated
    secrets = {m.name: m for m in GL.map_secrets(plan)}
    assert "KUBE_CONFIG" in secrets
    assert "File" in str(secrets["KUBE_CONFIG"].details) or "file" in secrets["KUBE_CONFIG"].provider_construct.lower()
    assert [m.name for m in GL.map_approvals(plan)] == ["production"]
    assert {m.name for m in GL.map_environments(plan)} == {"staging", "production"}
    assert GL.map_caching(plan) and GL.map_artifacts(plan)


def test_validate_syntax_reports_lint_not_run(generated):
    _, gen, _ = generated
    issues = GL.validate_syntax(gen.content)
    assert not [i for i in issues if i.severity == "error"]
    assert any(i.rule == "gitlab-lint-not-run" for i in issues)


def test_image_pins_are_well_formed():
    from cicd_agent.providers.gitlab_ci import ALPINE, DOCKER_CLI, DOCKER_DIND, image_pins
    pins = image_pins()
    assert {ALPINE, DOCKER_CLI, DOCKER_DIND} <= set(pins)
    assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", d) for d in pins.values())


def test_generated_images_are_digest_pinned(generated):
    _, _, doc = generated
    for jid, job in jobs_of(doc).items():
        for img in [job.get("image")] + list(job.get("services") or []):
            if isinstance(img, str):
                assert re.search(r":[^/@]+@sha256:[0-9a-f]{64}$", img), (jid, img)


def test_unknown_image_stays_tag_pinned():
    from cicd_agent.providers.gitlab_ci import pin_image
    assert pin_image("node:7") == "node:7"
    assert pin_image("node:20").startswith("node:20@sha256:")
    assert pin_image("node:20@sha256:" + "a" * 64).count("@") == 1
