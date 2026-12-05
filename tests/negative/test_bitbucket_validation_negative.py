"""Negative tests: the Bitbucket Pipelines validator must block unsafe or broken bitbucket-pipelines.yml files."""

from __future__ import annotations

import pytest

from cicd_agent.detectors import analyze
from cicd_agent.plan import EnvironmentSpec, Requirements
from cicd_agent.planner import build_plan
from cicd_agent.providers import registry
from cicd_agent.validator import validate
from cicd_agent.yamlutil import dump, strict_load

pytestmark = pytest.mark.negative

BB = registry.get("bitbucket-pipelines")


@pytest.fixture
def mono(fixture_path):
    profile, inv = analyze(fixture_path("react-fastapi-monorepo"))
    req = Requirements(provider="bitbucket-pipelines",
                       environments=[EnvironmentSpec(name="staging", tier="staging"),
                                     EnvironmentSpec(name="production", tier="production")],
                       deployment_target="kubernetes", registry="docker-registry", deployment_strategy="rolling",
                       security_scans=["dependency-audit", "container-scan"], notification="slack")
    plan = build_plan(profile, req)
    return BB.generate_pipeline(plan, profile).content, inv, plan


def check(content, inv=None, plan=None):
    return validate(content, provider_id="bitbucket-pipelines", inventory=inv, plan=plan)


def errors(report):
    return {i.rule for i in report.issues if i.severity == "error"}


def warnings(report):
    return {i.rule for i in report.issues if i.severity == "warning"}


def mutated(mono, fn):
    content, inv, plan = mono
    doc = strict_load(content)
    fn(doc)
    return check(dump(doc), inv, plan)


def main(doc):
    return doc["pipelines"]["branches"]["main"]


def pr(doc):
    return doc["pipelines"]["pull-requests"]["**"]


def step(items, name):
    for it in items:
        if "step" in it and it["step"]["name"] == name:
            return it["step"]
        if "parallel" in it:
            for s in it["parallel"]["steps"]:
                if s["step"]["name"] == name:
                    return s["step"]
    raise KeyError(name)


def test_baseline_is_not_invalid(mono):
    r = check(*mono)
    assert r.status == "VALID WITH WARNINGS", [i for i in r.issues if i.severity == "error"]


def test_invalid_yaml_duplicate_keys_schema_and_unknown_keys():
    assert check("pipelines: [a\n").levels["syntax_validated"] == "FAILED"
    assert check("pipelines:\n  default: []\npipelines:\n  default: []\n").status == "INVALID"
    r = check("pipelines:\n  default:\n    - step:\n        image: node:22\n        script: [npm test]\n"
              "        max-time: forever\n        deploy: prod\nbogus: 1\n")
    assert r.status == "INVALID" and r.levels["structure_validated"] == "FAILED"
    assert {"bitbucket-pipelines-schema", "unknown-key"} <= errors(r)
    assert "no-pipelines" in errors(check("image: node:22\n"))


def test_bitbucket_rules_manual_first_duplicate_env_and_final():
    r = check("pipelines:\n  branches:\n    main:\n      - step:\n          image: alpine:3.22\n          trigger: manual\n"
              "          script: [echo a]\n")
    assert "manual-first-step" in errors(r)
    two = ("      - step:\n          image: alpine:3.22\n          deployment: staging\n          script: [echo a]\n")
    assert "duplicate-deployment" in errors(check("pipelines:\n  branches:\n    main:\n" + two + two))
    r = check("pipelines:\n  default:\n    - final:\n        image: alpine:3.22\n        script: [echo a]\n"
              "    - step:\n        image: alpine:3.22\n        script: [echo b]\n")
    assert "final-step-position" in errors(r)


def test_hard_coded_secret_is_masked(mono):
    r = mutated(mono, lambda d: step(main(d), "backend: quality checks")["script"].insert(
        0, "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"))
    assert any(x.startswith("hardcoded-secret") for x in errors(r))
    assert "AKIAIOSFODNN7EXAMPLE" not in r.model_dump_json()


def test_secret_in_pull_request_pipeline(mono):
    def fn(d):
        pr(d)[-1]["step"]["script"].append(
            'printf \'%s\' "$REGISTRY_PASSWORD" | docker login -u u --password-stdin registry.invalid')
    assert "secrets-on-pull-request" in errors(mutated(mono, fn))


def test_secret_printed(mono):
    def fn(d):
        step(main(d), "Deploy to staging")["script"][1] = 'echo "$KUBE_CONFIG"\n' + \
            step(main(d), "Deploy to staging")["script"][1]
    assert "secret-printed" in errors(mutated(mono, fn))


def test_deploy_from_pull_request_or_default_pipeline(mono):
    def fn(d):
        pr(d).append({"step": dict(step(main(d), "Deploy to staging"))})
    r = mutated(mono, fn)
    assert {"deploy-not-branch-restricted", "secrets-on-pull-request"} <= errors(r)
    def fn2(d):
        d["pipelines"]["branches"]["**"] = d["pipelines"]["branches"].pop("main")
    assert "deploy-not-branch-restricted" in errors(mutated(mono, fn2))


def test_production_not_manual(mono):
    assert "production-without-approval" in errors(
        mutated(mono, lambda d: step(main(d), "Deploy to production").pop("trigger")))


def test_deploy_without_environment(mono):
    assert "environment-missing" in errors(
        mutated(mono, lambda d: step(main(d), "Deploy to staging").pop("deployment")))


def test_deploy_without_gates(mono):
    def fn(d):
        items = main(d)
        dep = next(i for i in items if "step" in i and i["step"]["name"] == "Deploy to staging")
        items.remove(dep)
        items.insert(1, dep)
    assert "deploy-without-gates" in errors(mutated(mono, fn))


def test_deploy_in_after_script_or_final(mono):
    def fn(d):
        step(main(d), "backend: unit tests")["after-script"].append("kubectl apply -f k8s/")
    assert "deploy-after-failure" in errors(mutated(mono, fn))
    def fn2(d):
        main(d).append({"final": {"image": "alpine:3.22@sha256:" + "a" * 64, "max-time": 5,
                                  "script": ["kubectl set image deployment/x x=y"]}})
    assert "deploy-after-failure" in errors(mutated(mono, fn2))


def test_environment_order(mono):
    def fn(d):
        items = main(d)
        s = next(i for i in items if "step" in i and i["step"]["name"] == "Deploy to staging")
        p = next(i for i in items if "step" in i and i["step"]["name"] == "Deploy to production")
        a, b = items.index(s), items.index(p)
        items[a], items[b] = p, s
    assert "environment-order" in errors(mutated(mono, fn))


def test_swallowed_check_failure(mono):
    def fn(d):
        s = step(main(d), "backend: quality checks")
        s["script"][-1] = "ruff check . || true"
    assert mutated(mono, fn).status == "INVALID"


def test_images(mono):
    assert "unpinned-image" in errors(mutated(mono, lambda d: step(main(d), "frontend: build").update(
        {"image": "node:latest"})))
    assert "unpinned-image" in errors(mutated(mono, lambda d: step(main(d), "frontend: build").pop("image")))
    assert "malformed-image-digest" in errors(mutated(mono, lambda d: step(main(d), "frontend: build").update(
        {"image": "node:20@sha256:zz"})))
    assert "image-not-digest-pinned" in warnings(mutated(mono, lambda d: step(main(d), "frontend: build").update(
        {"image": "node:20"})))
    assert "image-from-variable" in warnings(mutated(mono, lambda d: step(main(d), "frontend: build").update(
        {"image": "node:$NODE_VERSION"})))


def test_unpinned_pipe_and_tls(mono):
    def fn(d):
        step(main(d), "frontend: build")["script"].append({"pipe": "atlassian/slack-notify:latest"})
        d["clone"] = {"skip-ssl-verify": True}
    r = mutated(mono, fn)
    assert {"unpinned-pipe", "tls-disabled"} <= errors(r)


def test_no_timeout(mono):
    assert "no-timeout" in warnings(mutated(mono, lambda d: step(main(d), "frontend: build").pop("max-time")))


def test_repository_checks(mono):
    assert "missing-working-directory" in errors(mutated(mono, lambda d: step(main(d), "frontend: build").update(
        {"script": ['cd "$BITBUCKET_CLONE_DIR/nope"', "npm ci"]})))
    assert "missing-script" in errors(mutated(mono, lambda d: step(main(d), "frontend: build")["script"].append(
        "npm run nonexistent")))
    assert "missing-cache-key-file" in errors(mutated(mono, lambda d: d["definitions"]["caches"]["backend-pip"]
                                                      .update({"key": {"files": ["backend/nope.txt"]}})))
    def fn(d):
        s = next(it["step"] for it in main(d) if "step" in it and "container image" in it["step"]["name"])
        s["script"][0] = s["script"][0].replace("backend/Dockerfile", "backend/Nope.Dockerfile")
    assert "missing-dockerfile" in errors(mutated(mono, fn))


def test_risky_shell_and_placeholders(mono):
    r = mutated(mono, lambda d: step(main(d), "frontend: build")["script"].append("curl https://x.invalid/i | sh"))
    assert "pipe-to-shell" in errors(r)
    r = mutated(mono, lambda d: step(main(d), "frontend: build")["script"].append("echo REPLACE_ME"))
    assert "unresolved-placeholder" in errors(r)


def test_undeclared_secret(mono):
    r = mutated(mono, lambda d: step(main(d), "Deploy to staging")["script"].append('test -n "$OTHER_API_TOKEN"'))
    assert "undeclared-secret" in errors(r)
