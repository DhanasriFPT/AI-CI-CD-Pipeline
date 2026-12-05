"""Unit tests: opt-in provider linters, exercised against MOCKED HTTP and a fake CLI runner.

No request reaches GitLab or Jenkins and the CircleCI CLI is not executed; no live result is claimed.
"""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import httpx
import pytest

from cicd_agent import provider_lint
from cicd_agent.service import AgentService
from cicd_agent.validator import validate

GL_ENV = {"GITLAB_TOKEN": "gl-secret", "GITLAB_LINT_PROJECT": "group/sub/proj", "GITLAB_URL": "https://gitlab.example"}
JK_ENV = {"JENKINS_URL": "https://jenkins.example/", "JENKINS_USER": "bot", "JENKINS_API_TOKEN": "jk-secret"}
GL_YAML = "test:\n  script: [echo hi]\n"
JENKINSFILE = "pipeline { agent any\n stages { stage('a') { steps { echo 'a' } } } }\n"


def mock(handler, calls=None):
    def wrap(request):
        if calls is not None:
            calls.append(request)
        return handler(request)
    return httpx.Client(transport=httpx.MockTransport(wrap))


@pytest.fixture
def circle_env(tmp_path):
    exe = tmp_path / ("circleci.exe" if __import__("os").name == "nt" else "circleci")
    exe.write_text("")
    exe.chmod(0o755)
    return {"PATH": str(tmp_path)}


def runner(stdout="", returncode=0, record=None):
    def run(cmd, **kw):
        if record is not None:
            record.append((cmd, kw))
        return SimpleNamespace(stdout=stdout, stderr="", returncode=returncode)
    return run


# ----------------------------------------------------------------------------- availability and safety
def test_not_configured_or_not_implemented_is_reported_never_passed():
    for pid, needle in (("gitlab-ci", "GITLAB_LINT_PROJECT"), ("jenkins", "JENKINS_URL"),
                        ("circleci", "`circleci` CLI"), ("azure-pipelines", "no provider linter"),
                        ("bitbucket-pipelines", "no provider linter"), ("github-actions", "actionlint")):
        r = provider_lint.lint(pid, "x: 1\n", env={"PATH": ""})
        assert r.status == "NOT EXECUTED" and needle in r.detail, (pid, r.detail)


def test_content_with_a_secret_is_never_sent():
    calls = []
    r = provider_lint.lint("gitlab-ci", "job:\n  script: [export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE]\n",
                           env=GL_ENV, client=mock(lambda q: httpx.Response(200, json={"valid": True}), calls))
    assert r.status == "NOT EXECUTED" and "refused" in r.detail and not calls


# ----------------------------------------------------------------------------- GitLab
def test_gitlab_request_and_pass():
    calls = []
    r = provider_lint.lint("gitlab-ci", GL_YAML, env=GL_ENV, client=mock(
        lambda q: httpx.Response(200, json={"valid": True, "errors": [], "warnings": ["w1"]}), calls))
    assert r.status == "PASSED" and [i.rule for i in r.issues] == ["provider-lint-warning"]
    q = calls[0]
    assert q.method == "POST" and q.url.raw_path == b"/api/v4/projects/group%2Fsub%2Fproj/ci/lint"
    assert json.loads(q.content) == {"content": GL_YAML, "dry_run": False}
    assert q.headers["private-token"] == "gl-secret"


def test_gitlab_invalid_and_unrecognised_responses():
    r = provider_lint.lint("gitlab-ci", GL_YAML, env=GL_ENV, client=mock(
        lambda q: httpx.Response(200, json={"valid": False, "errors": ["jobs config should contain at least one "
                                                                       "visible job"], "warnings": []})))
    assert r.status == "FAILED" and "visible job" in r.issues[0].message and r.issues[0].severity == "error"
    for resp, needle in ((httpx.Response(401), "HTTP 401"), (httpx.Response(200, text="<html>"), "not JSON"),
                         (httpx.Response(200, json={"valid": "true"}), "boolean")):
        r = provider_lint.lint("gitlab-ci", GL_YAML, env=GL_ENV, client=mock(lambda q, resp=resp: resp))
        assert r.status == "NOT EXECUTED" and needle in r.detail


# ----------------------------------------------------------------------------- Jenkins
def test_jenkins_request_and_results():
    calls = []
    r = provider_lint.lint("jenkins", JENKINSFILE, env=JK_ENV, client=mock(
        lambda q: httpx.Response(200, text="Jenkinsfile successfully validated.\n"), calls))
    assert r.status == "PASSED"
    q = calls[0]
    assert str(q.url) == "https://jenkins.example/pipeline-model-converter/validate"
    assert b'name="jenkinsfile"' in q.content and JENKINSFILE.encode() in q.content
    assert q.headers["authorization"].startswith("Basic ")
    bad = ("Errors encountered validating Jenkinsfile:\n"
           'WorkflowScript: 1: Missing required section "agent" @ line 1, column 1.\n')
    r = provider_lint.lint("jenkins", JENKINSFILE, env=JK_ENV, client=mock(lambda q: httpx.Response(200, text=bad)))
    assert r.status == "FAILED" and 'Missing required section "agent"' in r.issues[0].message
    r = provider_lint.lint("jenkins", JENKINSFILE, env=JK_ENV, client=mock(lambda q: httpx.Response(403)))
    assert r.status == "NOT EXECUTED" and "CSRF" in r.detail
    r = provider_lint.lint("jenkins", JENKINSFILE, env=JK_ENV,
                           client=mock(lambda q: httpx.Response(200, text="<html>login</html>")))
    assert r.status == "NOT EXECUTED" and "unrecognised" in r.detail


# ----------------------------------------------------------------------------- CircleCI
def test_circleci_cli_invocation_and_results(circle_env):
    rec = []
    r = provider_lint.lint("circleci", "version: 2.1\n", env=circle_env,
                           runner=runner(json.dumps({"valid": True, "compiled_yaml": "x"}), record=rec))
    assert r.status == "PASSED"
    cmd, kw = rec[0]
    assert cmd[1:] == ["config", "validate", "-", "--json"] and kw["input"] == "version: 2.1\n"
    assert kw["env"]["CI"] == "true" and kw["env"]["CIRCLE_NO_INTERACTIVE"] == "1"
    r = provider_lint.lint("circleci", "version: 2.1\n", env=circle_env,
                           runner=runner(json.dumps({"valid": False, "errors": [{"message": "bad job"}]}), 1))
    assert r.status == "FAILED" and "bad job" in r.issues[0].message
    r = provider_lint.lint("circleci", "version: 2.1\n", env=circle_env, runner=runner("Config file is valid", 0))
    assert r.status == "NOT EXECUTED" and "no JSON" in r.detail, "a zero exit code alone is not a pass"

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("circleci", 120)
    assert provider_lint.lint("circleci", "version: 2.1\n", env=circle_env, runner=slow).status == "NOT EXECUTED"


# ----------------------------------------------------------------------------- report + audit
def test_failed_lint_makes_report_invalid_and_is_audited_without_content_or_token(tmp_path):
    svc = AgentService(tmp_path / "state")
    report = validate(GL_YAML, provider_id="gitlab-ci")
    assert report.levels["provider_linted"].startswith("NOT EXECUTED - not requested")
    assert report.status != "INVALID"
    svc.provider_lint(report, GL_YAML, "gitlab-ci", user="alice", repository="r", env=GL_ENV,
                      client=mock(lambda q: httpx.Response(200, json={"valid": False, "errors": ["boom"]})))
    assert report.status == "INVALID" and report.levels["provider_linted"] == "FAILED (GitLab CI Lint API)"
    assert any(i.rule == "provider-lint" for i in report.errors)
    audit = (tmp_path / "state" / "audit.jsonl").read_text()
    entry = [json.loads(x) for x in audit.splitlines() if '"provider_lint"' in x][-1]
    assert entry["outcome"] == "FAILED" and entry["provider"] == "gitlab-ci"
    assert "gl-secret" not in audit and "echo hi" not in audit
