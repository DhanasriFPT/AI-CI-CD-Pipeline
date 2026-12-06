"""Regression tests for the fixes from the code review of PR #1."""

from __future__ import annotations

import json
import shutil

import pytest
from fastapi.testclient import TestClient

from cicd_agent.api import create_app
from cicd_agent.integrations import Integrations
from cicd_agent.plan import Requirements
from cicd_agent.scanner import is_link, scan
from cicd_agent.service import AgentService, ApprovalError, link_in_path
from tests.integration.test_install_links import _dir_link


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CICD_AGENT_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.delenv("CICD_AGENT_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("CICD_AGENT_API_TOKEN", raising=False)
    return TestClient(create_app(tmp_path / "state"), base_url="http://127.0.0.1:8765")


def _saved(client, repo):
    sid = client.post("/api/analyze", json={"repo_path": str(repo)}).json()["session_id"]
    client.post(f"/api/sessions/{sid}/generate", json={})
    return client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).json()["run_id"]


def _events(state_dir, name):
    lines = (state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [e for e in map(json.loads, lines) if e.get("event") == name]


# --- the scanner and the link check see junctions, without Path.is_junction (Python 3.11) ---------------
def test_scanner_skips_linked_directories(tmp_path, monkeypatch):
    repo, outside = tmp_path / "repo", tmp_path / "outside"
    repo.mkdir(), outside.mkdir()
    (repo / "app.py").write_text("x = 1\n")
    (outside / "secret.txt").write_text("not part of the repository\n")
    _dir_link(repo / "link", outside)
    monkeypatch.delattr("pathlib.Path.is_junction", raising=False)  # as on Python 3.11
    assert is_link(repo / "link") and not is_link(repo / "app.py")
    assert scan(repo).files == ["app.py"]
    assert link_in_path(repo, "link/ci.yml") == "link"


# --- install when the repository is gone ------------------------------------------------------------------
def test_install_of_a_missing_repository_is_refused_and_audited(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    repo = repo_copy("fastapi-service")
    profile, inv = svc.analyze(str(repo))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="github-actions")), profile.root)
    shutil.rmtree(repo)
    with pytest.raises(ApprovalError, match="Cannot re-validate"):
        svc.install(run.run_id, approved_by="lead", approve=True)
    assert _events(svc.state_dir, "install_refused")
    assert svc.get_run(run.run_id).status == "candidate"


def test_install_of_a_missing_repository_returns_409_not_500(client, repo_copy):
    repo = repo_copy("react-vite")
    run_id = _saved(client, repo)
    shutil.rmtree(repo)
    r = client.post(f"/api/runs/{run_id}/install", json={"approved_by": "a", "approve": True})
    assert r.status_code == 409 and "Cannot re-validate" in r.json()["detail"]


# --- only candidates can be rejected ----------------------------------------------------------------------
def test_installed_run_cannot_be_rejected(client, repo_copy, tmp_path):
    run_id = _saved(client, repo_copy("react-vite"))
    assert client.post(f"/api/runs/{run_id}/install", json={"approved_by": "a", "approve": True}).status_code == 200
    r = client.post(f"/api/runs/{run_id}/reject", json={"user": "b", "reason": "late"})
    assert r.status_code == 409
    assert next(x for x in client.get("/api/runs").json() if x["run_id"] == run_id)["status"] == "installed"
    assert not _events(tmp_path / "state", "candidate_rejected")


def test_candidate_can_still_be_rejected(client, repo_copy):
    run_id = _saved(client, repo_copy("react-vite"))
    r = client.post(f"/api/runs/{run_id}/reject", json={"user": "b", "reason": "no"})
    assert r.status_code == 200 and r.json()["status"] == "rejected"


# --- the pull-request route passes the overwrite approval through -----------------------------------------
@pytest.mark.parametrize("approved", [True, False])
def test_pull_request_route_passes_overwrite_approval(client, repo_copy, monkeypatch, approved):
    seen = {}

    def fake(self, svc, run_id, **kwargs):
        seen.update(kwargs)
        return {"pull_request": {"url": "demo"}}

    monkeypatch.setattr(Integrations, "create_pull_request", fake)
    run_id = _saved(client, repo_copy("existing-pipeline"))
    body = {"approved_by": "a", "approve": True, "owner": "o", "repo": "r"}
    if approved:
        body["overwrite_existing_approved"] = True
    assert client.post(f"/api/runs/{run_id}/pull-request", json=body).status_code == 200
    assert seen["overwrite_existing_approved"] is approved


# --- provider lint after the candidate was saved -----------------------------------------------------------
def _scripted_lint(monkeypatch, *statuses):
    from cicd_agent import provider_lint
    from cicd_agent.providers.base import Issue
    queue = list(statuses)

    def fake(provider_id, content, **kw):
        status = queue.pop(0)
        issues = [Issue(severity="error", category="schema", rule="provider-lint", message="rejected")] \
            if status == "FAILED" else []
        return provider_lint.LintResult(status=status, tool="demo linter", detail=status.lower(), issues=issues)

    monkeypatch.setattr(provider_lint, "lint", fake)


def _lint(client, sid):
    r = client.post(f"/api/sessions/{sid}/provider-lint", json={"confirm_send": True})
    assert r.status_code == 200, r.text
    return r.json()


def _session_with_saved_run(client, repo):
    sid = client.post("/api/analyze", json={"repo_path": str(repo)}).json()["session_id"]
    client.post(f"/api/sessions/{sid}/generate", json={"provider": "gitlab-ci"})
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).json()["run_id"]
    return sid, run_id


def test_failed_lint_after_save_blocks_install(client, repo_copy, monkeypatch, tmp_path):
    _scripted_lint(monkeypatch, "FAILED", "PASSED")
    repo = repo_copy("fastapi-service")
    sid, run_id = _session_with_saved_run(client, repo)
    out = _lint(client, sid)
    assert out["validation"]["status"] == "INVALID" and out["run"]["provider_lint"] == "FAILED"
    r = client.post(f"/api/runs/{run_id}/install", json={"approved_by": "a", "approve": True})
    assert r.status_code == 409 and "linter rejected" in r.json()["detail"]
    assert not (repo / ".gitlab-ci.yml").exists()
    assert _events(tmp_path / "state", "install_refused")[-1]["reason"] == "provider linter rejected the candidate"
    # (The pull-request refusal is covered by test_failed_lint_blocks_pull_request_in_the_integration.)
    # A later PASSED lint of the same content does not undo the provider's rejection.
    assert _lint(client, sid)["run"]["provider_lint"] == "FAILED"


def test_failed_lint_blocks_pull_request_in_the_integration(tmp_path, repo_copy):
    from cicd_agent.integrations import Integrations
    from cicd_agent.provider_lint import LintResult
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    res = svc.generate(profile, inv, Requirements(provider="github-actions"))
    run = svc.save_candidate(res, profile.root)
    svc.record_provider_lint(run.run_id, res.pipeline.content, LintResult(status="FAILED", tool="t", detail="x"))

    class GitHubStub:
        name = "github"

    integ = Integrations(source_control=GitHubStub())
    with pytest.raises(ApprovalError, match="linter rejected"):
        integ.create_pull_request(svc, run.run_id, approved_by="a", approve=True, owner="o", repo="r")
    assert _events(svc.state_dir, "pull_request_refused")[-1]["reason"] == "provider linter rejected the candidate"


def test_passed_or_not_executed_lint_after_save_still_allows_install(client, repo_copy, monkeypatch):
    _scripted_lint(monkeypatch, "NOT EXECUTED", "PASSED")
    sid, run_id = _session_with_saved_run(client, repo_copy("fastapi-service"))
    assert _lint(client, sid)["run"]["provider_lint"] is None
    assert _lint(client, sid)["run"]["provider_lint"] == "PASSED"
    assert client.post(f"/api/runs/{run_id}/install", json={"approved_by": "a", "approve": True}).status_code == 200


def test_repeated_lint_does_not_stack_issues(client, repo_copy, monkeypatch):
    _scripted_lint(monkeypatch, "FAILED", "FAILED")
    sid = client.post("/api/analyze", json={"repo_path": str(repo_copy("fastapi-service"))}).json()["session_id"]
    client.post(f"/api/sessions/{sid}/generate", json={"provider": "gitlab-ci"})
    first, second = _lint(client, sid)["validation"]["issues"], _lint(client, sid)["validation"]["issues"]
    assert first == second and sum(i["rule"] == "provider-lint" for i in second) == 1


# --- corrections drop the previously generated pipeline -----------------------------------------------------
def test_corrections_require_generating_again(client, repo_copy):
    sid = client.post("/api/analyze", json={"repo_path": str(repo_copy("react-vite"))}).json()["session_id"]
    before = client.post(f"/api/sessions/{sid}/generate", json={}).json()["pipeline"]["content"]
    client.post(f"/api/sessions/{sid}/corrections", json={"corrections": [
        {"component": "web", "field": "runtime_version", "value": "22"}]})
    r = client.post(f"/api/sessions/{sid}/save", json={"user": "a"})
    assert r.status_code == 400 and "Generate a pipeline first" in r.json()["detail"]
    assert client.post(f"/api/sessions/{sid}/provider-lint", json={"confirm_send": True}).status_code == 400
    after = client.post(f"/api/sessions/{sid}/generate", json={}).json()["pipeline"]["content"]
    assert after != before and "22" in after
    assert client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).status_code == 200


# --- second review: a provider rejection follows the content ------------------------------------------------
def test_rejection_before_save_survives_a_later_lint_and_regeneration(client, repo_copy, monkeypatch):
    _scripted_lint(monkeypatch, "FAILED", "NOT EXECUTED", "PASSED")
    sid = client.post("/api/analyze", json={"repo_path": str(repo_copy("fastapi-service"))}).json()["session_id"]
    client.post(f"/api/sessions/{sid}/generate", json={"provider": "gitlab-ci"})
    assert _lint(client, sid)["validation"]["status"] == "INVALID"
    for _ in range(2):  # NOT EXECUTED, then PASSED: neither undoes the rejection
        v = _lint(client, sid)["validation"]
        assert v["status"] == "INVALID" and any(i["rule"] == "provider-rejected" for i in v["issues"])
    assert client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).status_code == 409
    # The generator is deterministic: generating the same inputs again yields the rejected text, still INVALID.
    gen = client.post(f"/api/sessions/{sid}/generate", json={"provider": "gitlab-ci"}).json()
    assert gen["validation"]["status"] == "INVALID"
    assert client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).status_code == 409


def test_rejection_blocks_every_saved_run_with_that_content(client, repo_copy, monkeypatch, tmp_path):
    _scripted_lint(monkeypatch, "FAILED")
    repo = repo_copy("fastapi-service")
    sid = client.post("/api/analyze", json={"repo_path": str(repo)}).json()["session_id"]
    client.post(f"/api/sessions/{sid}/generate", json={"provider": "gitlab-ci"})
    run_a = client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).json()["run_id"]
    other = client.post("/api/analyze", json={"repo_path": str(repo)}).json()["session_id"]  # e.g. another tab
    client.post(f"/api/sessions/{other}/generate", json={"provider": "gitlab-ci"})
    run_b = client.post(f"/api/sessions/{other}/save", json={"user": "a"}).json()["run_id"]
    assert _lint(client, other)["run"]["run_id"] == run_b
    r = client.post(f"/api/runs/{run_a}/install", json={"approved_by": "a", "approve": True})
    assert r.status_code == 409 and "linter rejected" in r.json()["detail"]
    assert not (repo / ".gitlab-ci.yml").exists()


def test_rejection_blocks_pull_requests_for_other_runs_too(tmp_path, repo_copy):
    from cicd_agent.integrations import Integrations
    from cicd_agent.provider_lint import LintResult
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    res = svc.generate(profile, inv, Requirements(provider="github-actions"))
    run = svc.save_candidate(res, profile.root)
    svc._record_rejection(res.pipeline.content, "github-actions", "t")  # e.g. linted later from the CLI
    assert svc.get_run(run.run_id).provider_lint is None

    class GitHubStub:
        name = "github"

    with pytest.raises(ApprovalError, match="linter rejected"):
        Integrations(source_control=GitHubStub()).create_pull_request(
            svc, run.run_id, approved_by="a", approve=True, owner="o", repo="r")


# --- second review: the session store under concurrent requests ----------------------------------------------
def test_session_store_survives_concurrent_use():
    """Hammers add/get from several threads with sessions expiring constantly. (Races are timing-dependent,
    so this cannot prove their absence; it guards against the lock being removed.)"""
    import itertools
    import threading
    from cicd_agent.api import SessionStore
    ticks = itertools.count()
    store = SessionStore(max_sessions=50, ttl_seconds=3, clock=lambda: next(ticks))
    errors = []

    def worker(n):
        try:
            for i in range(3000):
                store.add(f"{n}-{i}", {})
                store.get(f"{n}-{i - 1}")
        except Exception as e:  # noqa: BLE001 - any error is the failure
            errors.append(repr(e))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors and len(store) <= 50
    assert isinstance(store._lock, type(threading.Lock()))


# --- second review: the linter closes HTTP clients it creates -----------------------------------------------
@pytest.mark.parametrize("provider,env,body", [
    ("gitlab-ci", {"GITLAB_TOKEN": "t", "GITLAB_LINT_PROJECT": "g/p", "GITLAB_URL": "https://gitlab.example"},
     {"json": {"valid": True, "errors": [], "warnings": []}}),
    ("jenkins", {"JENKINS_URL": "https://jenkins.example", "JENKINS_USER": "u", "JENKINS_API_TOKEN": "t"},
     {"text": "Jenkinsfile successfully validated."}),
])
def test_linter_closes_the_http_client_it_created(monkeypatch, provider, env, body):
    import httpx
    from cicd_agent import provider_lint
    created = []
    real = httpx.Client

    def factory(**kw):
        c = real(transport=httpx.MockTransport(lambda q: httpx.Response(200, **body)))
        created.append(c)
        return c

    monkeypatch.setattr(provider_lint.httpx, "Client", factory)
    content = "pipeline { agent any\n stages { stage('a') { steps { echo 'a' } } } }\n" \
        if provider == "jenkins" else "test:\n  script: [echo hi]\n"
    assert provider_lint.lint(provider, content, env=env).status == "PASSED"
    assert len(created) == 1 and created[0].is_closed
