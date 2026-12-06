"""Regression tests for the fixes from the third code review of PR #1."""

from __future__ import annotations

import json
import threading

import pytest
from fastapi.testclient import TestClient

from cicd_agent.api import create_app
from cicd_agent.integrations import IntegrationError, Integrations, SourceControlProvider
from cicd_agent.plan import Requirements
from cicd_agent.service import AgentService, ApprovalError

TOKEN = "t" * 40


def _events(state_dir, name):
    lines = (state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [e for e in map(json.loads, lines) if e.get("event") == name]


# --- 1. project files from the repository can have any shape ----------------------------------------------
@pytest.mark.parametrize("name,text", [
    ("package.json", "[]"), ("package.json", "null"), ("package.json", '{"engines": "node>=18"}'),
    ("package.json", '{"packageManager": 1, "scripts": {"test": 5}}'), ("package.json", '{"dependencies": [1]}'),
    ("pyproject.toml", 'project = "x"'), ("pyproject.toml", "[project]\ndependencies = 5\nrequires-python = 3"),
    ("pyproject.toml", "[tool]\npoetry = 5"), ("docker-compose.yml", "services: [db]"),
    ("docker-compose.yml", "services: {db: postgres}"), (".github/workflows/ci.yml", "on: push\njobs: [a]"),
])
def test_unexpected_project_file_shapes_do_not_crash_analysis_or_generation(tmp_path, name, text):
    repo = tmp_path / "repo"
    (repo / name).parent.mkdir(parents=True)
    (repo / name).write_text(text, encoding="utf-8")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    for provider in ("github-actions", "jenkins"):
        svc.generate(profile, inv, Requirements(provider=provider))


def test_package_json_that_is_not_an_object_is_reported(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package.json").write_text("[]", encoding="utf-8")
    profile, _ = AgentService(tmp_path / "state").analyze(str(repo))
    assert any("not a valid JSON object" in w for c in profile.components for w in c.warnings)


# --- 2. Jenkins: any command text survives Groovy quoting ----------------------------------------------------
@pytest.mark.parametrize("command", [
    "npm test -- --grep 'unit'", "echo '''x'''", "'", "x'''", "trailing backslash \\", "back\\'q",
    "it's\nmultiline", "\"double\" and 'single'",
])
def test_groovy_triple_quoting_round_trips(command):
    from cicd_agent.providers.jenkins.groovy import literals, q3
    lits = literals("sh label: 'x', script: " + q3(command))
    assert len(lits) == 2 and lits[1][0] == command


# --- 3. YAML merge keys ----------------------------------------------------------------------------------------
def test_merge_key_override_is_valid_but_real_duplicates_are_not():
    from cicd_agent.yamlutil import DuplicateKeyError, strict_load
    doc = strict_load(".base: &base {image: a, script: [x]}\njob:\n  <<: *base\n  script: [y]\n")
    assert doc["job"] == {"image": "a", "script": ["y"]}
    with pytest.raises(DuplicateKeyError):
        strict_load("a: &a {x: 1}\nc:\n  <<: *a\n  x: 2\n  x: 3\n")


def test_existing_gitlab_pipeline_with_merge_override_validates():
    from cicd_agent.validator import validate
    text = (".base: &base\n  image: python:3.12\n  script: [echo base]\n"
            "test:\n  <<: *base\n  script: [echo test]\n")
    assert not any(i.rule in ("yaml-syntax", "duplicate-key") or "Duplicate key" in i.message
                   for i in validate(text, provider_id="gitlab-ci").issues)


# --- 4. one install per run, even when two requests race --------------------------------------------------------
def test_concurrent_installs_of_one_run_install_once_and_keep_the_original_backup(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    repo = repo_copy("existing-pipeline")
    original = (repo / ".github/workflows/ci.yml").read_text()
    profile, inv = svc.analyze(str(repo))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="github-actions")), profile.root)
    outcomes, start = [], threading.Barrier(2)

    def attempt():
        start.wait()
        try:
            svc.install(run.run_id, approved_by="lead", approve=True, overwrite_existing_approved=True)
            outcomes.append("installed")
        except ApprovalError as e:
            outcomes.append(str(e))

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count("installed") == 1 and any("already installed" in o for o in outcomes)
    backup = svc.state_dir / "backups" / run.run_id / run.output_path
    assert backup.read_text() == original
    assert len(_events(svc.state_dir, "candidate_installed")) == 1


# --- 5. API token ------------------------------------------------------------------------------------------------
@pytest.fixture
def token_client(tmp_path, monkeypatch):
    monkeypatch.setenv("CICD_AGENT_API_TOKEN", TOKEN)
    monkeypatch.setenv("CICD_AGENT_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.delenv("CICD_AGENT_ALLOWED_HOSTS", raising=False)
    return TestClient(create_app(tmp_path / "state"), base_url="http://127.0.0.1:8765")


def test_api_requires_the_token_when_configured(token_client):
    assert token_client.get("/api/options").status_code == 401
    assert token_client.get("/api/options", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert token_client.get("/api/options", headers={"Authorization": f"Bearer {TOKEN}x"}).status_code == 401
    assert token_client.get("/api/options", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    r = token_client.post("/api/runs/20250101T000000Z-abcdef12/install", json={"approved_by": "a", "approve": True})
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert token_client.get("/").status_code == 200  # the static UI holds no data


def test_spoofed_host_header_does_not_bypass_the_token(token_client):
    r = token_client.get("/api/runs", headers={"Host": "localhost"})
    assert r.status_code == 401


def test_short_token_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("CICD_AGENT_API_TOKEN", "short")
    with pytest.raises(ValueError, match="at least 32"):
        create_app(tmp_path / "state")


def test_serve_refuses_a_network_interface_without_a_token(monkeypatch, capsys, tmp_path):
    from cicd_agent.cli import main
    monkeypatch.delenv("CICD_AGENT_API_TOKEN", raising=False)
    assert main(["--state-dir", str(tmp_path / "s"), "serve", "--host", "0.0.0.0"]) == 2
    assert "refusing to serve on a non-loopback interface" in capsys.readouterr().err


# --- 6 + 7. pull requests: unique branch per attempt; unexpected responses are 502, not "Unknown run" -----------
class FlakyGitHub(SourceControlProvider):
    name = "github"

    def __init__(self, responses):
        self.responses, self.branches = list(responses), []

    def create_pull_request(self, *, head_branch, **kw):
        self.branches.append(head_branch)
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def _saved_run(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    return svc, svc.save_candidate(svc.generate(profile, inv, Requirements(provider="github-actions")), profile.root)


def test_retry_after_a_failed_attempt_uses_a_new_branch(tmp_path, repo_copy):
    svc, run = _saved_run(tmp_path, repo_copy)
    scm = FlakyGitHub([IntegrationError("Could not commit (500)"), {"url": "https://example.test/pr/1"}])
    integ = Integrations(source_control=scm)
    with pytest.raises(IntegrationError):
        integ.create_pull_request(svc, run.run_id, approved_by="a", approve=True, owner="o", repo="r")
    assert integ.create_pull_request(svc, run.run_id, approved_by="a", approve=True, owner="o",
                                     repo="r")["pull_request"]["url"] == "https://example.test/pr/1"
    assert len(set(scm.branches)) == 2 and all(b.startswith(f"cicd-agent/{run.run_id}-") for b in scm.branches)
    failed = _events(svc.state_dir, "pull_request_failed")
    assert len(failed) == 1 and failed[0]["head_branch"] == scm.branches[0]


@pytest.mark.parametrize("response", [{}, {"number": 1}, None, KeyError("html_url")])
def test_unexpected_host_response_is_an_integration_error(tmp_path, repo_copy, response):
    svc, run = _saved_run(tmp_path, repo_copy)
    integ = Integrations(source_control=FlakyGitHub([response]))
    with pytest.raises(IntegrationError, match="unexpected response.*may have been created"):
        integ.create_pull_request(svc, run.run_id, approved_by="a", approve=True, owner="o", repo="r")
    assert _events(svc.state_dir, "pull_request_failed")


def test_api_reports_unexpected_response_as_502_and_unknown_run_as_404(tmp_path, repo_copy, monkeypatch):
    monkeypatch.setenv("CICD_AGENT_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.delenv("CICD_AGENT_API_TOKEN", raising=False)
    monkeypatch.delenv("CICD_AGENT_ALLOWED_HOSTS", raising=False)
    import cicd_agent.api as api_module
    monkeypatch.setattr(api_module, "build_integrations",
                        lambda: Integrations(source_control=FlakyGitHub([KeyError("html_url")])))
    client = TestClient(create_app(tmp_path / "state"), base_url="http://127.0.0.1:8765")
    sid = client.post("/api/analyze", json={"repo_path": str(repo_copy("fastapi-service"))}).json()["session_id"]
    client.post(f"/api/sessions/{sid}/generate", json={})
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).json()["run_id"]
    body = {"approved_by": "a", "approve": True, "owner": "o", "repo": "r"}
    r = client.post(f"/api/runs/{run_id}/pull-request", json=body)
    assert r.status_code == 502 and "unexpected response" in r.json()["detail"]
    r = client.post("/api/runs/20250101T000000Z-00000000/pull-request", json=body)
    assert r.status_code == 404 and r.json()["detail"] == "Unknown run"


# --- 8. secret scan ------------------------------------------------------------------------------------------------
def test_literal_secret_next_to_a_secret_reference_is_found():
    from cicd_agent.secret_patterns import scan_text
    line = 'curl -H "PRIVATE-TOKEN: glpat-abcdefghijklmnopqrstuvwx" -u ${{ secrets.USER }} x'
    assert "gitlab-token" in {h.rule for h in scan_text(line)}
    assert not scan_text("password: ${{ secrets.DB_PASSWORD }} ${{ secrets.OTHER }}")


# --- 9. validators never crash on malformed input -----------------------------------------------------------------
@pytest.mark.parametrize("provider,text", [
    ("gitlab-ci", "test:\n  script: [python -m pip install -r]\n"),
    ("gitlab-ci", "stages: 5\njob: {script: 5}\n"),
    ("gitlab-ci", "job: {needs: 5, script: [echo]}\n"),
])
def test_malformed_pipelines_are_reported_not_crashed(repo_copy, provider, text):
    from cicd_agent.scanner import scan
    from cicd_agent.validator import validate
    report = validate(text, provider_id=provider, inventory=scan(repo_copy("fastapi-service")))
    assert report.status == "INVALID"


# --- 10. file limit ---------------------------------------------------------------------------------------------
def test_file_limit_allows_exactly_the_maximum(tmp_path):
    from cicd_agent.scanner import ScanError, scan
    for i in range(5):
        (tmp_path / f"f{i}.txt").write_text("x")
    assert len(scan(tmp_path, max_files=5).files) == 5
    with pytest.raises(ScanError, match="exceeds 4 files"):
        scan(tmp_path, max_files=4)
