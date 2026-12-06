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
