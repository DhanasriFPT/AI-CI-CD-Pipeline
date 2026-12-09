"""Repositories given as HTTPS URLs: parsing, the hardened git clone command, and the analyze -> PR flow.

Cloning is replaced by a copy of a fixture (no network). A real clone of a public repository runs only with
CICD_AGENT_NETWORK_TESTS=1.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cicd_agent import remote
from cicd_agent.api import create_app
from cicd_agent.remote import RemoteError, RemoteRepo, git_command, looks_remote, parse_remote
from cicd_agent.service import AgentService, ApprovalError
from tests.conftest import FIXTURES


@pytest.mark.parametrize("text,expected", [
    ("https://github.com/Owner/my-repo", ("github.com", "github", "Owner", "my-repo", None)),
    ("https://github.com/Owner/my-repo.git", ("github.com", "github", "Owner", "my-repo", None)),
    ("https://github.com/Owner/my-repo/", ("github.com", "github", "Owner", "my-repo", None)),
    ("github.com/Owner/my-repo", ("github.com", "github", "Owner", "my-repo", None)),
    ("  https://GitHub.com/Owner/my.repo  ", ("github.com", "github", "Owner", "my.repo", None)),
    ("https://github.com/o/r/tree/feature/x", ("github.com", "github", "o", "r", "feature/x")),
    ("https://gitlab.com/group/sub/proj", ("gitlab.com", "gitlab", "group/sub", "proj", None)),
    ("https://gitlab.com/group/proj/-/tree/dev", ("gitlab.com", "gitlab", "group", "proj", "dev")),
    ("https://bitbucket.org/ws/repo/src/main", ("bitbucket.org", "bitbucket", "ws", "repo", "main")),
])
def test_parse_accepts(text, expected):
    r = parse_remote(text)
    assert (r.host, r.scm, r.owner, r.repo, r.ref) == expected
    assert r.clone_url == f"https://{r.host}/{r.owner}/{r.repo}.git"


@pytest.mark.parametrize("text,needle", [
    ("http://github.com/o/r", "https"),
    ("git@github.com:o/r.git", "SSH"),
    ("ssh://git@github.com/o/r", "https"),
    ("file:///C:/repo", "https"),
    ("https://user:tok3n@github.com/o/r", "token"),
    ("https://tok3n@github.com/o/r", "token"),
    ("https://github.com:8443/o/r", "port"),
    ("https://github.com/o/r?x=1", "query"),
    ("https://evil.example/o/r", "not supported"),
    ("https://github.com.evil.example/o/r", "not supported"),
    ("https://github.com/o", "Expected"),
    ("https://github.com/o/r/blob/main/x.py", "/tree/"),
    ("https://github.com/-o/r", "not a valid"),
    ("https://github.com/o/%2e%2e", "not a valid"),
    ("https://github.com/o/r/tree/-upload-pack=x", "not a valid branch"),
    ("https://github.com/o/r/tree/a/../b", "not a valid branch"),
])
def test_parse_rejects(text, needle):
    with pytest.raises(RemoteError, match=needle):
        parse_remote(text)


def test_extra_hosts(monkeypatch):
    monkeypatch.setenv("CICD_AGENT_GIT_HOSTS", "git.example.com=gitlab, bad=svn")
    assert parse_remote("https://git.example.com/g/p").scm == "gitlab"
    with pytest.raises(RemoteError):
        parse_remote("https://bad/o/r")


def test_looks_remote():
    assert looks_remote("https://github.com/o/r") and looks_remote("git@github.com:o/r") \
        and looks_remote("github.com/o/r")
    assert not looks_remote(r"C:\repos\app") and not looks_remote("/home/me/app") and not looks_remote("app")


def test_git_command_is_hardened(tmp_path, monkeypatch):
    monkeypatch.delenv("CICD_AGENT_GIT_CREDENTIALS", raising=False)
    cmd = git_command(parse_remote("https://github.com/o/r/tree/dev"), tmp_path / "r", tmp_path / "hooks")
    joined = " ".join(cmd)
    for c in ("protocol.allow=never", "protocol.https.allow=always", "core.symlinks=false",
              f"core.hooksPath={tmp_path / 'hooks'}", "credential.helper="):
        assert ["-c", c] == cmd[cmd.index(c) - 1:cmd.index(c) + 1]
    assert "--depth 1" in joined and "--no-recurse-submodules" in joined and "--branch dev" in joined
    assert cmd[-3:] == ["--", "https://github.com/o/r.git", str(tmp_path / "r")]  # URL cannot be an option
    monkeypatch.setenv("CICD_AGENT_GIT_CREDENTIALS", "1")
    assert "credential.helper=" not in git_command(parse_remote("https://github.com/o/r"), tmp_path, tmp_path)


def test_git_env_disables_prompts(monkeypatch):
    monkeypatch.setenv("GIT_DIR", "/elsewhere")
    env = remote._git_env()
    assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GCM_INTERACTIVE"] == "never"
    assert env["GIT_LFS_SKIP_SMUDGE"] == "1" and "GIT_DIR" not in env


def _fake_git(fixture: str, calls: list):
    def run(cmd, **kw):
        calls.append((cmd, kw))
        shutil.copytree(FIXTURES / fixture, cmd[-1])
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return run


def test_clone_replaces_previous_clone(tmp_path, monkeypatch):
    calls: list = []
    monkeypatch.setattr(remote.subprocess, "run", _fake_git("react-vite", calls))
    r = parse_remote("https://github.com/o/app")
    first = remote.clone(r, tmp_path)
    (first / "stale.txt").write_text("old")
    second = remote.clone(r, tmp_path)
    assert first == second and second.name == "app" and not (second / "stale.txt").exists()
    assert (second / "package.json").exists()
    assert calls[0][1]["stdin"] == subprocess.DEVNULL and calls[0][1]["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert not [p for p in (tmp_path / "clones").iterdir() if p.name.startswith(".tmp-")]


def test_clone_failure_message(tmp_path, monkeypatch):
    def fail(cmd, **kw):
        return subprocess.CompletedProcess(cmd, 128, "", "fatal: could not read Username for "
                                           "'https://github.com': terminal prompts disabled\n")
    monkeypatch.setattr(remote.subprocess, "run", fail)
    with pytest.raises(RemoteError, match="does not exist or is private"):
        remote.clone(parse_remote("https://github.com/o/private"), tmp_path)
    assert not [p for p in (tmp_path / "clones").iterdir() if p.name.startswith(".tmp-")]


def test_clone_timeout(tmp_path, monkeypatch):
    def slow(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])
    monkeypatch.setattr(remote.subprocess, "run", slow)
    with pytest.raises(RemoteError, match="longer than 7 s"):
        remote.clone(parse_remote("https://github.com/o/r"), tmp_path, timeout=7)


def test_service_url_flow_refuses_install(tmp_path, monkeypatch):
    monkeypatch.setattr(remote.subprocess, "run", _fake_git("react-vite", []))
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze("https://github.com/Owner/react-vite", user="alice")
    assert profile.name == "react-vite" and profile.components
    assert profile.source["url"] == "https://github.com/Owner/react-vite" and profile.source["scm"] == "github"
    assert Path(profile.root).is_relative_to((tmp_path / "state" / "clones").resolve())
    from cicd_agent.plan import Requirements
    res = svc.generate(profile, inv, Requirements(), user="alice")
    run = svc.save_candidate(res, profile.root, user="alice", source_url=profile.source["url"])
    assert run.source_url == profile.source["url"]
    with pytest.raises(ApprovalError, match="pull request instead"):
        svc.install(run.run_id, approved_by="alice", approve=True)
    events = [e["event"] for e in svc.audit.entries()]
    assert "repository_cloned" in events and "install_refused" in events


def test_service_audits_clone_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(remote.subprocess, "run",
                        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 128, "", "fatal: repository not found"))
    svc = AgentService(tmp_path / "state")
    with pytest.raises(RemoteError):
        svc.analyze("https://github.com/o/missing")
    assert [e for e in svc.audit.entries() if e["event"] == "repository_clone_failed"]


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CICD_AGENT_ALLOWED_ROOTS", str(tmp_path / "allowed"))
    monkeypatch.delenv("CICD_AGENT_API_TOKEN", raising=False)
    monkeypatch.delenv("CICD_AGENT_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    return TestClient(create_app(tmp_path / "state"), base_url="http://127.0.0.1:8765")


def test_api_analyzes_url_outside_allowed_roots(client, monkeypatch):
    monkeypatch.setattr(remote.subprocess, "run", _fake_git("react-vite", []))
    r = client.post("/api/analyze", json={"repo_path": "https://github.com/Owner/react-vite", "user": "a"})
    assert r.status_code == 200, r.text
    assert r.json()["profile"]["source"]["owner"] == "Owner"
    sid = r.json()["session_id"]
    assert client.post(f"/api/sessions/{sid}/generate", json={}).status_code == 200
    run = client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).json()
    assert run["source_url"] == "https://github.com/Owner/react-vite"
    r = client.post(f"/api/runs/{run['run_id']}/install", json={"approved_by": "a", "approve": True})
    assert r.status_code == 409 and "pull request" in r.text


@pytest.mark.parametrize("url", ["https://evil.example/o/r", "https://t0ken@github.com/o/r", "git@github.com:o/r"])
def test_api_rejects_bad_urls(client, url):
    r = client.post("/api/analyze", json={"repo_path": url})
    assert r.status_code == 400 and "t0ken" not in r.text


def test_local_paths_still_restricted(client):
    assert client.post("/api/analyze", json={"repo_path": str(FIXTURES / "react-vite")}).status_code == 403


@pytest.mark.skipif(os.environ.get("CICD_AGENT_NETWORK_TESTS") != "1", reason="network: set CICD_AGENT_NETWORK_TESTS=1")
def test_real_public_clone(tmp_path):
    path = remote.clone(RemoteRepo(host="github.com", scm="github", owner="octocat", repo="Hello-World"), tmp_path)
    assert (path / "README").exists() and not (path / ".git" / "hooks" / "post-checkout").exists()
