"""Integration adapters exercised against MOCKED HTTP transports (httpx.MockTransport).

These tests verify request construction, permission checks and safety rules.
They do NOT contact GitHub, GitLab, Bitbucket, Jira or Slack; no live integration is claimed.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from cicd_agent.integrations import (BitbucketSourceControl, GitHubSourceControl, GitLabSourceControl,
                                     IntegrationError, Integrations, build_integrations,
                                     JiraWorkTracker,
                                     SlackNotifier, extract_issue_key, jira_comment)
from cicd_agent.plan import Requirements
from cicd_agent.service import AgentService, ApprovalError

pytestmark = pytest.mark.integration


def test_issue_key_extraction():
    assert extract_issue_key(None, "feature/proj-42-add-ci") == "PROJ-42"
    assert extract_issue_key("OPS-7", "feature/proj-42") == "OPS-7"
    assert extract_issue_key("no key here") is None


class GitHubFake:
    def __init__(self, existing: bool = False):
        self.calls: list[tuple[str, str, dict | None]] = []
        self.existing = existing

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, request.url.path, body))
        p = request.url.path
        if p.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "b" * 40}})
        if "/contents/" in p and request.method == "GET":
            return httpx.Response(200, json={"sha": "c" * 40}) if self.existing else httpx.Response(404)
        if p.endswith("/git/refs"):
            return httpx.Response(201, json={})
        if "/contents/" in p and request.method == "PUT":
            return httpx.Response(201, json={})
        if p.endswith("/pulls"):
            return httpx.Response(201, json={"number": 7, "html_url": "https://github.example/o/r/pull/7"})
        return httpx.Response(500)


def test_github_creates_draft_pr_on_new_branch():
    fake = GitHubFake()
    gh = GitHubSourceControl("t0k", client=httpx.Client(transport=httpx.MockTransport(fake)))
    pr = gh.create_pull_request(owner="o", repo="r", base_branch="main", head_branch="cicd-agent/x",
                                path=".github/workflows/ci.yml", content="on: push\n", title="t", body="b")
    assert pr["draft"] is True and pr["number"] == 7
    methods = [(m, p.split("/repos/o/r")[-1]) for m, p, _ in fake.calls]
    assert ("POST", "/git/refs") in methods
    put = next(b for m, p, b in fake.calls if m == "PUT")
    assert put["branch"] == "cicd-agent/x"  # never the base branch
    assert next(b for m, p, b in fake.calls if p.endswith("/pulls"))["draft"] is True


def test_github_refuses_to_overwrite_existing_without_approval():
    gh = GitHubSourceControl("t0k", client=httpx.Client(transport=httpx.MockTransport(GitHubFake(existing=True))))
    with pytest.raises(IntegrationError, match="overwrite was not approved"):
        gh.create_pull_request(owner="o", repo="r", base_branch="main", head_branch="h", path="p", content="x",
                               title="t", body="b")


class JiraFake:
    def __init__(self, can_comment=True, can_edit=True):
        self.calls = []
        self.perms = {"ADD_COMMENTS": can_comment, "EDIT_ISSUES": can_edit, "BROWSE_PROJECTS": True}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path, request.content))
        p = request.url.path
        if p.endswith("/mypermissions"):
            return httpx.Response(200, json={"permissions": {k: {"havePermission": v} for k, v in self.perms.items()}})
        if p.endswith("/comment"):
            return httpx.Response(201, json={"id": "100"})
        if request.method == "GET" and "/issue/" in p:
            return httpx.Response(200, json={"fields": {"summary": "Add CI", "status": {"name": "In Progress"},
                                                        "customfield_1": {"type": "doc", "content": [
                                                            {"type": "paragraph", "content": [
                                                                {"type": "text", "text": "Tests run on PRs"}]}]}}})
        if request.method == "PUT":
            return httpx.Response(204)
        return httpx.Response(500)


def jira(fake, **kw):
    return JiraWorkTracker("https://jira.example", "bot@example.invalid", "tkn", acceptance_field="customfield_1",
                           client=httpx.Client(transport=httpx.MockTransport(fake)), **kw)


def test_jira_reads_issue_and_comments():
    fake = JiraFake()
    j = jira(fake, status_field="customfield_2")
    issue = j.get_issue("PROJ-1")
    assert issue["summary"] == "Add CI" and issue["acceptance_criteria"] == "Tests run on PRs"
    assert j.add_comment("PROJ-1", "CI/CD Pipeline Generated\n\nNo deployment was executed.")["id"] == "100"
    assert j.update_status_field("PROJ-1", "Pipeline proposed")["updated"] is True
    assert not any("transitions" in p for _, p, _ in fake.calls)
    assert not hasattr(j, "transition")


def test_jira_respects_permissions():
    j = jira(JiraFake(can_comment=False, can_edit=False), status_field="customfield_2")
    with pytest.raises(IntegrationError, match="may not comment"):
        j.add_comment("PROJ-1", "x")
    with pytest.raises(IntegrationError, match="may not edit"):
        j.update_status_field("PROJ-1", "x")


def test_jira_status_field_not_configured():
    assert jira(JiraFake()).update_status_field("PROJ-1", "x")["updated"] is False


def test_jira_comment_format():
    text = jira_comment(repository="r", provider="GitHub Actions", stack=["frontend", "backend"],
                        checks=["Lint"], validation="PASSED WITH WARNINGS", warnings=["w1"],
                        generated_file=".github/workflows/ci.yml")
    assert text.startswith("CI/CD Pipeline Generated") and text.endswith("No deployment was executed. "
                                                                         "The pipeline has not been run.")


def test_slack_notifier():
    sent = []
    slack = SlackNotifier("https://hooks.example/x", client=httpx.Client(transport=httpx.MockTransport(
        lambda r: (sent.append(json.loads(r.content)), httpx.Response(200))[1])))
    assert slack.notify("hello")["sent"] and sent == [{"text": "hello"}]


def test_pr_flow_with_jira_and_slack(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("react-vite")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements()), profile.root, jira_issue="PROJ-9")
    jfake = JiraFake()
    slack_sent = []
    integ = Integrations(
        source_control=GitHubSourceControl("t", client=httpx.Client(transport=httpx.MockTransport(GitHubFake()))),
        work_tracker=jira(jfake),
        notifier=SlackNotifier("https://hooks.example/x", client=httpx.Client(transport=httpx.MockTransport(
            lambda r: (slack_sent.append(1), httpx.Response(200))[1]))))
    with pytest.raises(ApprovalError):
        integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=False, owner="o", repo="r")
    out = integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert out["pull_request"]["draft"] and out["jira"]["comment"]["id"] == "100" and slack_sent
    comment = next(c for m, p, c in jfake.calls if p.endswith("/comment"))
    assert b"No deployment was executed" in comment
    assert {"pull_request_created", "jira_updated"} <= {e["event"] for e in svc.audit.entries()}
    assert "t0k" not in (tmp_path / "state" / "audit.jsonl").read_text()


class GitLabFake:
    def __init__(self, existing: bool = False):
        self.calls: list[tuple[str, str, dict | None, dict]] = []
        self.existing = existing

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        # raw_path keeps the URL-encoded project id (group%2Fproject)
        p = request.url.raw_path.decode().split("?")[0]
        self.calls.append((request.method, p, body, dict(request.headers)))
        if request.method == "GET" and "/repository/branches/" in p:
            return httpx.Response(200, json={"name": "main", "commit": {"id": "b" * 40}})
        if request.method == "GET" and "/repository/files/" in p:
            return httpx.Response(200, json={"last_commit_id": "c" * 40}) if self.existing else httpx.Response(404)
        if request.method == "POST" and p.endswith("/repository/branches"):
            return httpx.Response(201, json={})
        if request.method == "POST" and p.endswith("/repository/commits"):
            return httpx.Response(201, json={"id": "d" * 40})
        if request.method == "POST" and p.endswith("/merge_requests"):
            return httpx.Response(201, json={"iid": 3, "web_url": "https://gitlab.example/g/p/-/merge_requests/3"})
        return httpx.Response(500)


def gitlab(fake):
    return GitLabSourceControl("gl-t0k", "https://gitlab.example", client=httpx.Client(transport=httpx.MockTransport(fake)))


def test_gitlab_creates_draft_mr_on_new_branch():
    fake = GitLabFake()
    mr = gitlab(fake).create_pull_request(owner="group/sub", repo="proj", base_branch="main",
                                          head_branch="cicd-agent/x", path=".gitlab-ci.yml", content="a: 1\n",
                                          title="t", body="b")
    assert mr == {"number": 3, "url": "https://gitlab.example/g/p/-/merge_requests/3", "head_branch": "cicd-agent/x",
                  "draft": True, "overwrote_existing": False}
    assert all(p.startswith("/api/v4/projects/group%2Fsub%2Fproj/") for _, p, _, _ in fake.calls)
    assert all(h["private-token"] == "gl-t0k" for *_, h in fake.calls)
    commit = next(b for m, p, b, _ in fake.calls if p.endswith("/repository/commits"))
    assert commit["branch"] == "cicd-agent/x" and commit["actions"][0]["action"] == "create"
    mr_req = next(b for m, p, b, _ in fake.calls if p.endswith("/merge_requests"))
    assert mr_req["title"].startswith("Draft: ") and mr_req["target_branch"] == "main"
    assert mr_req["source_branch"] == "cicd-agent/x"
    # Nothing is ever written to the target branch.
    assert all((b or {}).get("branch") != "main" for m, p, b, _ in fake.calls if m == "POST")


def test_gitlab_refuses_overwrite_without_approval_and_locks_update():
    with pytest.raises(IntegrationError, match="overwrite was not approved"):
        gitlab(GitLabFake(existing=True)).create_pull_request(
            owner="g", repo="p", base_branch="main", head_branch="h", path=".gitlab-ci.yml", content="x",
            title="t", body="b")
    fake = GitLabFake(existing=True)
    mr = gitlab(fake).create_pull_request(owner="g", repo="p", base_branch="main", head_branch="h",
                                          path=".gitlab-ci.yml", content="x", title="t", body="b",
                                          overwrite_existing_approved=True)
    action = next(b for m, p, b, _ in fake.calls if p.endswith("/repository/commits"))["actions"][0]
    assert mr["overwrote_existing"] and action["action"] == "update" and action["last_commit_id"] == "c" * 40


def test_gitlab_missing_base_branch():
    gl = GitLabSourceControl("t", client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))))
    with pytest.raises(IntegrationError, match="not found"):
        gl.create_pull_request(owner="g", repo="p", base_branch="main", head_branch="h", path="f", content="x",
                               title="t", body="b")


def test_mr_flow_routes_gitlab_runs_to_gitlab(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="gitlab-ci")), profile.root,
                             jira_issue="PROJ-9")
    gh_fake, gl_fake, jfake = GitHubFake(), GitLabFake(), JiraFake()
    only_github = Integrations(source_control=GitHubSourceControl(
        "t", client=httpx.Client(transport=httpx.MockTransport(gh_fake))))
    with pytest.raises(IntegrationError, match="GITLAB_TOKEN"):
        only_github.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="g", repo="p")
    assert not gh_fake.calls, "a GitLab candidate must never be sent to GitHub"
    integ = Integrations(source_control=only_github.source_control, gitlab=gitlab(gl_fake), work_tracker=jira(jfake))
    out = integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="g", repo="p")
    assert out["pull_request"]["url"].endswith("/merge_requests/3") and not gh_fake.calls
    commit = next(b for m, p, b, _ in gl_fake.calls if p.endswith("/repository/commits"))
    assert commit["actions"][0]["file_path"] == ".gitlab-ci.yml"
    assert commit["actions"][0]["content"] == svc.candidate_content(run.run_id)
    comment = next(c for m, p, c in jfake.calls if p.endswith("/comment"))
    assert b"GitLab CI/CD" in comment and b"merge_requests/3" in comment
    audit = (tmp_path / "state" / "audit.jsonl").read_text()
    assert "gl-t0k" not in audit and '"merge request"' in audit


def test_build_integrations_gitlab_from_env():
    from cicd_agent.integrations import build_integrations
    i = build_integrations({"GITLAB_TOKEN": "x", "GITLAB_URL": "https://gitlab.example"})
    assert i.gitlab is not None and i.source_control is None and i.status()["gitlab"] == "GitLab"


def test_pr_flow_routes_jenkins_runs_to_github(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="jenkins")), profile.root,
                             jira_issue="PROJ-9")
    gh_fake, gl_fake, jfake = GitHubFake(), GitLabFake(), JiraFake()
    integ = Integrations(source_control=GitHubSourceControl(
        "t", client=httpx.Client(transport=httpx.MockTransport(gh_fake))), gitlab=gitlab(gl_fake), work_tracker=jira(jfake))
    out = integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert out["pull_request"]["draft"] and not gl_fake.calls
    put = next((p, b) for m, p, b in gh_fake.calls if m == "PUT")
    assert put[0].endswith("/contents/Jenkinsfile") and put[1]["branch"] != "main"
    comment = next(c for m, p, c in jfake.calls if p.endswith("/comment"))
    assert b"Jenkins" in comment



def test_pr_flow_routes_circleci_runs_to_github(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="circleci")), profile.root)
    gh_fake, gl_fake = GitHubFake(), GitLabFake()
    integ = Integrations(source_control=GitHubSourceControl(
        "t", client=httpx.Client(transport=httpx.MockTransport(gh_fake))), gitlab=gitlab(gl_fake))
    out = integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert out["pull_request"]["draft"] and not gl_fake.calls
    put = next((p, b) for m, p, b in gh_fake.calls if m == "PUT")
    assert put[0].endswith("/contents/.circleci/config.yml") and put[1]["branch"] != "main"


# ----------------------------------------------------------------------------- Bitbucket Cloud
class BitbucketFake:
    """Mimics the Bitbucket Cloud 2.0 endpoints the adapter uses (shapes from api.bitbucket.org/swagger.json)."""

    def __init__(self, existing: bool = False, commit_status: int = 201, draft: bool = True):
        self.calls: list[tuple[str, str, Any, dict]] = []
        self.existing, self.commit_status, self.draft = existing, commit_status, draft

    def __call__(self, request: httpx.Request) -> httpx.Response:
        ctype = request.headers.get("content-type", "")
        if "json" in ctype:
            body: Any = json.loads(request.content)
        elif "form" in ctype:
            from urllib.parse import parse_qs
            body = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        else:
            body = None
        self.calls.append((request.method, request.url.path, body, dict(request.headers)))
        p, m = request.url.path, request.method
        base = "/2.0/repositories/ws/repo"
        if m == "GET" and p == f"{base}/refs/branches/main":
            return httpx.Response(200, json={"name": "main", "target": {"hash": "a" * 40}})
        if m == "GET" and p.startswith(f"{base}/src/"):
            return httpx.Response(200, json={"path": "x"}) if self.existing else httpx.Response(404)
        if m == "POST" and p == f"{base}/refs/branches":
            return httpx.Response(201, json={"name": body["name"]})
        if m == "POST" and p == f"{base}/src":
            return httpx.Response(self.commit_status)
        if m == "POST" and p == f"{base}/pullrequests":
            return httpx.Response(201, json={"id": 12, "draft": self.draft,
                                             "links": {"html": {"href": "https://bitbucket.example/ws/repo/pull-requests/12"}}})
        return httpx.Response(500)


def bitbucket(fake, email=None):
    return BitbucketSourceControl("bb-t0k", email, "https://api.bitbucket.example/2.0",
                                  client=httpx.Client(transport=httpx.MockTransport(fake)))


def test_bitbucket_creates_draft_pr_on_new_branch_pinned_to_base_tip():
    fake = BitbucketFake()
    pr = bitbucket(fake).create_pull_request(owner="ws", repo="repo", base_branch="main", head_branch="cicd-agent/x",
                                             path="bitbucket-pipelines.yml", content="pipelines: {}\n", title="t",
                                             body="b")
    assert pr == {"number": 12, "url": "https://bitbucket.example/ws/repo/pull-requests/12",
                  "head_branch": "cicd-agent/x", "draft": True, "overwrote_existing": False}
    calls = [(m, p.removeprefix("/2.0/repositories/ws/repo")) for m, p, _, _ in fake.calls]
    assert calls == [("GET", "/refs/branches/main"), ("GET", "/src/" + "a" * 40 + "/bitbucket-pipelines.yml"),
                     ("POST", "/refs/branches"), ("POST", "/src"), ("POST", "/pullrequests")]
    branch, commit, prq = (c[2] for c in fake.calls[2:])
    assert branch == {"name": "cicd-agent/x", "target": {"hash": "a" * 40}}
    assert commit == {"/bitbucket-pipelines.yml": "pipelines: {}\n", "message": "t", "branch": "cicd-agent/x",
                      "parents": "a" * 40}
    assert prq["draft"] is True and prq["destination"] == {"branch": {"name": "main"}}
    assert prq["source"] == {"branch": {"name": "cicd-agent/x"}}
    assert not any(m == "POST" and b and b.get("branch") == "main" for m, _, b, _ in fake.calls), \
        "never commits to the base branch"
    assert fake.calls[0][3]["authorization"] == "Bearer bb-t0k"


def test_bitbucket_api_token_uses_basic_auth_with_email():
    import base64
    fake = BitbucketFake()
    bitbucket(fake, email="bot@example.invalid").create_pull_request(
        owner="ws", repo="repo", base_branch="main", head_branch="h", path="f.yml", content="x", title="t", body="b")
    expected = "Basic " + base64.b64encode(b"bot@example.invalid:bb-t0k").decode()
    assert all(h["authorization"] == expected for _, _, _, h in fake.calls)


def test_bitbucket_refuses_overwrite_without_approval_and_reports_conflicts():
    with pytest.raises(IntegrationError, match="overwrite was not approved"):
        bitbucket(BitbucketFake(existing=True)).create_pull_request(
            owner="ws", repo="repo", base_branch="main", head_branch="h", path="bitbucket-pipelines.yml",
            content="x", title="t", body="b")
    fake = BitbucketFake(existing=True)
    pr = bitbucket(fake).create_pull_request(owner="ws", repo="repo", base_branch="main", head_branch="h",
                                             path="bitbucket-pipelines.yml", content="x", title="t", body="b",
                                             overwrite_existing_approved=True)
    assert pr["overwrote_existing"] is True
    with pytest.raises(IntegrationError, match=r"Could not commit .*\(409\)"):
        bitbucket(BitbucketFake(commit_status=409)).create_pull_request(
            owner="ws", repo="repo", base_branch="main", head_branch="h", path="f", content="x", title="t", body="b")


def test_bitbucket_reports_when_draft_flag_is_not_honoured():
    pr = bitbucket(BitbucketFake(draft=False)).create_pull_request(
        owner="ws", repo="repo", base_branch="main", head_branch="h", path="f", content="x", title="t", body="b")
    assert pr["draft"] is False  # reported as returned by Bitbucket, never assumed


def test_bitbucket_missing_base_branch_and_network_error():
    bb = BitbucketSourceControl("t", client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(404))))
    with pytest.raises(IntegrationError, match="not found"):
        bb.create_pull_request(owner="ws", repo="repo", base_branch="main", head_branch="h", path="f", content="x",
                               title="t", body="b")

    def boom(request):
        raise httpx.ConnectError("refused")
    bb = BitbucketSourceControl("secret-tok", client=httpx.Client(transport=httpx.MockTransport(boom)))
    with pytest.raises(IntegrationError) as e:
        bb.create_pull_request(owner="ws", repo="repo", base_branch="main", head_branch="h", path="f", content="x",
                               title="t", body="b")
    assert "secret-tok" not in str(e.value)


def test_bitbucket_pipelines_candidates_go_only_to_bitbucket(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="bitbucket-pipelines")), profile.root,
                             jira_issue="PROJ-3")
    gh_fake, gl_fake, bb_fake, jfake = GitHubFake(), GitLabFake(), BitbucketFake(), JiraFake()
    gh = GitHubSourceControl("t", client=httpx.Client(transport=httpx.MockTransport(gh_fake)))
    with pytest.raises(IntegrationError, match="No Bitbucket integration configured"):
        Integrations(source_control=gh, gitlab=gitlab(gl_fake)).create_pull_request(
            svc, run.run_id, approved_by="lead", approve=True, owner="ws", repo="repo")
    with pytest.raises(IntegrationError, match="bitbucket, not github"):
        Integrations(source_control=gh, bitbucket=bitbucket(bb_fake)).create_pull_request(
            svc, run.run_id, approved_by="lead", approve=True, owner="ws", repo="repo", scm="github")
    assert not gh_fake.calls and not gl_fake.calls and not bb_fake.calls
    integ = Integrations(source_control=gh, gitlab=gitlab(gl_fake), bitbucket=bitbucket(bb_fake),
                         work_tracker=jira(jfake))
    out = integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="ws", repo="repo")
    assert out["pull_request"]["draft"] and not gh_fake.calls and not gl_fake.calls
    commit = next(b for m, p, b, _ in bb_fake.calls if m == "POST" and p.endswith("/src"))
    assert "/bitbucket-pipelines.yml" in commit and commit["branch"].startswith("cicd-agent/")
    comment = next(c for m, p, c in jfake.calls if p.endswith("/comment"))
    assert b"Bitbucket Pipelines" in comment


def test_circleci_candidates_can_target_bitbucket(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="circleci")), profile.root)
    gh_fake, bb_fake = GitHubFake(), BitbucketFake()
    integ = Integrations(source_control=GitHubSourceControl("t", client=httpx.Client(
        transport=httpx.MockTransport(gh_fake))), bitbucket=bitbucket(bb_fake))
    with pytest.raises(IntegrationError, match="not gitlab"):
        integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="ws", repo="repo",
                                  scm="gitlab")
    integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="ws", repo="repo",
                              scm="bitbucket")
    assert not gh_fake.calls
    commit = next(b for m, p, b, _ in bb_fake.calls if m == "POST" and p.endswith("/src"))
    assert "/.circleci/config.yml" in commit


def test_build_integrations_bitbucket_from_env_never_exposes_token():
    i = build_integrations({"BITBUCKET_TOKEN": "bb-secret", "BITBUCKET_EMAIL": "bot@example.invalid"})
    assert isinstance(i.bitbucket, BitbucketSourceControl)
    status = i.status()
    assert status["bitbucket"] == "Bitbucket" and status["scm_targets"]["bitbucket-pipelines"] == ["bitbucket"]
    assert "bb-secret" not in json.dumps(status) and "Bitbucket" not in status["planned"]["source_control"]
    assert build_integrations({}).bitbucket is None


# ----------------------------------------------------------------------------- Azure Repos
class AzureReposFake:
    """Mimics the Azure DevOps Git REST 7.1 endpoints the adapter uses (shapes from Microsoft Learn's examples)."""

    def __init__(self, existing: bool = False, push_status: int = 201, web_url: bool = True, draft: bool = True,
                 extra_ref: bool = True, api: str = "/org/proj/_apis/git/repositories/repo"):
        self.api = api
        self.calls: list[tuple[str, str, dict, Any, dict]] = []
        self.existing, self.push_status, self.web_url, self.draft, self.extra_ref = \
            existing, push_status, web_url, draft, extra_ref

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, request.url.path, dict(request.url.params), body, dict(request.headers)))
        p, m = request.url.path, request.method
        api = self.api
        if m == "GET" and p == f"{api}/refs":
            refs = [{"name": "refs/heads/main-old", "objectId": "f" * 40}] if self.extra_ref else []
            refs.append({"name": "refs/heads/main", "objectId": "b" * 40})
            return httpx.Response(200, json={"value": refs, "count": len(refs)})
        if m == "GET" and p == f"{api}/items":
            return httpx.Response(200, json={"path": "/x"}) if self.existing else httpx.Response(404)
        if m == "POST" and p == f"{api}/pushes":
            return httpx.Response(self.push_status, json={"pushId": 1})
        if m == "POST" and p == f"{api}/pullrequests":
            pr = {"pullRequestId": 22, "isDraft": self.draft,
                  "url": "https://dev.azure.example/org/_apis/git/repositories/x/pullRequests/22",
                  "repository": {"webUrl": "https://dev.azure.example/org/proj/_git/repo"} if self.web_url else {}}
            return httpx.Response(201, json=pr)
        return httpx.Response(500)


def azure_repos(fake):
    from cicd_agent.integrations import AzureReposSourceControl
    return AzureReposSourceControl("az-pat", "https://dev.azure.example",
                                   client=httpx.Client(transport=httpx.MockTransport(fake)))


def test_azure_repos_creates_draft_pr_with_one_push_from_base_tip():
    import base64
    fake = AzureReposFake()
    pr = azure_repos(fake).create_pull_request(owner="org/proj", repo="repo", base_branch="main",
                                               head_branch="cicd-agent/x", path="azure-pipelines.yml",
                                               content="trigger: none\n", title="t", body="b")
    assert pr == {"number": 22, "url": "https://dev.azure.example/org/proj/_git/repo/pullrequest/22",
                  "url_source": "derived from repository.webUrl", "head_branch": "cicd-agent/x", "draft": True,
                  "overwrote_existing": False}
    refs, items, push, prq = fake.calls
    assert refs[2] == {"filter": "heads/main", "api-version": "7.1"}
    assert items[2] == {"path": "/azure-pipelines.yml", "versionDescriptor.version": "b" * 40,
                        "versionDescriptor.versionType": "commit", "api-version": "7.1"}
    assert push[3] == {"refUpdates": [{"name": "refs/heads/cicd-agent/x", "oldObjectId": "b" * 40}],
                       "commits": [{"comment": "t", "changes": [{
                           "changeType": "add", "item": {"path": "/azure-pipelines.yml"},
                           "newContent": {"content": "trigger: none\n", "contentType": "rawtext"}}]}]}
    assert prq[3] == {"sourceRefName": "refs/heads/cicd-agent/x", "targetRefName": "refs/heads/main",
                      "title": "t", "description": "b", "isDraft": True}
    assert not any("refs/heads/main" == u["name"] for c in fake.calls if c[3] and "refUpdates" in c[3]
                   for u in c[3]["refUpdates"]), "never updates the base branch"
    assert refs[4]["authorization"] == "Basic " + base64.b64encode(b":az-pat").decode()


def test_azure_repos_overwrite_conflict_and_missing_branch():
    with pytest.raises(IntegrationError, match="overwrite was not approved"):
        azure_repos(AzureReposFake(existing=True)).create_pull_request(
            owner="org/proj", repo="repo", base_branch="main", head_branch="h", path="azure-pipelines.yml",
            content="x", title="t", body="b")
    fake = AzureReposFake(existing=True)
    pr = azure_repos(fake).create_pull_request(owner="org/proj", repo="repo", base_branch="main", head_branch="h",
                                               path="azure-pipelines.yml", content="x", title="t", body="b",
                                               overwrite_existing_approved=True)
    assert pr["overwrote_existing"] and fake.calls[2][3]["commits"][0]["changes"][0]["changeType"] == "edit"
    with pytest.raises(IntegrationError, match=r"Could not push .*\(409\)"):
        azure_repos(AzureReposFake(push_status=409)).create_pull_request(
            owner="org/proj", repo="repo", base_branch="main", head_branch="h", path="f", content="x", title="t",
            body="b")
    with pytest.raises(IntegrationError, match="not found"):  # prefix filter: only an exact ref name counts
        azure_repos(AzureReposFake()).create_pull_request(
            owner="org/proj", repo="repo", base_branch="mai", head_branch="h", path="f", content="x", title="t",
            body="b")
    with pytest.raises(IntegrationError, match="organization>/<project"):
        azure_repos(AzureReposFake()).create_pull_request(
            owner="org", repo="repo", base_branch="main", head_branch="h", path="f", content="x", title="t", body="b")


def test_azure_repos_reports_url_source_and_draft_as_returned():
    pr = azure_repos(AzureReposFake(web_url=False, draft=False)).create_pull_request(
        owner="org/proj", repo="repo", base_branch="main", head_branch="h", path="f", content="x", title="t", body="b")
    assert pr["url"].endswith("/pullRequests/22") and pr["url_source"].startswith("API URL")
    assert pr["draft"] is False


def test_azure_pipelines_candidates_can_target_azure_repos_only_when_chosen(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="azure-pipelines")), profile.root)
    gh_fake, az_fake = GitHubFake(), AzureReposFake()
    integ = Integrations(source_control=GitHubSourceControl("t", client=httpx.Client(
        transport=httpx.MockTransport(gh_fake))), azure_repos=azure_repos(az_fake))
    integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="org/proj", repo="repo",
                              scm="azure-repos")
    assert not gh_fake.calls
    push = next(c[3] for c in az_fake.calls if c[0] == "POST" and c[1].endswith("/pushes"))
    assert push["commits"][0]["changes"][0]["item"]["path"] == "/azure-pipelines.yml"
    run2 = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="circleci")), profile.root)
    with pytest.raises(IntegrationError, match="not azure-repos"):
        integ.create_pull_request(svc, run2.run_id, approved_by="lead", approve=True, owner="org/proj",
                                  repo="repo", scm="azure-repos")


def test_build_integrations_azure_repos_from_env_never_exposes_token():
    from cicd_agent.integrations import AzureReposSourceControl
    i = build_integrations({"AZURE_DEVOPS_TOKEN": "az-secret"})
    assert isinstance(i.azure_repos, AzureReposSourceControl)
    status = i.status()
    assert status["azure_repos"] == "Azure Repos" and "azure-repos" in status["scm_targets"]["azure-pipelines"]
    assert "az-secret" not in json.dumps(status) and "Azure Repos" not in status["planned"]["source_control"]


# ----------------------------------------------------------------------------- Bitbucket Data Center
def _multipart(request: httpx.Request) -> dict[str, str]:
    from email.parser import BytesParser
    from email.policy import HTTP
    msg = BytesParser(policy=HTTP).parsebytes(
        b"Content-Type: " + request.headers["content-type"].encode() + b"\r\n\r\n" + request.content)
    return {part.get_param("name", header="content-disposition"): part.get_payload(decode=True).decode()
            for part in msg.iter_parts()}


class BitbucketDCFake:
    """Mimics the Bitbucket Data Center REST endpoints the adapter uses (shapes from Atlassian's 9.6 OpenAPI)."""

    API = "/bb/rest/api/latest/projects/OPS/repos/svc"

    def __init__(self, existing: bool = False, edit_status: int = 200, draft: bool = True, links: bool = True):
        self.calls: list[tuple[str, str, dict, Any, dict]] = []
        self.existing, self.edit_status, self.draft, self.links = existing, edit_status, draft, links

    def __call__(self, request: httpx.Request) -> httpx.Response:
        ctype = request.headers.get("content-type", "")
        body = (_multipart(request) if ctype.startswith("multipart/") else
                json.loads(request.content) if request.content else None)
        self.calls.append((request.method, request.url.path, dict(request.url.params), body, dict(request.headers)))
        p, m = request.url.path, request.method
        if m == "GET" and p == f"{self.API}/branches":
            return httpx.Response(200, json={"isLastPage": True, "values": [
                {"id": "refs/heads/main-old", "displayId": "main-old", "latestCommit": "f" * 40},
                {"id": "refs/heads/main", "displayId": "main", "latestCommit": "b" * 40}]})
        if m == "GET" and p == f"{self.API}/browse/Jenkinsfile":
            return httpx.Response(200, json={"type": "FILE"}) if self.existing else httpx.Response(404)
        if m == "PUT" and p == f"{self.API}/browse/Jenkinsfile":
            if self.existing and "sourceCommitId" not in body:
                return httpx.Response(409, json={"errors": [{"message": "file already exists"}]})
            return httpx.Response(self.edit_status, json={"id": "c" * 40})
        if m == "POST" and p == f"{self.API}/pull-requests":
            pr = {"id": 7, "draft": self.draft, "state": "OPEN"}
            if self.links:
                pr["links"] = {"self": [{"href": "https://bb.example/bb/projects/OPS/repos/svc/pull-requests/7"}]}
            return httpx.Response(201, json=pr)
        return httpx.Response(500)


def bitbucket_dc(fake):
    from cicd_agent.integrations import BitbucketDataCenterSourceControl
    return BitbucketDataCenterSourceControl("dc-token", "https://bb.example/bb/",
                                            client=httpx.Client(transport=httpx.MockTransport(fake)))


def _dc_pr(fake, **kw):
    args = dict(owner="OPS", repo="svc", base_branch="main", head_branch="cicd-agent/x", path="Jenkinsfile",
                content="pipeline {}\n", title="t", body="b")
    args.update(kw)
    return bitbucket_dc(fake).create_pull_request(**args)


def test_bitbucket_dc_creates_draft_pr_with_one_commit_on_a_new_branch():
    fake = BitbucketDCFake()
    pr = _dc_pr(fake)
    assert pr == {"number": 7, "url": "https://bb.example/bb/projects/OPS/repos/svc/pull-requests/7",
                  "url_source": "response links.self", "head_branch": "cicd-agent/x", "draft": True,
                  "overwrote_existing": False}
    branches, browse, edit, prq = fake.calls
    assert branches[2] == {"filterText": "main", "boostMatches": "true", "limit": "100"}
    assert browse[2] == {"at": "b" * 40, "type": "true"}
    assert edit[0] == "PUT" and edit[3] == {"branch": "cicd-agent/x", "sourceBranch": "main", "message": "t",
                                            "content": "pipeline {}\n"}, "new file: no sourceCommitId"
    assert prq[3] == {"title": "t", "description": "b", "draft": True,
                      "fromRef": {"id": "refs/heads/cicd-agent/x", "repository": {"slug": "svc", "project": {"key": "OPS"}}},
                      "toRef": {"id": "refs/heads/main", "repository": {"slug": "svc", "project": {"key": "OPS"}}}}
    assert all(c[3] is None or c[3].get("branch") != "main" for c in fake.calls), "never commits to the base"
    assert branches[4]["authorization"] == "Bearer dc-token"


def test_bitbucket_dc_overwrite_needs_approval_and_pins_the_source_commit():
    with pytest.raises(IntegrationError, match="overwrite was not approved"):
        _dc_pr(BitbucketDCFake(existing=True))
    fake = BitbucketDCFake(existing=True)
    pr = _dc_pr(fake, overwrite_existing_approved=True)
    assert pr["overwrote_existing"] and fake.calls[2][3]["sourceCommitId"] == "b" * 40


def test_bitbucket_dc_errors_are_reported_without_the_token():
    with pytest.raises(IntegrationError, match="personal HTTP access token") as e:
        _dc_pr(BitbucketDCFake(edit_status=403))
    assert "dc-token" not in str(e.value)
    with pytest.raises(IntegrationError, match=r"Could not commit Jenkinsfile .*\(409\)"):
        _dc_pr(BitbucketDCFake(edit_status=409))
    with pytest.raises(IntegrationError, match="not found"):  # filterText is fuzzy: only the exact ref counts
        _dc_pr(BitbucketDCFake(), base_branch="mai")


def test_bitbucket_dc_reports_url_source_and_draft_as_returned():
    pr = _dc_pr(BitbucketDCFake(links=False, draft=False))
    assert pr["url"] == "https://bb.example/bb/projects/OPS/repos/svc/pull-requests/7"
    assert pr["url_source"].startswith("derived") and pr["draft"] is False


def test_jenkins_candidates_can_target_bitbucket_dc_only_when_chosen(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="jenkins")), profile.root)
    gh_fake, dc_fake = GitHubFake(), BitbucketDCFake()
    integ = Integrations(source_control=GitHubSourceControl("t", client=httpx.Client(
        transport=httpx.MockTransport(gh_fake))), bitbucket_dc=bitbucket_dc(dc_fake))
    out = integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="OPS", repo="svc",
                                    scm="bitbucket-dc")
    assert not gh_fake.calls and out["pull_request"]["number"] == 7
    run2 = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="bitbucket-pipelines")), profile.root)
    with pytest.raises(IntegrationError, match="not bitbucket-dc"):
        integ.create_pull_request(svc, run2.run_id, approved_by="lead", approve=True, owner="OPS", repo="svc",
                                  scm="bitbucket-dc")
    with pytest.raises(IntegrationError, match="No Bitbucket Data Center integration configured"):
        Integrations().create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="OPS",
                                           repo="svc", scm="bitbucket-dc")


def test_build_integrations_bitbucket_dc_needs_url_and_token_and_never_exposes_token():
    from cicd_agent.integrations import BitbucketDataCenterSourceControl
    assert build_integrations({"BITBUCKET_DC_TOKEN": "dc-secret"}).bitbucket_dc is None, "no invented server URL"
    i = build_integrations({"BITBUCKET_DC_TOKEN": "dc-secret", "BITBUCKET_DC_URL": "https://bb.example"})
    assert isinstance(i.bitbucket_dc, BitbucketDataCenterSourceControl)
    status = i.status()
    assert status["bitbucket_dc"] == "Bitbucket Data Center" and "bitbucket-dc" in status["scm_targets"]["jenkins"]
    assert "dc-secret" not in json.dumps(status) and "Bitbucket Data Center" not in status["planned"]["source_control"]


# ----------------------------------------------------------------------------- Azure DevOps Server
def ado_server(fake, api_version="5.0"):
    from cicd_agent.integrations import AzureDevOpsServerSourceControl
    return AzureDevOpsServerSourceControl("srv-pat", "https://ado.example/tfs/DefaultCollection/", api_version,
                                          client=httpx.Client(transport=httpx.MockTransport(fake)))


SERVER_API = "/tfs/DefaultCollection/proj/_apis/git/repositories/repo"


def test_azure_devops_server_uses_collection_url_and_configured_api_version():
    import base64
    fake = AzureReposFake(api=SERVER_API)
    pr = ado_server(fake, "6.0").create_pull_request(
        owner="proj", repo="repo", base_branch="main", head_branch="cicd-agent/x", path="azure-pipelines.yml",
        content="trigger: none\n", title="t", body="b")
    assert pr["number"] == 22 and pr["draft"] is True and not pr["overwrote_existing"]
    refs, items, push, prq = fake.calls
    assert [c[1] for c in fake.calls] == [f"{SERVER_API}/refs", f"{SERVER_API}/items", f"{SERVER_API}/pushes",
                                          f"{SERVER_API}/pullrequests"]
    assert all(c[2]["api-version"] == "6.0" for c in fake.calls)
    assert push[3]["refUpdates"] == [{"name": "refs/heads/cicd-agent/x", "oldObjectId": "b" * 40}]
    assert prq[3]["isDraft"] is True
    assert refs[4]["authorization"] == "Basic " + base64.b64encode(b":srv-pat").decode()


def test_azure_devops_server_defaults_to_5_0_and_checks_owner_and_version():
    fake = AzureReposFake(api=SERVER_API)
    ado_server(fake).create_pull_request(owner="proj", repo="repo", base_branch="main", head_branch="h",
                                         path="f", content="x", title="t", body="b")
    assert {c[2]["api-version"] for c in fake.calls} == {"5.0"}
    with pytest.raises(IntegrationError, match="owner is the project name"):
        ado_server(AzureReposFake(api=SERVER_API)).create_pull_request(
            owner="org/proj", repo="repo", base_branch="main", head_branch="h", path="f", content="x", title="t",
            body="b")
    with pytest.raises(IntegrationError, match="overwrite was not approved"):
        ado_server(AzureReposFake(api=SERVER_API, existing=True)).create_pull_request(
            owner="proj", repo="repo", base_branch="main", head_branch="h", path="f", content="x", title="t",
            body="b")
    with pytest.raises(IntegrationError, match="Unsupported Azure DevOps Server api-version"):
        ado_server(AzureReposFake(), "4.1")


def test_services_client_still_uses_7_1_after_the_refactor():
    fake = AzureReposFake()
    azure_repos(fake).create_pull_request(owner="org/proj", repo="repo", base_branch="main", head_branch="h",
                                          path="f", content="x", title="t", body="b")
    assert {c[2]["api-version"] for c in fake.calls} == {"7.1"}


def test_azure_pipelines_candidates_can_target_azure_devops_server(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="azure-pipelines")), profile.root)
    fake = AzureReposFake(api=SERVER_API)
    integ = Integrations(azure_devops_server=ado_server(fake))
    integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="proj", repo="repo",
                              scm="azure-devops-server")
    assert any(c[1].endswith("/pullrequests") for c in fake.calls)
    run2 = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="jenkins")), profile.root)
    with pytest.raises(IntegrationError, match="not azure-devops-server"):
        integ.create_pull_request(svc, run2.run_id, approved_by="lead", approve=True, owner="proj", repo="repo",
                                  scm="azure-devops-server")


def test_build_integrations_azure_devops_server_config_and_errors():
    from cicd_agent.integrations import AzureDevOpsServerSourceControl
    assert build_integrations({"AZURE_DEVOPS_SERVER_TOKEN": "s"}).azure_devops_server is None, "no invented URL"
    env = {"AZURE_DEVOPS_SERVER_TOKEN": "srv-secret", "AZURE_DEVOPS_SERVER_URL": "https://ado.example/Coll"}
    i = build_integrations(env)
    assert isinstance(i.azure_devops_server, AzureDevOpsServerSourceControl)
    assert i.azure_devops_server.api_version == "5.0"
    status = i.status()
    assert status["azure_devops_server"] == "Azure DevOps Server" and status["planned"]["source_control"] == []
    assert "srv-secret" not in json.dumps(status)
    bad = build_integrations({**env, "AZURE_DEVOPS_SERVER_API_VERSION": "9.9"})
    assert bad.azure_devops_server is None and "9.9" in bad.status()["config_errors"]["azure-devops-server"]
    assert "srv-secret" not in json.dumps(bad.status())
    with pytest.raises(IntegrationError, match="Unsupported Azure DevOps Server api-version"):
        bad._scm("azure-pipelines", "azure-devops-server")


# ----------------------------------------------------------------------------- re-validation before a PR
def _gh_candidate(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    repo = repo_copy("fastapi-service")
    profile, inv = svc.analyze(str(repo))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="github-actions")), profile.root)
    fake = GitHubFake()
    integ = Integrations(source_control=GitHubSourceControl("t", client=httpx.Client(
        transport=httpx.MockTransport(fake))))
    return svc, repo, run, fake, integ


def _audit_events(svc, event):
    lines = (svc.state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [e for e in map(json.loads, lines) if e.get("event") == event]


def test_pr_is_refused_when_the_repository_changed_and_the_candidate_no_longer_validates(tmp_path, repo_copy):
    svc, repo, run, fake, integ = _gh_candidate(tmp_path, repo_copy)
    (repo / "requirements-dev.txt").unlink()  # a file the generated install step uses
    with pytest.raises(ApprovalError, match=r"INVALID against the current repository.*missing-file"):
        integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert not fake.calls, "nothing is sent to the host"
    refused = _audit_events(svc, "pull_request_refused")
    assert refused and refused[-1]["reason"] == "re-validation failed" and "missing-file" in refused[-1]["rules"]
    assert not _audit_events(svc, "pull_request_created")


def test_pr_is_refused_when_the_repository_is_gone(tmp_path, repo_copy):
    import shutil
    svc, repo, run, fake, integ = _gh_candidate(tmp_path, repo_copy)
    shutil.rmtree(repo)
    with pytest.raises(ApprovalError, match="Cannot re-validate the candidate"):
        integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert not fake.calls
    assert _audit_events(svc, "pull_request_refused")[-1]["reason"].startswith("repository working tree")


def test_pr_body_and_audit_report_the_fresh_validation(tmp_path, repo_copy):
    svc, repo, run, fake, integ = _gh_candidate(tmp_path, repo_copy)
    integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    pr_body = next(c[2] for c in fake.calls if c[0] == "POST" and c[1].endswith("/pulls"))["body"]
    assert "repeated against the local working tree" in pr_body and "may differ from the base branch" in pr_body
    created = _audit_events(svc, "pull_request_created")[-1]
    assert created["validation_result"] in ("VALID", "VALID WITH WARNINGS")


# ----------------------------------------------------------------------------- validation against the target branch
def _tree_of(root):
    from pathlib import Path as _P
    root = _P(root)
    return {f.relative_to(root).as_posix(): f.read_bytes() for f in sorted(root.rglob("*")) if f.is_file()}


class GitHubTreeFake(GitHubFake):
    """GitHubFake plus the read-only Git data / contents endpoints, serving `files` as the base commit."""

    def __init__(self, files: dict[str, bytes], truncated: bool = False, unreadable: str | None = None, **kw):
        super().__init__(**kw)
        self.files, self.truncated, self.unreadable = files, truncated, unreadable
        self.raw_reads: list[tuple[str, dict]] = []

    def __call__(self, request):
        from urllib.parse import unquote
        p = request.url.path
        if p.endswith("/git/commits/" + "b" * 40):
            self.calls.append((request.method, p, None))
            return httpx.Response(200, json={"sha": "b" * 40, "tree": {"sha": "t" * 40}})
        if p.endswith("/git/trees/" + "t" * 40):
            self.calls.append((request.method, p, None))
            tree = [{"path": k, "type": "blob", "mode": "100644", "size": len(v)} for k, v in self.files.items()]
            tree.append({"path": "app", "type": "tree", "mode": "040000"})
            tree.append({"path": "link.txt", "type": "blob", "mode": "120000", "size": 3})
            tree.append({"path": "node_modules/x/package.json", "type": "blob", "mode": "100644", "size": 2})
            return httpx.Response(200, json={"sha": "t" * 40, "truncated": self.truncated, "tree": tree})
        if "/contents/" in p and request.headers.get("accept") == "application/vnd.github.raw+json":
            rel = unquote(p.split("/contents/", 1)[1])
            self.raw_reads.append((rel, dict(request.url.params)))
            if rel == self.unreadable or rel not in self.files:
                return httpx.Response(403)
            return httpx.Response(200, content=self.files[rel])
        return super().__call__(request)


def _remote_setup(tmp_path, repo_copy, **fake_kw):
    svc = AgentService(tmp_path / "state")
    repo = repo_copy("fastapi-service")
    profile, inv = svc.analyze(str(repo))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="github-actions")), profile.root)
    files = _tree_of(repo)
    fake = GitHubTreeFake(files, **fake_kw)
    integ = Integrations(source_control=GitHubSourceControl("t", client=httpx.Client(
        transport=httpx.MockTransport(fake))))
    return svc, run, files, fake, integ


def test_remote_check_passes_when_the_branch_has_the_files_and_reads_only_what_it_needs(tmp_path, repo_copy):
    svc, run, files, fake, integ = _remote_setup(tmp_path, repo_copy)
    out = integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert out["remote_validation"].startswith(("VALID", "VALID WITH WARNINGS"))
    assert "main @ bbbbbbbbbbbb on GitHub" in out["remote_validation"]
    assert fake.raw_reads and all(q == {"ref": "b" * 40} for _, q in fake.raw_reads), "one commit snapshot"
    assert len(fake.raw_reads) < len(files), "contents are fetched on demand, not the whole repository"
    assert not any(r.startswith("node_modules/") or r == "link.txt" for r, _ in fake.raw_reads)
    body = next(c[2] for c in fake.calls if c[0] == "POST" and c[1].endswith("/pulls"))["body"]
    assert "Check against main on GitHub: VALID" in body
    created = [json.loads(x) for x in (svc.state_dir / "audit.jsonl").read_text().splitlines()
               if '"pull_request_created"' in x][-1]
    assert created["remote_validation"] == out["remote_validation"]


def test_remote_check_refuses_when_a_needed_file_exists_only_locally(tmp_path, repo_copy):
    svc, run, files, fake, integ = _remote_setup(tmp_path, repo_copy)
    del fake.files["requirements-dev.txt"]  # present in the working tree, never pushed
    with pytest.raises(ApprovalError, match=r"INVALID against 'main' on GitHub .*missing-file.*commit and push"):
        integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert not any(c[0] in ("POST", "PUT") for c in fake.calls), "no branch, commit or PR"
    refused = [json.loads(x) for x in (svc.state_dir / "audit.jsonl").read_text().splitlines()
               if '"pull_request_refused"' in x][-1]
    assert refused["reason"].startswith("validation against the target branch") and "missing-file" in refused["rules"]


@pytest.mark.parametrize("kw, needle", [({"truncated": True}, "truncated"),
                                        ({"unreadable": "requirements.txt"}, "Could not read requirements.txt")])
def test_remote_check_that_cannot_run_is_reported_not_executed_never_passed(tmp_path, repo_copy, kw, needle):
    svc, run, files, fake, integ = _remote_setup(tmp_path, repo_copy, **kw)
    out = integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert out["remote_validation"].startswith("NOT EXECUTED - ") and needle in out["remote_validation"]
    body = next(c[2] for c in fake.calls if c[0] == "POST" and c[1].endswith("/pulls"))["body"]
    assert "NOT EXECUTED" in body


def test_hosts_without_a_remote_check_say_so(tmp_path, repo_copy):
    from cicd_agent.integrations import SourceControlProvider

    class NoRemote(SourceControlProvider):
        name = "Plain host"

        def create_pull_request(self, **kw):
            return {"number": 1, "url": "https://plain.example/pr/1", "head_branch": kw["head_branch"],
                    "draft": True, "overwrote_existing": False}

    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="github-actions")), profile.root)
    out = Integrations(source_control=NoRemote()).create_pull_request(
        svc, run.run_id, approved_by="lead", approve=True, owner="o", repo="r")
    assert out["remote_validation"] == "NOT EXECUTED - remote base-branch check not implemented for Plain host"


class GitLabTreeFake(GitLabFake):
    def __init__(self, files: dict[str, bytes], **kw):
        super().__init__(**kw)
        self.files = files
        self.tree_pages: list[dict] = []
        self.raw_reads: list[tuple[str, dict]] = []

    def __call__(self, request):
        from urllib.parse import unquote
        p = request.url.path
        if p.endswith("/repository/tree"):
            q = dict(request.url.params)
            self.tree_pages.append(q)
            entries = [{"id": f"id{i:04d}", "path": k, "type": "blob", "mode": "100644"}
                       for i, k in enumerate(self.files)]
            start = 0 if "page_token" not in q else next(i for i, e in enumerate(entries)
                                                         if e["id"] == q["page_token"]) + 1
            return httpx.Response(200, json=entries[start:start + int(q["per_page"])])
        if p.endswith("/raw") and "/repository/files/" in p:
            rel = unquote(p.split("/repository/files/", 1)[1][:-len("/raw")])
            self.raw_reads.append((rel, dict(request.url.params)))
            return httpx.Response(200, content=self.files[rel]) if rel in self.files else httpx.Response(404)
        return super().__call__(request)


def test_gitlab_remote_inventory_pages_with_keyset_tokens_and_reads_raw_files():
    files = {f"src/m{i}.py": b"x" for i in range(230)}
    files["requirements.txt"] = b"fastapi"
    fake = GitLabTreeFake(files)
    inv = gitlab(fake).remote_inventory(owner="grp", repo="proj", ref="main")
    assert len(inv.files) == 231 and inv.exists("requirements.txt") and inv.is_dir("src")
    assert [q.get("page_token") for q in fake.tree_pages] == [None, "id0099", "id0199"]
    assert all(q["pagination"] == "keyset" and q["recursive"] == "true" and q["ref"] == "main"
               for q in fake.tree_pages)
    assert inv.read_text("requirements.txt") == "fastapi" and inv.read_text("requirements.txt") == "fastapi"
    assert fake.raw_reads == [("requirements.txt", {"ref": "main"})], "cached; read once"
    assert inv.read_text("not-listed.txt") is None and len(fake.raw_reads) == 1


def test_remote_inventory_applies_the_local_scan_filter():
    from cicd_agent.scanner import included
    assert included("app/main.py") and included("requirements.txt")
    assert not included("node_modules/a/package.json") and not included("pkg.egg-info/PKG-INFO")
    assert not included("docs/logo.png")


# ----------------------------------------------------------------------------- remote inventories: other hosts
REMOTE_FILES = {"requirements.txt": b"fastapi", "app/main.py": b"x", "a/b/c/d/e.txt": b"deep",
                "node_modules/x/package.json": b"{}", "img/logo.png": b"png"}


class BitbucketTreeFake:
    """Bitbucket Cloud src listings: breadth-first up to max_depth, paginated with absolute `next` links."""

    API = "https://api.bitbucket.example/2.0"
    BASE = "/2.0/repositories/ws/repo"

    def __init__(self, files, pagelen=2, foreign_next=False, links=(), subrepos=()):
        self.files, self.pagelen, self.foreign_next = files, pagelen, foreign_next
        self.links, self.subrepos = set(links), set(subrepos)
        self.listings: list[tuple[str, dict]] = []
        self.raw: list[str] = []

    def _entries(self, directory, depth):
        out, dirs = [], set()
        prefix = directory + "/" if directory else ""
        for f in list(self.files) + list(self.links) + list(self.subrepos):
            if not f.startswith(prefix):
                continue
            parts = f[len(prefix):].split("/")
            for i in range(1, min(len(parts), depth + 1)):
                dirs.add(prefix + "/".join(parts[:i]))
            if len(parts) <= depth:
                attrs = ["link"] if f in self.links else ["subrepository"] if f in self.subrepos else []
                out.append({"type": "commit_file", "path": f, "attributes": attrs})
        return [{"type": "commit_directory", "path": d} for d in sorted(dirs)] + out

    def __call__(self, request):
        from urllib.parse import unquote
        p = request.url.path
        q = dict(request.url.params)
        if p == f"{self.BASE}/refs/branches/main":
            return httpx.Response(200, json={"name": "main", "target": {"hash": "b" * 40}})
        prefix = f"{self.BASE}/src/{'b' * 40}/"
        if not p.startswith(prefix):
            return httpx.Response(500)
        rel = unquote(p[len(prefix):])
        if rel in self.files and "max_depth" not in q and "page" not in q:
            self.raw.append(rel)
            return httpx.Response(200, content=self.files[rel])
        directory = rel.rstrip("/")
        self.listings.append((directory, q))
        depth = int(q.get("max_depth", 1)) if "page" not in q else int(q["depth"])
        entries = self._entries(directory, depth)
        page = int(q.get("page", 1))
        n = int(q.get("pagelen", self.pagelen)) if "page" not in q else self.pagelen
        n = min(n, self.pagelen)
        body = {"values": entries[(page - 1) * n: page * n], "page": page, "pagelen": n}
        if page * n < len(entries):
            host = "https://evil.example/2.0" if self.foreign_next else self.API
            body["next"] = f"{host}/repositories/ws/repo/src/{'b' * 40}/{rel}?page={page + 1}&depth={depth}"
        return httpx.Response(200, json=body)


def bitbucket_tree(fake, depth=None):
    sc = BitbucketSourceControl("bb-t", api_url=BitbucketTreeFake.API,
                                client=httpx.Client(transport=httpx.MockTransport(fake)))
    if depth:
        sc.LIST_DEPTH = depth
    return sc


def test_bitbucket_cloud_remote_inventory_walks_pages_and_directories_past_the_depth_limit():
    fake = BitbucketTreeFake(dict(REMOTE_FILES), links=["link.txt"], subrepos=["vendored"])
    inv = bitbucket_tree(fake, depth=2).remote_inventory(owner="ws", repo="repo", ref="main")
    assert inv.files == ["a/b/c/d/e.txt", "app/main.py", "requirements.txt"]
    assert [d for d, _ in fake.listings if _.get("max_depth")] == ["", "a/b", "a/b/c/d"], \
        "directories at the depth limit are listed by further requests"
    assert fake.listings[0][1] == {"max_depth": "2", "pagelen": "100"}
    assert inv.read_text("a/b/c/d/e.txt") == "deep" and fake.raw == ["a/b/c/d/e.txt"]
    assert inv.source == "main @ bbbbbbbbbbbb on Bitbucket"


def test_bitbucket_cloud_never_follows_a_next_link_to_another_host():
    with pytest.raises(IntegrationError, match="outside the configured API URL"):
        bitbucket_tree(BitbucketTreeFake(dict(REMOTE_FILES), foreign_next=True)).remote_inventory(
            owner="ws", repo="repo", ref="main")


class DataCenterFilesFake(BitbucketDCFake):
    def __init__(self, files, values=None, **kw):
        super().__init__(**kw)
        self.files, self.values = files, values
        self.pages: list[dict] = []
        self.raw: list[tuple[str, dict]] = []

    def __call__(self, request):
        from urllib.parse import unquote
        p = request.url.path
        q = dict(request.url.params)
        if p == f"{self.API}/files":
            self.pages.append(q)
            values = self.values if self.values is not None else list(self.files)
            start, limit = int(q["start"]), 2  # the server may return fewer than requested
            chunk = values[start:start + limit]
            last = start + limit >= len(values)
            body = {"values": chunk, "start": start, "isLastPage": last}
            if not last:
                body["nextPageStart"] = start + limit
            return httpx.Response(200, json=body)
        if p.startswith(f"{self.API}/raw/"):
            rel = unquote(p[len(f"{self.API}/raw/"):])
            self.raw.append((rel, q))
            return httpx.Response(200, content=self.files[rel]) if rel in self.files else httpx.Response(404)
        return super().__call__(request)


def test_bitbucket_dc_remote_inventory_pages_and_reads_at_the_base_commit():
    fake = DataCenterFilesFake(dict(REMOTE_FILES))
    inv = bitbucket_dc(fake).remote_inventory(owner="OPS", repo="svc", ref="main")
    assert inv.files == ["a/b/c/d/e.txt", "app/main.py", "requirements.txt"]
    assert [q["start"] for q in fake.pages] == ["0", "2", "4"] and all(q["at"] == "b" * 40 for q in fake.pages)
    assert inv.read_text("requirements.txt") == "fastapi" and fake.raw == [("requirements.txt", {"at": "b" * 40})]


def test_bitbucket_dc_unrecognised_listing_stops_the_check():
    fake = DataCenterFilesFake(dict(REMOTE_FILES), values=[{"path": "requirements.txt"}])
    with pytest.raises(IntegrationError, match="Unrecognised file listing"):
        bitbucket_dc(fake).remote_inventory(owner="OPS", repo="svc", ref="main")


class AzureItemsFake(AzureReposFake):
    def __init__(self, files, **kw):
        super().__init__(**kw)
        self.files = files
        self.reads: list[dict] = []

    def __call__(self, request):
        p, q = request.url.path, dict(request.url.params)
        if request.method == "GET" and p == f"{self.api}/items" and q.get("recursionLevel") == "Full":
            self.calls.append((request.method, p, q, None, dict(request.headers)))
            items = [{"path": "/", "isFolder": True, "gitObjectType": "tree"},
                     {"path": "/app", "isFolder": True, "gitObjectType": "tree"},
                     {"path": "/link", "gitObjectType": "blob", "isSymLink": True},
                     {"path": "/sub", "gitObjectType": "commit"}]
            items += [{"path": "/" + k, "gitObjectType": "blob"} for k in self.files]
            return httpx.Response(200, json={"count": len(items), "value": items})
        if request.method == "GET" and p == f"{self.api}/items" and q.get("includeContent") == "true":
            self.reads.append(q)
            rel = q["path"].lstrip("/")
            if rel not in self.files:
                return httpx.Response(404)
            return httpx.Response(200, json={"path": q["path"], "content": self.files[rel].decode()})
        return super().__call__(request)


def test_azure_remote_inventory_lists_once_and_reads_content_at_the_commit():
    fake = AzureItemsFake(dict(REMOTE_FILES))
    inv = azure_repos(fake).remote_inventory(owner="org/proj", repo="repo", ref="main")
    assert inv.files == ["a/b/c/d/e.txt", "app/main.py", "requirements.txt"]
    listing = next(c[2] for c in fake.calls if c[2].get("recursionLevel") == "Full")
    assert listing == {"scopePath": "/", "recursionLevel": "Full", "versionDescriptor.version": "b" * 40,
                       "versionDescriptor.versionType": "commit", "api-version": "7.1"}
    assert inv.read_text("requirements.txt") == "fastapi"
    assert fake.reads == [{"path": "/requirements.txt", "includeContent": "true", "$format": "json",
                           "versionDescriptor.version": "b" * 40, "versionDescriptor.versionType": "commit",
                           "api-version": "7.1"}]
    srv = AzureItemsFake(dict(REMOTE_FILES), api=SERVER_API)
    inv = ado_server(srv, "7.0").remote_inventory(owner="proj", repo="repo", ref="main")
    assert inv.exists("app/main.py") and inv.source.endswith("on Azure DevOps Server")
    assert all(c[2].get("api-version") == "7.0" for c in srv.calls)


def test_remote_check_refuses_on_bitbucket_cloud_when_a_file_was_never_pushed(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    repo = repo_copy("fastapi-service")
    profile, inv = svc.analyze(str(repo))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="bitbucket-pipelines")),
                             profile.root)
    files = _tree_of(repo)
    del files["requirements-dev.txt"]
    fake = BitbucketTreeFake(files, pagelen=100)
    with pytest.raises(ApprovalError, match="INVALID against 'main' on Bitbucket"):
        Integrations(bitbucket=bitbucket_tree(fake)).create_pull_request(
            svc, run.run_id, approved_by="lead", approve=True, owner="ws", repo="repo")
    fake2 = BitbucketTreeFake(_tree_of(repo), pagelen=100)
    sc = bitbucket_tree(fake2)
    seen = []
    real = sc.create_pull_request
    sc.create_pull_request = lambda **kw: seen.append(kw) or {"number": 1, "url": "u", "head_branch": "h",
                                                              "draft": True, "overwrote_existing": False}
    out = Integrations(bitbucket=sc).create_pull_request(svc, run.run_id, approved_by="lead", approve=True,
                                                         owner="ws", repo="repo")
    assert out["remote_validation"].startswith("VALID") and seen and real


# ----------------------------------------------------------------------------- request-path safety
@pytest.mark.parametrize("target, owner, repo, branch", [
    ("github", "a/../../user", "r", "main"),          # dot segments would reach /user/... with the token
    ("github", "..", "r", "main"),
    ("github", "o", "r/../x", "main"),
    ("github", "o", "r", "../../../user"),
    ("github", "o", "r", "feature//x"),
    ("github", "o/extra", "r", "main"),              # GitHub owners have no "/"
    ("bitbucket", "ws/x", "r", "main"),
    ("azure-repos", "org", "r", "main"),             # needs organization/project
    ("azure-repos", "org/./proj", "r", "main"),
    ("gitlab", "grp/../other", "p", "main"),
    ("bitbucket-dc", "OPS", "svc", "/main"),
])
def test_names_that_could_redirect_api_requests_are_rejected(target, owner, repo, branch):
    from cicd_agent.integrations import check_target_names
    with pytest.raises(IntegrationError, match="Invalid"):
        check_target_names(target, owner, repo, branch)


def test_legitimate_names_are_accepted():
    from cicd_agent.integrations import check_target_names
    check_target_names("github", "my-org", "repo.name_1", "feature/x-1.2")
    check_target_names("gitlab", "group/sub/team", "proj", "release/2025.1")
    check_target_names("azure-repos", "org/proj", "repo", "main")
    check_target_names("azure-devops-server", "proj", "repo", "main")


def test_crafted_owner_never_reaches_the_host(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo_copy("fastapi-service")))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider="github-actions")), profile.root)
    fake = GitHubFake()
    integ = Integrations(source_control=GitHubSourceControl("t", client=httpx.Client(
        transport=httpx.MockTransport(fake))))
    with pytest.raises(IntegrationError, match="Invalid owner"):
        integ.create_pull_request(svc, run.run_id, approved_by="lead", approve=True, owner="a/../../user",
                                  repo="r")
    assert not fake.calls
