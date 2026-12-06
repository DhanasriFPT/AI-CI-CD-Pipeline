"""End-to-end: the Phase 11 user journey through the HTTP API (FastAPI TestClient, in-process)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from cicd_agent.api import create_app
from tests.conftest import snapshot

pytestmark = pytest.mark.e2e


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CICD_AGENT_ALLOWED_ROOTS", str(tmp_path))
    for var in ("GITHUB_TOKEN", "GITLAB_TOKEN", "BITBUCKET_TOKEN", "BITBUCKET_EMAIL", "JIRA_BASE_URL",
                "SLACK_WEBHOOK_URL", "AZURE_DEVOPS_TOKEN", "BITBUCKET_DC_URL", "BITBUCKET_DC_TOKEN",
                "AZURE_DEVOPS_SERVER_URL", "AZURE_DEVOPS_SERVER_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.delenv("CICD_AGENT_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("CICD_AGENT_API_TOKEN", raising=False)
    return TestClient(create_app(tmp_path / "state"), base_url="http://127.0.0.1:8765")


def test_full_journey(client, repo_copy, tmp_path):
    repo = repo_copy("react-fastapi-monorepo")
    before = snapshot(repo)

    # 1-2. connect + analyse
    r = client.post("/api/analyze", json={"repo_path": str(repo), "user": "alice"})
    assert r.status_code == 200, r.text
    sid = r.json()["session_id"]
    rows = {row["area"]: row for row in r.json()["report"]}
    assert rows["Backend"]["status"] == "CONFIRMED" and "FastAPI" in rows["Backend"]["value"]

    # 3. review: correct a detection
    r = client.post(f"/api/sessions/{sid}/corrections", json={"corrections": [
        {"component": "frontend", "field": "runtime_version", "value": "22"}]})
    assert r.status_code == 200
    fe = next(c for c in r.json()["profile"]["components"] if c["name"] == "frontend")
    assert fe["runtime_version"] == "22"

    # 4-6. provider, environments, strategy -> plan
    req = {"provider": "github-actions", "environments": [{"name": "staging", "tier": "staging"},
                                                          {"name": "production", "tier": "production"}],
           "deployment_target": "kubernetes", "registry": "ghcr", "deployment_strategy": "rolling"}
    r = client.post(f"/api/sessions/{sid}/plan", json=req)
    assert r.status_code == 200 and not r.json()["plan"]["blocking_issues"]

    # 7-8. generate + validate
    r = client.post(f"/api/sessions/{sid}/generate", json=req)
    assert r.status_code == 200
    gen = r.json()
    assert gen["validation"]["status"] == "VALID WITH WARNINGS"
    assert gen["validation"]["levels"]["pipeline_executed"].startswith("NOT EXECUTED")
    assert "node-version: '22'" in gen["pipeline"]["content"]

    # 9. secrets are references only
    names = {s["name"]: s for s in gen["secrets"]}
    assert names["KUBE_CONFIG"]["provider_construct"] == "${{ secrets.KUBE_CONFIG }}"

    # 10. save candidate
    r = client.post(f"/api/sessions/{sid}/save", json={"user": "alice"})
    assert r.status_code == 200
    run_id = r.json()["run_id"]
    assert client.get(f"/api/runs/{run_id}/download").text == gen["pipeline"]["content"]

    # No existing file was overwritten; the repository is untouched.
    assert snapshot(repo) == before

    # Audit events were created and contain no secrets.
    events = [e["event"] for e in client.get("/api/audit").json()]
    assert events[:4] == ["repository_analyzed", "corrections_applied", "pipeline_generated", "candidate_saved"]
    assert [x["run_id"] for x in client.get("/api/runs").json()] == [run_id]


def test_path_outside_allowed_roots_rejected(client):
    r = client.post("/api/analyze", json={"repo_path": "C:/Windows" if __import__("os").name == "nt" else "/etc"})
    assert r.status_code == 403


def test_invalid_provider_and_unimplemented_provider(client, repo_copy, monkeypatch):
    from cicd_agent.providers import registry
    from cicd_agent.providers.base import PlannedProvider
    monkeypatch.setitem(registry._REGISTRY, "planned-ci", PlannedProvider("planned-ci", "Planned CI", "ci.yml"))
    sid = client.post("/api/analyze", json={"repo_path": str(repo_copy("react-vite"))}).json()["session_id"]
    assert client.post(f"/api/sessions/{sid}/generate", json={"provider": "travis"}).status_code == 400
    r = client.post(f"/api/sessions/{sid}/generate", json={"provider": "planned-ci"})
    assert r.status_code == 400 and "not implemented" in r.json()["detail"]


def test_missing_deployment_target_blocks_generation(client, repo_copy):
    sid = client.post("/api/analyze", json={"repo_path": str(repo_copy("fastapi-service"))}).json()["session_id"]
    r = client.post(f"/api/sessions/{sid}/generate", json={"environments": [{"name": "qa", "tier": "staging"}],
                                                           "registry": "ghcr", "deployment_strategy": "rolling"})
    assert r.status_code == 200 and r.json()["pipeline"] is None
    assert client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).status_code == 409


def test_existing_pipeline_install_conflict(client, repo_copy):
    repo = repo_copy("existing-pipeline")
    original = (repo / ".github/workflows/ci.yml").read_text()
    sid = client.post("/api/analyze", json={"repo_path": str(repo)}).json()["session_id"]
    review = client.get(f"/api/sessions/{sid}/existing").json()
    assert review[0]["validation"]["status"] == "INVALID"  # unpinned actions, no permissions
    gen = client.post(f"/api/sessions/{sid}/generate", json={}).json()
    assert gen["existing_file"] and gen["diff"]
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "bob"}).json()["run_id"]
    r = client.post(f"/api/runs/{run_id}/install", json={"approved_by": "bob", "approve": True})
    assert r.status_code == 409
    assert (repo / ".github/workflows/ci.yml").read_text() == original


def test_pull_request_requires_configuration_and_approval(client, repo_copy):
    sid = client.post("/api/analyze", json={"repo_path": str(repo_copy("react-vite"))}).json()["session_id"]
    client.post(f"/api/sessions/{sid}/generate", json={})
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "a"}).json()["run_id"]
    r = client.post(f"/api/runs/{run_id}/pull-request", json={"approved_by": "a", "approve": False,
                                                              "owner": "o", "repo": "r"})
    assert r.status_code == 409
    r = client.post(f"/api/runs/{run_id}/pull-request", json={"approved_by": "a", "approve": True,
                                                              "owner": "o", "repo": "r"})
    assert r.status_code == 502 and "GITHUB_TOKEN" in r.json()["detail"]


def test_ui_served(client):
    assert "CI/CD Pipeline Generator" in client.get("/").text
    assert client.get("/static/app.js").status_code == 200


def test_options_are_provider_specific(client):
    caps = client.get("/api/options").json()["capabilities"]
    assert set(caps["gitlab-ci"]["deployment_targets"]) == {"kubernetes"}
    assert set(caps["gitlab-ci"]["registries"]) == {"gitlab"}
    assert "codeql" not in caps["gitlab-ci"]["scans"] and "sast" not in caps["github-actions"]["scans"]


def test_gitlab_journey(client, repo_copy):
    repo = repo_copy("react-fastapi-monorepo")
    before = snapshot(repo)
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "alice"}).json()["session_id"]
    req = {"provider": "gitlab-ci", "environments": [{"name": "staging", "tier": "staging"},
                                                     {"name": "production", "tier": "production"}],
           "deployment_target": "kubernetes", "registry": "gitlab", "deployment_strategy": "rolling"}
    gen = client.post(f"/api/sessions/{sid}/generate", json=req).json()
    assert gen["pipeline"]["path"] == ".gitlab-ci.yml"
    assert gen["validation"]["status"] == "VALID WITH WARNINGS"
    assert gen["validation"]["levels"]["deployment_executed"].startswith("NOT EXECUTED")
    assert {s["name"] for s in gen["secrets"]} >= {"KUBE_CONFIG"}
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "alice"}).json()["run_id"]
    assert snapshot(repo) == before
    # No GitLab integration configured: refused, never faked (and never routed to GitHub).
    r = client.post(f"/api/runs/{run_id}/pull-request", json={"approved_by": "a", "approve": True,
                                                               "owner": "o", "repo": "r"})
    assert r.status_code == 502 and "GITLAB_TOKEN" in r.json()["detail"]
    # Installing writes .gitlab-ci.yml only after approval.
    r = client.post(f"/api/runs/{run_id}/install", json={"approved_by": "bob", "approve": True})
    assert r.status_code == 200 and (repo / ".gitlab-ci.yml").read_text() == gen["pipeline"]["content"]


def test_existing_gitlab_pipeline_is_reviewed(client, repo_copy):
    repo = repo_copy("fastapi-service")
    (repo / ".gitlab-ci.yml").write_text("deploy:\n  image: alpine:latest\n  script: [kubectl apply -f k8s]\n")
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "a"}).json()["session_id"]
    items = client.get(f"/api/sessions/{sid}/existing").json()
    gl = next(i for i in items if i["path"] == ".gitlab-ci.yml")
    assert gl["validation"]["status"] == "INVALID"


def test_azure_journey(client, repo_copy):
    repo = repo_copy("react-fastapi-monorepo")
    before = snapshot(repo)
    caps = client.get("/api/options").json()["capabilities"]["azure-pipelines"]
    assert set(caps["deployment_targets"]) == {"kubernetes"} and set(caps["registries"]) == {"acr"}
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "alice"}).json()["session_id"]
    req = {"provider": "azure-pipelines", "environments": [{"name": "staging", "tier": "staging"},
                                                           {"name": "production", "tier": "production"}],
           "deployment_target": "kubernetes", "registry": "acr", "deployment_strategy": "rolling",
           "security_scans": ["dependency-audit", "container-scan"]}
    gen = client.post(f"/api/sessions/{sid}/generate", json=req).json()
    assert gen["pipeline"]["path"] == "azure-pipelines.yml"
    assert gen["validation"]["status"] == "VALID WITH WARNINGS"
    assert gen["validation"]["levels"]["deployment_executed"].startswith("NOT EXECUTED")
    assert {"KUBE_CONFIG", "ACR_PASSWORD"} <= {s["name"] for s in gen["secrets"]}
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "alice"}).json()["run_id"]
    assert snapshot(repo) == before
    r = client.post(f"/api/runs/{run_id}/pull-request", json={"approved_by": "a", "approve": True,
                                                               "owner": "o", "repo": "r"})
    assert r.status_code == 502 and "GITHUB_TOKEN" in r.json()["detail"]
    r = client.post(f"/api/runs/{run_id}/install", json={"approved_by": "bob", "approve": True})
    assert r.status_code == 200 and (repo / "azure-pipelines.yml").read_text() == gen["pipeline"]["content"]


def test_existing_azure_pipeline_is_reviewed(client, repo_copy):
    repo = repo_copy("fastapi-service")
    (repo / "azure-pipelines.yml").write_text(
        "steps:\n  - task: Bash\n    inputs:\n      targetType: inline\n      script: kubectl apply -f k8s\n")
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "a"}).json()["session_id"]
    item = next(i for i in client.get(f"/api/sessions/{sid}/existing").json() if i["path"] == "azure-pipelines.yml")
    rules = {i["rule"] for i in item["validation"]["issues"] if i["severity"] == "error"}
    assert item["validation"]["status"] == "INVALID" and {"unpinned-task", "environment-missing"} <= rules


def test_jenkins_journey(client, repo_copy):
    repo = repo_copy("spring-boot-app")
    before = snapshot(repo)
    caps = client.get("/api/options").json()["capabilities"]["jenkins"]
    assert set(caps["deployment_targets"]) == {"kubernetes"} and set(caps["registries"]) == {"docker-registry"}
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "alice"}).json()["session_id"]
    req = {"provider": "jenkins", "environments": [{"name": "staging", "tier": "staging"},
                                                   {"name": "production", "tier": "production"}],
           "deployment_target": "kubernetes", "registry": "docker-registry", "deployment_strategy": "rolling",
           "security_scans": ["dependency-audit", "container-scan"]}
    gen = client.post(f"/api/sessions/{sid}/generate", json=req).json()
    assert gen["pipeline"]["path"] == "Jenkinsfile"
    assert gen["validation"]["status"] == "VALID WITH WARNINGS"
    assert gen["validation"]["levels"]["deployment_executed"].startswith("NOT EXECUTED")
    assert "ci-production-kube-config" in gen["validation"]["required_secrets"]
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "alice"}).json()["run_id"]
    assert snapshot(repo) == before
    r = client.post(f"/api/runs/{run_id}/pull-request", json={"approved_by": "a", "approve": True,
                                                               "owner": "o", "repo": "r"})
    assert r.status_code == 502 and "GITHUB_TOKEN" in r.json()["detail"]
    r = client.post(f"/api/runs/{run_id}/install", json={"approved_by": "bob", "approve": True})
    assert r.status_code == 200 and (repo / "Jenkinsfile").read_text() == gen["pipeline"]["content"]


def test_existing_jenkinsfile_is_reviewed(client, repo_copy):
    repo = repo_copy("fastapi-service")
    (repo / "Jenkinsfile").write_text(
        "pipeline {\n  agent any\n  stages {\n    stage('Deploy production') {\n      steps {\n"
        "        withCredentials([string(credentialsId: 'kube', variable: 'T')]) {\n"
        "          sh \"kubectl --token=${T} apply -f k8s\"\n        }\n      }\n    }\n  }\n}\n")
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "a"}).json()["session_id"]
    item = next(i for i in client.get(f"/api/sessions/{sid}/existing").json() if i["path"] == "Jenkinsfile")
    rules = {i["rule"] for i in item["validation"]["issues"] if i["severity"] == "error"}
    assert item["validation"]["status"] == "INVALID"
    assert {"secret-inline-in-script", "secrets-on-pull-request", "deploy-not-branch-restricted",
            "production-without-approval"} <= rules


def test_bitbucket_journey(client, repo_copy):
    repo = repo_copy("spring-boot-app")
    before = snapshot(repo)
    caps = client.get("/api/options").json()["capabilities"]["bitbucket-pipelines"]
    assert set(caps["deployment_targets"]) == {"kubernetes"} and set(caps["registries"]) == {"docker-registry"}
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "alice"}).json()["session_id"]
    req = {"provider": "bitbucket-pipelines", "environments": [{"name": "staging", "tier": "staging"},
                                                               {"name": "production", "tier": "production"}],
           "deployment_target": "kubernetes", "registry": "docker-registry", "deployment_strategy": "rolling",
           "security_scans": ["dependency-audit", "container-scan"]}
    gen = client.post(f"/api/sessions/{sid}/generate", json=req).json()
    assert gen["pipeline"]["path"] == "bitbucket-pipelines.yml"
    assert gen["validation"]["status"] == "VALID WITH WARNINGS"
    assert gen["validation"]["levels"]["deployment_executed"].startswith("NOT EXECUTED")
    assert {"KUBE_CONFIG", "REGISTRY_PASSWORD"} <= set(gen["validation"]["required_secrets"])
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "alice"}).json()["run_id"]
    assert snapshot(repo) == before
    r = client.post(f"/api/runs/{run_id}/pull-request", json={"approved_by": "a", "approve": True,
                                                               "owner": "o", "repo": "r"})
    assert r.status_code == 502 and "No Bitbucket integration configured" in r.json()["detail"]
    r = client.post(f"/api/runs/{run_id}/pull-request", json={"approved_by": "a", "approve": True, "owner": "o",
                                                               "repo": "r", "scm": "github"})
    assert r.status_code == 502 and "bitbucket, not github" in r.json()["detail"]
    assert client.post(f"/api/runs/{run_id}/pull-request", json={"approved_by": "a", "approve": True, "owner": "o",
                                                                  "repo": "r", "scm": "svn"}).status_code == 422
    targets = client.get("/api/options").json()["integrations"]["scm_targets"]
    assert targets["bitbucket-pipelines"] == ["bitbucket"] and targets["circleci"] == ["github", "bitbucket"]
    r = client.post(f"/api/runs/{run_id}/install", json={"approved_by": "bob", "approve": True})
    assert r.status_code == 200 and (repo / "bitbucket-pipelines.yml").read_text() == gen["pipeline"]["content"]


def test_existing_bitbucket_pipeline_is_reviewed(client, repo_copy):
    repo = repo_copy("fastapi-service")
    (repo / "bitbucket-pipelines.yml").write_text(
        "pipelines:\n  default:\n    - step:\n        script:\n"
        "          - echo \"$KUBE_TOKEN\"\n          - kubectl --token=\"$KUBE_TOKEN\" apply -f k8s\n")
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "a"}).json()["session_id"]
    item = next(i for i in client.get(f"/api/sessions/{sid}/existing").json()
                if i["path"] == "bitbucket-pipelines.yml")
    rules = {i["rule"] for i in item["validation"]["issues"] if i["severity"] == "error"}
    assert item["validation"]["status"] == "INVALID"
    assert {"unpinned-image", "secret-printed", "secrets-on-pull-request", "environment-missing",
            "deploy-not-branch-restricted"} <= rules




def test_circleci_journey(client, repo_copy):
    repo = repo_copy("spring-boot-app")
    before = snapshot(repo)
    caps = client.get("/api/options").json()["capabilities"]["circleci"]
    assert set(caps["deployment_targets"]) == {"kubernetes"} and set(caps["registries"]) == {"docker-registry"}
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "alice"}).json()["session_id"]
    req = {"provider": "circleci", "environments": [{"name": "staging", "tier": "staging"},
                                                    {"name": "production", "tier": "production"}],
           "deployment_target": "kubernetes", "registry": "docker-registry", "deployment_strategy": "rolling",
           "security_scans": ["dependency-audit", "container-scan"]}
    gen = client.post(f"/api/sessions/{sid}/generate", json=req).json()
    assert gen["pipeline"]["path"] == ".circleci/config.yml"
    assert gen["validation"]["status"] == "VALID WITH WARNINGS"
    assert gen["validation"]["levels"]["deployment_executed"].startswith("NOT EXECUTED")
    assert {"KUBE_CONFIG", "REGISTRY_PASSWORD"} <= set(gen["validation"]["required_secrets"])
    run_id = client.post(f"/api/sessions/{sid}/save", json={"user": "alice"}).json()["run_id"]
    assert snapshot(repo) == before
    r = client.post(f"/api/runs/{run_id}/install", json={"approved_by": "bob", "approve": True})
    assert r.status_code == 200
    assert (repo / ".circleci" / "config.yml").read_text() == gen["pipeline"]["content"]


def test_existing_circleci_config_is_reviewed(client, repo_copy):
    repo = repo_copy("fastapi-service")
    (repo / ".circleci").mkdir()
    (repo / ".circleci" / "config.yml").write_text(
        "version: 2.1\norbs:\n  k8s: circleci/kubernetes@1\njobs:\n  deploy:\n    docker: [{image: cimg/base:current}]\n"
        "    steps:\n      - run: echo \"$KUBE_TOKEN\"\n      - run: kubectl --token=\"$KUBE_TOKEN\" apply -f k8s\n"
        "workflows:\n  main:\n    jobs: [deploy]\n")
    sid = client.post("/api/analyze", json={"repo_path": str(repo), "user": "a"}).json()["session_id"]
    item = next(i for i in client.get(f"/api/sessions/{sid}/existing").json()
                if i["path"] == ".circleci/config.yml")
    rules = {i["rule"] for i in item["validation"]["issues"] if i["severity"] == "error"}
    assert item["validation"]["status"] == "INVALID"
    assert {"unpinned-image", "unpinned-orb", "secret-printed", "secrets-on-pull-request", "environment-missing",
            "deploy-not-branch-restricted"} <= rules


def test_provider_lint_requires_confirmation_and_reports_not_configured(client, repo_copy, monkeypatch):
    for var in ("GITLAB_LINT_PROJECT", "JENKINS_URL", "JENKINS_USER", "JENKINS_API_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    sid = client.post("/api/analyze", json={"repo_path": str(repo_copy("fastapi-service"))}).json()["session_id"]
    assert client.post(f"/api/sessions/{sid}/provider-lint", json={"confirm_send": True}).status_code == 400
    gen = client.post(f"/api/sessions/{sid}/generate", json={"provider": "gitlab-ci"}).json()
    assert gen["validation"]["levels"]["provider_linted"].startswith("NOT EXECUTED - not requested")
    r = client.post(f"/api/sessions/{sid}/provider-lint", json={})
    assert r.status_code == 400 and "confirm_send" in r.json()["detail"]
    out = client.post(f"/api/sessions/{sid}/provider-lint", json={"confirm_send": True}).json()
    assert out["lint"]["status"] == "NOT EXECUTED" and "GITLAB_TOKEN" in out["lint"]["detail"]
    assert out["validation"]["levels"]["provider_linted"].startswith("NOT EXECUTED - not configured")
    assert out["validation"]["status"] != "INVALID"


# ----------------------------------------------------------------------------- DNS rebinding / Host checks
@pytest.mark.parametrize("host, status", [
    ("127.0.0.1:8765", 200), ("localhost:8765", 200), ("LOCALHOST", 200), ("[::1]:8765", 200),
    ("attacker.example:8765", 400), ("127.0.0.1.attacker.example", 400), ("", 400), ("[::1", 400),
])
def test_only_loopback_host_names_are_answered(client, host, status):
    r = client.get("/api/audit", headers={"Host": host})
    assert r.status_code == status, (host, r.text)
    if status == 400:
        assert "CICD_AGENT_ALLOWED_HOSTS" in r.json()["detail"]


def test_rebinding_page_cannot_create_a_pull_request_or_read_runs(client):
    evil = {"Host": "rebind.attacker.example:8765"}
    assert client.get("/api/runs", headers=evil).status_code == 400
    r = client.post("/api/runs/20250101T000000Z-abcdef12/pull-request", headers=evil,
                    json={"approved_by": "x", "approve": True, "owner": "o", "repo": "r"})
    assert r.status_code == 400
    assert client.get("/", headers=evil).status_code == 400, "the UI page itself is not served either"


def test_configured_hosts_are_answered(tmp_path, monkeypatch):
    monkeypatch.setenv("CICD_AGENT_ALLOWED_HOSTS", "agent.internal, build-box:8765")
    c = TestClient(create_app(tmp_path / "state", extra_hosts=["10.0.0.5"]), base_url="http://127.0.0.1")
    for h in ("agent.internal", "AGENT.internal:8765", "build-box", "10.0.0.5:8765"):
        assert c.get("/api/audit", headers={"Host": h}).status_code == 200, h
    assert c.get("/api/audit", headers={"Host": "other.internal"}).status_code == 400


# ----------------------------------------------------------------------------- session limits
def test_session_store_drops_least_recently_used_and_expires_idle_sessions():
    from cicd_agent.api import SessionStore
    now = [0.0]
    s = SessionStore(max_sessions=2, ttl_seconds=100, clock=lambda: now[0])
    s.add("a", {"n": 1})
    s.add("b", {"n": 2})
    assert s.get("a") == {"n": 1}          # "a" is now the most recently used
    s.add("c", {"n": 3})
    assert s.get("b") is None and s.get("a") and s.get("c") and len(s) == 2
    now[0] = 50
    s.get("a")                              # touching keeps it alive
    now[0] = 120
    assert s.get("c") is None, "idle for 120s > ttl"
    assert s.get("a") == {"n": 1}, "used 70s ago"


def test_expired_session_answers_404_and_runs_on_disk_survive(tmp_path, monkeypatch, repo_copy):
    monkeypatch.setenv("CICD_AGENT_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setenv("CICD_AGENT_SESSION_TTL_SECONDS", "60")
    for var in ("GITHUB_TOKEN", "GITLAB_TOKEN", "BITBUCKET_TOKEN", "AZURE_DEVOPS_TOKEN", "CICD_AGENT_ALLOWED_HOSTS"):
        monkeypatch.delenv(var, raising=False)
    now = [1000.0]
    c = TestClient(create_app(tmp_path / "state", clock=lambda: now[0]), base_url="http://127.0.0.1")
    sid = c.post("/api/analyze", json={"repo_path": str(repo_copy("fastapi-service"))}).json()["session_id"]
    assert c.post(f"/api/sessions/{sid}/generate", json={"provider": "github-actions"}).status_code == 200
    run = c.post(f"/api/sessions/{sid}/save", json={"user": "alice"}).json()
    now[0] += 61
    r = c.post(f"/api/sessions/{sid}/generate", json={"provider": "github-actions"})
    assert r.status_code == 404 and "expired" in r.json()["detail"]
    assert [x["run_id"] for x in c.get("/api/runs").json()] == [run["run_id"]]
    assert c.get(f"/api/runs/{run['run_id']}/download").status_code == 200


@pytest.mark.parametrize("var, value", [("CICD_AGENT_MAX_SESSIONS", "0"), ("CICD_AGENT_MAX_SESSIONS", "many"),
                                        ("CICD_AGENT_SESSION_TTL_SECONDS", "5")])
def test_invalid_session_limits_are_rejected_at_startup(tmp_path, monkeypatch, var, value):
    monkeypatch.setenv(var, value)
    with pytest.raises(ValueError, match=var):
        create_app(tmp_path / "state")


# ----------------------------------------------------------------------------- cross-site simple requests
@pytest.mark.parametrize("ctype", ["text/plain", "application/x-www-form-urlencoded", None])
def test_bodies_without_a_json_content_type_are_never_parsed(client, tmp_path, ctype):
    """A browser sends these cross-site without a CORS preflight; they must not reach the handlers."""
    import json as _json
    body = _json.dumps({"approved_by": "x", "approve": True, "owner": "o", "repo": "r"})
    headers = {"Content-Type": ctype} if ctype else {}
    r = client.post("/api/runs/20250101T000000Z-abcdef12/pull-request", content=body, headers=headers)
    assert r.status_code == 422, (ctype, r.status_code)
    r = client.post("/api/analyze", content=_json.dumps({"repo_path": str(tmp_path)}), headers=headers)
    assert r.status_code == 422
