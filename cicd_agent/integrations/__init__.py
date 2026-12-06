"""External integrations behind adapter interfaces.

Implemented: GitHub (draft pull requests), GitLab (draft merge requests), Bitbucket Cloud,
Bitbucket Data Center, Azure Repos and Azure DevOps Server (draft pull requests), Jira
(work management: read issue, comment, optional custom field), Slack (notification).
Planned adapters raise IntegrationNotImplemented.

Credentials come only from environment variables and are never logged,
returned by the API, or written to the audit log.
"""

from __future__ import annotations

import os
import re
import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..audit import content_sha256


class IntegrationError(RuntimeError):
    pass


class IntegrationNotImplemented(IntegrationError, NotImplementedError):
    pass


ISSUE_KEY = re.compile(r"\b([A-Z][A-Z0-9_]+-\d+)\b")


def extract_issue_key(*texts: str | None) -> str | None:
    """Jira key from user input, branch name or PR title (first match wins, in argument order)."""
    for t in texts:
        if t:
            m = ISSUE_KEY.search(t.upper() if "/" in t else t)
            if m:
                return m.group(1)
    return None


# ----------------------------------------------------------------------------- interfaces
class SourceControlProvider(ABC):
    name: str

    @abstractmethod
    def create_pull_request(self, *, owner: str, repo: str, base_branch: str, head_branch: str, path: str,
                            content: str, title: str, body: str, overwrite_existing_approved: bool) -> dict: ...

    def remote_inventory(self, *, owner: str, repo: str, ref: str):
        """Read-only file inventory of `ref` on the host, for validating a candidate against it."""
        raise IntegrationNotImplemented(f"remote base-branch check not implemented for {self.name}")


MAX_REMOTE_FILES = 50_000  # same ceiling as the local scan


class WorkTracker(ABC):
    name: str

    @abstractmethod
    def get_issue(self, key: str) -> dict: ...

    @abstractmethod
    def add_comment(self, key: str, text: str) -> dict: ...

    @abstractmethod
    def update_status_field(self, key: str, value: str) -> dict: ...


class Notifier(ABC):
    name: str

    @abstractmethod
    def notify(self, text: str) -> dict: ...


class _Planned:
    def __init__(self, name: str):
        self.name = name

    def __getattr__(self, item):
        raise IntegrationNotImplemented(f"{self.name} integration is not implemented yet.")


# Where each provider's candidates can be proposed (first = default). A pipeline provider is only
# offered a host that can build it: Bitbucket Pipelines needs Bitbucket, GitLab CI needs GitLab.
SCM_TARGETS = {
    "github-actions": ["github"],
    "gitlab-ci": ["gitlab"],
    "azure-pipelines": ["github", "bitbucket", "azure-repos", "azure-devops-server"],
    "jenkins": ["github", "bitbucket", "bitbucket-dc"],
    "bitbucket-pipelines": ["bitbucket"],
    "circleci": ["github", "bitbucket"],
}

# How many "/"-separated parts an owner may have on each host (repo names never contain "/").
OWNER_PARTS = {"github": (1, 1), "gitlab": (1, 20), "bitbucket": (1, 1), "azure-repos": (2, 2),
               "bitbucket-dc": (1, 1), "azure-devops-server": (1, 1)}
_NAME = re.compile(r"[A-Za-z0-9._-]+")


def check_target_names(target: str, owner: str, repo: str, base_branch: str) -> None:
    """Reject names that could change which API path a request reaches.

    HTTP clients collapse "." and ".." path segments, so an owner such as "a/../../user" would send
    the server's token to another endpoint. Each part must be a plain name; the number of parts is
    fixed per host; branch names follow git's rules for "..", "//" and leading/trailing "/".
    """
    lo, hi = OWNER_PARTS[target]
    for value, label, parts_allowed in ((owner, "owner", (lo, hi)), (repo, "repo", (1, 1)),
                                        (base_branch, "base_branch", (1, 20))):
        parts = value.split("/")
        if (not 1 <= len(value) <= 100 or not parts_allowed[0] <= len(parts) <= parts_allowed[1]
                or any(not _NAME.fullmatch(p) or p in (".", "..") for p in parts) or ".." in value):
            raise IntegrationError(f"Invalid {label}.")


PLANNED = {
    "source_control": [],
    "work_management": ["Azure Boards"],
    "notification": ["Microsoft Teams", "Email"],
    "registry": ["Azure Container Registry", "Amazon ECR"],
    "observability": ["Azure Monitor", "Application Insights", "Prometheus", "Grafana", "Datadog", "Sentry"],
}


# ----------------------------------------------------------------------------- GitHub
class GitHubSourceControl(SourceControlProvider):
    name = "GitHub"

    def __init__(self, token: str, api_url: str = "https://api.github.com", client: httpx.Client | None = None):
        self._client = client or httpx.Client(timeout=30)
        self._api = api_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "cicd-agent"}

    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            headers = {**self._headers, **kw.pop("headers", {})}
            r = self._client.request(method, f"{self._api}{path}", headers=headers, **kw)
        except httpx.HTTPError as e:
            raise IntegrationError(f"GitHub request failed: {type(e).__name__}") from e
        return r

    def remote_inventory(self, *, owner, repo, ref):
        """Recursive tree of the branch's current commit; contents are read at that same commit."""
        from urllib.parse import quote
        from ..scanner import RemoteInventory, RemoteReadError, included
        base = f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
        r = self._req("GET", f"{base}/git/ref/heads/{quote(ref, safe='/')}")
        if r.status_code != 200:
            raise IntegrationError(f"Base branch '{ref}' not found or not accessible ({r.status_code}).")
        commit = r.json()["object"]["sha"]
        r = self._req("GET", f"{base}/git/commits/{commit}")
        tree_sha = (r.json().get("tree") or {}).get("sha") if r.status_code == 200 else None
        if not tree_sha:
            raise IntegrationError(f"Could not read commit {commit[:12]} ({r.status_code}).")
        r = self._req("GET", f"{base}/git/trees/{tree_sha}", params={"recursive": "1"})
        if r.status_code != 200:
            raise IntegrationError(f"Could not list the files of '{ref}' ({r.status_code}).")
        data = r.json()
        if data.get("truncated") is not False:
            raise IntegrationError(f"GitHub truncated the file listing of '{ref}' (repository too large).")
        entries = [e for e in data.get("tree") or [] if e.get("type") == "blob" and e.get("mode") != "120000"
                   and included(e.get("path", ""))]
        if len(entries) > MAX_REMOTE_FILES:
            raise IntegrationError(f"'{ref}' has more than {MAX_REMOTE_FILES} files.")

        def fetch(rel: str) -> str:
            resp = self._req("GET", f"{base}/contents/{quote(rel, safe='/')}", params={"ref": commit},
                             headers={"Accept": "application/vnd.github.raw+json"})
            if resp.status_code != 200:
                raise RemoteReadError(f"Could not read {rel} at {commit[:12]} ({resp.status_code}).")
            return resp.text

        return RemoteInventory(root=Path(f"github/{owner}/{repo}"), files=sorted(e["path"] for e in entries),
                               fetch=fetch, sizes={e["path"]: int(e.get("size") or 0) for e in entries},
                               source=f"{ref} @ {commit[:12]} on GitHub")

    def create_pull_request(self, *, owner, repo, base_branch, head_branch, path, content, title, body,
                            overwrite_existing_approved=False) -> dict:
        import base64
        from urllib.parse import quote
        base = f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}"
        r = self._req("GET", f"{base}/git/ref/heads/{quote(base_branch, safe='/')}")
        if r.status_code != 200:
            raise IntegrationError(f"Base branch '{base_branch}' not found or not accessible ({r.status_code}).")
        base_sha = r.json()["object"]["sha"]
        existing = self._req("GET", f"{base}/contents/{quote(path, safe='/')}", params={"ref": base_branch})
        existing_sha = existing.json().get("sha") if existing.status_code == 200 else None
        if existing_sha and not overwrite_existing_approved:
            raise IntegrationError(f"{path} already exists on {base_branch}; overwrite was not approved.")
        r = self._req("POST", f"{base}/git/refs", json={"ref": f"refs/heads/{head_branch}", "sha": base_sha})
        if r.status_code not in (201,):
            raise IntegrationError(f"Could not create branch '{head_branch}' ({r.status_code}).")
        put = {"message": title, "content": base64.b64encode(content.encode()).decode(), "branch": head_branch}
        if existing_sha:
            put["sha"] = existing_sha
        r = self._req("PUT", f"{base}/contents/{quote(path, safe='/')}", json=put)
        if r.status_code not in (200, 201):
            raise IntegrationError(f"Could not write {path} to '{head_branch}' ({r.status_code}).")
        r = self._req("POST", f"{base}/pulls", json={"title": title, "head": head_branch, "base": base_branch,
                                                     "body": body, "draft": True})
        if r.status_code != 201:
            raise IntegrationError(f"Could not open pull request ({r.status_code}).")
        pr = r.json()
        return {"number": pr["number"], "url": pr["html_url"], "head_branch": head_branch, "draft": True,
                "overwrote_existing": bool(existing_sha)}


# ----------------------------------------------------------------------------- GitLab
class GitLabSourceControl(SourceControlProvider):
    """GitLab REST v4: new branch, one commit, draft merge request. Never touches the target branch."""

    name = "GitLab"

    def __init__(self, token: str, base_url: str = "https://gitlab.com", client: httpx.Client | None = None):
        self._client = client or httpx.Client(timeout=30)
        self._api = base_url.rstrip("/") + "/api/v4"
        self._headers = {"PRIVATE-TOKEN": token, "User-Agent": "cicd-agent"}

    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            return self._client.request(method, f"{self._api}{path}", headers=self._headers, **kw)
        except httpx.HTTPError as e:
            raise IntegrationError(f"GitLab request failed: {type(e).__name__}") from e

    def remote_inventory(self, *, owner, repo, ref):
        """Recursive tree of the branch (keyset pagination); contents are read from the same branch."""
        from urllib.parse import quote
        from ..scanner import RemoteInventory, RemoteReadError, included
        base = f"/projects/{quote(f'{owner}/{repo}', safe='')}"
        per_page, files, token = 100, {}, None
        for _ in range(MAX_REMOTE_FILES // per_page + 1):
            params = {"ref": ref, "recursive": "true", "per_page": per_page, "pagination": "keyset"}
            if token:
                params["page_token"] = token
            r = self._req("GET", f"{base}/repository/tree", params=params)
            if r.status_code != 200:
                raise IntegrationError(f"Could not list the files of '{ref}' ({r.status_code}).")
            page = r.json()
            before = len(files)
            for e in page:
                if e.get("type") == "blob" and e.get("mode") != "120000" and included(e.get("path", "")):
                    files[e["path"]] = None
            if len(page) < per_page or len(files) == before and page[-1].get("id") == token:
                break
            token = page[-1].get("id")
            if not token:
                raise IntegrationError("GitLab returned a tree page without record IDs.")
        else:
            raise IntegrationError(f"'{ref}' has more than {MAX_REMOTE_FILES} files.")

        def fetch(rel: str) -> str:
            resp = self._req("GET", f"{base}/repository/files/{quote(rel, safe='')}/raw", params={"ref": ref})
            if resp.status_code != 200:
                raise RemoteReadError(f"Could not read {rel} on '{ref}' ({resp.status_code}).")
            return resp.text

        return RemoteInventory(root=Path(f"gitlab/{owner}/{repo}"), files=sorted(files), fetch=fetch,
                               source=f"{ref} on GitLab")

    def create_pull_request(self, *, owner, repo, base_branch, head_branch, path, content, title, body,
                            overwrite_existing_approved=False) -> dict:
        from urllib.parse import quote
        project = quote(f"{owner}/{repo}", safe="")
        base = f"/projects/{project}"
        r = self._req("GET", f"{base}/repository/branches/{quote(base_branch, safe='')}")
        if r.status_code != 200:
            raise IntegrationError(f"Base branch '{base_branch}' not found or not accessible ({r.status_code}).")
        existing = self._req("GET", f"{base}/repository/files/{quote(path, safe='')}", params={"ref": base_branch})
        exists = existing.status_code == 200
        if exists and not overwrite_existing_approved:
            raise IntegrationError(f"{path} already exists on {base_branch}; overwrite was not approved.")
        r = self._req("POST", f"{base}/repository/branches", json={"branch": head_branch, "ref": base_branch})
        if r.status_code != 201:
            raise IntegrationError(f"Could not create branch '{head_branch}' ({r.status_code}).")
        action = {"action": "update" if exists else "create", "file_path": path, "content": content}
        if exists and existing.json().get("last_commit_id"):
            action["last_commit_id"] = existing.json()["last_commit_id"]  # fail if the file changed meanwhile
        r = self._req("POST", f"{base}/repository/commits",
                      json={"branch": head_branch, "commit_message": title, "actions": [action]})
        if r.status_code != 201:
            raise IntegrationError(f"Could not commit {path} to '{head_branch}' ({r.status_code}).")
        r = self._req("POST", f"{base}/merge_requests",
                      json={"source_branch": head_branch, "target_branch": base_branch,
                            "title": f"Draft: {title}", "description": body})
        if r.status_code != 201:
            raise IntegrationError(f"Could not open merge request ({r.status_code}).")
        mr = r.json()
        return {"number": mr["iid"], "url": mr["web_url"], "head_branch": head_branch, "draft": True,
                "overwrote_existing": exists}


# ----------------------------------------------------------------------------- Azure Repos
class AzureReposSourceControl(SourceControlProvider):
    """Azure DevOps Services Git REST 7.1: one push that creates the branch at the base tip with one
    commit, then a draft pull request. Never touches the target branch.

    `owner` is "<organization>/<project>"; `repo` is the repository name or ID. Request shapes follow
    Microsoft Learn's REST reference (Pushes - Create, Refs - List, Items - Get, Pull Requests - Create).
    """

    name = "Azure Repos"
    api_version = "7.1"

    def __init__(self, token: str, base_url: str = "https://dev.azure.com", client: httpx.Client | None = None):
        self._client = client or httpx.Client(timeout=30)
        self._base = base_url.rstrip("/")
        self._auth = httpx.BasicAuth("", token)  # PAT with an empty user name
        self._headers = {"Accept": "application/json", "User-Agent": "cicd-agent"}

    def _project_root(self, owner: str) -> str:
        from urllib.parse import quote
        if owner.count("/") != 1:
            raise IntegrationError("For Azure Repos, owner must be '<organization>/<project>'.")
        org, project = (quote(x, safe="") for x in owner.split("/"))
        return f"{self._base}/{org}/{project}"

    def _req(self, method: str, url: str, **kw) -> httpx.Response:
        try:
            return self._client.request(method, url, headers=self._headers, auth=self._auth, **kw)
        except httpx.HTTPError as e:
            raise IntegrationError(f"Azure DevOps request failed: {type(e).__name__}") from e

    def remote_inventory(self, *, owner, repo, ref):
        """Items - List (recursionLevel=Full) at the branch's commit; contents via Items - Get at that commit.

        Microsoft documents no paging or item cap for the listing, and no encoding for `content`.
        """
        from urllib.parse import quote
        from ..scanner import RemoteInventory, RemoteReadError, included
        api = f"{self._project_root(owner)}/_apis/git/repositories/{quote(repo, safe='')}"
        r = self._req("GET", f"{api}/refs?filter={quote('heads/' + ref, safe='/')}&api-version={self.api_version}")
        head = next((v for v in (r.json().get("value") or []) if v.get("name") == f"refs/heads/{ref}"),
                    None) if r.status_code == 200 else None
        if not head or not head.get("objectId"):
            raise IntegrationError(f"Base branch '{ref}' not found or not accessible ({r.status_code}).")
        commit = head["objectId"]
        version = {"versionDescriptor.version": commit, "versionDescriptor.versionType": "commit",
                   "api-version": self.api_version}
        r = self._req("GET", f"{api}/items", params={"scopePath": "/", "recursionLevel": "Full", **version})
        items = r.json().get("value") if r.status_code == 200 else None
        if not isinstance(items, list):
            raise IntegrationError(f"Could not list the files of '{ref}' ({r.status_code}).")
        files = sorted(i["path"].lstrip("/") for i in items
                       if isinstance(i, dict) and i.get("gitObjectType") == "blob" and not i.get("isFolder")
                       and not i.get("isSymLink") and included(i.get("path", "").lstrip("/")))
        if len(files) > MAX_REMOTE_FILES:
            raise IntegrationError(f"'{ref}' has more than {MAX_REMOTE_FILES} files.")

        def fetch(rel: str) -> str:
            resp = self._req("GET", f"{api}/items", params={"path": "/" + rel, "includeContent": "true",
                                                           "$format": "json", **version})
            content = resp.json().get("content") if resp.status_code == 200 else None
            if not isinstance(content, str):
                raise RemoteReadError(f"Could not read {rel} at {commit[:12]} ({resp.status_code}).")
            return content

        return RemoteInventory(root=Path(f"azure/{owner}/{repo}"), files=files, fetch=fetch,
                               source=f"{ref} @ {commit[:12]} on {self.name}")

    def create_pull_request(self, *, owner, repo, base_branch, head_branch, path, content, title, body,
                            overwrite_existing_approved=False) -> dict:
        from urllib.parse import quote
        v = f"api-version={self.api_version}"
        api = f"{self._project_root(owner)}/_apis/git/repositories/{quote(repo, safe='')}"
        r = self._req("GET", f"{api}/refs?filter={quote('heads/' + base_branch, safe='/')}&{v}")
        ref = next((v for v in (r.json().get("value") or []) if v.get("name") == f"refs/heads/{base_branch}"),
                   None) if r.status_code == 200 else None
        if not ref or not ref.get("objectId"):
            raise IntegrationError(f"Base branch '{base_branch}' not found or not accessible ({r.status_code}).")
        base_sha = ref["objectId"]
        item = "/" + path.lstrip("/")
        existing = self._req("GET", f"{api}/items", params={
            "path": item, "versionDescriptor.version": base_sha, "versionDescriptor.versionType": "commit",
            "api-version": self.api_version})
        if existing.status_code not in (200, 404):
            raise IntegrationError(f"Could not check whether {path} exists ({existing.status_code}).")
        exists = existing.status_code == 200
        if exists and not overwrite_existing_approved:
            raise IntegrationError(f"{path} already exists on {base_branch}; overwrite was not approved.")
        push = {"refUpdates": [{"name": f"refs/heads/{head_branch}", "oldObjectId": base_sha}],
                "commits": [{"comment": title, "changes": [{
                    "changeType": "edit" if exists else "add", "item": {"path": item},
                    "newContent": {"content": content, "contentType": "rawtext"}}]}]}
        r = self._req("POST", f"{api}/pushes?{v}", json=push)
        if r.status_code not in (200, 201):
            raise IntegrationError(f"Could not push {path} to '{head_branch}' ({r.status_code}).")
        r = self._req("POST", f"{api}/pullrequests?{v}",
                      json={"sourceRefName": f"refs/heads/{head_branch}", "targetRefName": f"refs/heads/{base_branch}",
                            "title": title, "description": body, "isDraft": True})
        if r.status_code not in (200, 201):
            raise IntegrationError(f"Could not open pull request ({r.status_code}).")
        pr = r.json()
        web = (pr.get("repository") or {}).get("webUrl")
        url = f"{web.rstrip('/')}/pullrequest/{pr['pullRequestId']}" if web else pr.get("url")
        return {"number": pr["pullRequestId"], "url": url, "url_source": "derived from repository.webUrl" if web
                else "API URL (no web URL in the response)", "head_branch": head_branch,
                "draft": pr.get("isDraft") is True, "overwrote_existing": exists}


class AzureDevOpsServerSourceControl(AzureReposSourceControl):
    """Azure DevOps Server (on-premises): the same Git REST requests against a collection URL.

    `collection_url` is e.g. https://server/tfs/DefaultCollection or https://server/DefaultCollection;
    `owner` is the project. Microsoft Learn documents the same Refs/Items/Pushes/Pull Requests shapes
    (including isDraft) for server REST 5.0 to 7.1. `api_version` must not exceed what the server
    supports (2019: 5.0, 2020: 6.0, 2022: 7.0, 2022.1: 7.1); 5.0 works on all of them.
    """

    name = "Azure DevOps Server"
    API_VERSIONS = ("5.0", "6.0", "7.0", "7.1", "7.2")

    def __init__(self, token: str, collection_url: str, api_version: str = "5.0",
                 client: httpx.Client | None = None):
        if api_version not in self.API_VERSIONS:
            raise IntegrationError(f"Unsupported Azure DevOps Server api-version {api_version!r}; use one of "
                                   f"{', '.join(self.API_VERSIONS)}.")
        super().__init__(token, collection_url, client)
        self.api_version = api_version

    def _project_root(self, owner: str) -> str:
        from urllib.parse import quote
        if "/" in owner:
            raise IntegrationError("For Azure DevOps Server, owner is the project name (the collection is part "
                                   "of AZURE_DEVOPS_SERVER_URL).")
        return f"{self._base}/{quote(owner, safe='')}"


# ----------------------------------------------------------------------------- Bitbucket Cloud
class BitbucketSourceControl(SourceControlProvider):
    """Bitbucket Cloud REST 2.0: new branch at the base tip, one commit, draft pull request.

    Never touches the target branch. The commit is created with `parents` set to the base tip, so
    Bitbucket rejects it (409) if the new branch moved in the meantime. Endpoints and fields follow
    Atlassian's published OpenAPI description (api.bitbucket.org/swagger.json).
    """

    name = "Bitbucket"

    def __init__(self, token: str, email: str | None = None, api_url: str = "https://api.bitbucket.org/2.0",
                 client: httpx.Client | None = None):
        self._client = client or httpx.Client(timeout=30)
        self._api = api_url.rstrip("/")
        self._headers = {"Accept": "application/json", "User-Agent": "cicd-agent"}
        # API token with the Atlassian account email -> Basic; access tokens (and API tokens) -> Bearer.
        self._auth = httpx.BasicAuth(email, token) if email else None
        if not email:
            self._headers["Authorization"] = f"Bearer {token}"

    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            return self._client.request(method, f"{self._api}{path}", headers=self._headers, auth=self._auth, **kw)
        except httpx.HTTPError as e:
            raise IntegrationError(f"Bitbucket request failed: {type(e).__name__}") from e

    LIST_DEPTH = 10  # max_depth per listing request; deeper directories are listed by further requests

    def _follow(self, url: str) -> httpx.Response:
        if not url.startswith(self._api + "/"):  # never send the token to another host
            raise IntegrationError("Bitbucket returned a next-page link outside the configured API URL.")
        try:
            return self._client.get(url, headers=self._headers, auth=self._auth)
        except httpx.HTTPError as e:
            raise IntegrationError(f"Bitbucket request failed: {type(e).__name__}") from e

    def remote_inventory(self, *, owner, repo, ref):
        """Directory listing (max_depth, paginated) at the branch's commit; raw files at that commit."""
        from urllib.parse import quote
        from ..scanner import RemoteInventory, RemoteReadError, included
        base = f"/repositories/{quote(owner, safe='')}/{quote(repo, safe='')}"
        r = self._req("GET", f"{base}/refs/branches/{quote(ref, safe='')}")
        commit = (r.json().get("target") or {}).get("hash") if r.status_code == 200 else None
        if not commit:
            raise IntegrationError(f"Base branch '{ref}' not found or not accessible ({r.status_code}).")
        files: list[str] = []
        pending, requests = [""], 0
        while pending:
            directory = pending.pop()
            depth0 = directory.count("/") + 1 if directory else 0
            # The root listing needs the trailing slash; directory listings use the same form.
            url = f"{self._api}{base}/src/{commit}/" + (quote(directory, safe="/") + "/" if directory else "")
            params: dict | None = {"max_depth": self.LIST_DEPTH, "pagelen": 100}
            while url:
                requests += 1
                if requests > MAX_REMOTE_FILES // 100:
                    raise IntegrationError(f"'{ref}' needs too many listing requests.")
                resp = self._client_get(url, params) if params else self._follow(url)
                params = None
                if resp.status_code != 200:
                    raise IntegrationError(f"Could not list the files of '{ref}' ({resp.status_code}).")
                page = resp.json()
                for e in page.get("values") or []:
                    p = e.get("path", "")
                    attrs = e.get("attributes") or []
                    if e.get("type") == "commit_file" and not {"link", "subrepository"} & set(attrs):
                        if included(p):
                            files.append(p)
                    elif (e.get("type") == "commit_directory" and p.count("/") + 1 - depth0 >= self.LIST_DEPTH
                          and included(p + "/_")):  # skip ignored directories (node_modules, ...)
                        pending.append(p)  # at the depth limit: its contents were not listed
                url = page.get("next")
            if len(files) > MAX_REMOTE_FILES:
                raise IntegrationError(f"'{ref}' has more than {MAX_REMOTE_FILES} files.")

        def fetch(rel: str) -> str:
            resp = self._req("GET", f"{base}/src/{commit}/{quote(rel, safe='/')}")
            if resp.status_code != 200:
                raise RemoteReadError(f"Could not read {rel} at {commit[:12]} ({resp.status_code}).")
            return resp.content.decode("utf-8", errors="replace")

        return RemoteInventory(root=Path(f"bitbucket/{owner}/{repo}"), files=sorted(set(files)), fetch=fetch,
                               source=f"{ref} @ {commit[:12]} on Bitbucket")

    def _client_get(self, url: str, params: dict) -> httpx.Response:
        try:
            return self._client.get(url, params=params, headers=self._headers, auth=self._auth)
        except httpx.HTTPError as e:
            raise IntegrationError(f"Bitbucket request failed: {type(e).__name__}") from e

    def create_pull_request(self, *, owner, repo, base_branch, head_branch, path, content, title, body,
                            overwrite_existing_approved=False) -> dict:
        from urllib.parse import quote
        base = f"/repositories/{quote(owner, safe='')}/{quote(repo, safe='')}"
        r = self._req("GET", f"{base}/refs/branches/{quote(base_branch, safe='')}")
        if r.status_code != 200:
            raise IntegrationError(f"Base branch '{base_branch}' not found or not accessible ({r.status_code}).")
        base_sha = (r.json().get("target") or {}).get("hash")
        if not base_sha:
            raise IntegrationError(f"Bitbucket returned no commit for '{base_branch}'.")
        existing = self._req("GET", f"{base}/src/{base_sha}/{quote(path, safe='/')}", params={"format": "meta"})
        if existing.status_code not in (200, 404):
            raise IntegrationError(f"Could not check whether {path} exists ({existing.status_code}).")
        exists = existing.status_code == 200
        if exists and not overwrite_existing_approved:
            raise IntegrationError(f"{path} already exists on {base_branch}; overwrite was not approved.")
        r = self._req("POST", f"{base}/refs/branches", json={"name": head_branch, "target": {"hash": base_sha}})
        if r.status_code != 201:
            raise IntegrationError(f"Could not create branch '{head_branch}' ({r.status_code}).")
        r = self._req("POST", f"{base}/src", data={"/" + path.lstrip("/"): content, "message": title,
                                                   "branch": head_branch, "parents": base_sha})
        if r.status_code != 201:
            raise IntegrationError(f"Could not commit {path} to '{head_branch}' ({r.status_code}).")
        r = self._req("POST", f"{base}/pullrequests",
                      json={"title": title, "description": body, "draft": True, "close_source_branch": True,
                            "source": {"branch": {"name": head_branch}},
                            "destination": {"branch": {"name": base_branch}}})
        if r.status_code != 201:
            raise IntegrationError(f"Could not open pull request ({r.status_code}).")
        pr = r.json()
        return {"number": pr["id"], "url": ((pr.get("links") or {}).get("html") or {}).get("href"),
                "head_branch": head_branch, "draft": pr.get("draft") is True, "overwrote_existing": exists}


# ----------------------------------------------------------------------------- Bitbucket Data Center
class BitbucketDataCenterSourceControl(SourceControlProvider):
    """Bitbucket Data Center REST (api/latest): one "Edit file" commit that creates the new branch from
    the base branch, then a draft pull request. Never touches the target branch.

    `owner` is the project key, `repo` the repository slug. Shapes follow Atlassian's published OpenAPI
    description (dac-static.atlassian.com/server/bitbucket/9.6.swagger.v3.json). "Edit file" refuses
    project/repository access tokens (403: no user), so a personal HTTP access token is required.
    """

    name = "Bitbucket Data Center"

    def __init__(self, token: str, base_url: str, client: httpx.Client | None = None):
        self._client = client or httpx.Client(timeout=30)
        self._base = base_url.rstrip("/")
        self._headers = {"Accept": "application/json", "User-Agent": "cicd-agent",
                         "Authorization": f"Bearer {token}"}

    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            return self._client.request(method, f"{self._base}/rest/api/latest{path}", headers=self._headers, **kw)
        except httpx.HTTPError as e:
            raise IntegrationError(f"Bitbucket Data Center request failed: {type(e).__name__}") from e

    def _base_commit(self, repo_path: str, branch: str) -> str:
        r = self._req("GET", f"{repo_path}/branches", params={"filterText": branch, "boostMatches": "true",
                                                              "limit": 100})
        found = next((b for b in (r.json().get("values") or []) if b.get("id") == f"refs/heads/{branch}"),
                     None) if r.status_code == 200 else None
        if not found or not found.get("latestCommit"):
            raise IntegrationError(f"Base branch '{branch}' not found or not accessible ({r.status_code}).")
        return found["latestCommit"]

    def remote_inventory(self, *, owner, repo, ref):
        """Recursive file listing (start/limit pages) at the branch's commit; raw files at that commit.

        Atlassian's description leaves the listing's item type undocumented: only plain path strings
        are accepted, anything else stops the check.
        """
        from urllib.parse import quote
        from ..scanner import RemoteInventory, RemoteReadError, included
        repo_path = f"/projects/{quote(owner, safe='')}/repos/{quote(repo, safe='')}"
        commit = self._base_commit(repo_path, ref)
        files: list[str] = []
        start = 0
        for _ in range(MAX_REMOTE_FILES // 1000 + 1):
            r = self._req("GET", f"{repo_path}/files", params={"at": commit, "start": start, "limit": 1000})
            page = r.json() if r.status_code == 200 else None
            if not isinstance(page, dict) or not isinstance(page.get("values"), list):
                raise IntegrationError(f"Could not list the files of '{ref}' ({r.status_code}).")
            if not all(isinstance(v, str) for v in page["values"]):
                raise IntegrationError("Unrecognised file listing from Bitbucket Data Center.")
            files.extend(v for v in page["values"] if included(v))
            if page.get("isLastPage") is True:
                break
            nxt = page.get("nextPageStart")
            if not isinstance(nxt, int) or nxt <= start:
                raise IntegrationError("Bitbucket Data Center returned an unusable next page.")
            start = nxt
        else:
            raise IntegrationError(f"'{ref}' has more than {MAX_REMOTE_FILES} files.")

        def fetch(rel: str) -> str:
            resp = self._req("GET", f"{repo_path}/raw/{quote(rel, safe='/')}", params={"at": commit})
            if resp.status_code != 200:
                raise RemoteReadError(f"Could not read {rel} at {commit[:12]} ({resp.status_code}).")
            return resp.content.decode("utf-8", errors="replace")

        return RemoteInventory(root=Path(f"bitbucket-dc/{owner}/{repo}"), files=sorted(files), fetch=fetch,
                               source=f"{ref} @ {commit[:12]} on Bitbucket Data Center")

    def create_pull_request(self, *, owner, repo, base_branch, head_branch, path, content, title, body,
                            overwrite_existing_approved=False) -> dict:
        from urllib.parse import quote
        repo_path = f"/projects/{quote(owner, safe='')}/repos/{quote(repo, safe='')}"
        base_sha = self._base_commit(repo_path, base_branch)
        file_path = f"{repo_path}/browse/{quote(path.lstrip('/'), safe='/')}"
        existing = self._req("GET", file_path, params={"at": base_sha, "type": "true"})
        if existing.status_code not in (200, 404):
            raise IntegrationError(f"Could not check whether {path} exists ({existing.status_code}).")
        exists = existing.status_code == 200
        if exists and not overwrite_existing_approved:
            raise IntegrationError(f"{path} already exists on {base_branch}; overwrite was not approved.")
        # Without sourceCommitId the server treats the change as a new file and answers 409 if the file
        # exists, so an unapproved overwrite is refused even if the existence check above was wrong.
        form = {"branch": head_branch, "sourceBranch": base_branch, "message": title}
        if exists:
            form["sourceCommitId"] = base_sha
        r = self._req("PUT", file_path, data=form,
                      files={"content": (path.rsplit("/", 1)[-1], content.encode("utf-8"), "text/plain")})
        if r.status_code == 403:
            raise IntegrationError("Bitbucket Data Center refused the commit (403): project/repository access "
                                   "tokens cannot edit files; use a personal HTTP access token.")
        if r.status_code != 200:
            raise IntegrationError(f"Could not commit {path} to '{head_branch}' ({r.status_code}).")
        ref = lambda b: {"id": f"refs/heads/{b}", "repository": {"slug": repo, "project": {"key": owner}}}
        r = self._req("POST", f"{repo_path}/pull-requests",
                      json={"title": title, "description": body, "draft": True,
                            "fromRef": ref(head_branch), "toRef": ref(base_branch)})
        if r.status_code != 201:
            raise IntegrationError(f"Could not open pull request ({r.status_code}).")
        pr = r.json()
        self_links = (pr.get("links") or {}).get("self") or []
        href = self_links[0].get("href") if self_links and isinstance(self_links[0], dict) else None
        url = href or f"{self._base}{repo_path}/pull-requests/{pr['id']}"
        return {"number": pr["id"], "url": url,
                "url_source": "response links.self" if href else "derived from the server URL (no link in the response)",
                "head_branch": head_branch, "draft": pr.get("draft") is True, "overwrote_existing": exists}


# ----------------------------------------------------------------------------- Jira
def _adf_text(node: Any) -> str:
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, dict):
        if node.get("type") == "text":
            return node.get("text", "")
        sep = "\n" if node.get("type") in ("paragraph", "listItem", "heading") else ""
        return "".join(_adf_text(c) for c in node.get("content", [])) + sep
    if isinstance(node, list):
        return "".join(_adf_text(c) for c in node)
    return str(node)


class JiraWorkTracker(WorkTracker):
    """Jira Cloud REST v3. Never transitions issues: no transition method exists."""

    name = "Jira"

    def __init__(self, base_url: str, email: str, api_token: str, *, acceptance_field: str | None = None,
                 status_field: str | None = None, client: httpx.Client | None = None):
        self._client = client or httpx.Client(timeout=30)
        self._base = base_url.rstrip("/")
        self._auth = (email, api_token)
        self.acceptance_field = acceptance_field
        self.status_field = status_field

    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            return self._client.request(method, f"{self._base}{path}", auth=self._auth,
                                        headers={"Accept": "application/json"}, **kw)
        except httpx.HTTPError as e:
            raise IntegrationError(f"Jira request failed: {type(e).__name__}") from e

    def permissions(self, key: str) -> dict[str, bool]:
        r = self._req("GET", "/rest/api/3/mypermissions",
                      params={"issueKey": key, "permissions": "BROWSE_PROJECTS,ADD_COMMENTS,EDIT_ISSUES"})
        if r.status_code != 200:
            raise IntegrationError(f"Could not read Jira permissions for {key} ({r.status_code}).")
        perms = r.json().get("permissions", {})
        return {k: bool(v.get("havePermission")) for k, v in perms.items()}

    def get_issue(self, key: str) -> dict:
        fields = ["summary", "status"] + ([self.acceptance_field] if self.acceptance_field else [])
        r = self._req("GET", f"/rest/api/3/issue/{key}", params={"fields": ",".join(fields)})
        if r.status_code == 404:
            raise IntegrationError(f"Jira issue {key} not found or not visible to the connected user.")
        if r.status_code != 200:
            raise IntegrationError(f"Could not read Jira issue {key} ({r.status_code}).")
        f = r.json().get("fields", {})
        return {"key": key, "summary": f.get("summary"), "status": (f.get("status") or {}).get("name"),
                "acceptance_criteria": _adf_text(f.get(self.acceptance_field)).strip()
                if self.acceptance_field else None}

    def add_comment(self, key: str, text: str) -> dict:
        if not self.permissions(key).get("ADD_COMMENTS"):
            raise IntegrationError(f"The connected Jira user may not comment on {key}.")
        doc = {"type": "doc", "version": 1,
               "content": [{"type": "paragraph", "content": [{"type": "text", "text": line}]} if line else
                           {"type": "paragraph", "content": []} for line in text.splitlines()]}
        r = self._req("POST", f"/rest/api/3/issue/{key}/comment", json={"body": doc})
        if r.status_code != 201:
            raise IntegrationError(f"Could not add Jira comment to {key} ({r.status_code}).")
        return {"id": r.json().get("id"), "issue": key}

    def update_status_field(self, key: str, value: str) -> dict:
        if not self.status_field:
            return {"updated": False, "reason": "No CI/CD status field configured."}
        if not self.permissions(key).get("EDIT_ISSUES"):
            raise IntegrationError(f"The connected Jira user may not edit {key}.")
        r = self._req("PUT", f"/rest/api/3/issue/{key}", json={"fields": {self.status_field: value}},
                      params={"notifyUsers": "false"})
        if r.status_code != 204:
            raise IntegrationError(f"Could not update {self.status_field} on {key} ({r.status_code}).")
        return {"updated": True, "field": self.status_field, "value": value}


def jira_comment(*, repository: str, provider: str, stack: list[str], checks: list[str], validation: str,
                 warnings: list[str], generated_file: str, pr_url: str | None = None) -> str:
    lines = ["CI/CD Pipeline Generated", "", "Repository:", repository, "", "Provider:", provider, "",
             "Detected stack:", *stack, "", "Configured checks:", *[f"- {c}" for c in checks], "",
             "Validation:", validation]
    if warnings:
        lines += ["", "Warnings:", *[f"- {w}" for w in warnings[:15]]]
    lines += ["", "Generated file:", generated_file]
    if pr_url:
        lines += ["", "Pull/merge request (draft):", pr_url]
    lines += ["", "No deployment was executed. The pipeline has not been run."]
    return "\n".join(lines)


# ----------------------------------------------------------------------------- Slack
class SlackNotifier(Notifier):
    name = "Slack"

    def __init__(self, webhook_url: str, client: httpx.Client | None = None):
        self._url = webhook_url
        self._client = client or httpx.Client(timeout=15)

    def notify(self, text: str) -> dict:
        try:
            r = self._client.post(self._url, json={"text": text})
        except httpx.HTTPError as e:
            raise IntegrationError(f"Slack request failed: {type(e).__name__}") from e
        if r.status_code != 200:
            raise IntegrationError(f"Slack webhook returned {r.status_code}.")
        return {"sent": True}


# ----------------------------------------------------------------------------- container
@dataclass
class Integrations:
    source_control: SourceControlProvider | None = None  # GitHub: pull requests for github-actions runs
    gitlab: SourceControlProvider | None = None  # GitLab: merge requests for gitlab-ci runs
    bitbucket: SourceControlProvider | None = None  # Bitbucket Cloud: pull requests
    azure_repos: SourceControlProvider | None = None  # Azure Repos (Azure DevOps Services): pull requests
    bitbucket_dc: SourceControlProvider | None = None  # Bitbucket Data Center: pull requests
    azure_devops_server: SourceControlProvider | None = None  # Azure DevOps Server (on-premises)
    config_errors: dict[str, str] = field(default_factory=dict)  # target -> why it is not configured
    work_tracker: WorkTracker | None = None
    notifier: Notifier | None = None
    planned: dict[str, list[str]] = field(default_factory=lambda: PLANNED)

    def status(self) -> dict[str, Any]:
        return {"source_control": self.source_control.name if self.source_control else None,
                "gitlab": self.gitlab.name if self.gitlab else None,
                "bitbucket": self.bitbucket.name if self.bitbucket else None,
                "azure_repos": self.azure_repos.name if self.azure_repos else None,
                "bitbucket_dc": self.bitbucket_dc.name if self.bitbucket_dc else None,
                "azure_devops_server": self.azure_devops_server.name if self.azure_devops_server else None,
                "config_errors": self.config_errors,
                "work_management": self.work_tracker.name if self.work_tracker else None,
                "notification": self.notifier.name if self.notifier else None,
                "scm_targets": SCM_TARGETS,
                "planned": self.planned}

    def _scm(self, provider: str, target: str | None) -> tuple[SourceControlProvider, str]:
        allowed = SCM_TARGETS.get(provider)
        if not allowed:
            raise IntegrationError(f"Opening pull/merge requests is not implemented for {provider} candidates; "
                                   "download the candidate and commit it yourself.")
        target = target or allowed[0]
        if target not in allowed:
            raise IntegrationError(f"{provider} candidates can be proposed to {', '.join(allowed)}, not {target}.")
        scm = {"github": self.source_control, "gitlab": self.gitlab, "bitbucket": self.bitbucket,
               "azure-repos": self.azure_repos, "bitbucket-dc": self.bitbucket_dc,
               "azure-devops-server": self.azure_devops_server}[target]
        if scm is None and target in self.config_errors:
            raise IntegrationError(self.config_errors[target])
        if scm is None:
            raise IntegrationError({"github": "No GitHub integration configured (set GITHUB_TOKEN).",
                                    "gitlab": "No GitLab integration configured (set GITLAB_TOKEN, optionally "
                                              "GITLAB_URL).",
                                    "bitbucket": "No Bitbucket integration configured (set BITBUCKET_TOKEN, and "
                                                 "BITBUCKET_EMAIL for an Atlassian API token).",
                                    "azure-repos": "No Azure Repos integration configured (set AZURE_DEVOPS_TOKEN, "
                                                   "an organization-scoped PAT).",
                                    "bitbucket-dc": "No Bitbucket Data Center integration configured (set "
                                                    "BITBUCKET_DC_URL and BITBUCKET_DC_TOKEN, a personal HTTP "
                                                    "access token).",
                                    "azure-devops-server": "No Azure DevOps Server integration configured (set "
                                                           "AZURE_DEVOPS_SERVER_URL to the collection URL and "
                                                           "AZURE_DEVOPS_SERVER_TOKEN)."}[target])
        return scm, "merge request" if target == "gitlab" else "pull request"

    @staticmethod
    def _remote_validation(svc, scm, run, run_id, approved_by, *, owner, repo, base_branch, content) -> str:
        """Validate the candidate against the files of the target branch on the host (read-only).

        INVALID refuses the request. If the check cannot run, the reason is returned as NOT EXECUTED and
        the request proceeds on the local check alone; it is never reported as passed.
        """
        from ..scanner import RemoteReadError
        from ..service import ApprovalError
        from ..validator import validate
        try:
            inventory = scm.remote_inventory(owner=owner, repo=repo, ref=base_branch)
            report = validate(content, provider_id=run.provider, inventory=inventory)
        except (IntegrationError, RemoteReadError) as e:  # includes IntegrationNotImplemented
            return f"NOT EXECUTED - {e}"
        if report.status == "INVALID":
            rules = sorted({i.rule for i in report.errors})
            svc.audit.record("pull_request_refused", user=approved_by, repository=run.repository, run_id=run_id,
                             reason="validation against the target branch failed", scm=scm.name,
                             base_branch=base_branch, validation_result=report.status, rules=rules)
            raise ApprovalError(f"Candidate is INVALID against '{base_branch}' on {scm.name} ({', '.join(rules)}). "
                                "Files it relies on may exist only locally: commit and push them first, or "
                                "generate against a matching working tree.")
        return f"{report.status} ({inventory.source})"

    def create_pull_request(self, svc, run_id: str, *, approved_by: str, approve: bool, owner: str, repo: str,
                            base_branch: str = "main", jira_issue: str | None = None,
                            overwrite_existing_approved: bool = False, scm: str | None = None) -> dict:
        from ..service import ApprovalError
        from ..validator import validate
        if not approve or not approved_by.strip():
            raise ApprovalError("Creating a pull request requires explicit approval and an approver name.")
        provider = svc.get_run(run_id).provider
        target = scm or (SCM_TARGETS.get(provider) or [""])[0]
        scm, kind = self._scm(provider, scm)
        check_target_names(target, owner, repo, base_branch)
        run = svc.get_run(run_id)
        if run.status != "candidate":
            raise ApprovalError(f"Run {run_id} is {run.status}; only candidates can be proposed.")
        content = svc.candidate_content(run_id)
        if content_sha256(content) != run.content_sha256:
            raise ApprovalError("Candidate changed after validation.")
        if run.provider_lint == "FAILED" or svc.provider_rejection(run.content_sha256):
            svc.audit.record("pull_request_refused", user=approved_by, repository=run.repository, run_id=run_id,
                             reason="provider linter rejected the candidate")
            raise ApprovalError("The provider's linter rejected this candidate after it was saved; "
                                "fix the errors and generate again.")
        # Re-check against the repository as it is now (as install does): commands that existed when the
        # candidate was generated may have been removed since.
        from ..scanner import ScanError, scan
        try:
            inventory = scan(run.repo_path)
        except ScanError as e:
            svc.audit.record("pull_request_refused", user=approved_by, repository=run.repository, run_id=run_id,
                             reason="repository working tree unavailable for re-validation")
            raise ApprovalError(f"Cannot re-validate the candidate: {e}. Analyze the repository again.") from e
        report = validate(content, provider_id=run.provider, inventory=inventory)
        if report.status == "INVALID":
            rules = sorted({i.rule for i in report.errors})
            svc.audit.record("pull_request_refused", user=approved_by, repository=run.repository, run_id=run_id,
                             reason="re-validation failed", validation_result=report.status, rules=rules)
            raise ApprovalError("Candidate is INVALID against the current repository; not proposing it "
                                f"({', '.join(rules)}).")
        remote_status = self._remote_validation(svc, scm, run, run_id, approved_by, owner=owner, repo=repo,
                                                base_branch=base_branch, content=content)
        key = extract_issue_key(jira_issue, run.jira_issue)
        title = (f"{key}: " if key else "") + f"Add CI/CD pipeline ({run.output_path})"
        body = ("Generated by cicd-agent as a **draft** for human review.\n\n"
                f"- Validation: {report.status} (static validation, repeated against the local working tree "
                "just before this request; the pipeline has not run)\n"
                "- Commands were checked against the local working tree, which may differ from the base branch\n"
                f"- Check against {base_branch} on {scm.name}: {remote_status}\n"
                f"- Approved for this {kind} by: {approved_by}\n- Candidate run: {run_id}\n\n"
                "No deployment was executed. Configure required secrets/variables and environment protection "
                "rules before merging.")
        # A new branch for every attempt: if an earlier attempt created its branch and then failed, a retry
        # must not stop on "branch already exists". Failed attempts are audited with their branch name.
        head_branch = f"cicd-agent/{run_id}-{uuid.uuid4().hex[:6]}"
        try:
            pr = scm.create_pull_request(
                owner=owner, repo=repo, base_branch=base_branch, head_branch=head_branch,
                path=run.output_path, content=content, title=title, body=body,
                overwrite_existing_approved=overwrite_existing_approved)
            if not isinstance(pr, dict) or not pr.get("url"):
                raise KeyError("url")
        except (KeyError, TypeError, ValueError) as e:  # the host answered with an unexpected shape
            svc.audit.record("pull_request_failed", user=approved_by, repository=run.repository, run_id=run_id,
                             scm=scm.name, head_branch=head_branch, error=f"unexpected response ({type(e).__name__})")
            raise IntegrationError(
                f"{scm.name} returned an unexpected response ({type(e).__name__}). The branch {head_branch} "
                f"and the {kind} may have been created: check {owner}/{repo} on the host before retrying.") from e
        except IntegrationError as e:
            svc.audit.record("pull_request_failed", user=approved_by, repository=run.repository, run_id=run_id,
                             scm=scm.name, head_branch=head_branch, error=str(e))
            raise
        svc.audit.record("pull_request_created", user=approved_by, repository=run.repository, run_id=run_id,
                         approval_decision="approved", pull_request=pr["url"], draft=True, kind=kind,
                         scm=scm.name, validation_result=report.status, remote_validation=remote_status)
        result: dict[str, Any] = {"pull_request": pr, "remote_validation": remote_status, "jira": None,
                                  "notification": None}
        if key and self.work_tracker:
            try:
                plan = (svc.state_dir / "candidates" / run_id / "plan.json").read_text(encoding="utf-8")
                from ..plan import PipelinePlan
                p = PipelinePlan.model_validate_json(plan)
                text = jira_comment(
                    repository=run.repository,
                    provider={"github-actions": "GitHub Actions", "gitlab-ci": "GitLab CI/CD",
                              "azure-pipelines": "Azure DevOps Pipelines", "jenkins": "Jenkins", "bitbucket-pipelines": "Bitbucket Pipelines", "circleci": "CircleCI"}.get(run.provider,
                                                                                                 run.provider), stack=sorted({s.component for s in p.stages if s.component}),
                    checks=[s.name for s in p.stages if s.category in ("quality", "test", "security", "build")],
                    validation=run.validation_status.replace("VALID WITH WARNINGS", "PASSED WITH WARNINGS")
                    .replace("VALID", "PASSED"),
                    warnings=p.warnings, generated_file=run.output_path, pr_url=pr["url"])
                result["jira"] = {"comment": self.work_tracker.add_comment(key, text),
                                  "field": self.work_tracker.update_status_field(key, "Pipeline proposed")}
                svc.audit.record("jira_updated", user=approved_by, repository=run.repository, issue=key,
                                 run_id=run_id)
            except IntegrationError as e:
                result["jira"] = {"error": str(e)}
        if self.notifier:
            try:
                result["notification"] = self.notifier.notify(
                    f"cicd-agent: draft {kind} opened for {run.repository} ({run.output_path}): {pr['url']} "
                    "(not executed, awaiting review)")
            except IntegrationError as e:
                result["notification"] = {"error": str(e)}
        return result


def build_integrations(env: dict[str, str] | None = None) -> Integrations:
    env = dict(os.environ if env is None else env)
    i = Integrations()
    if env.get("GITHUB_TOKEN"):
        i.source_control = GitHubSourceControl(env["GITHUB_TOKEN"], env.get("GITHUB_API_URL", "https://api.github.com"))
    if env.get("GITLAB_TOKEN"):
        i.gitlab = GitLabSourceControl(env["GITLAB_TOKEN"], env.get("GITLAB_URL", "https://gitlab.com"))
    if env.get("AZURE_DEVOPS_TOKEN"):
        i.azure_repos = AzureReposSourceControl(env["AZURE_DEVOPS_TOKEN"],
                                                env.get("AZURE_DEVOPS_URL", "https://dev.azure.com"))
    if env.get("AZURE_DEVOPS_SERVER_URL") and env.get("AZURE_DEVOPS_SERVER_TOKEN"):
        try:
            i.azure_devops_server = AzureDevOpsServerSourceControl(
                env["AZURE_DEVOPS_SERVER_TOKEN"], env["AZURE_DEVOPS_SERVER_URL"],
                env.get("AZURE_DEVOPS_SERVER_API_VERSION") or "5.0")
        except IntegrationError as e:
            i.config_errors["azure-devops-server"] = str(e)
    if env.get("BITBUCKET_DC_URL") and env.get("BITBUCKET_DC_TOKEN"):
        i.bitbucket_dc = BitbucketDataCenterSourceControl(env["BITBUCKET_DC_TOKEN"], env["BITBUCKET_DC_URL"])
    if env.get("BITBUCKET_TOKEN"):
        i.bitbucket = BitbucketSourceControl(env["BITBUCKET_TOKEN"], env.get("BITBUCKET_EMAIL") or None,
                                             env.get("BITBUCKET_API_URL", "https://api.bitbucket.org/2.0"))
    if env.get("JIRA_BASE_URL") and env.get("JIRA_EMAIL") and env.get("JIRA_API_TOKEN"):
        i.work_tracker = JiraWorkTracker(env["JIRA_BASE_URL"], env["JIRA_EMAIL"], env["JIRA_API_TOKEN"],
                                         acceptance_field=env.get("JIRA_ACCEPTANCE_CRITERIA_FIELD"),
                                         status_field=env.get("JIRA_CICD_STATUS_FIELD"))
    if env.get("SLACK_WEBHOOK_URL"):
        i.notifier = SlackNotifier(env["SLACK_WEBHOOK_URL"])
    return i
