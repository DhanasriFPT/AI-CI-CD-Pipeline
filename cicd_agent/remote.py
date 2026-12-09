"""Analyze a repository given as an HTTPS URL (GitHub, GitLab, Bitbucket Cloud) by cloning it first.

The clone is shallow (latest commit of one branch), lives under <state dir>/clones and is refreshed on every
analysis of the same URL. It is a read-only working copy for the agent: pipelines are proposed to the host as
pull requests, never written into the clone.

Hardening: HTTPS only (no other protocol, also not for redirects or submodules), no credentials in the URL,
no submodules, no symlinks, no hooks, no Git LFS downloads, no interactive prompts, and a time limit.
By default Git's credential helpers are switched off, so only public repositories can be cloned; set
CICD_AGENT_GIT_CREDENTIALS=1 to let Git use the helpers already configured on this machine (private
repositories). The agent never reads or stores those credentials.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

KNOWN_HOSTS = {"github.com": "github", "gitlab.com": "gitlab", "bitbucket.org": "bitbucket"}
_SEGMENT = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}$")
_REF = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]{0,199}$")
_lock = threading.Lock()


class RemoteError(ValueError):
    pass


@dataclass(frozen=True)
class RemoteRepo:
    host: str
    scm: str  # github | gitlab | bitbucket: the pull-request target with the same name
    owner: str  # GitLab: the group path, which may contain "/"
    repo: str
    ref: str | None = None  # branch from a /tree/<branch> URL; None = the default branch

    @property
    def clone_url(self) -> str:
        return f"https://{self.host}/{self.owner}/{self.repo}.git"

    @property
    def url(self) -> str:
        return f"https://{self.host}/{self.owner}/{self.repo}"

    def as_dict(self) -> dict[str, str | None]:
        return asdict(self) | {"url": self.url}


def looks_remote(text: str) -> bool:
    t = text.strip().lower()
    return "://" in t or t.startswith("git@") or t.startswith(tuple(h + "/" for h in KNOWN_HOSTS))


def _hosts() -> dict[str, str]:
    """Known hosts, plus CICD_AGENT_GIT_HOSTS: comma-separated host=scm pairs (scm: github|gitlab|bitbucket)."""
    hosts = dict(KNOWN_HOSTS)
    for item in os.environ.get("CICD_AGENT_GIT_HOSTS", "").split(","):
        name, _, scm = item.strip().lower().partition("=")
        if name and scm in ("github", "gitlab", "bitbucket"):
            hosts[name] = scm
    return hosts


def parse_remote(text: str) -> RemoteRepo:
    """https://github.com/owner/repo[.git][/tree/<branch>] (and the GitLab/Bitbucket equivalents)."""
    t = text.strip()
    if t.lower().startswith("git@"):
        raise RemoteError("SSH URLs are not supported: use the HTTPS URL (https://host/owner/repository).")
    if "://" not in t:
        t = "https://" + t  # github.com/owner/repo
    try:
        parts = urlsplit(t)
        port = parts.port
    except ValueError as e:
        raise RemoteError("Not a valid repository URL.") from e
    if parts.scheme.lower() != "https":
        raise RemoteError("Only https:// repository URLs are supported.")
    if parts.username or parts.password:
        # Never accept a token in the URL: it would end up in logs, the audit trail and .git/config.
        raise RemoteError("Remove the user name or token from the URL. To clone private repositories, set "
                          "CICD_AGENT_GIT_CREDENTIALS=1 so Git uses this machine's credential helper.")
    if port is not None or parts.query or parts.fragment:
        raise RemoteError("Use the plain repository URL, without a port, '?' query or '#' fragment.")
    host = (parts.hostname or "").lower()
    scm = _hosts().get(host)
    if not scm:
        raise RemoteError(f"Host '{host}' is not supported. Supported: {', '.join(sorted(_hosts()))} "
                          "(add others with CICD_AGENT_GIT_HOSTS=host=github|gitlab|bitbucket).")
    segs = [unquote(s) for s in parts.path.split("/") if s]
    ref: str | None = None
    if scm == "gitlab":
        if "-" in segs:  # https://gitlab.com/group/sub/project/-/tree/branch
            i = segs.index("-")
            segs, rest = segs[:i], segs[i + 1:]
            ref = _ref_from(rest, "tree")
        if len(segs) < 2:
            raise RemoteError("Expected https://gitlab.com/<group>/<project>.")
        owner, repo = "/".join(segs[:-1]), segs[-1]
    else:
        if len(segs) < 2:
            raise RemoteError(f"Expected https://{host}/<owner>/<repository>.")
        owner, repo, rest = segs[0], segs[1], segs[2:]
        if rest:
            ref = _ref_from(rest, "tree" if scm == "github" else "src")
    if repo.endswith(".git"):
        repo = repo[:-4]
    for s in [*owner.split("/"), repo]:
        if not _SEGMENT.match(s) or s in (".", ".."):
            raise RemoteError(f"'{s}' is not a valid owner or repository name.")
    return RemoteRepo(host=host, scm=scm, owner=owner, repo=repo, ref=ref)


def _ref_from(rest: list[str], keyword: str) -> str | None:
    if not rest:
        return None
    if rest[0] != keyword or len(rest) < 2:
        raise RemoteError(f"Use the repository URL, or a branch URL ending in /{keyword}/<branch>.")
    ref = "/".join(rest[1:])
    if not _REF.match(ref) or ".." in ref or ref.endswith((".", "/", ".lock")):
        raise RemoteError(f"'{ref}' is not a valid branch name.")
    return ref


def git_command(remote: RemoteRepo, dest: Path, hooks_dir: Path) -> list[str]:
    cfg = ["protocol.allow=never", "protocol.https.allow=always",  # also for redirects and submodules
           "core.symlinks=false", f"core.hooksPath={hooks_dir}", "core.fsmonitor=false",
           "submodule.recurse=false", "advice.detachedHead=false"]
    if os.environ.get("CICD_AGENT_GIT_CREDENTIALS") != "1":
        cfg.append("credential.helper=")  # empty value: no credential helpers, so public repositories only
    cmd = ["git"]
    for c in cfg:
        cmd += ["-c", c]
    cmd += ["clone", "--depth", "1", "--single-branch", "--no-tags", "--no-recurse-submodules", "--quiet"]
    if remote.ref:
        cmd += ["--branch", remote.ref]
    return cmd + ["--", remote.clone_url, str(dest)]


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("GIT_") or k in ("GIT_SSL_CAINFO", "GIT_SSL_CAPATH")}
    env.update(GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never", GIT_LFS_SKIP_SMUDGE="1",
               GIT_ASKPASS="", SSH_ASKPASS="")
    return env


def _rmtree(path: Path) -> None:
    def retry_writable(func, p, _exc):  # .git object files are read-only on Windows
        os.chmod(p, stat.S_IWRITE)
        func(p)
    if path.exists():
        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=retry_writable)
        else:
            shutil.rmtree(path, onerror=retry_writable)


def clone(remote: RemoteRepo, state_dir: str | Path, *, timeout: int | None = None) -> Path:
    """Fresh shallow clone; returns the working tree, named after the repository."""
    if not shutil.which("git"):
        raise RemoteError("Git is not installed or not on PATH; it is needed to analyze a repository URL.")
    timeout = timeout or int(os.environ.get("CICD_AGENT_CLONE_TIMEOUT", "300"))
    base = Path(state_dir).resolve() / "clones"
    hooks_dir = base / ".no-hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    key = "__".join([remote.host, *remote.owner.split("/"), remote.repo]) + (
        "@" + re.sub(r"[^A-Za-z0-9_.-]", "_", remote.ref) if remote.ref else "")
    final = base / key / remote.repo
    tmp = base / f".tmp-{uuid.uuid4().hex[:8]}" / remote.repo
    tmp.parent.mkdir(parents=True)
    try:
        r = subprocess.run(git_command(remote, tmp, hooks_dir), env=_git_env(), capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as e:
        _rmtree(tmp.parent)
        raise RemoteError(f"Cloning {remote.url} took longer than {timeout} s (CICD_AGENT_CLONE_TIMEOUT).") from e
    if r.returncode != 0:
        _rmtree(tmp.parent)
        raise RemoteError(_clone_failure(remote, r.stderr))
    with _lock:  # one replacement at a time; an analysis of the same URL waits for the other
        _rmtree(final)
        final.parent.mkdir(parents=True, exist_ok=True)
        os.replace(tmp, final)
    _rmtree(tmp.parent)
    return final


def _clone_failure(remote: RemoteRepo, stderr: str) -> str:
    text = stderr.lower()
    if "could not read username" in text or "authentication" in text or "not found" in text \
            or "terminal prompts disabled" in text:
        hint = ("The repository does not exist or is private. Check the URL; for a private repository set "
                "CICD_AGENT_GIT_CREDENTIALS=1 (Git then uses this machine's credential helper), or clone it "
                "yourself and enter the local path.")
    elif remote.ref and "remote branch" in text:
        hint = f"Branch '{remote.ref}' was not found."
    else:
        last = [ln for ln in stderr.strip().splitlines() if ln.strip()][-1:] or ["unknown error"]
        hint = "git: " + last[0].strip()[:300]
    return f"Could not clone {remote.url}. {hint}"
