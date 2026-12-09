"""HTTP API + static web UI (FastAPI).

Run: cicd-agent serve  (binds 127.0.0.1 by default)
Repository paths are restricted to CICD_AGENT_ALLOWED_ROOTS (os.pathsep-separated;
defaults to the current working directory). A repository can also be given as an HTTPS URL on a supported
host: it is cloned into the state directory (see remote.py). Requests are answered only for loopback host names and
those in CICD_AGENT_ALLOWED_HOSTS (comma-separated), which blocks DNS-rebinding pages.
The Host check does not authenticate anyone: when CICD_AGENT_API_TOKEN is set, every /api/ request must
also carry `Authorization: Bearer <token>`. `serve` refuses non-loopback interfaces without a token.
"""

from __future__ import annotations

import hmac
import os
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import explain
from .corrections import Correction, CorrectionError, apply as apply_corrections
from .detectors import discovery_report
from .integrations import IntegrationError, build_integrations
from .plan import PROVIDER_CAPABILITIES, SECURITY_SCANS, Requirements
from .planner import PlanningError, build_plan
from .providers import ProviderNotImplemented, UnknownProvider, registry
from .remote import RemoteError, looks_remote
from .scanner import ScanError
from .service import AgentService, ApprovalError, GenerationResult

WEB = Path(__file__).parent / "web"


class AnalyzeIn(BaseModel):
    repo_path: str
    user: str | None = None


class CorrectionsIn(BaseModel):
    corrections: list[Correction]


class SaveIn(BaseModel):
    user: str = Field(min_length=1)
    jira_issue: str | None = None


class InstallIn(BaseModel):
    approved_by: str = Field(min_length=1)
    approve: bool
    overwrite_existing_approved: bool = False


class RejectIn(BaseModel):
    user: str = Field(min_length=1)
    reason: str = ""


class ProviderLintIn(BaseModel):
    confirm_send: bool = False


class PullRequestIn(BaseModel):
    approved_by: str = Field(min_length=1)
    approve: bool
    owner: str
    repo: str
    base_branch: str = "main"
    jira_issue: str | None = None
    overwrite_existing_approved: bool = False
    scm: Literal["github", "gitlab", "bitbucket", "azure-repos", "bitbucket-dc", "azure-devops-server"] | None = None  # default: the provider's usual host


EXISTING_VALIDATORS = {"GitHub Actions": "github-actions", "GitLab CI/CD": "gitlab-ci",
                       "Azure DevOps Pipelines": "azure-pipelines", "Jenkins": "jenkins",
                       "Bitbucket Pipelines": "bitbucket-pipelines", "CircleCI": "circleci"}


def _allowed_roots() -> list[Path]:
    raw = os.environ.get("CICD_AGENT_ALLOWED_ROOTS")
    roots = raw.split(os.pathsep) if raw else [os.getcwd()]
    return [Path(r).resolve() for r in roots if r]


def _check_path(p: str) -> Path:
    path = Path(p).expanduser().resolve()
    if not any(path == r or r in path.parents for r in _allowed_roots()):
        raise HTTPException(403, "Repository path is outside CICD_AGENT_ALLOWED_ROOTS.")
    return path


LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _host_name(header: str) -> str:
    """Host header without the port: "[::1]:8765" -> "::1", "localhost:8765" -> "localhost"."""
    header = header.strip().lower()
    if header.startswith("["):
        return header[1:header.find("]")] if "]" in header else ""
    return header.rsplit(":", 1)[0] if header.count(":") == 1 else header


def allowed_hosts(extra: list[str] | None = None) -> set[str]:
    raw = os.environ.get("CICD_AGENT_ALLOWED_HOSTS", "")
    names = [h for h in raw.split(",")] + list(extra or [])
    return LOOPBACK_HOSTS | {_host_name(h) for h in names if h.strip()}


MIN_API_TOKEN_LENGTH = 32


def api_token_from_env() -> str | None:
    """CICD_AGENT_API_TOKEN, or None if unset. A short token is refused rather than silently weak."""
    token = os.environ.get("CICD_AGENT_API_TOKEN", "")
    if not token:
        return None
    if len(token) < MIN_API_TOKEN_LENGTH or token != token.strip():
        raise ValueError(f"CICD_AGENT_API_TOKEN must be at least {MIN_API_TOKEN_LENGTH} characters with no "
                         "surrounding spaces (for example: python -c \"import secrets; print(secrets.token_urlsafe(32))\").")
    return token


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    if not raw.isdigit() or int(raw) < minimum:
        raise ValueError(f"{name} must be a whole number >= {minimum}.")
    return int(raw)


class SessionStore:
    """Analysis sessions in memory: bounded (least recently used is dropped) and expiring when idle.

    Sessions hold a repository profile and inventory; candidates and runs are on disk and unaffected.
    """

    def __init__(self, max_sessions: int, ttl_seconds: int, clock: Callable[[], float] = time.monotonic):
        self.max_sessions, self.ttl, self._clock = max_sessions, ttl_seconds, clock
        self._items: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        # FastAPI runs the sync routes on a thread pool, so concurrent requests share this store.
        self._lock = threading.Lock()

    def _expire(self) -> None:  # caller holds the lock
        now = self._clock()
        for sid in [k for k, (used, _) in self._items.items() if now - used > self.ttl]:
            del self._items[sid]

    def add(self, sid: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._expire()
            self._items[sid] = (self._clock(), data)
            while len(self._items) > self.max_sessions:
                self._items.popitem(last=False)

    def get(self, sid: str) -> dict[str, Any] | None:
        with self._lock:
            self._expire()
            item = self._items.get(sid)
            if item is None:
                return None
            self._items[sid] = (self._clock(), item[1])
            self._items.move_to_end(sid)
            return item[1]

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


def create_app(state_dir: str | os.PathLike[str] | None = None, *,
               extra_hosts: list[str] | None = None, clock: Callable[[], float] = time.monotonic) -> FastAPI:
    svc = AgentService(state_dir or os.environ.get("CICD_AGENT_STATE_DIR", ".cicd-agent-state"))
    integrations = build_integrations()
    sessions = SessionStore(_env_int("CICD_AGENT_MAX_SESSIONS", 50),
                            _env_int("CICD_AGENT_SESSION_TTL_SECONDS", 7200, minimum=60), clock)
    # strict_content_type: a cross-site page can send text/plain or no Content-Type without a CORS
    # preflight; such bodies must never be parsed as JSON. Explicit so a default change cannot undo it.
    app = FastAPI(title="CI/CD Pipeline Generator Agent", version="0.1.0", strict_content_type=True)
    hosts = allowed_hosts(extra_hosts)
    expected_auth = f"Bearer {token}".encode() if (token := api_token_from_env()) else None

    @app.middleware("http")
    async def only_known_hosts(request: Request, call_next):
        # A page on another site whose DNS name is re-pointed to 127.0.0.1 is "same origin" for the
        # browser; its requests still carry its own Host header, so they are refused here.
        if _host_name(request.headers.get("host", "")) not in hosts:
            return JSONResponse({"detail": "Host not allowed; add it to CICD_AGENT_ALLOWED_HOSTS."}, 400)
        # Any client can send any Host header, so the check above authenticates nobody. With a token
        # configured, the API (not the static UI, which holds no data) requires it.
        if expected_auth and request.url.path.startswith("/api/"):
            sent = request.headers.get("authorization", "").encode()
            if not hmac.compare_digest(sent, expected_auth):
                return JSONResponse({"detail": "API token required: send Authorization: Bearer <token> "
                                               "(the server's CICD_AGENT_API_TOKEN)."}, 401,
                                    headers={"WWW-Authenticate": "Bearer"})
        return await call_next(request)

    def known_run(run_id: str) -> None:
        """404 for an unknown run. Checked up front so a KeyError raised later (a bug, or a host's
        unexpected response) is never reported as "Unknown run"."""
        try:
            svc.get_run(run_id)
        except KeyError as e:
            raise HTTPException(404, "Unknown run") from e

    def session(sid: str) -> dict[str, Any]:
        s = sessions.get(sid)
        if s is None:
            raise HTTPException(404, "Unknown or expired session; analyse the repository again.")
        return s

    def profile_view(s: dict) -> dict:
        p = s["profile"]
        return {"session_id": s["id"], "repository": p.name, "root": p.root, "report": discovery_report(p),
                "profile": p.model_dump(mode="json")}

    @app.get("/api/options")
    def options():
        return {
            "providers": [{"id": p.id, "name": p.display_name, "implemented": p.implemented}
                          for p in registry.all_providers()],
            # Only what each implemented adapter can actually generate and validate.
            "capabilities": PROVIDER_CAPABILITIES,
            "security_scans": SECURITY_SCANS,
            "integrations": integrations.status(),
        }

    @app.post("/api/analyze")
    def analyze(body: AnalyzeIn):
        # A URL is cloned into the agent's state directory; a local path must be inside the allowed roots.
        target = body.repo_path.strip() if looks_remote(body.repo_path) else str(_check_path(body.repo_path))
        try:
            profile, inv = svc.analyze(target, user=body.user)
        except (ScanError, RemoteError) as e:
            raise HTTPException(400, str(e)) from e
        sid = uuid.uuid4().hex
        data = {"id": sid, "profile": profile, "original": profile, "inv": inv, "result": None, "user": body.user,
                "base_validation": None, "run_id": None}
        sessions.add(sid, data)
        return profile_view(data)

    @app.post("/api/sessions/{sid}/corrections")
    def corrections(sid: str, body: CorrectionsIn):
        s = session(sid)
        try:
            s["profile"] = apply_corrections(s["original"], body.corrections)
        except CorrectionError as e:
            raise HTTPException(400, str(e)) from e
        # A pipeline generated before the corrections no longer matches the profile: it must be
        # generated again before it can be saved, linted or proposed.
        s["result"] = s["base_validation"] = s["run_id"] = None
        svc.audit.record("corrections_applied", user=s["user"], repository=s["profile"].name,
                         corrections=[c.model_dump(mode="json") for c in body.corrections])
        return profile_view(s)

    @app.post("/api/sessions/{sid}/plan")
    def plan(sid: str, req: Requirements):
        s = session(sid)
        try:
            p = build_plan(s["profile"], req)
        except (UnknownProvider, ProviderNotImplemented, PlanningError) as e:
            raise HTTPException(400, str(e)) from e
        return {"plan": p.model_dump(mode="json"), "explanation": explain.explain_plan(p)}

    @app.post("/api/sessions/{sid}/generate")
    def generate(sid: str, req: Requirements):
        s = session(sid)
        try:
            result: GenerationResult = svc.generate(s["profile"], s["inv"], req, user=s["user"])
        except (UnknownProvider, ProviderNotImplemented, PlanningError) as e:
            raise HTTPException(400, str(e)) from e
        s["result"] = result
        s["requirements"] = req
        # Provider lint always starts from the agent's own report, so repeated lints don't stack issues.
        s["base_validation"] = result.validation.model_copy(deep=True) if result.validation else None
        s["run_id"] = None  # the candidate saved from this session, if any
        return result.model_dump(mode="json")

    @app.post("/api/sessions/{sid}/provider-lint")
    def provider_lint_route(sid: str, body: ProviderLintIn):
        s = session(sid)
        result: GenerationResult | None = s.get("result")
        if not result or not result.pipeline:
            raise HTTPException(400, "Generate a pipeline first.")
        if not body.confirm_send:
            raise HTTPException(400, "Provider linting sends the pipeline to the provider; set confirm_send to true.")
        report = s["base_validation"].model_copy(deep=True)
        lint = svc.provider_lint(report, result.pipeline.content, result.pipeline.provider,
                                 user=s["user"], repository=s["profile"].name)
        result.validation = report
        out = {"lint": lint.model_dump(mode="json"), "validation": report.model_dump(mode="json"), "run": None}
        if s.get("run_id"):  # already saved: the outcome must follow the candidate, not just this session
            out["run"] = svc.record_provider_lint(s["run_id"], result.pipeline.content, lint,
                                                  user=s["user"]).model_dump(mode="json")
        return out

    @app.post("/api/sessions/{sid}/narrative")
    def narrative(sid: str):
        s = session(sid)
        if not s.get("result"):
            raise HTTPException(400, "Generate a pipeline first.")
        return explain.llm_narrative(s["result"].plan)

    @app.get("/api/sessions/{sid}/existing")
    def existing(sid: str):
        """Review existing pipelines with the same validator (read-only)."""
        from .validator import validate
        s = session(sid)
        out = []
        for e in s["profile"].existing_pipelines:
            item = {"provider": e.provider, "path": e.path, "summary": e.summary}
            pid = EXISTING_VALIDATORS.get(e.provider)
            if pid:
                rep = validate(s["inv"].read_text(e.path) or "", provider_id=pid, inventory=s["inv"])
                item["validation"] = rep.model_dump(mode="json")
            else:
                item["validation"] = None
                item["note"] = f"Validation for {e.provider} is not implemented."
            out.append(item)
        return out

    @app.post("/api/sessions/{sid}/save")
    def save(sid: str, body: SaveIn):
        s = session(sid)
        if not s.get("result"):
            raise HTTPException(400, "Generate a pipeline first.")
        try:
            run = svc.save_candidate(s["result"], s["profile"].root, user=body.user, jira_issue=body.jira_issue,
                                     source_url=(s["profile"].source or {}).get("url"))
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from e
        s["run_id"] = run.run_id
        return run.model_dump(mode="json")

    @app.get("/api/runs")
    def runs():
        return [r.model_dump(mode="json") for r in svc.runs()]

    @app.get("/api/runs/{run_id}/download", response_class=PlainTextResponse)
    def download(run_id: str):
        known_run(run_id)
        return svc.candidate_content(run_id)

    @app.post("/api/runs/{run_id}/install")
    def install(run_id: str, body: InstallIn):
        known_run(run_id)
        try:
            return svc.install(run_id, approved_by=body.approved_by, approve=body.approve,
                               overwrite_existing_approved=body.overwrite_existing_approved).model_dump(mode="json")
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from e

    @app.post("/api/runs/{run_id}/reject")
    def reject(run_id: str, body: RejectIn):
        known_run(run_id)
        try:
            return svc.reject(run_id, user=body.user, reason=body.reason).model_dump(mode="json")
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from e

    @app.post("/api/runs/{run_id}/pull-request")
    def pull_request(run_id: str, body: PullRequestIn):
        known_run(run_id)
        try:
            return integrations.create_pull_request(svc, run_id, approved_by=body.approved_by, approve=body.approve,
                                                    owner=body.owner, repo=body.repo,
                                                    base_branch=body.base_branch, jira_issue=body.jira_issue,
                                                    overwrite_existing_approved=body.overwrite_existing_approved,
                                                    scm=body.scm)
        except ApprovalError as e:
            raise HTTPException(409, str(e)) from e
        except IntegrationError as e:
            raise HTTPException(502, str(e)) from e

    @app.get("/api/audit")
    def audit():
        return svc.audit.entries()

    @app.get("/")
    def index():
        return FileResponse(WEB / "index.html")

    app.mount("/static", StaticFiles(directory=WEB), name="static")
    return app
