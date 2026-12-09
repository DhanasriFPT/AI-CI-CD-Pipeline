"""Agent service: orchestrates scan -> review -> plan -> generate -> validate -> approve -> save.

All state lives in a state directory owned by the agent. The analysed repository
is never modified unless the user explicitly approves installing a candidate,
and an existing file is never overwritten without a separate explicit approval.
"""

from __future__ import annotations

import difflib
import json
import os
import shutil
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from . import explain, remote
from .audit import AuditLog, content_sha256
from .corrections import Correction, apply as apply_corrections
from .detectors import analyze, discovery_report
from .model import RepoProfile
from .plan import PipelinePlan, Requirements
from .planner import build_plan
from .providers import registry
from .providers.base import GeneratedPipeline
from .scanner import RepoInventory, ScanError, is_link, scan
from .validator import ValidationReport, validate


class ApprovalError(PermissionError):
    pass


class Run(BaseModel):
    run_id: str
    created_at: str
    repository: str
    repo_path: str
    provider: str
    output_path: str
    content_sha256: str
    validation_status: str
    status: str = "candidate"  # candidate | installed | rejected
    # Outcome of the provider's own linter on this exact content after it was saved (PASSED | FAILED);
    # None if it was not linted after saving. FAILED is final: install and pull requests are refused.
    provider_lint: str | None = None
    approved_by: str | None = None
    jira_issue: str | None = None
    # The repository URL when repo_path is the agent's own clone of it: install is refused (it would only
    # change that copy); the change can be proposed as a pull request instead.
    source_url: str | None = None
    history: list[dict[str, Any]] = Field(default_factory=list)


class GenerationResult(BaseModel):
    plan: PipelinePlan
    pipeline: GeneratedPipeline | None
    validation: ValidationReport | None
    explanation: list[dict[str, Any]]
    secrets: list[dict[str, Any]]
    existing_file: bool
    diff: str | None = None


def link_in_path(root: str | Path, rel: str) -> str | None:
    """First part of root/rel (repository-relative) that is a symbolic link or junction, else None.

    The scanner skips links, so a linked output path (a committed `Jenkinsfile` symlink, or `.github`
    pointing elsewhere) would look like a new file and be written through to wherever it points.
    """
    cur = Path(root)
    for part in Path(rel).parts:
        cur = cur / part
        if is_link(cur):
            return cur.relative_to(root).as_posix()
    return None


def safe_destination(root: str | Path, rel: str) -> Path:
    """Path inside the repository to write `rel` to; refuses links and anything resolving outside it."""
    base = Path(root).resolve()
    link = link_in_path(base, rel)
    if link:
        raise ApprovalError(f"{link} is a symbolic link or junction in the repository; refusing to write "
                            f"{rel} through it.")
    dest = base / rel
    if not dest.resolve().is_relative_to(base):
        raise ApprovalError(f"{rel} resolves outside the repository; refusing to write it.")
    return dest


def _write_no_follow(dest: Path, content: str) -> None:
    """Create/truncate `dest` without following a final symlink where the OS supports it."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(dest, flags, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(content.encode("utf-8"))


def _merge_plan_warnings(report: ValidationReport, plan: PipelinePlan) -> None:
    from .providers.base import Issue
    for w in plan.warnings:
        report.issues.append(Issue(severity="warning", category="workflow", rule="plan-warning", message=w))
    if report.status == "VALID" and plan.warnings:
        report.status = "VALID WITH WARNINGS"


class AgentService:
    def __init__(self, state_dir: str | Path):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.state_dir)
        self._lock = threading.Lock()  # provider-rejections.json
        # Install and reject change a run's status: serialise them so two requests for the same run (a
        # double-click) cannot both pass the "still a candidate" check.
        self._runs_lock = threading.Lock()

    # ------------------------------------------------------------------ analysis
    def analyze(self, repo_path: str, *, user: str | None = None,
                corrections: list[Correction] | None = None) -> tuple[RepoProfile, RepoInventory]:
        """repo_path: a local directory, or an HTTPS repository URL, which is cloned first (see remote.py)."""
        source = None
        if remote.looks_remote(repo_path):
            source = remote.parse_remote(repo_path)
            try:
                repo_path = str(remote.clone(source, self.state_dir))
            except remote.RemoteError as e:
                self.audit.record("repository_clone_failed", user=user, repository=source.url, error=str(e))
                raise
            self.audit.record("repository_cloned", user=user, repository=source.url, ref=source.ref,
                              clone=repo_path)
        profile, inv = analyze(repo_path)
        if source:
            profile.source = source.as_dict()
        if corrections:
            profile = apply_corrections(profile, corrections)
        self.audit.record("repository_analyzed", user=user, repository=profile.name,
                          detected_stack=[{"component": c.name, "ecosystem": c.ecosystem, "frameworks": c.frameworks}
                                          for c in profile.components],
                          corrections=len(profile.corrections), secret_findings=len(profile.secret_hits))
        return profile, inv

    @staticmethod
    def report(profile: RepoProfile) -> list[dict[str, Any]]:
        return discovery_report(profile)

    # ------------------------------------------------------------------ generation
    def generate(self, profile: RepoProfile, inv: RepoInventory, req: Requirements, *,
                 user: str | None = None) -> GenerationResult:
        provider = registry.get(req.provider)
        plan = build_plan(profile, req)
        if plan.blocking_issues:
            self.audit.record("generation_blocked", user=user, repository=profile.name, provider=req.provider,
                              blocking_issues=plan.blocking_issues)
            return GenerationResult(plan=plan, pipeline=None, validation=None, explanation=[], secrets=[],
                                    existing_file=False)
        pipeline = provider.generate_pipeline(plan, profile)
        report = validate(pipeline.content, provider_id=req.provider, inventory=inv, plan=plan)
        _merge_plan_warnings(report, plan)
        link = link_in_path(profile.root, pipeline.path)
        if link:
            from .providers.base import Issue
            report.issues.append(Issue(
                severity="error", category="security", rule="output-path-link",
                message=f"{link} is a symbolic link or junction in the repository. The candidate would be "
                        "written to wherever it points, so it cannot be saved or installed here.",
                location=pipeline.path))
            report.status = "INVALID"
        self._flag_if_rejected(report, pipeline.content)  # the generator is deterministic: same inputs, same text
        existing = inv.exists(pipeline.path)
        diff = None
        if existing:
            old = inv.read_text(pipeline.path) or ""
            diff = "".join(difflib.unified_diff(old.splitlines(True), pipeline.content.splitlines(True),
                                                f"a/{pipeline.path}", f"b/{pipeline.path} (candidate)"))
        result = GenerationResult(
            plan=plan, pipeline=pipeline, validation=report, explanation=explain.explain_plan(plan),
            secrets=[m.model_dump() for m in provider.map_secrets(plan)], existing_file=existing, diff=diff)
        self.audit.record("pipeline_generated", user=user, repository=profile.name, provider=req.provider,
                          generated_file=pipeline.path, pipeline_version=pipeline.generator_version,
                          content_sha256=content_sha256(pipeline.content), validation_result=report.status,
                          security_warnings=[i.rule for i in report.issues
                                             if i.category == "security" and i.severity != "info"],
                          existing_file_conflict=existing)
        return result

    def provider_lint(self, report, content: str, provider_id: str, *, user: str | None = None,
                      repository: str | None = None, env: dict[str, str] | None = None, **kw):
        """Opt-in: check `content` with the provider's own linter and record the result on `report`.

        The content leaves this machine (GitLab, Jenkins or CircleCI). The caller must have the user's
        explicit request; the attempt and its outcome are audited (never the content or credentials).
        """
        from . import provider_lint
        result = provider_lint.lint(provider_id, content, env=env, **kw)
        provider_lint.apply(report, result)
        if result.status == "FAILED":
            self._record_rejection(content, provider_id, result.tool)
        else:  # a later NOT EXECUTED or PASSED never undoes an earlier rejection of this exact content
            self._flag_if_rejected(report, content)
        self.audit.record("provider_lint", user=user, repository=repository, provider=provider_id,
                          tool=result.tool, outcome=result.status, detail=result.detail,
                          content_sha256=content_sha256(content), validation_result=report.status)
        return result

    # ------------------------------------------------------------------ provider rejections
    # Content a provider's own linter rejected is remembered by SHA-256 in the state directory, so the
    # rejection follows the content: every session, every saved run, the CLI and later generations.
    def _rejections_file(self) -> Path:
        return self.state_dir / "provider-rejections.json"

    def _rejections(self) -> dict[str, Any]:
        try:
            return json.loads(self._rejections_file().read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}

    def provider_rejection(self, sha256: str) -> dict[str, Any] | None:
        """How a provider's linter rejected content with this SHA-256, or None if it never did."""
        return self._rejections().get(sha256)

    def _record_rejection(self, content: str, provider_id: str, tool: str | None) -> None:
        with self._lock:
            data = self._rejections()
            data.setdefault(content_sha256(content), {
                "provider": provider_id, "tool": tool,
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            tmp = self._rejections_file().with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.replace(tmp, self._rejections_file())

    def _flag_if_rejected(self, report: ValidationReport, content: str) -> None:
        rejection = self.provider_rejection(content_sha256(content))
        if not rejection or any(i.rule == "provider-rejected" for i in report.issues):
            return
        from .providers.base import Issue
        report.issues.append(Issue(
            severity="error", category="schema", rule="provider-rejected",
            message=f"{rejection.get('tool') or 'The provider'} rejected this exact pipeline on {rejection['at']}. "
                    "It stays INVALID: change the inputs and generate again. If you are sure the rejection was "
                    "wrong, a person can delete its entry from provider-rejections.json in the agent state directory."))
        report.status = "INVALID"

    def record_provider_lint(self, run_id: str, content: str, result, *, user: str | None = None) -> Run:
        """Attach a provider-lint outcome for `content` to the saved candidate `run_id`.

        Only PASSED and FAILED are recorded, and only when `content` is exactly the saved candidate.
        A FAILED outcome is never replaced: the provider rejected this content, so it must be regenerated.
        """
        with self._runs_lock:  # an install in progress must not be overwritten with a stale status
            run = self.get_run(run_id)
            if run.status != "candidate" or content_sha256(content) != run.content_sha256:
                return run
            if result.status not in ("PASSED", "FAILED") or run.provider_lint == "FAILED":
                return run
            run.provider_lint = result.status
            run.history.append({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                "event": "provider_lint", "user": user, "outcome": result.status,
                                "tool": result.tool})
            self._write_run(run)
            return run

    # ------------------------------------------------------------------ candidates
    def save_candidate(self, result: GenerationResult, repo_path: str, *, user: str | None = None,
                       jira_issue: str | None = None, source_url: str | None = None) -> Run:
        if result.pipeline is None or result.validation is None:
            raise ApprovalError("Nothing to save: generation was blocked.")
        if result.validation.status == "INVALID":
            raise ApprovalError("Refusing to save an INVALID pipeline as a candidate. Fix the errors first.")
        if self.provider_rejection(content_sha256(result.pipeline.content)):
            raise ApprovalError("The provider's linter rejected this exact pipeline; change the inputs and generate again.")
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        d = self.state_dir / "candidates" / run_id
        target = d / result.pipeline.path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(result.pipeline.content, encoding="utf-8", newline="\n")
        (d / "plan.json").write_text(result.plan.model_dump_json(indent=2), encoding="utf-8")
        (d / "validation.json").write_text(result.validation.model_dump_json(indent=2), encoding="utf-8")
        (d / "EXPLANATION.md").write_text(explain.render_markdown(result.plan), encoding="utf-8")
        run = Run(run_id=run_id, created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  repository=result.plan.repository, repo_path=str(Path(repo_path).resolve()),
                  provider=result.pipeline.provider, output_path=result.pipeline.path,
                  content_sha256=content_sha256(result.pipeline.content),
                  validation_status=result.validation.status, jira_issue=jira_issue, source_url=source_url)
        run.history.append({"at": run.created_at, "event": "saved_as_candidate", "user": user})
        self._write_run(run)
        self.audit.record("candidate_saved", user=user, repository=run.repository, provider=run.provider,
                          generated_file=run.output_path, run_id=run_id, content_sha256=run.content_sha256,
                          validation_result=run.validation_status, approval_decision="pending")
        return run

    def candidate_content(self, run_id: str) -> str:
        run = self.get_run(run_id)
        return (self.state_dir / "candidates" / run_id / run.output_path).read_text(encoding="utf-8")

    def install(self, run_id: str, *, approved_by: str, approve: bool,
                overwrite_existing_approved: bool = False) -> Run:
        """Copy an approved candidate into the repository working tree. Never commits or pushes."""
        with self._runs_lock:
            return self._install(run_id, approved_by=approved_by, approve=approve,
                                 overwrite_existing_approved=overwrite_existing_approved)

    def _install(self, run_id: str, *, approved_by: str, approve: bool, overwrite_existing_approved: bool) -> Run:
        run = self.get_run(run_id)  # read under the lock: the status is current
        if not approve or not approved_by.strip():
            raise ApprovalError("Installing a candidate requires explicit approval and an approver name.")
        if run.status != "candidate":
            raise ApprovalError(f"Run {run_id} is already {run.status}.")
        if run.source_url:
            self.audit.record("install_refused", user=approved_by, repository=run.repository, run_id=run_id,
                              reason="repository was analyzed from a URL", approval_decision="refused")
            raise ApprovalError(f"This repository was analyzed from {run.source_url}, so the agent only has a "
                                "temporary clone of it. Propose the pipeline as a pull request instead, or analyze "
                                "a local working copy to write the file there.")
        content = self.candidate_content(run_id)
        if content_sha256(content) != run.content_sha256:
            raise ApprovalError("Candidate file changed after validation; regenerate and re-validate.")
        if run.provider_lint == "FAILED" or self.provider_rejection(run.content_sha256):
            self.audit.record("install_refused", user=approved_by, repository=run.repository, run_id=run_id,
                              reason="provider linter rejected the candidate", approval_decision="refused")
            raise ApprovalError("The provider's linter rejected this candidate after it was saved; "
                                "fix the errors and generate again.")
        try:
            inventory = scan(run.repo_path)
        except ScanError as e:
            self.audit.record("install_refused", user=approved_by, repository=run.repository, run_id=run_id,
                              reason="repository working tree unavailable for re-validation",
                              approval_decision="refused")
            raise ApprovalError(f"Cannot re-validate the candidate: {e}. Analyze the repository again.") from e
        report = validate(content, provider_id=run.provider, inventory=inventory)
        if report.status == "INVALID":
            raise ApprovalError("Re-validation against the current repository failed; not installing.")
        dest = self._safe_destination_audited(run, approved_by)
        backup = None
        if dest.exists():
            if not overwrite_existing_approved:
                self.audit.record("install_refused", user=approved_by, repository=run.repository, run_id=run_id,
                                  reason="existing file; overwrite not approved", approval_decision="refused")
                raise ApprovalError(f"{run.output_path} already exists in the repository. Review the diff and "
                                    "approve the overwrite explicitly, or choose a different pipeline name.")
            backup = self.state_dir / "backups" / run_id / run.output_path
            if backup.exists():  # never replace the copy of the original file
                raise ApprovalError(f"A backup for run {run_id} already exists; not overwriting it.")
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(dest, backup)
        dest.parent.mkdir(parents=True, exist_ok=True)
        self._safe_destination_audited(run, approved_by)  # nothing was swapped for a link meanwhile
        _write_no_follow(dest, content)
        run.status = "installed"
        run.approved_by = approved_by
        run.history.append({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": "installed",
                            "user": approved_by, "overwrote_existing": backup is not None})
        self._write_run(run)
        self.audit.record("candidate_installed", user=approved_by, repository=run.repository, run_id=run_id,
                          generated_file=run.output_path, approval_decision="approved",
                          overwrote_existing=backup is not None, backup=str(backup) if backup else None,
                          note="Written to working tree only; not committed or pushed.")
        return run

    def _safe_destination_audited(self, run: Run, user: str) -> Path:
        try:
            return safe_destination(run.repo_path, run.output_path)
        except ApprovalError as e:
            self.audit.record("install_refused", user=user, repository=run.repository, run_id=run.run_id,
                              reason=str(e), approval_decision="refused")
            raise

    def reject(self, run_id: str, *, user: str, reason: str = "") -> Run:
        with self._runs_lock:
            return self._reject(run_id, user=user, reason=reason)

    def _reject(self, run_id: str, *, user: str, reason: str) -> Run:
        run = self.get_run(run_id)
        if run.status != "candidate":
            raise ApprovalError(f"Run {run_id} is already {run.status}; only candidates can be rejected.")
        run.status = "rejected"
        run.history.append({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": "rejected",
                            "user": user, "reason": reason})
        self._write_run(run)
        self.audit.record("candidate_rejected", user=user, repository=run.repository, run_id=run_id,
                          approval_decision="rejected", reason=reason)
        return run

    # ------------------------------------------------------------------ history
    def _write_run(self, run: Run) -> None:
        p = self.state_dir / "candidates" / run.run_id / "run.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(run.model_dump_json(indent=2), encoding="utf-8")

    def get_run(self, run_id: str) -> Run:
        if not run_id.replace("-", "").replace("T", "").replace("Z", "").isalnum():
            raise KeyError(run_id)
        p = self.state_dir / "candidates" / run_id / "run.json"
        if not p.exists():
            raise KeyError(run_id)
        return Run.model_validate(json.loads(p.read_text(encoding="utf-8")))

    def runs(self) -> list[Run]:
        d = self.state_dir / "candidates"
        if not d.exists():
            return []
        out = [Run.model_validate(json.loads((p / "run.json").read_text(encoding="utf-8")))
               for p in sorted(d.iterdir(), reverse=True) if (p / "run.json").exists()]
        return out
