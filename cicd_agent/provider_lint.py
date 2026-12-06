"""Opt-in validation by each CI/CD provider's own linter.

The agent's validator is static and local. When the user asks for it and has configured access,
the pipeline can also be checked by the provider's own tool:

- GitLab CI/CD: the CI Lint API, POST /projects/:id/ci/lint (GITLAB_TOKEN, GITLAB_LINT_PROJECT,
  optional GITLAB_URL). Static check only (dry_run false): no pipeline is created.
- Jenkins: the declarative linter, POST $JENKINS_URL/pipeline-model-converter/validate with the
  form field `jenkinsfile` (JENKINS_URL, JENKINS_USER, JENKINS_API_TOKEN).
- CircleCI: the CircleCI CLI, `circleci config validate - --json` (the `circleci` executable on
  PATH; CIRCLE_TOKEN only if private orbs must resolve).

Every one of these sends the pipeline content outside this machine, so linting is never automatic,
content with a suspected hard-coded secret is never sent, and every attempt is audited. A result
is PASSED only when the tool's documented success signal is seen; anything unrecognised is
reported as NOT EXECUTED with the reason, never as a pass.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Any, Callable, Literal
from urllib.parse import quote

import httpx
from pydantic import BaseModel, Field

from . import policy
from .providers.base import Issue

JENKINS_OK = "Jenkinsfile successfully validated."
JENKINS_ERRORS = "Errors encountered validating Jenkinsfile"

# What each provider would need; shown when linting is not available.
REQUIREMENTS = {
    "gitlab-ci": "GITLAB_TOKEN and GITLAB_LINT_PROJECT (project ID or full path; optional GITLAB_URL)",
    "jenkins": "JENKINS_URL, JENKINS_USER and JENKINS_API_TOKEN",
    "circleci": "the `circleci` CLI on PATH (CIRCLE_TOKEN only for private orbs)",
}


class LintResult(BaseModel):
    status: Literal["PASSED", "FAILED", "NOT EXECUTED"]
    tool: str | None = None
    detail: str
    issues: list[Issue] = Field(default_factory=list)

    @property
    def level(self) -> str:
        return self.status if self.status != "NOT EXECUTED" else f"NOT EXECUTED - {self.detail}"


def _not_run(detail: str, tool: str | None = None) -> LintResult:
    return LintResult(status="NOT EXECUTED", tool=tool, detail=detail)


def _issue(sev: str, msg: str, rule: str = "provider-lint") -> Issue:
    return Issue(severity=sev, category="schema", rule=rule, message=msg[:500])


def available(provider_id: str, env: dict[str, str] | None = None) -> tuple[bool, str]:
    env = dict(os.environ if env is None else env)
    if provider_id == "gitlab-ci":
        ok = bool(env.get("GITLAB_TOKEN") and env.get("GITLAB_LINT_PROJECT"))
    elif provider_id == "jenkins":
        ok = bool(env.get("JENKINS_URL") and env.get("JENKINS_USER") and env.get("JENKINS_API_TOKEN"))
    elif provider_id == "circleci":
        ok = shutil.which("circleci", path=env.get("PATH")) is not None
    elif provider_id == "github-actions":
        return False, "covered by actionlint during validation when it is installed"
    else:
        return False, f"no provider linter is implemented for {provider_id}"
    return ok, "configured" if ok else f"not configured: needs {REQUIREMENTS[provider_id]}"


def lint(provider_id: str, content: str, *, env: dict[str, str] | None = None,
         client: httpx.Client | None = None, runner: Callable[..., Any] | None = None) -> LintResult:
    env = dict(os.environ if env is None else env)
    ok, why = available(provider_id, env)
    if not ok:
        return _not_run(why)
    hits = policy.scan_secrets(content)
    if hits:
        return _not_run(f"refused: the content contains {len(hits)} suspected hard-coded secret(s) and was not "
                        "sent to the provider")
    if provider_id == "gitlab-ci":
        return _gitlab(content, env, client)
    if provider_id == "jenkins":
        return _jenkins(content, env, client)
    return _circleci(content, env, runner or subprocess.run)


# ----------------------------------------------------------------------------- GitLab
def _gitlab(content: str, env: dict[str, str], client: httpx.Client | None) -> LintResult:
    tool = "GitLab CI Lint API"
    base = env.get("GITLAB_URL", "https://gitlab.com").rstrip("/")
    project = quote(env["GITLAB_LINT_PROJECT"], safe="")
    c = client or httpx.Client(timeout=60)
    try:
        r = c.post(f"{base}/api/v4/projects/{project}/ci/lint", json={"content": content, "dry_run": False},
                   headers={"PRIVATE-TOKEN": env["GITLAB_TOKEN"], "User-Agent": "cicd-agent"})
    except httpx.HTTPError as e:
        return _not_run(f"request failed ({type(e).__name__})", tool)
    finally:
        if client is None:  # created here: close it (the response body is already read)
            c.close()
    if r.status_code != 200:
        return _not_run(f"GitLab returned HTTP {r.status_code}", tool)
    try:
        body = r.json()
    except ValueError:
        return _not_run("GitLab returned a response that is not JSON", tool)
    valid = body.get("valid") if isinstance(body, dict) else None
    if not isinstance(valid, bool):
        return _not_run("GitLab's response has no boolean 'valid' field", tool)
    issues = [_issue("error", f"GitLab CI Lint: {e}") for e in body.get("errors") or []]
    issues += [_issue("warning", f"GitLab CI Lint: {w}", "provider-lint-warning") for w in body.get("warnings") or []]
    if valid and not any(i.severity == "error" for i in issues):
        return LintResult(status="PASSED", tool=tool, detail="valid", issues=issues)
    if valid:
        return _not_run("GitLab reported valid but also returned errors", tool)
    if not issues:
        issues.append(_issue("error", "GitLab CI Lint reported the configuration invalid without details."))
    return LintResult(status="FAILED", tool=tool, detail="invalid", issues=issues)


# ----------------------------------------------------------------------------- Jenkins
def _jenkins(content: str, env: dict[str, str], client: httpx.Client | None) -> LintResult:
    tool = "Jenkins declarative linter"
    url = env["JENKINS_URL"].rstrip("/") + "/pipeline-model-converter/validate"
    c = client or httpx.Client(timeout=60)
    try:
        r = c.post(url, files={"jenkinsfile": (None, content)},
                   auth=httpx.BasicAuth(env["JENKINS_USER"], env["JENKINS_API_TOKEN"]),
                   headers={"User-Agent": "cicd-agent"})
    except httpx.HTTPError as e:
        return _not_run(f"request failed ({type(e).__name__})", tool)
    finally:
        if client is None:
            c.close()
    if r.status_code != 200:
        hint = " (authentication or CSRF crumb required?)" if r.status_code in (401, 403) else ""
        return _not_run(f"Jenkins returned HTTP {r.status_code}{hint}", tool)
    text = r.text.strip()
    if JENKINS_ERRORS in text:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and JENKINS_ERRORS not in ln]
        return LintResult(status="FAILED", tool=tool, detail="invalid",
                          issues=[_issue("error", f"Jenkins linter: {ln}") for ln in lines] or
                          [_issue("error", "Jenkins linter reported errors.")])
    if text == JENKINS_OK or text.endswith(JENKINS_OK):
        return LintResult(status="PASSED", tool=tool, detail="valid")
    return _not_run("Jenkins returned an unrecognised response (is the Pipeline: Declarative plugin installed?)",
                    tool)


# ----------------------------------------------------------------------------- CircleCI
def _circleci(content: str, env: dict[str, str], runner: Callable[..., Any]) -> LintResult:
    tool = "circleci config validate"
    exe = shutil.which("circleci", path=env.get("PATH")) or "circleci"
    child_env = {**env, "CI": "true", "CIRCLE_NO_INTERACTIVE": "1", "NO_COLOR": "1"}  # no telemetry/prompts
    try:
        p = runner([exe, "config", "validate", "-", "--json"], input=content, capture_output=True, text=True,
                   timeout=120, env=child_env)
    except (OSError, subprocess.TimeoutExpired) as e:
        return _not_run(f"the CLI could not be run ({type(e).__name__})", tool)
    try:
        body = json.loads(p.stdout)
    except (ValueError, TypeError):
        return _not_run(f"the CLI gave no JSON result (exit code {p.returncode})", tool)
    valid = body.get("valid") if isinstance(body, dict) else None
    if valid is True:
        return LintResult(status="PASSED", tool=tool, detail="valid")
    if valid is False:
        errs = body.get("errors") or []
        msgs = [e if isinstance(e, str) else (e.get("message") if isinstance(e, dict) else None) or json.dumps(e)
                for e in errs]
        return LintResult(status="FAILED", tool=tool, detail="invalid",
                          issues=[_issue("error", f"CircleCI: {m}") for m in msgs] or
                          [_issue("error", "CircleCI reported the configuration invalid without details.")])
    return _not_run("the CLI's JSON has no boolean 'valid' field", tool)


def apply(report, result: LintResult) -> None:
    """Record a lint result on a ValidationReport (status becomes INVALID if the provider rejected it)."""
    report.levels["provider_linted"] = result.level + (f" ({result.tool})" if result.tool and
                                                         result.status != "NOT EXECUTED" else "")
    report.issues.extend(result.issues)
    if result.status == "FAILED":
        report.status = "INVALID"
    elif any(i.severity == "warning" for i in result.issues) and report.status == "VALID":
        report.status = "VALID WITH WARNINGS"
