"""Pipeline validator: structural, repository, security and workflow validation.

Validation never executes the pipeline. The report states exactly which levels
were checked and always reports pipeline/deployment execution as NOT performed.
"""

from __future__ import annotations

import fnmatch
import json
import re
import shlex
from typing import Any

from pydantic import BaseModel, Field

from . import policy
from .plan import PipelinePlan, Tier
from .providers import registry
from .providers.base import Issue
from .scanner import RepoInventory, join, normalize

SHA_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
PLACEHOLDER = re.compile(r"(REPLACE_ME|CHANGEME|<[A-Z_ -]{3,}>|\bTODO\b|\bFIXME\b|xxx+)", re.I)
VAR_REF = re.compile(r"\$\{\{\s*vars\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
SECRET_REF = re.compile(r"\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
PROD_NAME = re.compile(r"(?i)^(prod|production|live|prd)([-_].*)?$")
DEPLOY_HINT = re.compile(r"\b(kubectl\b[^\n]*\s(apply|set\s+image|rollout\s+(restart|undo)|replace|patch|create)\b|"
                         r"helm\b[^\n]*\s(upgrade|install)\b|"
                         r"az\s+webapp|aws\s+ecs\s+update-service|gcloud\s+run\s+deploy|terraform\s+apply)\b")
DEPLOY_ACTIONS = ("azure/webapps-deploy", "azure/k8s-deploy", "aws-actions/amazon-ecs-deploy-task-definition",
                  "google-github-actions/deploy-cloudrun")
ALLOWED_JOB_WRITES = {"packages", "id-token", "security-events", "attestations"}

# Commands that are generic tooling, not repository-defined.
TOOL_COMMANDS = {"echo", "test", "curl", "kubectl", "printf", "umask", "rm", "cat", "jq", "exit", "pipx", "if",
                 "then", "fi", "else", "missing=0", "true", "false", "set", "export", "cd", "mkdir", "ls", "npx",
                 "docker", "tee", "trivy", "[", "payload=$(jq"}


class ValidationReport(BaseModel):
    status: str  # VALID | VALID WITH WARNINGS | INVALID
    levels: dict[str, str]
    issues: list[Issue] = Field(default_factory=list)
    required_variables: list[str] = Field(default_factory=list)
    required_secrets: list[str] = Field(default_factory=list)

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "warning"]


def validate(content: str, *, provider_id: str = "github-actions", inventory: RepoInventory | None = None,
             plan: PipelinePlan | None = None, default_branch: str | None = None) -> ValidationReport:
    provider = registry.get(provider_id)
    issues = list(provider.validate_syntax(content))
    syntax_ok = not any(i.category == "structure" and i.severity == "error" for i in issues)
    schema_ok = syntax_ok and not any(i.category == "schema" and i.severity == "error" for i in issues)
    levels = {
        "syntax_validated": "PASSED" if syntax_ok else "FAILED",
        "structure_validated": "PASSED" if schema_ok else ("FAILED" if syntax_ok else "NOT EXECUTED - syntax invalid"),
        "commands_validated_against_repository": "NOT EXECUTED - no repository inventory supplied",
        "provider_linted": "NOT EXECUTED - not requested (opt-in; sends the content to the provider)",
        "pipeline_executed": "NOT EXECUTED - validation never runs the pipeline",
        "deployment_executed": "NOT EXECUTED - the agent never deploys",
    }
    issues += policy.scan_secrets(content)
    req_vars: list[str] = []
    req_secrets: list[str] = []
    if syntax_ok:
        wf = provider.parse(content)
        if isinstance(wf, dict) and provider_id == "github-actions":
            branch = default_branch or (plan.requirements.default_branch if plan else "main")
            issues += _gha_security(wf, plan)
            issues += _gha_workflow(wf, plan, branch)
            if inventory is not None:
                repo_issues = _gha_repository(wf, inventory)
                issues += repo_issues
                levels["commands_validated_against_repository"] = (
                    "FAILED" if any(i.severity == "error" for i in repo_issues) else "PASSED")
            req_vars = sorted(set(VAR_REF.findall(content)))
            req_secrets = sorted(set(SECRET_REF.findall(content)) - {"GITHUB_TOKEN"})
            issues += _placeholders(content, plan, req_vars, req_secrets)
        elif isinstance(wf, dict) and provider_id == "gitlab-ci":
            from . import validator_gitlab as gl
            branch = default_branch or (plan.requirements.default_branch if plan else "main")
            issues += gl.security(wf, plan, branch)
            issues += gl.workflow(wf, plan, branch)
            if inventory is not None:
                repo_issues = gl.repository(wf, inventory, _check_cmd)
                issues += repo_issues
                levels["commands_validated_against_repository"] = (
                    "FAILED" if any(i.severity == "error" for i in repo_issues) else "PASSED")
            names, var_issues = gl.required_variables(wf, plan)
            issues += var_issues
            secret_names = {r.name for r in plan.required if r.kind == "secret"} if plan else set()
            req_secrets = sorted(n for n in names if n in secret_names or gl.SENSITIVE_NAME.search(n))
            req_vars = sorted(set(names) - set(req_secrets))
            issues += _placeholders(content, None, [], [])
        elif isinstance(wf, dict) and provider_id == "azure-pipelines":
            from . import validator_azure as az
            branch = default_branch or (plan.requirements.default_branch if plan else "main")
            issues += az.security(wf, plan, branch)
            issues += az.workflow(wf, plan, branch)
            if inventory is not None:
                repo_issues = az.repository(wf, inventory, _check_cmd)
                issues += repo_issues
                levels["commands_validated_against_repository"] = (
                    "FAILED" if any(i.severity == "error" for i in repo_issues) else "PASSED")
            names, var_issues = az.required_variables(wf, plan)
            issues += var_issues
            secret_names = {r.name for r in plan.required if r.kind == "secret"} if plan else set()
            req_secrets = sorted(n for n in names if n in secret_names or az.SENSITIVE_NAME.search(n))
            req_vars = sorted(set(names) - set(req_secrets))
            issues += _placeholders(content, None, [], [])
        elif provider_id == "jenkins" and wf is not None and not isinstance(wf, dict):
            from . import validator_jenkins as jk
            branch = default_branch or (plan.requirements.default_branch if plan else "main")
            issues += jk.security(wf, plan, branch)
            issues += jk.workflow(wf, plan, branch)
            if inventory is not None and jk.pipeline_of(wf) is not None:
                repo_issues = jk.repository(wf, inventory, _check_cmd)
                issues += repo_issues
                levels["commands_validated_against_repository"] = (
                    "FAILED" if any(i.severity == "error" for i in repo_issues) else "PASSED")
            req_vars, req_secrets, var_issues = jk.required_variables(wf, plan)
            issues += var_issues
            issues += _placeholders(jk.strip_comments(content), None, [], [])
        elif isinstance(wf, dict) and provider_id == "bitbucket-pipelines":
            from . import validator_bitbucket as bb
            branch = default_branch or (plan.requirements.default_branch if plan else "main")
            issues += bb.security(wf, plan, branch)
            issues += bb.workflow(wf, plan, branch)
            if inventory is not None:
                repo_issues = bb.repository(wf, inventory, _check_cmd)
                issues += repo_issues
                levels["commands_validated_against_repository"] = (
                    "FAILED" if any(i.severity == "error" for i in repo_issues) else "PASSED")
            req_vars, req_secrets, var_issues = bb.required_variables(wf, plan)
            issues += var_issues
            issues += _placeholders(content, None, [], [])
        elif isinstance(wf, dict) and provider_id == "circleci":
            from . import validator_circleci as cc
            branch = default_branch or (plan.requirements.default_branch if plan else "main")
            issues += cc.security(wf, plan, branch)
            issues += cc.workflow(wf, plan, branch)
            if inventory is not None:
                repo_issues = cc.repository(wf, inventory, _check_cmd)
                issues += repo_issues
                levels["commands_validated_against_repository"] = (
                    "FAILED" if any(i.severity == "error" for i in repo_issues) else "PASSED")
            req_vars, req_secrets, var_issues = cc.required_variables(wf, plan)
            issues += var_issues
            issues += _placeholders(content, None, [], [])
    errors = any(i.severity == "error" for i in issues)
    warns = any(i.severity == "warning" for i in issues)
    status = "INVALID" if errors else ("VALID WITH WARNINGS" if warns else "VALID")
    return ValidationReport(status=status, levels=levels, issues=_dedupe(issues), required_variables=req_vars,
                            required_secrets=req_secrets)


def _dedupe(issues: list[Issue]) -> list[Issue]:
    seen, out = set(), []
    for i in issues:
        k = (i.severity, i.rule, i.message, i.location)
        if k not in seen:
            seen.add(k)
            out.append(i)
    return out


# ---------------------------------------------------------------------------- helpers
def _jobs(wf: dict) -> dict[str, dict]:
    jobs = wf.get("jobs")
    return {k: v for k, v in jobs.items() if isinstance(v, dict)} if isinstance(jobs, dict) else {}


def _needs(job: dict) -> list[str]:
    n = job.get("needs", [])
    return [n] if isinstance(n, str) else list(n or [])


def _env_name(job: dict) -> str | None:
    env = job.get("environment")
    if isinstance(env, dict):
        return str(env.get("name")) if env.get("name") is not None else None
    return str(env) if env else None


def _steps(job: dict) -> list[dict]:
    steps = job.get("steps")
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def _ancestors(jobs: dict[str, dict], jid: str) -> set[str]:
    seen: set[str] = set()
    stack = list(_needs(jobs.get(jid, {})))
    while stack:
        n = stack.pop()
        if n in seen or n not in jobs:
            continue
        seen.add(n)
        stack.extend(_needs(jobs[n]))
    return seen


def _is_deploy_job(job: dict) -> bool:
    for st in _steps(job):
        if not isinstance(st, dict):
            continue
        if DEPLOY_HINT.search(str(st.get("run", ""))):
            return True
        if any(str(st.get("uses", "")).startswith(a) for a in DEPLOY_ACTIONS):
            return True
    return False


def _tier(env: str | None, plan: PipelinePlan | None) -> str | None:
    if env is None:
        return None
    if plan:
        for e in plan.requirements.environments:
            if e.name == env:
                return e.tier.value
    return Tier.PRODUCTION.value if PROD_NAME.match(env) else None


def _triggers(wf: dict) -> set[str]:
    on = wf.get("on", wf.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return set(map(str, on))
    if isinstance(on, dict):
        return set(map(str, on.keys()))
    return set()


# ---------------------------------------------------------------------------- security
def _gha_security(wf: dict, plan: PipelinePlan | None) -> list[Issue]:
    issues: list[Issue] = []
    trig = _triggers(wf)
    if "pull_request_target" in trig:
        issues.append(Issue(severity="error", category="security", rule="pull-request-target",
                            message="pull_request_target runs untrusted PR code with secrets and a write token."))
    if "workflow_run" in trig:
        issues.append(Issue(severity="warning", category="security", rule="workflow-run",
                            message="workflow_run can execute with elevated privileges on untrusted artifacts."))
    perms = wf.get("permissions")
    if perms is None:
        issues.append(Issue(severity="error", category="security", rule="missing-top-level-permissions",
                            message="No top-level permissions: GITHUB_TOKEN may get broad default permissions."))
    elif perms == "write-all" or (isinstance(perms, dict) and any(v == "write" for v in perms.values())):
        issues.append(Issue(severity="error", category="security", rule="broad-top-level-permissions",
                            message="Top-level permissions grant write access to every job."))
    if "concurrency" not in wf:
        issues.append(Issue(severity="warning", category="workflow", rule="no-concurrency",
                            message="No concurrency control: overlapping runs may deploy out of order."))

    for jid, job in _jobs(wf).items():
        loc = f"jobs.{jid}"
        jp = job.get("permissions")
        if jp == "write-all":
            issues.append(Issue(severity="error", category="security", rule="job-write-all",
                                message="Job grants write-all permissions.", location=loc))
        elif isinstance(jp, dict):
            for scope, level in jp.items():
                if level == "write" and scope not in ALLOWED_JOB_WRITES:
                    issues.append(Issue(severity="warning", category="security", rule="job-write-permission",
                                        message=f"Job requests '{scope}: write'; confirm it is required.",
                                        location=loc))
        if "timeout-minutes" not in job:
            issues.append(Issue(severity="warning", category="workflow", rule="no-timeout",
                                message="Job has no timeout-minutes (default is 360).", location=loc))
        text = json.dumps(job)
        uses_secrets = bool(set(SECRET_REF.findall(text)) - {"GITHUB_TOKEN"})
        cond = str(job.get("if", ""))
        pr_reachable = "pull_request" in trig and "github.event_name == 'push'" not in cond \
            and "github.event_name != 'pull_request'" not in cond
        if uses_secrets and pr_reachable:
            issues.append(Issue(severity="error", category="security", rule="secrets-on-pull-request",
                                message="Job uses secrets and can run on pull requests. Restrict it to pushes on "
                                        "the default branch (environment secrets are also exposed to same-repository pull requests).", location=loc))
        env = _env_name(job)
        tier = _tier(env, plan)
        for idx, st in enumerate(_steps(job)):
            if not isinstance(st, dict):
                continue
            sloc = f"{loc}.steps[{idx}]"
            u = st.get("uses")
            if isinstance(u, str) and not u.startswith("./") and not u.startswith("docker://"):
                if not SHA_PIN.match(u):
                    issues.append(Issue(severity="error", category="security", rule="unpinned-action",
                                        message=f"'{u}' is not pinned to a full commit SHA.", location=sloc))
                if u.startswith("actions/checkout@") and (st.get("with") or {}).get("persist-credentials") is not False:
                    issues.append(Issue(severity="warning", category="security", rule="checkout-persist-credentials",
                                        message="actions/checkout persists the token in .git/config; set "
                                                "persist-credentials: false.", location=sloc))
            if isinstance(u, str) and u.startswith("docker://") and "@sha256:" not in u:
                issues.append(Issue(severity="error", category="security", rule="unpinned-docker-action",
                                    message="docker:// action is not pinned by digest.", location=sloc))
            run = st.get("run")
            if isinstance(run, str):
                issues += policy.check_command(run, sloc, environment_tier=tier)
            for k, v in (st.get("with") or {}).items():
                if isinstance(v, str) and policy.UNTRUSTED_CTX.search(v) and k in ("script", "run", "args"):
                    issues.append(Issue(severity="error", category="security", rule="script-injection",
                                        message="Untrusted event data passed to a script input.", location=sloc))
            if st.get("continue-on-error") is True and re.search(
                    r"(?i)test|lint|audit|scan|codeql|security|check|review", json.dumps(st)):
                issues.append(Issue(severity="error", category="security", rule="check-disabled",
                                    message="continue-on-error disables a quality/security check.", location=sloc))
        if job.get("continue-on-error") is True and re.search(r"(?i)test|lint|audit|scan|codeql|quality", jid):
            issues.append(Issue(severity="error", category="security", rule="check-disabled",
                                message="continue-on-error disables a quality/security job.", location=loc))
    return issues


# ---------------------------------------------------------------------------- workflow
def _gha_workflow(wf: dict, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    jobs = _jobs(wf)
    for jid, job in jobs.items():
        for n in _needs(job):
            if n not in jobs:
                issues.append(Issue(severity="error", category="workflow", rule="unknown-dependency",
                                    message=f"'{jid}' needs unknown job '{n}'.", location=f"jobs.{jid}"))
        if jid in _ancestors(jobs, jid):
            issues.append(Issue(severity="error", category="workflow", rule="dependency-cycle",
                                message=f"Job '{jid}' is part of a dependency cycle.", location=f"jobs.{jid}"))

    if plan:
        gate_ids = {s.id for s in plan.stages if s.category in ("quality", "test", "build")}
        build_rules = {s.id: [n for n in s.needs] for s in plan.stages if s.category == "build"}
        for bid, needs in build_rules.items():
            if bid in jobs:
                missing = set(needs) - _ancestors(jobs, bid)
                if missing:
                    issues.append(Issue(severity="error", category="workflow", rule="build-before-gates",
                                        message=f"Build '{bid}' does not wait for {sorted(missing)}.",
                                        location=f"jobs.{bid}"))
    else:
        gate_ids = {j for j in jobs if re.search(r"(?i)test|lint|quality|build|check", j)}

    if plan:
        for st in plan.stages:
            if st.environment and st.id in jobs and _env_name(jobs[st.id]) != st.environment:
                issues.append(Issue(severity="error", category="security", rule="environment-missing",
                                    message=f"Job must run in environment '{st.environment}' (approval and secret "
                                            "scoping depend on it).", location=f"jobs.{st.id}"))
    planned_deploys = {s.id for s in plan.stages if s.category == "deploy"} if plan else set()
    deploy_jobs = {jid: job for jid, job in jobs.items()
                   if _env_name(job) or _is_deploy_job(job) or jid in planned_deploys}
    tiers: dict[str, str | None] = {jid: _tier(_env_name(job), plan) for jid, job in deploy_jobs.items()}
    for jid, job in deploy_jobs.items():
        loc = f"jobs.{jid}"
        env = _env_name(job)
        cond = str(job.get("if", ""))
        if _is_deploy_job(job) and not env:
            issues.append(Issue(severity="error", category="security", rule="unrestricted-deployment",
                                message="Deployment job has no environment: no approval or secret scoping is "
                                        "possible.", location=loc))
        if re.search(r"\b(always|cancelled)\(\)|!\s*cancelled\(\)", cond):
            issues.append(Issue(severity="error", category="workflow", rule="deploy-after-failure",
                                message="Deployment condition can run after failed dependencies.", location=loc))
        missing = gate_ids - _ancestors(jobs, jid) - {jid}
        missing = {m for m in missing if m in jobs}
        if missing:
            issues.append(Issue(severity="error", category="workflow", rule="deploy-without-gates",
                                message=f"Deployment does not depend on {sorted(missing)}; it could run after "
                                        "failed tests.", location=loc))
        on_branch = f"github.ref == 'refs/heads/{branch}'" in cond
        on_push = "github.event_name == 'push'" in cond
        if tiers[jid] == Tier.PRODUCTION.value:
            if not (on_branch and on_push):
                issues.append(Issue(severity="error", category="security", rule="production-not-branch-restricted",
                                    message=f"Production deployment must be restricted to pushes on '{branch}'.",
                                    location=loc))
            approved = None
            if plan:
                approved = any(e.name == env and e.requires_approval for e in plan.requirements.environments)
            if approved is False:
                issues.append(Issue(severity="error", category="security", rule="production-without-approval",
                                    message="Production environment is not marked as requiring approval.",
                                    location=loc))
            issues.append(Issue(severity="warning", category="security", rule="approval-configured-outside-yaml",
                                message=f"Production approval depends on 'Required reviewers' being configured on "
                                        f"environment '{env}' in GitHub settings; YAML validation cannot verify "
                                        "that.", location=loc))
            earlier = [j for j, t in tiers.items() if t in (Tier.DEVELOPMENT.value, Tier.STAGING.value)]
            for e in earlier:
                if e not in _ancestors(jobs, jid):
                    issues.append(Issue(severity="error", category="workflow", rule="environment-order",
                                        message=f"Production does not depend on earlier environment job '{e}'.",
                                        location=loc))
        elif not on_push and "pull_request" in _triggers(wf):
            issues.append(Issue(severity="error", category="security", rule="deploy-on-pull-request",
                                message="Deployment job can run on pull requests.", location=loc))
    return issues


# ---------------------------------------------------------------------------- repository
def _pkg_json(inv: RepoInventory, wd: str) -> dict | None:
    f = join(wd, "package.json")
    if not inv.exists(f):
        return None
    from . import pkgjson
    return pkgjson.parse(inv.read_text(f) or "{}")


def _py_manifest_text(inv: RepoInventory, wd: str) -> str:
    texts = []
    for f in inv.in_dir(wd):
        rel = f[len(wd) + 1:] if wd != "." else f
        if "/" in rel and not rel.startswith("requirements/"):
            continue
        name = rel.rsplit("/", 1)[-1]
        if name == "pyproject.toml" or name == "setup.cfg" or (name.startswith("requirements") and name.endswith(".txt")):
            texts.append(inv.read_text(f) or "")
    return "\n".join(texts).lower()


def _split_commands(run: str) -> list[str]:
    out = []
    for line in run.replace("\\\n", " ").splitlines():
        for part in re.split(r"&&|\|\||;", line):
            part = part.strip()
            if part:
                out.append(part)
    return out


def _check_cmd(cmd: str, wd: str, inv: RepoInventory, loc: str) -> list[Issue]:
    def err(rule: str, msg: str) -> Issue:
        return Issue(severity="error", category="repository", rule=rule, message=msg, location=loc)
    try:
        argv = shlex.split(cmd)
    except ValueError:
        return []
    if not argv:
        return []
    exe = argv[0]
    issues: list[Issue] = []
    pkg = _pkg_json(inv, wd)
    scripts = (pkg or {}).get("scripts") or {}
    deps = {**((pkg or {}).get("dependencies") or {}), **((pkg or {}).get("devDependencies") or {})}

    def need_script(name: str) -> None:
        if pkg is None:
            issues.append(err("missing-package-json", f"No package.json in '{wd}' for `{cmd}`."))
        elif name not in scripts:
            issues.append(err("missing-script", f"Script '{name}' is not defined in {join(wd, 'package.json')}."))
        elif name == "test" and "no test specified" in scripts[name]:
            issues.append(err("placeholder-test-script", "The 'test' script is the npm placeholder."))

    if exe in ("npm", "yarn", "pnpm"):
        sub = argv[1] if len(argv) > 1 else "install"
        if exe == "npm" and sub == "ci":
            if not (inv.exists(join(wd, "package-lock.json")) or inv.exists(join(wd, "npm-shrinkwrap.json"))):
                issues.append(err("lockfile-mismatch", f"`npm ci` requires package-lock.json in '{wd}'."))
        elif sub == "install" and "--frozen-lockfile" in argv:
            lf = "yarn.lock" if exe == "yarn" else "pnpm-lock.yaml"
            if not inv.exists(join(wd, lf)):
                issues.append(err("lockfile-mismatch", f"`{cmd}` requires {lf} in '{wd}'."))
        elif sub == "install" and exe == "npm" and inv.exists(join(wd, "package-lock.json")):
            issues.append(Issue(severity="warning", category="repository", rule="non-reproducible-install",
                                message="`npm install` used although package-lock.json exists; prefer `npm ci`.",
                                location=loc))
        elif sub in ("test", "t"):
            need_script("test")
        elif sub == "run" and len(argv) > 2:
            need_script(argv[2])
        elif sub == "audit":
            pass
        elif exe in ("yarn", "pnpm") and sub not in ("install", "add", "audit", "exec", "dlx"):
            need_script(sub)
    elif exe == "npx" and len(argv) > 1 and argv[1] == "playwright":
        if "@playwright/test" not in deps and "playwright" not in deps:
            issues.append(err("tool-not-declared", f"Playwright is not a dependency in '{wd}'."))
    elif exe in ("python", "python3") and len(argv) > 2 and argv[1] == "-m":
        mod = argv[2]
        if mod == "pip" and "-r" in argv:
            i = argv.index("-r")
            f = argv[i + 1] if i + 1 < len(argv) else None
            if f is None:
                issues.append(err("missing-file", f"`{cmd}` has no requirements file after -r."))
            elif not inv.exists(join(wd, f)):
                issues.append(err("missing-file", f"Requirements file '{join(wd, f)}' does not exist."))
        elif mod in ("pytest", "ruff", "black", "mypy", "flake8", "build"):
            if mod not in _py_manifest_text(inv, wd) and not (mod == "pytest" and inv.exists(join(wd, "pytest.ini"))):
                issues.append(err("tool-not-declared", f"`{mod}` is not declared in the Python manifests in '{wd}'."))
            if mod == "pytest":
                for a in argv[3:]:
                    if a.startswith("--ignore="):
                        p = a.split("=", 1)[1]
                        if not inv.is_dir(join(wd, p)):
                            issues.append(Issue(severity="warning", category="repository", rule="missing-path",
                                                message=f"Ignored path '{join(wd, p)}' does not exist.", location=loc))
                    elif not a.startswith("-") and "=" not in a and not inv.is_dir(join(wd, a)) \
                            and not inv.exists(join(wd, a)):
                        issues.append(err("missing-path", f"Test path '{join(wd, a)}' does not exist."))
    elif exe in ("ruff", "black", "mypy", "flake8", "pytest"):
        if exe not in _py_manifest_text(inv, wd):
            issues.append(err("tool-not-declared", f"`{exe}` is not declared in the Python manifests in '{wd}'."))
    elif exe == "poetry":
        if not inv.exists(join(wd, "pyproject.toml")):
            issues.append(err("missing-file", f"`{cmd}` requires pyproject.toml in '{wd}'."))
        elif argv[1:2] == ["run"] and len(argv) > 2:
            tool = argv[3] if argv[2] in ("python", "python3") and len(argv) > 3 and argv[3] != "-m" else \
                (argv[4] if len(argv) > 4 and argv[3] == "-m" else argv[2])
            if tool in ("pytest", "ruff", "black", "mypy", "flake8") and tool not in _py_manifest_text(inv, wd):
                issues.append(err("tool-not-declared", f"`{tool}` is not declared in '{wd}/pyproject.toml'."))
    elif exe in ("./mvnw", "./gradlew"):
        if not inv.exists(join(wd, exe[2:])):
            issues.append(err("missing-file", f"`{exe}` does not exist in '{wd}'."))
    elif exe == "mvn":
        if not inv.exists(join(wd, "pom.xml")):
            issues.append(err("missing-file", f"`mvn` requires pom.xml in '{wd}'."))
    elif exe == "gradle":
        if not (inv.exists(join(wd, "build.gradle")) or inv.exists(join(wd, "build.gradle.kts"))):
            issues.append(err("missing-file", f"`gradle` requires build.gradle in '{wd}'."))
    elif exe == "dotnet" and len(argv) > 2 and not argv[2].startswith("-"):
        if not inv.exists(join(wd, argv[2])):
            issues.append(err("missing-file", f"`{cmd}` targets '{join(wd, argv[2])}', which does not exist."))
    elif exe in ("python", "python3") and len(argv) > 1 and argv[1].endswith(".py"):
        if not inv.exists(join(wd, argv[1])):
            issues.append(err("missing-file", f"Script '{join(wd, argv[1])}' does not exist."))
    elif exe.startswith("./") and not inv.exists(join(wd, exe[2:])):
        issues.append(err("missing-file", f"Script '{join(wd, exe[2:])}' does not exist."))
    return issues


def _gha_repository(wf: dict, inv: RepoInventory) -> list[Issue]:
    issues: list[Issue] = []
    for jid, job in _jobs(wf).items():
        default_wd = normalize(str(((job.get("defaults") or {}).get("run") or {}).get("working-directory", ".")))
        for idx, st in enumerate(_steps(job)):
            if not isinstance(st, dict):
                continue
            loc = f"jobs.{jid}.steps[{idx}]"
            wd = normalize(str(st.get("working-directory", default_wd)))
            if "${{" in wd:
                continue
            if not inv.is_dir(wd):
                issues.append(Issue(severity="error", category="repository", rule="missing-working-directory",
                                    message=f"Working directory '{wd}' does not exist.", location=loc))
                continue
            run = st.get("run")
            if isinstance(run, str):
                for c in _split_commands(run):
                    issues += _check_cmd(c, wd, inv, loc)
            uses = str(st.get("uses", ""))
            w = st.get("with") or {}
            if uses.startswith(("actions/setup-node@", "actions/setup-python@", "actions/setup-dotnet@")):
                cdp = w.get("cache-dependency-path")
                if isinstance(cdp, str) and not any(fnmatch.fnmatch(f, cdp) for f in inv.files) \
                        and not cdp.startswith("**"):
                    issues.append(Issue(severity="error", category="repository", rule="missing-cache-key-file",
                                        message=f"cache-dependency-path '{cdp}' matches no file.", location=loc))
            if uses.startswith("docker/build-push-action@"):
                if w.get("file") and not inv.exists(str(w["file"])):
                    issues.append(Issue(severity="error", category="repository", rule="missing-dockerfile",
                                        message=f"Dockerfile '{w['file']}' does not exist.", location=loc))
                if w.get("context") and not inv.is_dir(str(w["context"])):
                    issues.append(Issue(severity="error", category="repository", rule="missing-build-context",
                                        message=f"Build context '{w['context']}' does not exist.", location=loc))
            if uses.startswith("actions/upload-artifact@") and isinstance(w.get("path"), str):
                for p in str(w["path"]).split():
                    parent = normalize(p).split("/")[0]
                    if parent not in (".", "") and "*" not in parent and not inv.is_dir(parent) \
                            and not inv.exists(parent) and parent not in ("target", "dist", "build", "TestResults",
                                                                          "test-reports", "playwright-report"):
                        issues.append(Issue(severity="warning", category="repository", rule="artifact-path",
                                            message=f"Artifact path '{p}' is outside any known directory.",
                                            location=loc))
    return issues


# ---------------------------------------------------------------------------- placeholders
def _placeholders(content: str, plan: PipelinePlan | None, req_vars: list[str], req_secrets: list[str]) -> list[Issue]:
    issues: list[Issue] = []
    for i, line in enumerate(content.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        m = PLACEHOLDER.search(line)
        if m:
            issues.append(Issue(severity="error", category="placeholder", rule="unresolved-placeholder",
                                message=f"Unresolved placeholder '{m.group(0)}'.", location=f"line {i}"))
    if plan is not None:
        declared = {r.name for r in plan.required}
        for v in req_vars:
            if v not in declared:
                issues.append(Issue(severity="warning", category="placeholder", rule="undeclared-variable",
                                    message=f"Variable '{v}' is referenced but not listed as a requirement."))
        for s in req_secrets:
            if s not in declared:
                issues.append(Issue(severity="error", category="placeholder", rule="undeclared-secret",
                                    message=f"Secret '{s}' is referenced but not declared in the plan."))
    for v in req_vars:
        issues.append(Issue(severity="info", category="placeholder", rule="requires-user-input",
                            message=f"Variable '{v}' must be configured in GitHub before this workflow can run."))
    return issues
