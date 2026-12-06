"""GitLab CI/CD-specific structural, security, workflow and repository checks."""

from __future__ import annotations

import json
import re
from typing import Any

from . import policy
from .plan import PipelinePlan, Tier
from .providers.base import Issue
from .providers.gitlab_ci import is_job_key
from .scanner import RepoInventory, normalize

DEFAULT_STAGES = [".pre", "build", "test", "deploy", ".post"]
SENSITIVE_NAME = re.compile(r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL|KUBE_?CONFIG|WEBHOOK)")
VAR_USE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
PROD_NAME = re.compile(r"(?i)^(prod|production|live|prd)([-_/].*)?$")
DEPLOY_HINT = re.compile(r"\b(kubectl\b[^\n]*\s(apply|set\s+image|rollout\s+(restart|undo)|replace|patch|create)\b|"
                         r"helm\b[^\n]*\s(upgrade|install)\b|az\s+webapp|aws\s+ecs\s+update-service|"
                         r"gcloud\s+run\s+deploy|terraform\s+apply)")
CHECK_JOB = re.compile(r"(?i)test|lint|audit|scan|quality|check|sast|secret|dependency")


def _issue(sev: str, cat: str, rule: str, msg: str, loc: str | None = None) -> Issue:
    return Issue(severity=sev, category=cat, rule=rule, message=msg, location=loc)


def jobs_of(doc: dict) -> dict[str, dict]:
    return {k: v for k, v in doc.items() if is_job_key(k, v)}


def _lines(job: dict, key: str) -> list[str]:
    v = job.get(key)
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return [x for x in v if isinstance(x, str)]
    return []


def _all_script(job: dict) -> list[str]:
    return _lines(job, "before_script") + _lines(job, "script") + _lines(job, "after_script")


def _needs(job: dict) -> list[str] | None:
    if "needs" not in job:
        return None
    out = []
    needs = job.get("needs")
    for n in needs if isinstance(needs, list) else []:  # another type is a schema error, reported there
        if isinstance(n, str):
            out.append(n)
        elif isinstance(n, dict) and isinstance(n.get("job"), str):
            out.append(n["job"])
    return out


def _stage_of(job: dict) -> str:
    return str(job.get("stage", "test"))


def _env(job: dict) -> tuple[str | None, str | None]:
    e = job.get("environment")
    if isinstance(e, str):
        return e, None
    if isinstance(e, dict):
        return (str(e["name"]) if e.get("name") else None), e.get("deployment_tier")
    return None, None


def _tier(job: dict, plan: PipelinePlan | None) -> str | None:
    name, declared = _env(job)
    if name is None:
        return None
    if plan:
        for e in plan.requirements.environments:
            if e.name == name:
                return e.tier.value
    if declared:
        return str(declared)
    return Tier.PRODUCTION.value if PROD_NAME.match(name) else None


def _rules(job: dict) -> list[dict]:
    r = job.get("rules")
    return [x for x in r if isinstance(x, dict)] if isinstance(r, list) else []


def _default_push_only(job: dict, branch: str) -> bool:
    rules = [r for r in _rules(job) if r.get("when") != "never"]
    if not rules:
        return False
    for r in rules:
        cond = str(r.get("if", ""))
        if not (re.search(rf'\$CI_COMMIT_BRANCH\s*==\s*["\']{re.escape(branch)}["\']', cond)
                and re.search(r'\$CI_PIPELINE_SOURCE\s*==\s*["\']push["\']', cond)):
            return False
    return True


def _is_manual(job: dict) -> bool:
    if job.get("when") == "manual":
        return True
    rules = [r for r in _rules(job) if r.get("when") != "never"]
    return bool(rules) and all(r.get("when") == "manual" for r in rules)


def _runs_after_failure(job: dict) -> bool:
    return job.get("when") in ("always", "on_failure") or any(
        r.get("when") in ("always", "on_failure") for r in _rules(job))


def _is_deploy(job: dict) -> bool:
    return any(DEPLOY_HINT.search(line) for line in _all_script(job))


def _ancestors(jobs: dict[str, dict], stages: list[str], jid: str) -> set[str]:
    seen: set[str] = set()

    def direct(j: str) -> list[str]:
        n = _needs(jobs[j])
        if n is not None:
            return [x for x in n if x in jobs]
        idx = stages.index(_stage_of(jobs[j])) if _stage_of(jobs[j]) in stages else 0
        earlier = set(stages[:idx])
        return [k for k, v in jobs.items() if _stage_of(v) in earlier]

    stack = direct(jid)
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        stack.extend(direct(n))
    return seen


def _secret_names(plan: PipelinePlan | None) -> set[str]:
    return {r.name for r in plan.required if r.kind == "secret"} if plan else set()


def _uses_secret(job: dict, secrets: set[str]) -> set[str]:
    used = set()
    for line in _all_script(job) + [json.dumps(job.get("variables", {}))]:
        for name in VAR_USE.findall(line):
            if name.startswith(("CI_", "GITLAB_")):
                continue
            if name in secrets or SENSITIVE_NAME.search(name):
                used.add(name)
    return used


# ----------------------------------------------------------------------------- security
def security(doc: dict, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    jobs = jobs_of(doc)
    includes = doc.get("include") or []
    for inc in includes if isinstance(includes, list) else [includes]:
        if isinstance(inc, str) and inc.startswith(("http://", "https://")) or isinstance(inc, dict) and "remote" in inc:
            issues.append(_issue("error", "security", "remote-include",
                                 "Remote include executes configuration that is not pinned or reviewed here."))
        elif isinstance(inc, dict) and "project" in inc and not inc.get("ref"):
            issues.append(_issue("warning", "security", "unpinned-project-include",
                                 f"include from project '{inc['project']}' has no ref; pin it to a tag or SHA."))
        elif isinstance(inc, dict) and "template" in inc:
            issues.append(_issue("info", "security", "gitlab-template",
                                 f"Template '{inc['template']}' is versioned with the GitLab instance."))
    for scope, variables in [("variables", doc.get("variables"))] + \
            [(f"{j}.variables", v.get("variables")) for j, v in jobs.items()]:
        if isinstance(variables, dict):
            for k, v in variables.items():
                val = v.get("value") if isinstance(v, dict) else v
                if k in ("CI_DEBUG_TRACE", "CI_DEBUG_SERVICES") and str(val).lower() == "true":
                    issues.append(_issue("error", "security", "debug-trace",
                                         f"{k} prints all CI/CD variables, including secrets, to the job log.",
                                         scope))

    images: set[str] = set()

    def collect(img: Any) -> None:
        name = img.get("name") if isinstance(img, dict) else img
        if isinstance(name, str):
            images.add(name)
    collect(doc.get("image"))
    for s in doc.get("services") or []:
        collect(s)
    default = doc.get("default") if isinstance(doc.get("default"), dict) else {}
    collect(default.get("image"))
    secrets = _secret_names(plan)
    for jid, job in jobs.items():
        loc = jid
        collect(job.get("image"))
        for s in job.get("services") or []:
            collect(s)
        all_never = bool(_rules(job)) and all(r.get("when") == "never" for r in _rules(job))
        if "timeout" not in job and "timeout" not in default and not all_never:
            issues.append(_issue("warning", "workflow", "no-timeout",
                                 "Job has no timeout (defaults to the project timeout, usually 1h).", loc))
        if "only" in job or "except" in job:
            issues.append(_issue("warning", "workflow", "only-except",
                                 "only/except is deprecated; trigger restrictions could not be verified.", loc))
        tier = _tier(job, plan)
        script = _lines(job, "script")
        for idx, item in enumerate(script[:-1]):
            for ln in item.splitlines():
                if re.fullmatch(r'\s*exit(\s+("?\$\{?\w+\}?"?|0))?\s*', ln):
                    issues.append(_issue("error", "workflow", "early-exit",
                                         "Unconditional exit before the last script line: GitLab runs all lines "
                                         "in one shell, so later lines (e.g. the deployment) are skipped while "
                                         "the job can still succeed.", f"{loc}.script[{idx}]"))
        for idx, line in enumerate(_all_script(job)):
            issues += policy.check_command(line, f"{loc}.script[{idx}]", environment_tier=tier)
            for name in _uses_secret({"script": [line]}, secrets):
                if re.search(rf"\b(echo|printf|cat)\b[^|\n]*\${{?{name}\b(?![^\n]*\|)", line):
                    issues.append(_issue("error", "security", "secret-printed",
                                         f"Secret variable {name} is written to the job log.", f"{loc}.script[{idx}]"))
        used = _uses_secret(job, secrets)
        if used and not _default_push_only(job, branch):
            issues.append(_issue("error", "security", "secrets-on-merge-request",
                                 f"Job uses {sorted(used)} but can run on merge requests or other branches. "
                                 f"Restrict it with rules to pushes on '{branch}' and mark the variables Protected.",
                                 loc))
        if job.get("allow_failure") is True and CHECK_JOB.search(jid) and not _is_deploy(job):
            issues.append(_issue("error", "security", "check-disabled",
                                 "allow_failure disables a quality/security check.", loc))
    for img in sorted(images):
        ref = img.split("@", 1)[0]
        tag = ref.rsplit(":", 1)[1] if ":" in ref.rsplit("/", 1)[-1] else None
        if "@" in img:
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", img.split("@", 1)[1]):
                issues.append(_issue("error", "security", "malformed-image-digest",
                                     f"Image '{img}' has a digest that is not sha256:<64 hex>; it cannot be pulled."))
            continue
        if tag is None or tag == "latest":
            issues.append(_issue("error", "security", "unpinned-image",
                                 f"Image '{img}' has no version tag (or uses 'latest')."))
        else:
            issues.append(_issue("warning", "security", "image-not-digest-pinned",
                                 f"Image '{img}' is pinned to a tag, not a digest; tags can be re-pointed."))
    return issues


# ----------------------------------------------------------------------------- workflow
def workflow(doc: dict, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    jobs = jobs_of(doc)
    declared = doc.get("stages")
    stages = list(declared) if isinstance(declared, list) and declared else list(DEFAULT_STAGES)
    if ".pre" not in stages:
        stages = [".pre"] + stages + [".post"]
    for jid, job in jobs.items():
        if "extends" in job:
            continue  # stage may come from a template
        if _stage_of(job) not in stages:
            issues.append(_issue("error", "workflow", "unknown-stage", f"Stage '{_stage_of(job)}' is not defined.",
                                 jid))
        for n in _needs(job) or []:
            if n not in jobs:
                optional = any(isinstance(x, dict) and x.get("job") == n and x.get("optional")
                               for x in job.get("needs") or [])
                if not optional:
                    issues.append(_issue("error", "workflow", "unknown-dependency",
                                         f"'{jid}' needs unknown job '{n}'.", jid))
            elif _stage_of(jobs[n]) in stages and _stage_of(job) in stages and \
                    stages.index(_stage_of(jobs[n])) > stages.index(_stage_of(job)):
                issues.append(_issue("error", "workflow", "needs-later-stage",
                                     f"'{jid}' needs '{n}', which is in a later stage.", jid))
    valid_jobs = {j: v for j, v in jobs.items() if _stage_of(v) in stages}
    for jid in valid_jobs:
        if jid in _ancestors(valid_jobs, stages, jid):
            issues.append(_issue("error", "workflow", "dependency-cycle", f"Job '{jid}' is in a dependency cycle.",
                                 jid))
            return issues

    if plan:
        gate_ids = {s.id for s in plan.stages if s.category in ("quality", "test", "build")} & set(jobs)
        for s in plan.stages:
            if s.category == "build" and s.id in valid_jobs:
                missing = set(s.needs) - _ancestors(valid_jobs, stages, s.id)
                if missing:
                    issues.append(_issue("error", "workflow", "build-before-gates",
                                         f"Build '{s.id}' does not wait for {sorted(missing)}.", s.id))
            if s.environment and s.id in jobs and _env(jobs[s.id])[0] != s.environment:
                issues.append(_issue("error", "security", "environment-missing",
                                     f"Job must run in environment '{s.environment}'.", s.id))
    else:
        gate_ids = {j for j in jobs if re.search(r"(?i)test|lint|quality|build|check", j)}

    planned_deploys = {s.id for s in plan.stages if s.category == "deploy"} if plan else set()
    deploys = {j: v for j, v in valid_jobs.items() if _env(v)[0] or _is_deploy(v) or j in planned_deploys}
    tiers = {j: _tier(v, plan) for j, v in deploys.items()}
    for jid, job in deploys.items():
        if not _is_deploy(job) and not _env(job)[0]:
            continue
        if _is_deploy(job) and not _env(job)[0]:
            issues.append(_issue("error", "security", "unrestricted-deployment",
                                 "Deployment job has no environment: no approval or variable scoping is possible.",
                                 jid))
        if _runs_after_failure(job) and _is_deploy(job):
            issues.append(_issue("error", "workflow", "deploy-after-failure",
                                 "Deployment can run after failed jobs (when: always/on_failure).", jid))
        anc = _ancestors(valid_jobs, stages, jid)
        missing = {g for g in gate_ids if g not in anc and g != jid}
        if missing:
            issues.append(_issue("error", "workflow", "deploy-without-gates",
                                 f"Deployment does not depend on {sorted(missing)}; it could run after failed "
                                 "tests.", jid))
        push_only = _default_push_only(job, branch)
        if not push_only:
            issues.append(_issue("error", "security", "deploy-not-branch-restricted",
                                 f"Deployment must be restricted by rules to pushes on '{branch}'.", jid))
        if job.get("interruptible") is True:
            issues.append(_issue("warning", "workflow", "interruptible-deploy",
                                 "Deployment job is interruptible; a newer pipeline could cancel it mid-rollout.",
                                 jid))
        if "resource_group" not in job:
            issues.append(_issue("warning", "workflow", "no-resource-group",
                                 "No resource_group: concurrent pipelines may deploy to this environment at once.",
                                 jid))
        if tiers[jid] == Tier.PRODUCTION.value:
            approved_in_plan = plan is not None and any(
                e.name == _env(job)[0] and e.requires_approval for e in plan.requirements.environments)
            if not _is_manual(job):
                issues.append(_issue("error" if plan else "warning", "security", "production-without-approval",
                                     "Production deployment is not a manual (human-started) job."
                                     + ("" if plan else " Verify protected-environment approvals are configured."),
                                     jid))
            elif plan is not None and not approved_in_plan:
                issues.append(_issue("error", "security", "production-without-approval",
                                     "Production environment is not marked as requiring approval.", jid))
            if job.get("allow_failure") is True:
                issues.append(_issue("warning", "security", "non-blocking-manual-production",
                                     "allow_failure: true makes the manual production gate non-blocking.", jid))
            issues.append(_issue("warning", "security", "approval-configured-outside-yaml",
                                 "Who may start the production job is governed by protected environment/branch "
                                 "settings in GitLab; YAML validation cannot verify them.", jid))
            for e, t in tiers.items():
                if t in (Tier.DEVELOPMENT.value, Tier.STAGING.value) and e not in anc:
                    issues.append(_issue("error", "workflow", "environment-order",
                                         f"Production does not depend on earlier environment job '{e}'.", jid))
    return issues


# ----------------------------------------------------------------------------- repository
CD = re.compile(r'^cd\s+"?(?:\$CI_PROJECT_DIR|\$\{CI_PROJECT_DIR\})?/?([^"\s]*)"?\s*$')


def repository(doc: dict, inv: RepoInventory, check_cmd) -> list[Issue]:
    from .validator import _split_commands
    issues: list[Issue] = []
    for jid, job in jobs_of(doc).items():
        wd = "."
        for idx, line in enumerate(_all_script(job)):
            loc = f"{jid}.script[{idx}]"
            m = CD.match(line.strip())
            if m:
                wd = normalize(m.group(1) or ".")
                if not inv.is_dir(wd):
                    issues.append(_issue("error", "repository", "missing-working-directory",
                                         f"Directory '{wd}' does not exist.", loc))
                continue
            for c in _split_commands(line):
                issues += check_cmd(c, wd, inv, loc)
            for f in re.findall(r"docker\s+build\b[^\n]*?\s-f\s+(\S+)", line):
                if "$" not in f and not inv.exists(normalize(f)):
                    issues.append(_issue("error", "repository", "missing-dockerfile",
                                         f"Dockerfile '{f}' does not exist.", loc))
        cache = job.get("cache")
        for c in cache if isinstance(cache, list) else [cache]:
            if isinstance(c, dict) and isinstance(c.get("key"), dict):
                for f in c["key"].get("files") or []:
                    if isinstance(f, str) and "$" not in f and not inv.exists(normalize(f)):
                        issues.append(_issue("error", "repository", "missing-cache-key-file",
                                             f"cache:key:files entry '{f}' does not exist.", jid))
    return issues


# ----------------------------------------------------------------------------- variables
def required_variables(doc: dict, plan: PipelinePlan | None) -> tuple[list[str], list[Issue]]:
    declared_vars: set[str] = set()
    for v in [doc.get("variables")] + [j.get("variables") for j in jobs_of(doc).values()]:
        if isinstance(v, dict):
            declared_vars |= set(v)
    required = {r.name for r in plan.required} if plan else set()
    used: set[str] = set()
    assigned: set[str] = set()
    for job in jobs_of(doc).values():
        for line in _all_script(job):
            assigned |= set(re.findall(r"(?:^|[\s;(])([A-Za-z_][A-Za-z0-9_]*)=", line))
            used |= {n for n in VAR_USE.findall(line) if n.isupper() or n in required}
        img = job.get("image")
        if isinstance(img, str):
            used |= set(VAR_USE.findall(img))
    external = sorted(n for n in used - declared_vars - assigned
                      if not n.startswith(("CI_", "GITLAB_", "RUNNER_", "HOME", "PATH")))
    issues: list[Issue] = []
    if plan is not None:
        for n in external:
            if n not in required:
                issues.append(_issue("warning", "placeholder", "undeclared-variable",
                                     f"Variable '{n}' is referenced but not listed as a requirement."))
    for n in external:
        issues.append(_issue("info", "placeholder", "requires-user-input",
                             f"CI/CD variable '{n}' must be configured in GitLab before this pipeline can run."))
    return external, issues
