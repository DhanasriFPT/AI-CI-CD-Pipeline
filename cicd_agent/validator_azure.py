"""Azure DevOps Pipelines-specific security, workflow and repository checks."""

from __future__ import annotations

import re
from typing import Any, Iterator

from . import policy
from .plan import PipelinePlan, Tier
from .providers.base import Issue
from .scanner import RepoInventory, normalize

SENSITIVE_NAME = re.compile(r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL|KUBE_?CONFIG|WEBHOOK)")
MACRO = re.compile(r"\$\(([A-Za-z_][A-Za-z0-9_.]*)\)")
ENV_USE = re.compile(r"\$\{?([A-Z_][A-Z0-9_]*)")
PREDEFINED = re.compile(r"(?i)^(Build|System|Agent|Pipeline|Release|Environment|Resources|Strategy|Checks|"
                        r"Date|Rev|TF_BUILD|Common)\b")
PREDEFINED_ENV = re.compile(r"^(BUILD|SYSTEM|AGENT|PIPELINE|RELEASE|ENVIRONMENT|RESOURCES|TF_BUILD|HOME|PATH|PWD|"
                            r"USER|RUNNER|COMMON)(_|$)")
UNTRUSTED_MACRO = re.compile(r"\$\((System\.PullRequest\.\w+|Build\.SourceVersionMessage|Build\.RequestedFor\w*|"
                             r"Build\.SourceVersionAuthor)\)", re.I)
PROD_NAME = re.compile(r"(?i)^(prod|production|live|prd)([-_/].*)?$")
DEPLOY_HINT = re.compile(r"\b(kubectl\b[^\n]*\s(apply|set\s+image|rollout\s+(restart|undo)|replace|patch|create)\b|"
                         r"helm\b[^\n]*\s(upgrade|install)\b|az\s+webapp|aws\s+ecs\s+update-service|"
                         r"gcloud\s+run\s+deploy|terraform\s+apply)")
CHECK_NAME = re.compile(r"(?i)test|lint|audit|scan|quality|check|sast|secret|dependency")
STATUS_FN = re.compile(r"\b(succeeded|failed|always|canceled|succeededOrFailed)\(\)", re.I)
SCRIPT_KEYS = ("bash", "script", "pwsh", "powershell")
WD_PREFIX = re.compile(r"^\$\((System\.DefaultWorkingDirectory|Build\.SourcesDirectory|Build\.Repository\.LocalPath)\)/?")


def _issue(sev: str, cat: str, rule: str, msg: str, loc: str | None = None) -> Issue:
    return Issue(severity=sev, category=cat, rule=rule, message=msg, location=loc)


# ----------------------------------------------------------------------------- model
def stages_of(doc: dict) -> list[dict]:
    """Normalise the three pipeline shapes (stages / jobs / steps) into stages with jobs."""
    if isinstance(doc.get("stages"), list):
        return [s for s in doc["stages"] if isinstance(s, dict) and "stage" in s]
    if isinstance(doc.get("jobs"), list):
        return [{"stage": "__default", "jobs": doc["jobs"], "condition": doc.get("condition")}]
    if isinstance(doc.get("steps"), list):
        return [{"stage": "__default", "jobs": [{"job": "__default", "steps": doc["steps"]}]}]
    return []


def jobs_of(stage: dict) -> list[dict]:
    jobs = stage.get("jobs")
    return [j for j in jobs if isinstance(j, dict) and ("job" in j or "deployment" in j)] if isinstance(jobs, list) else []


def job_id(job: dict) -> str:
    return str(job.get("job") or job.get("deployment"))


def _collect_steps(node: Any) -> Iterator[dict]:
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "steps" and isinstance(v, list):
                yield from (s for s in v if isinstance(s, dict))
            elif isinstance(v, (dict, list)):
                yield from _collect_steps(v)
    elif isinstance(node, list):
        for v in node:
            yield from _collect_steps(v)


def steps_of(job: dict) -> list[dict]:
    if isinstance(job.get("steps"), list):
        return [s for s in job["steps"] if isinstance(s, dict)]
    return list(_collect_steps(job.get("strategy"))) if "deployment" in job else []


def script_of(step: dict) -> str | None:
    for k in SCRIPT_KEYS:
        if isinstance(step.get(k), str):
            return step[k]
    task = str(step.get("task", ""))
    if task.split("@")[0] in ("Bash", "CmdLine", "PowerShell") and isinstance(step.get("inputs"), dict):
        s = step["inputs"].get("script")
        return s if isinstance(s, str) else None
    return None


def _depends(node: dict, previous: str | None) -> list[str]:
    """Azure default: a stage depends on the stage before it; a job depends on nothing."""
    if "dependsOn" not in node:
        return [previous] if previous else []
    d = node["dependsOn"]
    return [d] if isinstance(d, str) else [x for x in (d or []) if isinstance(x, str)]


def stage_deps(stages: list[dict]) -> dict[str, list[str]]:
    out, prev = {}, None
    for s in stages:
        out[str(s["stage"])] = _depends(s, prev)
        prev = str(s["stage"])
    return out


def job_deps(stage: dict) -> dict[str, list[str]]:
    return {job_id(j): _depends(j, None) for j in jobs_of(stage)}


def _closure(graph: dict[str, list[str]], start: str) -> set[str]:
    seen: set[str] = set()
    todo = list(graph.get(start, []))
    while todo:
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            todo += graph.get(n, [])
    return seen


def _cycle(graph: dict[str, list[str]]) -> str | None:
    for n in graph:
        if n in _closure(graph, n):
            return n
    return None


def _restricted(cond: Any, branch: str) -> bool:
    """True when a condition provably limits execution to CI pushes on the default branch."""
    if not isinstance(cond, str):
        return False
    c = re.sub(r"\s+", "", cond).lower()
    if "or(" in c or "not(" in c:
        return False  # not verifiable statically
    branch_ok = re.search(r"eq\(variables(\['build\.sourcebranch'\]|\.build\.sourcebranch),'refs/heads/"
                          + re.escape(branch.lower()) + r"'\)", c) is not None
    reason_ok = ("ne(variables['build.reason'],'pullrequest')" in c or "ne(variables.build.reason,'pullrequest')" in c
                 or (re.search(r"in\(variables(\['build\.reason'\]|\.build\.reason),", c) is not None
                     and "pullrequest" not in c))
    return branch_ok and reason_ok


def _effective(*conds: Any) -> list[str]:
    return [c for c in conds if isinstance(c, str)]


def _tier(stage: dict, job: dict, plan: PipelinePlan | None) -> str | None:
    env = job.get("environment")
    name = env.get("name") if isinstance(env, dict) else env
    if not isinstance(name, str):
        return None
    name = name.split(".")[0]
    if plan is not None:
        for e in plan.requirements.environments:
            if e.name == name:
                return e.tier.value
    return Tier.PRODUCTION.value if PROD_NAME.match(name) else None


def _env_name(job: dict) -> str | None:
    env = job.get("environment")
    name = env.get("name") if isinstance(env, dict) else env
    return name.split(".")[0] if isinstance(name, str) else None


def _is_deploy(job: dict) -> bool:
    return "deployment" in job or any(DEPLOY_HINT.search(script_of(s) or "") for s in steps_of(job))


def _secret_names(plan: PipelinePlan | None, doc: dict) -> set[str]:
    names = {r.name for r in plan.required if r.kind == "secret"} if plan else set()
    for m in MACRO.findall(str(doc)):
        if SENSITIVE_NAME.search(m) and not PREDEFINED.match(m):
            names.add(m)
    return names


def _step_secrets(step: dict, secrets: set[str]) -> set[str]:
    used: set[str] = set()
    env = step.get("env")
    if isinstance(env, dict):
        for v in env.values():
            used |= {m for m in MACRO.findall(str(v)) if m in secrets}
    script = script_of(step) or ""
    used |= {m for m in MACRO.findall(script) if m in secrets}
    inputs = step.get("inputs")
    if isinstance(inputs, dict):
        used |= {m for v in inputs.values() for m in MACRO.findall(str(v)) if m in secrets}
    return used


def _variables(node: Any) -> list[tuple[str, Any]]:
    v = node.get("variables") if isinstance(node, dict) else None
    if isinstance(v, dict):
        return list(v.items())
    if isinstance(v, list):
        return [(str(x["name"]), x.get("value")) for x in v if isinstance(x, dict) and "name" in x]
    return []


def _groups(node: Any) -> list[str]:
    v = node.get("variables") if isinstance(node, dict) else None
    return [str(x["group"]) for x in v if isinstance(x, dict) and "group" in x] if isinstance(v, list) else []


# ----------------------------------------------------------------------------- security
def security(doc: dict, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    secrets = _secret_names(plan, doc)
    for node, where in [(doc, "(root)")] + [(s, str(s["stage"])) for s in stages_of(doc)] + \
            [(j, f"{s['stage']}.{job_id(j)}") for s in stages_of(doc) for j in jobs_of(s)]:
        for k, v in _variables(node):
            if k.lower() in ("system.debug", "system_debug") and str(v).lower() == "true":
                issues.append(_issue("error", "security", "debug-trace",
                                     "system.debug: true writes verbose logs (including expanded commands); "
                                     "never commit it.", where))
    repos = (doc.get("resources") or {}).get("repositories") if isinstance(doc.get("resources"), dict) else None
    for r in repos or []:
        if isinstance(r, dict) and not re.match(r"^refs/tags/|^[0-9a-f]{40}$", str(r.get("ref", ""))):
            issues.append(_issue("warning", "security", "unpinned-template-repository",
                                 f"Repository resource '{r.get('repository')}' is not pinned to a tag or commit; "
                                 "templates from it can change without review.", "resources.repositories"))
    vm = (doc.get("pool") or {}).get("vmImage") if isinstance(doc.get("pool"), dict) else None
    if isinstance(vm, str) and vm.endswith("-latest"):
        issues.append(_issue("warning", "security", "vm-image-latest",
                             f"vmImage '{vm}' moves to new OS versions without review; pin e.g. ubuntu-24.04.", "pool"))
    images: set[str] = set()
    for stage in stages_of(doc):
        for job in jobs_of(stage):
            jid = f"{stage['stage']}.{job_id(job)}"
            server = job.get("pool") == "server" or (isinstance(job.get("pool"), dict) and
                                                    job["pool"].get("name") == "server")
            if "timeoutInMinutes" not in job and not server:
                issues.append(_issue("warning", "workflow", "no-timeout",
                                     "Job has no timeoutInMinutes (defaults to 60 minutes).", jid))
            if job.get("continueOnError") in (True, "true") and CHECK_NAME.search(job_id(job)) and not _is_deploy(job):
                issues.append(_issue("error", "security", "check-disabled",
                                     "continueOnError on a quality/security job lets it fail silently.", jid))
            if isinstance(job.get("container"), str):
                images.add(job["container"])
            tier = _tier(stage, job, plan)
            for idx, step in enumerate(steps_of(job)):
                loc = f"{jid}.steps[{idx}]"
                task = step.get("task")
                if isinstance(task, str) and not re.search(r"@\d+$", task):
                    issues.append(_issue("error", "security", "unpinned-task",
                                         f"Task '{task}' has no major version (@N).", loc))
                if step.get("checkout") and step.get("persistCredentials") in (True, "true"):
                    issues.append(_issue("warning", "security", "persist-credentials",
                                         "persistCredentials leaves the job token in .git/config for later steps.", loc))
                if step.get("continueOnError") in (True, "true") and \
                        CHECK_NAME.search(str(step.get("displayName", "")) + (script_of(step) or "")):
                    issues.append(_issue("error", "security", "check-disabled",
                                         "continueOnError on a check step lets it fail silently.", loc))
                script = script_of(step)
                if script is None:
                    continue
                for line in script.splitlines():
                    issues += policy.check_command(line, loc, environment_tier=tier)
                    for m in re.findall(r"docker\s+run\b.*?\s([a-z0-9./_-]+(?::[\w.-]+)?(?:@sha256:\w+)?)\s+(?:image|fs|repo)\b",
                                        line):
                        images.add(m)
                if UNTRUSTED_MACRO.search(script):
                    issues.append(_issue("error", "security", "script-injection",
                                         "Pull-request or commit metadata is expanded into the script by a $( ) "
                                         "macro (script injection). Pass it through env instead.", loc))
                inline = {m for m in MACRO.findall(script) if m in secrets}
                if inline:
                    issues.append(_issue("error", "security", "secret-inline-in-script",
                                         f"Secret(s) {sorted(inline)} are expanded into the script text; map them "
                                         "through the step's env: instead.", loc))
                env = step.get("env") if isinstance(step.get("env"), dict) else {}
                for var, val in env.items():
                    if any(m in secrets for m in MACRO.findall(str(val))) and \
                            re.search(r"\b(echo|printf|cat)\b[^|\n]*\$\{?" + re.escape(str(var)) + r"\b(?![^\n]*\|)",
                                      script):
                        issues.append(_issue("error", "security", "secret-printed",
                                             f"Secret mapped to {var} is written to the job log.", loc))
                lines = [ln for ln in script.splitlines() if ln.strip() and not ln.strip().startswith("#")]
                if len(lines) > 1 and not re.search(r"(^|\n)\s*set\s+-[a-z]*e", script):
                    deploying = any(DEPLOY_HINT.search(ln) for ln in lines[1:])
                    issues.append(_issue("error" if deploying else "warning", "workflow", "no-errexit",
                                         "Multi-line bash script without 'set -e': Azure only checks the last "
                                         "command's exit code, so earlier failures are ignored.", loc))
            # Secrets may only reach steps that provably run for CI pushes on the default branch.
            for idx, step in enumerate(steps_of(job)):
                used = _step_secrets(step, secrets)
                if used and not any(_restricted(c, branch) for c in
                                    _effective(stage.get("condition"), job.get("condition"), step.get("condition"))):
                    issues.append(_issue("error", "security", "secrets-on-pull-request",
                                         f"Step uses {sorted(used)} but can run for pull requests or other branches. "
                                         f"Add a condition limiting it to CI pushes on '{branch}'.",
                                         f"{jid}.steps[{idx}]"))
        if _groups(stage) and not _restricted(stage.get("condition"), branch) and \
                any(not _restricted(j.get("condition"), branch) for j in jobs_of(stage)):
            issues.append(_issue("warning", "security", "variable-group-on-pull-request",
                                 f"Variable group(s) {_groups(stage)} are linked to a stage that can run for pull "
                                 "requests; their non-secret values become visible to PR code.", str(stage["stage"])))
    for img in sorted(images):
        ref = img.split("@", 1)[0]
        tag = ref.rsplit(":", 1)[1] if ":" in ref.rsplit("/", 1)[-1] else None
        if "@" in img:
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", img.split("@", 1)[1]):
                issues.append(_issue("error", "security", "malformed-image-digest",
                                     f"Image '{img}' has a digest that is not sha256:<64 hex>."))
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
    stages = stages_of(doc)
    ids = [str(s["stage"]) for s in stages]
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        issues.append(_issue("error", "workflow", "duplicate-id", f"Stage '{dup}' is defined more than once.", dup))
    sdeps = stage_deps(stages)
    for sid, deps in sdeps.items():
        for d in deps:
            if d not in sdeps:
                issues.append(_issue("error", "workflow", "unknown-dependency",
                                     f"Stage depends on unknown stage '{d}'.", sid))
    cyc = _cycle(sdeps)
    if cyc:
        issues.append(_issue("error", "workflow", "dependency-cycle", "Stage dependencies form a cycle.", cyc))

    artifacts_published = {str((s.get("inputs") or {}).get("artifact")) for st in stages for j in jobs_of(st)
                           for s in steps_of(j) if str(s.get("task", "")).startswith("PublishPipelineArtifact")}
    gate_stages: set[str] = set()
    for stage in stages:
        sid = str(stage["stage"])
        jdeps = job_deps(stage)
        jids = [job_id(j) for j in jobs_of(stage)]
        for dup in sorted({i for i in jids if jids.count(i) > 1}):
            issues.append(_issue("error", "workflow", "duplicate-id", f"Job '{dup}' is defined more than once.",
                                 f"{sid}.{dup}"))
        for jid, deps in jdeps.items():
            for d in deps:
                if d not in jdeps:
                    issues.append(_issue("error", "workflow", "unknown-dependency",
                                         f"Job depends on unknown job '{d}' (jobs can only depend on jobs in the "
                                         "same stage).", f"{sid}.{jid}"))
        if _cycle(jdeps):
            issues.append(_issue("error", "workflow", "dependency-cycle", "Job dependencies form a cycle.", sid))
        for job in jobs_of(stage):
            for idx, s in enumerate(steps_of(job)):
                if str(s.get("task", "")).startswith("DownloadPipelineArtifact"):
                    name = str((s.get("inputs") or {}).get("artifact") or (s.get("inputs") or {}).get("artifactName"))
                    if name not in artifacts_published:
                        issues.append(_issue("error", "workflow", "unknown-artifact",
                                             f"Artifact '{name}' is downloaded but never published.",
                                             f"{sid}.{job_id(job)}.steps[{idx}]"))
        if any(CHECK_NAME.search(job_id(j) + str(j.get("displayName", ""))) and not _is_deploy(j)
               for j in jobs_of(stage)):
            gate_stages.add(sid)

    seen_envs: list[tuple[str, str | None]] = []
    for stage in stages:
        sid = str(stage["stage"])
        jdeps = job_deps(stage)
        by_id = {job_id(j): j for j in jobs_of(stage)}
        for job in jobs_of(stage):
            if not _is_deploy(job):
                continue
            jid = f"{sid}.{job_id(job)}"
            env = _env_name(job)
            if "deployment" not in job or not env:
                issues.append(_issue("error", "security", "environment-missing",
                                     "Deployment runs in a plain job without an environment: no approvals, checks or "
                                     "deployment history apply. Use a deployment job with an environment.", jid))
            conds = _effective(stage.get("condition"), job.get("condition"))
            if any(re.search(r"\b(always|failed|succeededOrFailed|canceled)\(\)", c, re.I) for c in conds):
                issues.append(_issue("error", "workflow", "deploy-after-failure",
                                     "Deployment can run after a failure or cancellation.", jid))
            elif not any(re.search(r"\bsucceeded\(\)", c, re.I) for c in conds):
                if conds:
                    issues.append(_issue("error", "workflow", "deploy-after-failure",
                                         "A custom condition without succeeded() replaces Azure's default success "
                                         "check; add succeeded() explicitly.", jid))
            if not any(_restricted(c, branch) for c in conds):
                issues.append(_issue("error", "security", "deploy-not-branch-restricted",
                                     f"Deployment is not restricted to CI pushes on '{branch}'.", jid))
            ancestors = _closure(sdeps, sid)
            missing = sorted(g for g in gate_stages if g not in ancestors and g != sid)
            same_stage_gates = [j for j in jobs_of(stage) if j is not job and not _is_deploy(j)
                                and CHECK_NAME.search(job_id(j) + str(j.get("displayName", "")))]
            missing += sorted(f"{sid}.{job_id(g)}" for g in same_stage_gates
                              if job_id(g) not in _closure(jdeps, job_id(job)))
            if missing:
                issues.append(_issue("error", "workflow", "deploy-without-gates",
                                     f"Deployment does not wait for {missing}.", jid))
            if "lockBehavior" not in stage and "lockBehavior" not in doc:
                issues.append(_issue("warning", "workflow", "deploy-not-serialised",
                                     "No lockBehavior: sequential; concurrent runs may deploy out of order "
                                     "(also add an Exclusive lock check on the environment).", sid))
            tier = _tier(stage, job, plan)
            seen_envs.append((env or jid, tier))
            if tier == Tier.PRODUCTION.value:
                gates = [by_id[g] for g in _closure(jdeps, job_id(job)) if g in by_id]
                for earlier in stages:
                    if str(earlier["stage"]) in _closure(sdeps, sid):
                        gates += jobs_of(earlier)
                validations = [s for g in gates for s in steps_of(g)
                               if str(s.get("task", "")).split("@")[0] == "ManualValidation"]
                if not validations:
                    issues.append(_issue("error" if plan else "warning", "security", "production-without-approval",
                                         "Production deployment has no ManualValidation gate in the YAML."
                                         + ("" if plan else " Verify an Approvals check exists on the environment."),
                                         jid))
                for v in validations:
                    inputs = v.get("inputs") if isinstance(v.get("inputs"), dict) else {}
                    if inputs.get("allowApproversToApproveTheirOwnRuns") not in (False, "false"):
                        issues.append(_issue("warning", "security", "self-approval-allowed",
                                             "ManualValidation lets the person who queued the run approve it.", jid))
                    if str(inputs.get("onTimeout", "reject")).lower() == "resume":
                        issues.append(_issue("error", "security", "approval-auto-resumes",
                                             "ManualValidation resumes on timeout: production deploys without a "
                                             "human decision.", jid))
                if plan is not None and not any(e.name == env and e.requires_approval
                                                for e in plan.requirements.environments):
                    issues.append(_issue("error", "security", "production-without-approval",
                                         "Production environment is not marked as requiring approval.", jid))
                issues.append(_issue("warning", "security", "approval-configured-outside-yaml",
                                     "Approvals and checks on the Azure DevOps environment (the authoritative control) "
                                     "and branch policies are configured in Azure DevOps; YAML validation cannot "
                                     "verify them.", jid))
    order = {Tier.DEVELOPMENT.value: 0, Tier.STAGING.value: 1, Tier.PRODUCTION.value: 2}
    tiers = [order[t] for _, t in seen_envs if t in order]
    if tiers != sorted(tiers):
        issues.append(_issue("error", "workflow", "environment-order",
                             "Environments are not promoted in development -> staging -> production order."))
    if plan is not None:
        planned = {e.name for e in plan.requirements.environments}
        for name, _ in seen_envs:
            if name not in planned:
                issues.append(_issue("warning", "workflow", "unplanned-environment",
                                     f"Environment '{name}' is not in the requested environments.", name))
    return issues


# ----------------------------------------------------------------------------- repository
def _wd(step: dict) -> str | None:
    wd = step.get("workingDirectory")
    if not isinstance(wd, str):
        return "."
    rest = WD_PREFIX.sub("", wd)
    if "$(" in rest:
        return None  # cannot resolve statically
    return normalize(rest or ".")


def repository(doc: dict, inv: RepoInventory, check_cmd) -> list[Issue]:
    from .validator import _split_commands
    issues: list[Issue] = []
    for stage in stages_of(doc):
        for job in jobs_of(stage):
            if "deployment" in job:
                continue  # deployment jobs do not check out the repository
            for idx, step in enumerate(steps_of(job)):
                loc = f"{stage['stage']}.{job_id(job)}.steps[{idx}]"
                wd = _wd(step)
                if wd is None:
                    continue
                if wd != "." and not inv.is_dir(wd):
                    issues.append(_issue("error", "repository", "missing-working-directory",
                                         f"Directory '{wd}' does not exist.", loc))
                    continue
                script = script_of(step)
                if script is not None:
                    for c in _split_commands(script):
                        issues += check_cmd(c, wd, inv, loc)
                    for f in re.findall(r"docker\s+build\b[^\n]*?\s-f\s+(\S+)", script):
                        if "$" not in f and not inv.exists(normalize(f)):
                            issues.append(_issue("error", "repository", "missing-dockerfile",
                                                 f"Dockerfile '{f}' does not exist.", loc))
                if str(step.get("task", "")).split("@")[0] == "Cache":
                    key = str((step.get("inputs") or {}).get("key", ""))
                    for seg in (s.strip() for s in key.split("|")):
                        if seg and not seg.startswith('"') and "$(" not in seg and "*" not in seg and \
                                ("/" in seg or "." in seg) and not inv.exists(normalize(seg)):
                            issues.append(_issue("error", "repository", "missing-cache-key-file",
                                                 f"Cache key file '{seg}' does not exist.", loc))
    return issues


# ----------------------------------------------------------------------------- variables
def required_variables(doc: dict, plan: PipelinePlan | None) -> tuple[list[str], list[Issue]]:
    declared: set[str] = set()
    for node in [doc] + stages_of(doc) + [j for s in stages_of(doc) for j in jobs_of(s)]:
        declared |= {k for k, _ in _variables(node)}
    params = doc.get("parameters")
    if isinstance(params, list):
        declared |= {str(p["name"]) for p in params if isinstance(p, dict) and "name" in p}
    required = {r.name for r in plan.required} if plan else set()
    used: set[str] = set()
    for stage in stages_of(doc):
        for job in jobs_of(stage):
            for step in steps_of(job):
                text = " ".join(str(v) for v in (step.get("env") or {}).values()) if isinstance(step.get("env"), dict) else ""
                text += " " + " ".join(str(v) for v in (step.get("inputs") or {}).values()) \
                    if isinstance(step.get("inputs"), dict) else ""
                used |= {m for m in MACRO.findall(text) if not PREDEFINED.match(m)}
                script = script_of(step) or ""
                used |= {m for m in MACRO.findall(script) if not PREDEFINED.match(m)}
                mapped = set(step.get("env") or {}) if isinstance(step.get("env"), dict) else set()
                assigned = set(re.findall(r"(?:^|[\s;(])([A-Za-z_][A-Za-z0-9_]*)=", script))
                assigned |= set(re.findall(r"\bexport\s+([A-Za-z_][A-Za-z0-9_]*)", script))
                used |= {n for n in ENV_USE.findall(script)
                         if n not in mapped and n not in assigned and not PREDEFINED_ENV.match(n)}
            used -= {k.upper().replace(".", "_") for k, _ in _variables(job)}
    external = sorted(n for n in used - declared if not PREDEFINED.match(n))
    issues: list[Issue] = []
    if plan is not None:
        for n in external:
            if n not in required:
                issues.append(_issue("warning", "placeholder", "undeclared-variable",
                                     f"Variable '{n}' is referenced but not listed as a requirement."))
    for n in external:
        issues.append(_issue("info", "placeholder", "requires-user-input",
                             f"Variable '{n}' must be configured in Azure DevOps (pipeline variables or the "
                             "environment's variable group) before this pipeline can run."))
    return external, issues
