"""CircleCI-specific structure, security, workflow and repository checks for .circleci/config.yml.

The config is analysed the way CircleCI compiles it, as far as that is possible statically: each
workflow job invocation is resolved to its job definition with the invocation's parameters, and
`when`/`unless` step blocks whose condition is a literal or `<< parameters.X >>` are evaluated.
Anything that cannot be resolved (orb jobs and commands, pipeline parameters) is treated
conservatively.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from . import policy
from .plan import PipelinePlan, Tier
from .providers.base import Issue
from .scanner import RepoInventory, normalize

SENSITIVE_NAME = re.compile(r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL|KUBE_?CONFIG|WEBHOOK)")
ENV_USE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
PREDEFINED = re.compile(r"^(CIRCLE\w*|CI|HOME|PATH|PWD|USER|HOSTNAME|SHELL|BASH_ENV|DOCKER_HOST|HOSTNAME)$")
PROD_NAME = re.compile(r"(?i)(^|[-_])(prod|production|live|prd)([-_]|$)")
DEPLOY_HINT = re.compile(r"\b(kubectl\b[^\n]*\s(apply|set\s+image|rollout\s+(restart|undo)|replace|patch|create)\b|"
                         r"helm\b[^\n]*\s(upgrade|install)\b|az\s+webapp|aws\s+ecs\s+update-service|"
                         r"gcloud\s+run\s+deploy|terraform\s+apply)")
GATE_NAME = re.compile(r"(?i)test|lint|audit|scan|quality|check|sast|secret|dependency|build|image")
ORB_PIN = re.compile(r"^[\w-]+/[\w-]+@\d+\.\d+\.\d+$")
PARAM = re.compile(r"<<\s*parameters\.([A-Za-z0-9_-]+)\s*>>")
# Pipeline values whose text a contributor chooses (branch/tag names, commit messages, PR text, webhook
# bodies). CircleCI interpolates pipeline values "at compilation time, not workflow/job runtime", so in a
# `run` command they become shell code before the job starts.
UNTRUSTED_PIPELINE_VALUE = re.compile(
    r"<<\s*pipeline\.(git\.(branch|tag|commit\.(subject|body|author_login))"
    r"|event\.github\.(pull_request\.(title|head\.ref|base\.ref)|label\.name|comment\.body|sender\.login)"
    r"|trigger_parameters\.(webhook\.body"
    r"|github_app\.(commit_title|commit_message|commit_author_name|branch|ref|user_name|user_username)"
    r"|gitlab\.(commit_title|commit_message|commit_author_name|commit_author_email|branch|ref|default_branch"
    r"|user_name|user_username)))\s*>>")
CD_RE = re.compile(r'^cd\s+"?(~/project|\$CIRCLE_WORKING_DIRECTORY|\$\{CIRCLE_WORKING_DIRECTORY\})?/?([^"\s;&|]*)"?$')
IMAGE_IN_CMD = re.compile(r"docker\s+(?:run|create)\b.*?\s([a-z0-9./_-]+(?::[\w.-]+)?(?:@sha256:\w+)?)\s+"
                          r"(?:image|fs|repo)\b")
STEP_KEYS = frozenset({"run", "checkout", "setup_remote_docker", "save_cache", "restore_cache", "store_artifacts",
                       "store_test_results", "persist_to_workspace", "attach_workspace", "add_ssh_keys", "deploy",
                       "when", "unless", "install_signing_bundle", "with_tool_cache"})


def _issue(sev: str, cat: str, rule: str, msg: str, loc: str | None = None) -> Issue:
    return Issue(severity=sev, category=cat, rule=rule, message=msg, location=loc)


# ----------------------------------------------------------------------------- model
@dataclass
class RunStep:
    command: str
    working_dir: str | None
    when: str            # on_success | on_fail | always
    loc: str


@dataclass
class JobUse:
    """One job invocation in one workflow, resolved to its definition."""
    workflow: str
    name: str                      # name inside the workflow (invocation `name:` or the job key)
    job: str                       # referenced job / orb job
    body: dict                     # invocation body
    definition: dict | None        # job definition (None for approval jobs and orb jobs)
    params: dict = field(default_factory=dict)
    runs: list[RunStep] = field(default_factory=list)
    other_steps: list[tuple[str, Any, str, str]] = field(default_factory=list)  # (key, body, when, loc)
    unresolved: bool = False

    @property
    def loc(self) -> str:
        return f"workflows.{self.workflow}.jobs.{self.name}"

    @property
    def type(self) -> str:
        t = self.body.get("type") or (self.definition or {}).get("type") or "build"
        return str(t)

    @property
    def contexts(self) -> list[str]:
        c = self.body.get("context")
        return [str(x) for x in c] if isinstance(c, list) else ([str(c)] if c else [])

    @property
    def requires(self) -> list[tuple[str, list[str]]]:
        out = []
        for r in self.body.get("requires") or []:
            if isinstance(r, str):
                out.append((r, ["success"]))
            elif isinstance(r, dict) and len(r) == 1:
                k, v = next(iter(r.items()))
                out.append((str(k), [v] if isinstance(v, str) else [str(x) for x in v or []]))
        return out

    def text(self, include_conditional: bool = True) -> str:
        return "\n".join(r.command for r in self.runs if include_conditional or r.when == "on_success")


def _workflows(doc: dict) -> dict[str, dict]:
    wfs = doc.get("workflows")
    if not isinstance(wfs, dict):
        return {}
    return {str(k): v for k, v in wfs.items() if k != "version" and isinstance(v, dict)}


def _invocations(wf: dict) -> list[tuple[str, dict]]:
    out = []
    for item in wf.get("jobs") or []:
        if isinstance(item, str):
            out.append((item, {}))
        elif isinstance(item, dict) and len(item) == 1:
            k, v = next(iter(item.items()))
            out.append((str(k), v if isinstance(v, dict) else {}))
    return out


def _subst(value: Any, params: dict) -> Any:
    if isinstance(value, str):
        m = PARAM.fullmatch(value.strip())
        if m and m.group(1) in params:
            return params[m.group(1)]
        return PARAM.sub(lambda m: str(params.get(m.group(1), m.group(0))), value)
    return value


def _truth(cond: Any, params: dict) -> bool | None:
    """Static value of a `when` condition, or None when it cannot be decided."""
    cond = _subst(cond, params)
    if isinstance(cond, bool):
        return cond
    if isinstance(cond, (int, float)):
        return bool(cond)
    if isinstance(cond, str):
        if PARAM.search(cond) or "<<" in cond:
            return None
        return cond.strip() not in ("", "false", "0")
    if isinstance(cond, dict) and len(cond) == 1:
        op, arg = next(iter(cond.items()))
        if op == "not":
            v = _truth(arg, params)
            return None if v is None else not v
        if op in ("and", "or") and isinstance(arg, list):
            vals = [_truth(a, params) for a in arg]
            if op == "and":
                return False if False in vals else (None if None in vals else True)
            return True if True in vals else (None if None in vals else False)
        if op == "equal" and isinstance(arg, list):
            vals = [_subst(a, params) for a in arg]
            if any(isinstance(v, str) and "<<" in v for v in vals) or any(isinstance(v, dict) for v in vals):
                return None
            return all(v == vals[0] for v in vals)
    return None


def _expand(steps: Any, params: dict, doc: dict, use: JobUse, loc: str, depth: int = 0) -> None:
    if depth > 10:
        return
    if isinstance(steps, dict):
        steps = [steps]
    if not isinstance(steps, list):
        return
    commands = doc.get("commands") if isinstance(doc.get("commands"), dict) else {}
    for i, step in enumerate(steps):
        sloc = f"{loc}[{i}]"
        if isinstance(step, str):
            if step in commands:
                _expand_command(step, {}, params, doc, use, sloc, depth)
            elif step not in STEP_KEYS and "/" in step:
                use.unresolved = True
            use.other_steps.append((step, None, "on_success", sloc))
            continue
        if isinstance(step, list):
            _expand(step, params, doc, use, sloc, depth + 1)
            continue
        if not isinstance(step, dict) or len(step) != 1:
            continue
        key, body = next(iter(step.items()))
        if key in ("when", "unless") and isinstance(body, dict):
            v = _truth(body.get("condition"), params)
            if v is None or (v if key == "when" else not v):
                _expand(body.get("steps"), params, doc, use, f"{sloc}.{key}.steps", depth + 1)
            continue
        if key in ("run", "deploy"):
            if isinstance(body, str):
                use.runs.append(RunStep(str(_subst(body, params)), None, "on_success", sloc))
            elif isinstance(body, dict):
                wd = body.get("working_directory")
                use.runs.append(RunStep(str(_subst(body.get("command", ""), params)),
                                        str(_subst(wd, params)) if wd is not None else None,
                                        str(body.get("when") or "on_success"), sloc))
            continue
        if key in commands:
            _expand_command(key, body if isinstance(body, dict) else {}, params, doc, use, sloc, depth)
            continue
        if key not in STEP_KEYS and "/" in key:
            use.unresolved = True  # orb command
        when = str(body.get("when") or "on_success") if isinstance(body, dict) else "on_success"
        use.other_steps.append((key, body, when, sloc))


def _expand_command(name: str, args: dict, params: dict, doc: dict, use: JobUse, loc: str, depth: int) -> None:
    cmd = doc["commands"][name]
    if not isinstance(cmd, dict):
        return
    p = {k: _subst(v, params) for k, v in _defaults(cmd).items()}
    p.update({k: _subst(v, params) for k, v in args.items()})
    _expand(cmd.get("steps"), p, doc, use, f"{loc}<commands.{name}>", depth + 1)


def _defaults(defn: dict) -> dict:
    out = {}
    for k, v in (defn.get("parameters") or {}).items() if isinstance(defn.get("parameters"), dict) else []:
        if isinstance(v, dict) and "default" in v:
            out[str(k)] = v["default"]
    return out


def job_uses(doc: dict) -> list[JobUse]:
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    out: list[JobUse] = []
    for wname, wf in _workflows(doc).items():
        for job, body in _invocations(wf):
            definition = jobs.get(job) if isinstance(jobs.get(job), dict) else None
            use = JobUse(wname, str(body.get("name") or job), job, body, definition)
            if definition is not None:
                params = _defaults(definition)
                params.update({k: v for k, v in body.items() if k not in (
                    "name", "requires", "filters", "context", "type", "pre-steps", "post-steps", "matrix",
                    "serial-group", "override-with")})
                use.params = params
                _expand(body.get("pre-steps"), params, doc, use, f"{use.loc}.pre-steps")
                _expand(definition.get("steps"), params, doc, use, f"jobs.{job}.steps")
                _expand(body.get("post-steps"), params, doc, use, f"{use.loc}.post-steps")
            elif use.type != "approval" and "/" in job:
                use.unresolved = True
            out.append(use)
    return out


def by_workflow(uses: list[JobUse]) -> dict[str, dict[str, JobUse]]:
    out: dict[str, dict[str, JobUse]] = {}
    for u in uses:
        out.setdefault(u.workflow, {})[u.name] = u
    return out


def ancestors(wf: dict[str, JobUse], name: str, success_only: bool = False) -> set[str]:
    seen: set[str] = set()
    stack = [name]
    while stack:
        cur = wf.get(stack.pop())
        if cur is None:
            continue
        for r, statuses in cur.requires:
            if success_only and statuses != ["success"]:
                continue
            if r not in seen:
                seen.add(r)
                stack.append(r)
    return seen


def is_deploy(u: JobUse) -> bool:
    return any(DEPLOY_HINT.search(r.command) for r in u.runs)


def is_gate(u: JobUse) -> bool:
    return u.type == "build" and not is_deploy(u) and bool(GATE_NAME.search(u.name))


def branch_restricted(doc: dict, u: JobUse, branch: str) -> bool:
    """True when the job can only run for pushes to `branch` (no PRs from other branches, no tags)."""
    wf = _workflows(doc).get(u.workflow) or {}
    if _workflow_pinned(wf.get("when"), branch) or _workflow_unless_pinned(wf.get("unless"), branch):
        return True
    f = u.body.get("filters")
    if isinstance(f, dict) and isinstance(f.get("branches"), dict):
        only = f["branches"].get("only")
        only = [only] if isinstance(only, str) else only
        tags = f.get("tags") if isinstance(f.get("tags"), dict) else {}
        return only == [branch] and not tags.get("only")
    return False


def _is_branch_eq(cond: Any, branch: str) -> bool:
    if isinstance(cond, dict) and list(cond) == ["equal"] and isinstance(cond["equal"], list):
        vals = [str(v).replace(" ", "") for v in cond["equal"]]
        return len(vals) == 2 and branch in vals and "<<pipeline.git.branch>>" in vals
    return False


def _workflow_pinned(cond: Any, branch: str) -> bool:
    if _is_branch_eq(cond, branch):
        return True
    if isinstance(cond, dict) and list(cond) == ["and"] and isinstance(cond["and"], list):
        return any(_workflow_pinned(c, branch) for c in cond["and"])
    return False


def _workflow_unless_pinned(cond: Any, branch: str) -> bool:
    return isinstance(cond, dict) and list(cond) == ["not"] and _workflow_pinned(cond["not"], branch)


def _tier(names: list[str], plan: PipelinePlan | None) -> tuple[str | None, str | None]:
    """(environment, tier) a deploy job targets, from the plan's environments or a production-like name."""
    if plan is not None:
        for e in plan.requirements.environments:
            pat = re.compile(r"(^|[-_/])" + re.escape(e.name.lower()) + r"([-_/]|$)")
            if any(pat.search(n.lower()) for n in names):
                return e.name, e.tier.value
    for n in names:
        if PROD_NAME.search(n):
            return n, Tier.PRODUCTION.value
    return None, None


def _secret_names(plan: PipelinePlan | None, uses: list[JobUse]) -> set[str]:
    names = {r.name for r in plan.required if r.kind == "secret"} if plan else set()
    for u in uses:
        names |= {n for n in ENV_USE.findall(u.text()) if SENSITIVE_NAME.search(n) and not PREDEFINED.match(n)}
    return names


# ----------------------------------------------------------------------------- structure
def structure(doc: dict) -> list[Issue]:
    issues: list[Issue] = []
    from .providers.circleci import TOP_LEVEL_KEYS, WORKFLOW_KEYS
    for k in doc:
        if k not in TOP_LEVEL_KEYS:
            issues.append(_issue("error", "schema", "unknown-key", f"'{k}' is not a config.yml section.", str(k)))
    if not _workflows(doc):
        issues.append(_issue("error", "schema", "no-workflows",
                             "The config defines no workflows, so no job ever runs."))
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    orbs = doc.get("orbs") if isinstance(doc.get("orbs"), dict) else {}
    for wname, wf in _workflows(doc).items():
        for k in wf:
            if k not in WORKFLOW_KEYS:
                issues.append(_issue("error", "schema", "unknown-key", f"'{k}' is not a workflow property.",
                                     f"workflows.{wname}"))
        names: list[str] = []
        for job, body in _invocations(wf):
            name = str(body.get("name") or job)
            names.append(name)
            approval = body.get("type") == "approval"
            if not approval and job not in jobs and job.split("/", 1)[0] not in orbs:
                issues.append(_issue("error", "schema", "unknown-job",
                                     f"Workflow '{wname}' runs job '{job}', which is not defined.",
                                     f"workflows.{wname}.jobs.{name}"))
        for dup in sorted({n for n in names if names.count(n) > 1}):
            issues.append(_issue("error", "schema", "duplicate-job-name",
                                 f"Job name '{dup}' is used more than once in workflow '{wname}'.",
                                 f"workflows.{wname}"))
        known = set(names)
        graph: dict[str, list[str]] = {}
        for job, body in _invocations(wf):
            name = str(body.get("name") or job)
            reqs = []
            for r in body.get("requires") or []:
                rn = r if isinstance(r, str) else (next(iter(r)) if isinstance(r, dict) and r else None)
                if rn is None:
                    continue
                reqs.append(str(rn))
                if str(rn) not in known:
                    issues.append(_issue("error", "schema", "unknown-requires",
                                         f"'{name}' requires '{rn}', which is not a job of workflow '{wname}'.",
                                         f"workflows.{wname}.jobs.{name}"))
            graph[name] = reqs
        if _has_cycle(graph):
            issues.append(_issue("error", "schema", "requires-cycle",
                                 f"Workflow '{wname}' has a cycle in its `requires`.", f"workflows.{wname}"))
    return issues


def _has_cycle(graph: dict[str, list[str]]) -> bool:
    state: dict[str, int] = {}

    def visit(n: str) -> bool:
        if state.get(n) == 1:
            return True
        if state.get(n) == 2:
            return False
        state[n] = 1
        if any(visit(m) for m in graph.get(n, []) if m in graph):
            return True
        state[n] = 2
        return False

    return any(visit(n) for n in graph)


# ----------------------------------------------------------------------------- security
def _images(doc: dict) -> dict[str, str]:
    images: dict[str, str] = {}
    for section in ("jobs", "executors"):
        defs = doc.get(section) if isinstance(doc.get(section), dict) else {}
        for name, d in defs.items():
            if isinstance(d, dict):
                for i, c in enumerate(d.get("docker") or []):
                    if isinstance(c, dict) and isinstance(c.get("image"), str):
                        images[c["image"]] = f"{section}.{name}.docker[{i}]"
    return images


def security(doc: dict, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    uses = job_uses(doc)
    secrets = _secret_names(plan, uses)
    images = _images(doc)
    if doc.get("setup") is True:
        issues.append(_issue("warning", "security", "dynamic-config",
                             "setup: true generates the real configuration at run time; it was not validated.",
                             "setup"))
    for name, ref in (doc.get("orbs") or {}).items() if isinstance(doc.get("orbs"), dict) else []:
        if isinstance(ref, str) and not ORB_PIN.match(ref):
            issues.append(_issue("error", "security", "unpinned-orb",
                                 f"Orb '{name}' ({ref}) is not pinned to an exact version (x.y.z); orbs run with "
                                 "the job's secrets.", f"orbs.{name}"))
        elif isinstance(ref, dict):
            issues.append(_issue("warning", "security", "inline-orb",
                                 f"Orb '{name}' is defined inline; review it like job code.", f"orbs.{name}"))
    for k, d in (doc.get("jobs") or {}).items() if isinstance(doc.get("jobs"), dict) else []:
        if isinstance(d, dict) and d.get("machine") not in (None, False):
            issues.append(_issue("warning", "security", "machine-executor",
                                 "Job uses the machine executor; its image is not digest-pinned.", f"jobs.{k}"))
    seen: set[tuple[str, str]] = set()
    for u in uses:
        restricted = branch_restricted(doc, u, branch)
        deploy_env = _tier([u.name, u.job, *u.contexts], plan)[1] if is_deploy(u) else None
        for r in u.runs:
            key = (r.loc, r.command)
            if key in seen:
                continue
            seen.add(key)
            m = UNTRUSTED_PIPELINE_VALUE.search(r.command)
            if m:
                issues.append(_issue(
                    "error", "security", "script-injection",
                    f"{m.group(0)} is contributor-controlled text interpolated into the command when the config "
                    "is compiled, so it runs as shell code (script injection). Set it under the step's "
                    "`environment:` and use the quoted variable, or use $CIRCLE_BRANCH / $CIRCLE_TAG.", r.loc))
            for line in r.command.splitlines():
                issues += policy.check_command(line, r.loc, environment_tier=deploy_env)
                for m in IMAGE_IN_CMD.findall(line):
                    images[m] = r.loc
            for var in secrets:
                if re.search(r"\b(echo|printf|cat)\b[^|\n]*\$\{?" + re.escape(var) + r"\b(?![^\n]*\|)", r.command):
                    issues.append(_issue("error", "security", "secret-printed",
                                         f"Secret {var} is written to the log.", r.loc))
        used = {n for n in ENV_USE.findall(u.text()) if n in secrets}
        if not restricted and (u.contexts or used):
            what = (f"contexts {u.contexts}" if u.contexts else "") + (" and " if u.contexts and used else "") + \
                (f"secrets {sorted(used)}" if used else "")
            issues.append(_issue("error", "security", "secrets-on-pull-request",
                                 f"Job '{u.name}' uses {what} in workflow '{u.workflow}', which can run for pull "
                                 f"requests, other branches or tags. Use contexts and secrets only in a workflow "
                                 f"restricted to '{branch}'.", u.loc))
        if u.unresolved:
            issues.append(_issue("warning", "security", "unresolved-orb",
                                 f"Job '{u.name}' uses orb jobs or commands whose steps cannot be checked here.",
                                 u.loc))
    for img, where in sorted(images.items()):
        if "$" in img or "<<" in img:
            issues.append(_issue("warning", "security", "image-from-variable",
                                 f"Image '{img}' comes from a parameter or variable; it cannot be checked.", where))
            continue
        ref_ = img.split("@", 1)[0]
        tag = ref_.rsplit(":", 1)[1] if ":" in ref_.rsplit("/", 1)[-1] else None
        if "@" in img:
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", img.split("@", 1)[1]):
                issues.append(_issue("error", "security", "malformed-image-digest",
                                     f"Image '{img}' has a digest that is not sha256:<64 hex>.", where))
            continue
        if tag is None or tag in ("latest", "current", "edge"):
            issues.append(_issue("error", "security", "unpinned-image",
                                 f"Image '{img}' has no version tag (or uses a moving tag).", where))
        else:
            issues.append(_issue("warning", "security", "image-not-digest-pinned",
                                 f"Image '{img}' is pinned to a tag, not a digest; tags can be re-pointed.", where))
    return issues


# ----------------------------------------------------------------------------- workflow
def workflow(doc: dict, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    uses = job_uses(doc)
    seen_envs: list[tuple[str, str | None]] = []
    for wname, wf in by_workflow(uses).items():
        gates = [u for u in wf.values() if is_gate(u)]
        deploys = [u for u in wf.values() if is_deploy(u)]
        deploy_names = {u.name for u in deploys}
        downstream = {n for n, u in wf.items() if ancestors(wf, n) & deploy_names}
        tiers: dict[str, tuple[str | None, str | None]] = {}
        for u in deploys:
            if any(r.when != "on_success" and DEPLOY_HINT.search(r.command) for r in u.runs):
                issues.append(_issue("error", "workflow", "deploy-after-failure",
                                     "A step that runs after failures (when: on_fail/always) deploys.", u.loc))
            for r, statuses in u.requires:
                if statuses != ["success"]:
                    issues.append(_issue("error", "workflow", "deploy-after-failure",
                                         f"Deploy job requires '{r}' with status {statuses}: it can run after a "
                                         "failure.", u.loc))
            env, tier = _tier([u.name, u.job, *u.contexts], plan)
            tiers[u.name] = (env, tier)
            if not u.contexts:
                issues.append(_issue("error", "security", "environment-missing",
                                     "Deploy job has no context: its credentials would have to be project "
                                     "environment variables, which every branch can use. Put them in a "
                                     "per-environment context.", u.loc))
            if not branch_restricted(doc, u, branch):
                issues.append(_issue("error", "security", "deploy-not-branch-restricted",
                                     f"Deploy job '{u.name}' can run outside '{branch}'. Restrict its workflow with "
                                     f"`when: equal: [{branch}, << pipeline.git.branch >>]`.", u.loc))
            before = ancestors(wf, u.name, success_only=True)
            missing = sorted(g.name for g in gates if g.name not in before and g.name not in downstream)
            if missing:
                issues.append(_issue("error", "workflow", "deploy-without-gates",
                                     f"Deploy job does not wait for {missing}.", u.loc))
            seen_envs.append((env or u.name, tier))
            if tier == Tier.PRODUCTION.value:
                if not any(wf[a].type == "approval" for a in before if a in wf):
                    issues.append(_issue("error", "security", "production-without-approval",
                                         "Production deploy job has no approval job (`type: approval`) before it: it "
                                         "runs as soon as the earlier jobs pass.", u.loc))
                if plan is not None and not any(e.name.lower() == (env or "").lower() and e.requires_approval
                                                for e in plan.requirements.environments):
                    issues.append(_issue("error", "security", "production-without-approval",
                                         "Production environment is not marked as requiring approval.", u.loc))
                issues.append(_issue("warning", "security", "approval-configured-outside-yaml",
                                     "Anyone with write access can approve the hold job unless the production "
                                     "context is restricted to a security group; branch restrictions on contexts "
                                     "(expression restrictions) and 'Pass secrets to builds from forked pull "
                                     "requests' are organization/project settings. YAML validation cannot verify "
                                     "these.", u.loc))
        rank = {Tier.DEVELOPMENT.value: 0, Tier.STAGING.value: 1, Tier.PRODUCTION.value: 2}
        for a in deploys:
            for b in deploys:
                ta, tb = tiers[a.name][1], tiers[b.name][1]
                if ta in rank and tb in rank and rank[ta] < rank[tb] and a.name not in ancestors(wf, b.name):
                    issues.append(_issue("error", "workflow", "environment-order",
                                         f"'{b.name}' ({tb}) does not wait for '{a.name}' ({ta}); environments "
                                         "must be promoted development -> staging -> production.", b.loc))
    if plan is not None:
        planned = {e.name.lower() for e in plan.requirements.environments}
        for name, _ in seen_envs:
            if name.lower() not in planned:
                issues.append(_issue("warning", "workflow", "unplanned-environment",
                                     f"Environment '{name}' is not in the requested environments.", name))
    return issues


# ----------------------------------------------------------------------------- repository
def repository(doc: dict, inv: RepoInventory, check_cmd) -> list[Issue]:
    from .validator import _split_commands
    issues: list[Issue] = []
    uses = job_uses(doc)
    done: set[str] = set()
    for u in uses:
        for key, body, _, loc in u.other_steps:
            if key not in ("restore_cache", "save_cache") or not isinstance(body, dict):
                continue
            keys = body.get("keys") if "keys" in body else [body.get("key")]
            keys = [keys] if isinstance(keys, str) else keys or []
            for k in keys:
                for f in re.findall(r'checksum\s+"([^"]+)"', str(k)):
                    if "$" in f or "<<" in f or f"{loc}:{f}" in done:
                        continue
                    done.add(f"{loc}:{f}")
                    if not inv.exists(normalize(f)):
                        issues.append(_issue("error", "repository", "missing-cache-key-file",
                                             f"Cache key file '{f}' does not exist.", loc))
        if is_deploy(u) or u.definition is None:
            continue
        jwd = u.definition.get("working_directory")
        if jwd not in (None, "~/project", "$CIRCLE_WORKING_DIRECTORY"):
            continue  # custom job working directory: paths cannot be mapped to the repository
        for r in u.runs:
            if f"{r.loc}:{r.command}" in done:
                continue
            done.add(f"{r.loc}:{r.command}")
            wd = normalize(r.working_dir) if r.working_dir and not r.working_dir.startswith(("/", "~", "$")) \
                else ("." if r.working_dir in (None, "~/project", "$CIRCLE_WORKING_DIRECTORY") else None)
            if wd is None:
                continue
            if wd not in (".", "") and not inv.is_dir(wd):
                issues.append(_issue("error", "repository", "missing-working-directory",
                                     f"Directory '{wd}' does not exist.", r.loc))
                continue
            cur: str | None = wd or "."
            for line in r.command.splitlines():
                text = line.strip()
                m = CD_RE.match(text)
                if m:
                    target = m.group(2) or "."
                    if "$" in target:
                        cur = None
                        continue
                    new = normalize(target if m.group(1) or cur in (".", None) else f"{cur}/{target}")
                    if new not in (".", "") and not inv.is_dir(new):
                        issues.append(_issue("error", "repository", "missing-working-directory",
                                             f"Directory '{new}' does not exist.", r.loc))
                    cur = new or "."
                    continue
                if cur is None:
                    continue
                for cmd in _split_commands(text):
                    if cmd.startswith(("export ", "set ", "corepack enable", "apt-get ")):
                        continue
                    if cmd.startswith("corepack "):
                        cmd = cmd[len("corepack "):]
                    issues += check_cmd(cmd, cur, inv, r.loc)
                for f in re.findall(r"docker\s+build\b[^\n]*?\s-f\s+(\S+)", text):
                    if "$" not in f and not inv.exists(normalize(f)):
                        issues.append(_issue("error", "repository", "missing-dockerfile",
                                             f"Dockerfile '{f}' does not exist.", r.loc))
    return issues


# ----------------------------------------------------------------------------- variables
def required_variables(doc: dict, plan: PipelinePlan | None) -> tuple[list[str], list[str], list[Issue]]:
    """(variables, secrets, issues) the config expects in contexts or project settings."""
    used: set[str] = set()
    for u in job_uses(doc):
        text = u.text()
        assigned = set(re.findall(r"(?:^|[\s;(])([A-Za-z_][A-Za-z0-9_]*)=", text))
        assigned |= set(re.findall(r"\bexport\s+([A-Za-z_][A-Za-z0-9_]*)", text))
        assigned |= set(re.findall(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b", text))
        envs: dict = {}
        for src in (u.definition or {}).get("environment"), :
            if isinstance(src, dict):
                envs.update(src)
        used |= {n for n in ENV_USE.findall(text) if n not in assigned and n not in envs
                 and not PREDEFINED.match(n) and n.upper() == n}
    secret_names = {r.name for r in plan.required if r.kind == "secret"} if plan else set()
    secrets = sorted(n for n in used if n in secret_names or SENSITIVE_NAME.search(n))
    plain = sorted(used - set(secrets))
    issues: list[Issue] = []
    if plan is not None:
        declared = {r.name for r in plan.required}
        for n in plain:
            if n not in declared:
                issues.append(_issue("warning", "placeholder", "undeclared-variable",
                                     f"Variable '{n}' is referenced but not listed as a requirement."))
        for n in secrets:
            if n not in declared:
                issues.append(_issue("error", "placeholder", "undeclared-secret",
                                     f"Secret '{n}' is referenced but not declared in the plan."))
    for n in plain + secrets:
        issues.append(_issue("info", "placeholder", "requires-user-input",
                             f"Variable '{n}' must be defined in CircleCI (a context or the project's environment "
                             "variables) before this pipeline can run."))
    return plain, secrets, issues
