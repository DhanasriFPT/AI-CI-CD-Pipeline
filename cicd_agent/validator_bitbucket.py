"""Bitbucket Pipelines-specific structure, security, workflow and repository checks."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any, Iterator

from . import policy
from .plan import PipelinePlan, Tier
from .providers.base import Issue
from .scanner import RepoInventory, normalize

SENSITIVE_NAME = re.compile(r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL|KUBE_?CONFIG|WEBHOOK)")
ENV_USE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
PREDEFINED = re.compile(r"^(BITBUCKET_\w+|CI|HOME|PATH|PWD|USER|HOSTNAME|SHELL|DOCKER_HOST|PIPELINES_\w+)$")
PROD_NAME = re.compile(r"(?i)^(prod|production|live|prd)([-_].*)?$")
DEPLOY_HINT = re.compile(r"\b(kubectl\b[^\n]*\s(apply|set\s+image|rollout\s+(restart|undo)|replace|patch|create)\b|"
                         r"helm\b[^\n]*\s(upgrade|install)\b|az\s+webapp|aws\s+ecs\s+update-service|"
                         r"gcloud\s+run\s+deploy|terraform\s+apply)")
CHECK_NAME = re.compile(r"(?i)test|lint|audit|scan|quality|check|sast|secret|dependency")
PIPE_PIN = re.compile(r"^(docker://)?[\w./-]+(:\d+\.\d+\.\d+|@sha256:[0-9a-f]{64}|:\d+\.\d+\.\d+@sha256:[0-9a-f]{64})$")
CD_RE = re.compile(r'^cd\s+"?(\$BITBUCKET_CLONE_DIR|\$\{BITBUCKET_CLONE_DIR\})?/?([^"\s;&|]*)"?$')


def _issue(sev: str, cat: str, rule: str, msg: str, loc: str | None = None) -> Issue:
    return Issue(severity=sev, category=cat, rule=rule, message=msg, location=loc)


# ----------------------------------------------------------------------------- model
@dataclass
class StepRef:
    step: dict
    pipeline: str          # e.g. "branches.main", "pull-requests.**", "default"
    kind: str              # branches | pull-requests | default | tags | custom
    key: str | None        # branch/tag/glob/custom name
    position: int          # index of the top-level item in its pipeline (sequential order)
    group: int | None      # parallel group id (same position) or None
    loc: str
    stage: dict = field(default_factory=dict)  # enclosing stage (deployment/trigger may live there)
    final: bool = False

    @property
    def name(self) -> str:
        return str(self.step.get("name") or self.loc)

    @property
    def deployment(self) -> str | None:
        d = self.step.get("deployment") or self.stage.get("deployment")
        return str(d) if d else None

    @property
    def manual(self) -> bool:
        return self.step.get("trigger") == "manual" or self.stage.get("trigger") == "manual"


def pipelines_of(doc: dict) -> list[tuple[str, str, str | None, list]]:
    """(label, kind, key, items) for every pipeline in the file."""
    out = []
    pl = doc.get("pipelines") if isinstance(doc.get("pipelines"), dict) else {}
    if isinstance(pl.get("default"), list):
        out.append(("default", "default", None, pl["default"]))
    for kind in ("branches", "pull-requests", "tags", "custom"):
        group = pl.get(kind)
        if isinstance(group, dict):
            for key, items in group.items():
                if isinstance(items, dict) and isinstance(items.get("steps"), list):
                    items = items["steps"]  # custom pipelines with variables
                if isinstance(items, list):
                    out.append((f"{kind}.{key}", kind, str(key), items))
    return out


def steps_of(label: str, kind: str, key: str | None, items: list) -> Iterator[StepRef]:
    for pos, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        base = f"pipelines.{label}[{pos}]"
        if isinstance(item.get("step"), dict):
            yield StepRef(item["step"], label, kind, key, pos, None, base)
        elif isinstance(item.get("final"), dict):
            yield StepRef(item["final"], label, kind, key, pos, None, base + ".final", final=True)
        elif "parallel" in item:
            par = item["parallel"]
            steps = par.get("steps") if isinstance(par, dict) else par
            for i, s in enumerate(steps if isinstance(steps, list) else []):
                if isinstance(s, dict) and isinstance(s.get("step"), dict):
                    yield StepRef(s["step"], label, kind, key, pos, pos, f"{base}.parallel[{i}]")
        elif isinstance(item.get("stage"), dict):
            stage = item["stage"]
            for i, s in enumerate(stage.get("steps") or []):
                if isinstance(s, dict) and isinstance(s.get("step"), dict):
                    yield StepRef(s["step"], label, kind, key, pos, None, f"{base}.stage.steps[{i}]", stage=stage)


def all_steps(doc: dict) -> list[StepRef]:
    return [s for p in pipelines_of(doc) for s in steps_of(*p)]


def commands(step: dict, key: str = "script") -> list[str]:
    s = step.get(key)
    return [c for c in s if isinstance(c, str)] if isinstance(s, list) else []


def pipes(step: dict) -> list[dict]:
    out = []
    for k in ("script", "after-script"):
        s = step.get(k)
        if isinstance(s, list):
            out += [c for c in s if isinstance(c, dict) and "pipe" in c]
    return out


def script_text(step: dict) -> str:
    return "\n".join(commands(step))


def image_name(img: Any) -> str | None:
    if isinstance(img, str):
        return img
    if isinstance(img, dict) and isinstance(img.get("name"), str):
        return img["name"]
    return None


def is_deploy(ref: StepRef) -> bool:
    return bool(ref.deployment) or any(DEPLOY_HINT.search(c) for c in commands(ref.step)) or \
        any(re.search(r"(?i)deploy|kubectl|helm", str(p.get("pipe", ""))) for p in pipes(ref.step))


def is_gate(ref: StepRef) -> bool:
    return not is_deploy(ref) and bool(CHECK_NAME.search(ref.name)) and not ref.final


def _tier(env: str | None, plan: PipelinePlan | None) -> str | None:
    if env is None:
        return None
    if plan is not None:
        for e in plan.requirements.environments:
            if e.name.lower() == env.lower():
                return e.tier.value
    return Tier.PRODUCTION.value if PROD_NAME.match(env) else None


def _secret_names(plan: PipelinePlan | None, doc: dict) -> set[str]:
    names = {r.name for r in plan.required if r.kind == "secret"} if plan else set()
    for ref in all_steps(doc):
        text = script_text(ref.step) + "\n" + "\n".join(commands(ref.step, "after-script"))
        names |= {n for n in ENV_USE.findall(text) if SENSITIVE_NAME.search(n) and not PREDEFINED.match(n)}
        for p in pipes(ref.step):
            names |= {n for v in (p.get("variables") or {}).values() for n in ENV_USE.findall(str(v))
                      if SENSITIVE_NAME.search(n) and not PREDEFINED.match(n)}
    return names


def _uses(ref: StepRef, names: set[str]) -> set[str]:
    text = script_text(ref.step) + "\n" + "\n".join(commands(ref.step, "after-script"))
    used = {n for n in ENV_USE.findall(text) if n in names}
    for p in pipes(ref.step):
        used |= {n for v in (p.get("variables") or {}).values() for n in ENV_USE.findall(str(v)) if n in names}
    return used


def default_branch_only(ref: StepRef, branch: str) -> bool:
    return ref.kind == "branches" and ref.key == branch


# ----------------------------------------------------------------------------- structure
def structure(doc: dict) -> list[Issue]:
    from .providers.bitbucket_pipelines import step_keys, top_level_keys
    issues: list[Issue] = []
    for k in doc:
        if k not in top_level_keys():
            issues.append(_issue("error", "schema", "unknown-key", f"'{k}' is not a bitbucket-pipelines.yml section.",
                                 str(k)))
    allowed = step_keys()
    for label, kind, key, items in pipelines_of(doc):
        refs = list(steps_of(label, kind, key, items))
        for ref in refs:
            for k in ref.step:
                if k not in allowed:
                    issues.append(_issue("error", "schema", "unknown-key", f"'{k}' is not a step property.", ref.loc))
        first = next((r for r in refs), None)
        if first is not None and first.manual and first.position == 0:
            issues.append(_issue("error", "schema", "manual-first-step",
                                 "The first step of a pipeline cannot be manual.", first.loc))
        envs = [r.deployment for r in refs if r.deployment and not r.stage]
        for dup in sorted({e for e in envs if envs.count(e) > 1}):
            issues.append(_issue("error", "schema", "duplicate-deployment",
                                 f"Deployment environment '{dup}' is used by more than one step of this pipeline.",
                                 f"pipelines.{label}"))
        finals = [i for i, it in enumerate(items) if isinstance(it, dict) and "final" in it]
        if len(finals) > 1 or (finals and finals[-1] != len(items) - 1):
            issues.append(_issue("error", "schema", "final-step-position",
                                 "Only one final step is allowed and it must be the last item.", f"pipelines.{label}"))
    return issues


# ----------------------------------------------------------------------------- security
def security(doc: dict, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    secrets = _secret_names(plan, doc)
    options = doc.get("options") if isinstance(doc.get("options"), dict) else {}
    global_time = "max-time" in options
    default_image = image_name(doc.get("image"))
    images: dict[str, str] = {}
    if default_image:
        images[default_image] = "image"
    clone = doc.get("clone") if isinstance(doc.get("clone"), dict) else {}
    if clone.get("skip-ssl-verify") is True:
        issues.append(_issue("error", "security", "tls-disabled", "clone: skip-ssl-verify disables TLS verification.",
                             "clone"))
    services = ((doc.get("definitions") or {}).get("services") or {}) if isinstance(doc.get("definitions"), dict) else {}
    for name, svc in services.items() if isinstance(services, dict) else []:
        img = image_name(svc.get("image")) if isinstance(svc, dict) else None
        if img:
            images[img] = f"definitions.services.{name}"
    for ref in all_steps(doc):
        step = ref.step
        img = image_name(step.get("image"))
        if img:
            images[img] = ref.loc
        elif not default_image:
            issues.append(_issue("error", "security", "unpinned-image",
                                 "Step has no image and the file has no default image: Bitbucket uses "
                                 "atlassian/default-image:latest.", ref.loc))
        if "max-time" not in step and not global_time:
            issues.append(_issue("warning", "workflow", "no-timeout",
                                 "Step has no max-time (Bitbucket's default is 120 minutes).", ref.loc))
        if isinstance(step.get("clone"), dict) and step["clone"].get("skip-ssl-verify") is True:
            issues.append(_issue("error", "security", "tls-disabled", "clone: skip-ssl-verify disables TLS "
                                 "verification.", ref.loc))
        tier = _tier(ref.deployment, plan) if is_deploy(ref) else None
        for key in ("script", "after-script"):
            for c in commands(step, key):
                for line in c.splitlines():
                    issues += policy.check_command(line, f"{ref.loc}.{key}", environment_tier=tier)
                    for m in re.findall(r"docker\s+run\b.*?\s([a-z0-9./_-]+(?::[\w.-]+)?(?:@sha256:\w+)?)\s+"
                                        r"(?:image|fs|repo)\b", line):
                        images[m] = ref.loc
                for var in secrets:
                    if re.search(r"\b(echo|printf|cat)\b[^|\n]*\$\{?" + re.escape(var) + r"\b(?![^\n]*\|)", c):
                        issues.append(_issue("error", "security", "secret-printed",
                                             f"Secured variable {var} is written to the log.", ref.loc))
            if key == "after-script" and any(DEPLOY_HINT.search(c) for c in commands(step, key)):
                issues.append(_issue("error", "workflow", "deploy-after-failure",
                                     "after-script runs after a failed step too; it must not deploy.", ref.loc))
        lines = [ln for c in commands(step) for ln in c.splitlines()]
        if any(re.match(r"\s*set\s+-[a-z]*x", ln) for ln in lines):
            pass  # reported by policy (shell-trace)
        for p in pipes(step):
            pid = str(p.get("pipe", ""))
            if not PIPE_PIN.match(pid):
                issues.append(_issue("error", "security", "unpinned-pipe",
                                     f"Pipe '{pid}' is not pinned to an exact version (x.y.z) or digest.", ref.loc))
        used = _uses(ref, secrets)
        if used and not default_branch_only(ref, branch):
            issues.append(_issue("error", "security", "secrets-on-pull-request",
                                 f"Step uses {sorted(used)} in pipeline '{ref.pipeline}', which can run for pull "
                                 f"requests, other branches, tags or manual runs. Use secrets only in the "
                                 f"'branches: {branch}' pipeline.", ref.loc))
    for img, where in sorted(images.items()):
        if "$" in img:
            issues.append(_issue("warning", "security", "image-from-variable",
                                 f"Image '{img}' uses a variable; Bitbucket does not expand variables in image "
                                 "names.", where))
            continue
        ref_ = img.split("@", 1)[0]
        tag = ref_.rsplit(":", 1)[1] if ":" in ref_.rsplit("/", 1)[-1] else None
        if "@" in img:
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", img.split("@", 1)[1]):
                issues.append(_issue("error", "security", "malformed-image-digest",
                                     f"Image '{img}' has a digest that is not sha256:<64 hex>.", where))
            continue
        if tag is None or tag == "latest":
            issues.append(_issue("error", "security", "unpinned-image",
                                 f"Image '{img}' has no version tag (or uses 'latest').", where))
        else:
            issues.append(_issue("warning", "security", "image-not-digest-pinned",
                                 f"Image '{img}' is pinned to a tag, not a digest; tags can be re-pointed.", where))
    return issues


# ----------------------------------------------------------------------------- workflow
def workflow(doc: dict, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    seen_envs: list[tuple[str, str | None]] = []
    for label, kind, key, items in pipelines_of(doc):
        refs = list(steps_of(label, kind, key, items))
        gates = [r for r in refs if is_gate(r)]
        for ref in refs:
            if not is_deploy(ref):
                continue
            if ref.final:
                issues.append(_issue("error", "workflow", "deploy-after-failure",
                                     "A final step runs even when earlier steps failed; it must not deploy.", ref.loc))
            env = ref.deployment
            if env is None:
                issues.append(_issue("error", "security", "environment-missing",
                                     "Step deploys without `deployment:`: no deployment variables, permissions or "
                                     "history apply. Add a deployment environment.", ref.loc))
            if not default_branch_only(ref, branch):
                issues.append(_issue("error", "security", "deploy-not-branch-restricted",
                                     f"Deployment runs in pipeline '{label}'; deploy only from the "
                                     f"'branches: {branch}' pipeline.", ref.loc))
            missing = [g.name for g in gates if g.position > ref.position or
                       (g.position == ref.position and g is not ref)]
            if missing:
                issues.append(_issue("error", "workflow", "deploy-without-gates",
                                     f"Deployment does not wait for {missing}.", ref.loc))
            if ref.group is not None:
                issues.append(_issue("warning", "workflow", "deploy-in-parallel",
                                     "Deployment runs inside a parallel group.", ref.loc))
            tier = _tier(env, plan)
            seen_envs.append((env or ref.name, tier))
            if tier == Tier.PRODUCTION.value:
                if not ref.manual:
                    issues.append(_issue("error", "security", "production-without-approval",
                                         "Production deployment is not a manual step (`trigger: manual`): it runs as "
                                         "soon as the earlier steps pass.", ref.loc))
                if plan is not None and not any(e.name.lower() == (env or "").lower() and e.requires_approval
                                                for e in plan.requirements.environments):
                    issues.append(_issue("error", "security", "production-without-approval",
                                         "Production environment is not marked as requiring approval.", ref.loc))
                issues.append(_issue("warning", "security", "approval-configured-outside-yaml",
                                     "Who may run the manual production step and from which branches it may deploy "
                                     "are the deployment environment's permissions (Bitbucket Premium); branch "
                                     "restrictions and fork settings are repository settings. Repository variables "
                                     "are available to every pipeline, including pull-request pipelines. YAML "
                                     "validation cannot verify these.", ref.loc))
    rank = {Tier.DEVELOPMENT.value: 0, Tier.STAGING.value: 1, Tier.PRODUCTION.value: 2}
    tiers = [rank[t] for _, t in seen_envs if t in rank]
    if tiers != sorted(tiers):
        issues.append(_issue("error", "workflow", "environment-order",
                             "Environments are not promoted in development -> staging -> production order."))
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
    caches = ((doc.get("definitions") or {}).get("caches") or {}) if isinstance(doc.get("definitions"), dict) else {}
    for name, c in caches.items() if isinstance(caches, dict) else []:
        files = ((c.get("key") or {}).get("files") or []) if isinstance(c, dict) else []
        for f in files:
            if "*" not in str(f) and not inv.exists(normalize(str(f))):
                issues.append(_issue("error", "repository", "missing-cache-key-file",
                                     f"Cache key file '{f}' does not exist.", f"definitions.caches.{name}"))
            elif "*" in str(f) and not any(fnmatch.fnmatch(x, str(f)) for x in inv.files):
                issues.append(_issue("error", "repository", "missing-cache-key-file",
                                     f"Cache key pattern '{f}' matches no file.", f"definitions.caches.{name}"))
    seen: set[str] = set()
    for ref in all_steps(doc):
        if is_deploy(ref):
            continue
        wd = "."
        for c in commands(ref.step):
            text = c.strip()
            m = CD_RE.match(text)
            if m:
                target = m.group(2) or "."
                new = normalize(target if m.group(1) or wd == "." else f"{wd}/{target}")
                if "$" in target:
                    wd = None  # type: ignore[assignment]
                    continue
                if new not in (".", "") and not inv.is_dir(new):
                    key = f"{ref.loc}:{new}"
                    if key not in seen:
                        seen.add(key)
                        issues.append(_issue("error", "repository", "missing-working-directory",
                                             f"Directory '{new}' does not exist.", ref.loc))
                wd = new or "."
                continue
            if wd is None:
                continue
            for cmd in _split_commands(text):
                if cmd.startswith(("export ", "set ", "corepack enable")):
                    continue
                if cmd.startswith("corepack "):
                    cmd = cmd[len("corepack "):]
                issues += check_cmd(cmd, wd, inv, ref.loc)
            for f in re.findall(r"docker\s+build\b[^\n]*?\s-f\s+(\S+)", text):
                if "$" not in f and not inv.exists(normalize(f)):
                    issues.append(_issue("error", "repository", "missing-dockerfile",
                                         f"Dockerfile '{f}' does not exist.", ref.loc))
    return issues


# ----------------------------------------------------------------------------- variables
def required_variables(doc: dict, plan: PipelinePlan | None) -> tuple[list[str], list[str], list[Issue]]:
    """(variables, secured variables, issues) the file expects to be configured in Bitbucket."""
    used: set[str] = set()
    for ref in all_steps(doc):
        text = script_text(ref.step) + "\n" + "\n".join(commands(ref.step, "after-script"))
        assigned = set(re.findall(r"(?:^|[\s;(])([A-Za-z_][A-Za-z0-9_]*)=", text))
        assigned |= set(re.findall(r"\bexport\s+([A-Za-z_][A-Za-z0-9_]*)", text))
        assigned |= set(re.findall(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\b", text))
        used |= {n for n in ENV_USE.findall(text) if n not in assigned and not PREDEFINED.match(n)
                 and n.upper() == n}
        for p in pipes(ref.step):
            used |= {n for v in (p.get("variables") or {}).values() for n in ENV_USE.findall(str(v))
                     if not PREDEFINED.match(n)}
    secret_names = {r.name for r in plan.required if r.kind == "secret"} if plan else set()
    secured = sorted(n for n in used if n in secret_names or SENSITIVE_NAME.search(n))
    plain = sorted(used - set(secured))
    issues: list[Issue] = []
    if plan is not None:
        declared = {r.name for r in plan.required}
        for n in plain:
            if n not in declared:
                issues.append(_issue("warning", "placeholder", "undeclared-variable",
                                     f"Variable '{n}' is referenced but not listed as a requirement."))
        for n in secured:
            if n not in declared:
                issues.append(_issue("error", "placeholder", "undeclared-secret",
                                     f"Secured variable '{n}' is referenced but not declared in the plan."))
    for n in plain + secured:
        issues.append(_issue("info", "placeholder", "requires-user-input",
                             f"Variable '{n}' must be defined in Bitbucket (repository or deployment variables) "
                             "before this pipeline can run."))
    return plain, secured, issues
