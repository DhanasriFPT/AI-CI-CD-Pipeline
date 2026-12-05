"""Jenkins (declarative Jenkinsfile) structure, security, workflow and repository checks.

Works on the tree from providers/jenkins/groovy.py. Only declarative pipelines are
validated; scripted pipelines are reported as unsupported rather than guessed at.
"""

from __future__ import annotations

import re
from typing import Iterator

from . import policy
from .plan import PipelinePlan, Tier
from .providers.base import Issue
from .providers.jenkins.groovy import _LIT, SCRIPT_STEPS, Node, first_literal, literals, named_literal, script_of
from .scanner import RepoInventory, normalize

SENSITIVE_NAME = re.compile(r"(?i)(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIAL|KUBE_?CONFIG|WEBHOOK)")
PREDEFINED_ENV = re.compile(r"^(BUILD|JOB|JENKINS|WORKSPACE|NODE|EXECUTOR|BRANCH|CHANGE|TAG|GIT|STAGE|HUDSON|RUN)(_|$)|"
                            r"^(HOME|PATH|PWD|USER|CI|TMPDIR|SHELL)$")
UNTRUSTED_ENV = re.compile(r"^(CHANGE_(TITLE|BRANCH|FORK|AUTHOR\w*|URL|TARGET)|TAG_NAME|GIT_COMMITTER_\w+|"
                           r"GIT_AUTHOR_\w+)$")
PROD_NAME = re.compile(r"(?i)^(prod|production|live|prd)([-_].*)?$")
DEPLOY_HINT = re.compile(r"\b(kubectl\b[^\n]*\s(apply|set\s+image|rollout\s+(restart|undo)|replace|patch|create)\b|"
                         r"helm\b[^\n]*\s(upgrade|install)\b|az\s+webapp|aws\s+ecs\s+update-service|"
                         r"gcloud\s+run\s+deploy|terraform\s+apply)")
CHECK_NAME = re.compile(r"(?i)test|lint|audit|scan|quality|check|sast|secret|dependency")
GSTRING_REF = re.compile(r"(?<!\\)\$\{\s*([^}]*)\}|(?<!\\)\$([A-Za-z_][\w.]*)")
ENV_USE = re.compile(r"\$\{?([A-Z_][A-Z0-9_]*)")
GROOVY_ENV = re.compile(r"\benv\.([A-Za-z_][A-Za-z0-9_]*)")

PIPELINE_DIRECTIVES = {"agent", "environment", "options", "parameters", "triggers", "tools", "stages", "post",
                       "libraries"}
STAGE_DIRECTIVES = {"agent", "environment", "options", "when", "input", "tools", "post", "steps", "stages",
                    "parallel", "matrix", "failFast"}
POST_CONDITIONS = {"always", "changed", "fixed", "regression", "aborted", "failure", "success", "unstable",
                   "unsuccessful", "cleanup", "notBuilt"}
WHEN_CONDITIONS = {"branch", "buildingTag", "changelog", "changeset", "changeRequest", "environment", "equals",
                   "expression", "tag", "not", "allOf", "anyOf", "triggeredBy", "beforeAgent", "beforeInput",
                   "beforeOptions"}
GROOVY_KEYWORDS = {"if", "else", "for", "while", "try", "catch", "finally", "def", "switch"}
FAILURE_POST = {"always", "failure", "unsuccessful", "cleanup", "aborted", "unstable", "changed", "fixed",
                "regression"}
SWALLOWERS = {"catchError", "warnError", "try", "catch"}


def _issue(sev: str, cat: str, rule: str, msg: str, loc: str | None = None) -> Issue:
    return Issue(severity=sev, category=cat, rule=rule, message=msg, location=loc)


# ----------------------------------------------------------------------------- model
def pipeline_of(root: Node) -> Node | None:
    blocks = root.blocks("pipeline")
    return blocks[0] if blocks else None


def is_stage(n: Node) -> bool:
    return n.kind == "block" and n.name == "stage"


def stage_name(n: Node) -> str:
    return first_literal(n.text) or f"<unnamed stage, line {n.line}>"


def stages(pipe: Node) -> list[Node]:
    """Every stage block, in document order (outside post sections)."""
    return [n for n in pipe.walk() if is_stage(n) and not any(a.name == "post" for a in n.ancestors())]


def stage_of(n: Node) -> Node | None:
    return next((a for a in n.ancestors() if is_stage(a)), None)


def loc(n: Node) -> str:
    st = n if is_stage(n) else stage_of(n)
    return f"stage '{stage_name(st)}' (line {n.line})" if st else f"line {n.line}"


def scripts(node: Node) -> Iterator[tuple[Node, str, str]]:
    """(statement, script text, quote) for every sh/bat/powershell step under node."""
    for n in node.walk():
        s = script_of(n)
        if s is not None:
            yield n, s[0], s[1]


def raw_script(n: Node) -> str | None:
    """The un-unescaped literal text of a double-quoted script (to see Groovy interpolation)."""
    m = re.search(r"\bscript\s*:\s*", n.text)
    rest = n.text[m.end():] if m else n.text[len(n.name):]
    lit = _LIT.search(rest)
    if not lit:
        return None
    if lit.group(2) is not None:
        return lit.group(2)
    return lit.group(4)


def agent_of(st: Node) -> str | None:
    """'none', 'any', 'docker', 'label', ... for a stage or pipeline; None when not declared."""
    for c in st.children:
        if c.name == "agent":
            if c.kind == "stmt":
                return c.args.split()[0] if c.args else "any"
            inner = [x.name for x in c.children]
            return inner[0] if inner else "any"
    return None


def _when_restricted(when: Node, branch: str) -> bool:
    conds: list[Node] = []

    def flatten(n: Node) -> None:
        for c in n.children:
            if c.name == "allOf" and c.kind == "block":
                flatten(c)
            else:
                conds.append(c)
    flatten(when)
    for c in conds:
        if c.kind == "stmt" and c.name == "branch":
            lit = first_literal(c.text)
            if lit == branch and "pattern" not in c.text and "comparator" not in c.text:
                return True
        if c.kind == "block" and c.name == "expression":
            text = " ".join(x.text for x in c.walk())
            if "||" not in text and re.search(r"\b(env\.)?BRANCH_NAME\s*==\s*['\"]" + re.escape(branch) + r"['\"]",
                                              text):
                return True
    return False


def restricted(n: Node, branch: str) -> bool:
    """True when n provably runs only for builds of the default branch (never for change requests)."""
    for a in ([n] if n.kind == "block" else []) + list(n.ancestors()):
        if is_stage(a):
            for w in a.blocks("when"):
                if _when_restricted(w, branch):
                    return True
        if a.kind == "block" and a.name == "if":
            cond = a.args
            if "||" not in cond and "!" not in cond.replace("!=", "") and \
                    re.search(r"\b(env\.)?BRANCH_NAME\s*==\s*['\"]" + re.escape(branch) + r"['\"]", cond):
                return True
    return False


def _in_post(n: Node) -> Node | None:
    return next((a for a in n.ancestors() if a.name == "post" and a.kind == "block"), None)


def _concurrent(a: Node, b: Node) -> bool:
    """True when a and b sit in different branches of the same `parallel`/`matrix` block."""
    anc_a = [a] + list(a.ancestors())
    for x in [b] + list(b.ancestors()):
        if x in anc_a:
            return x.name in ("parallel", "matrix")
    return False


def _order(pipe: Node) -> dict[int, int]:
    return {id(n): i for i, n in enumerate(pipe.walk())}


def is_deploy(st: Node) -> bool:
    if not is_stage(st):
        return False
    if any(DEPLOY_HINT.search(s) for _, s, _ in scripts(st)):
        return True
    return bool(re.match(r"(?i)deploy\b", stage_name(st))) and any(True for _ in scripts(st))


def environment_of(st: Node, plan: PipelinePlan | None) -> str:
    name = stage_name(st)
    if plan is not None:
        for e in plan.requirements.environments:
            if re.search(r"(?i)\b" + re.escape(e.name) + r"\b", name):
                return e.name
    m = re.search(r"(?i)\bdeploy(?:\s+to)?\s+([\w-]+)", name)
    return m.group(1) if m else name


def _tier(env: str, plan: PipelinePlan | None) -> str | None:
    if plan is not None:
        for e in plan.requirements.environments:
            if e.name == env:
                return e.tier.value
    return Tier.PRODUCTION.value if PROD_NAME.match(env) else None


def credential_bindings(n: Node) -> tuple[set[str], set[str]]:
    """(credential IDs, variable names) bound by a withCredentials block or credentials() env entry."""
    ids = set(re.findall(r"credentialsId\s*:\s*['\"]([^'\"]+)['\"]", n.text))
    ids |= set(re.findall(r"\bcredentials\(\s*['\"]([^'\"]+)['\"]\s*\)", n.text))
    names = set(re.findall(r"\b(?:variable|usernameVariable|passwordVariable|keyFileVariable|"
                           r"passphraseVariable)\s*:\s*['\"]([A-Za-z_]\w*)['\"]", n.text))
    m = re.match(r"\s*([A-Za-z_]\w*)\s*=\s*credentials\(", n.text)
    if m:
        names |= {m.group(1), m.group(1) + "_USR", m.group(1) + "_PSW"}
    return ids, names


def _credential_nodes(pipe: Node) -> list[Node]:
    out = []
    for n in pipe.walk():
        if n.kind == "block" and n.name == "withCredentials":
            out.append(n)
        elif n.kind == "stmt" and n.parent is not None and n.parent.name == "environment" and "credentials(" in n.text:
            out.append(n)
        elif n.name in ("sshagent", "withDockerRegistry", "withKubeConfig", "withAWS") or \
                (n.kind == "block" and n.name == "docker.withRegistry"):
            out.append(n)
    return out


def _bound_secrets(n: Node) -> set[str]:
    """Secret variable names available at n (withCredentials ancestors, credentials() environment entries)."""
    names: set[str] = set()
    for a in n.ancestors():
        if a.kind == "block" and a.name == "withCredentials":
            names |= credential_bindings(a)[1]
        for env in a.blocks("environment"):
            for s in env.stmts():
                if "credentials(" in s.text:
                    names |= credential_bindings(s)[1]
    return names


# ----------------------------------------------------------------------------- structure
def structure(root: Node) -> list[Issue]:
    issues: list[Issue] = []
    pipes = root.blocks("pipeline")
    if not pipes:
        issues.append(_issue("error", "schema", "unsupported-scripted-pipeline",
                             "No declarative `pipeline { }` block. Scripted pipelines are not validated by this agent; "
                             "review them manually."))
        return issues
    if len(pipes) > 1:
        issues.append(_issue("error", "schema", "multiple-pipelines", "More than one `pipeline` block."))
    pipe = pipes[0]
    for c in pipe.children:
        if c.name not in PIPELINE_DIRECTIVES:
            issues.append(_issue("error", "schema", "unknown-directive",
                                 f"'{c.name or c.text[:30]}' is not a declarative pipeline section.", f"line {c.line}"))
    if agent_of(pipe) is None:
        issues.append(_issue("error", "schema", "missing-section", "The pipeline has no top-level `agent`."))
    if not pipe.blocks("stages"):
        issues.append(_issue("error", "schema", "missing-section", "The pipeline has no `stages` section."))
    names: list[str] = []
    for n in pipe.walk():
        if n.kind == "block" and n.name in ("stages", "parallel") and not any(a.name == "matrix" for a in [n] + list(n.ancestors())):
            for c in n.children:
                if not is_stage(c) and not (n.name == "parallel" and c.name == "failFast"):
                    issues.append(_issue("error", "schema", "invalid-stage-list",
                                         f"`{n.name}` may only contain stage(...) blocks; found '{c.text[:40]}'.",
                                         f"line {c.line}"))
        if is_stage(n):
            names.append(stage_name(n))
            if first_literal(n.text) is None:
                issues.append(_issue("error", "schema", "stage-without-name", "Stage has no name.", f"line {n.line}"))
            for c in n.children:
                if c.name not in STAGE_DIRECTIVES:
                    issues.append(_issue("error", "schema", "unknown-directive",
                                         f"'{c.text[:40]}' is not a stage directive.", loc(c)))
            bodies = [c.name for c in n.blocks() if c.name in ("steps", "stages", "parallel", "matrix")]
            if len(bodies) != 1:
                issues.append(_issue("error", "schema", "stage-body",
                                     f"A stage needs exactly one of steps/stages/parallel/matrix (found {bodies or 'none'}).",
                                     loc(n)))
        if n.kind == "block" and n.name == "steps" and not n.children:
            issues.append(_issue("error", "schema", "empty-steps", "`steps` is empty (nothing to execute).", loc(n)))
        if n.kind == "block" and n.name == "post":
            for c in n.children:
                if c.name not in POST_CONDITIONS:
                    issues.append(_issue("error", "schema", "unknown-post-condition",
                                         f"'{c.text[:30]}' is not a post condition.", loc(c)))
        if n.kind == "block" and n.name == "when" and n.parent is not None and is_stage(n.parent):
            for c in n.walk():
                if c.parent is n or (c.parent is not None and c.parent.name in ("allOf", "anyOf", "not")):
                    if c.name not in WHEN_CONDITIONS:
                        issues.append(_issue("error", "schema", "unknown-when-condition",
                                             f"'{c.text[:30]}' is not a `when` condition.", loc(c)))
        in_steps = any(a.name in ("steps", "post") for a in n.ancestors())
        in_script = any(a.name == "script" and a.kind == "block" for a in n.ancestors())
        if in_steps and not in_script:
            word = n.text.split("(")[0].split()[0] if n.text.split() else ""
            if word in GROOVY_KEYWORDS or n.text.startswith("}") or \
                    (n.kind == "stmt" and re.match(r"[A-Za-z_][\w.]*\s*=[^=~]", n.text)):
                issues.append(_issue("error", "schema", "groovy-outside-script",
                                     f"'{n.text[:40]}' is Groovy code outside a `script {{ }}` block.", loc(n)))
    for dup in sorted({x for x in names if names.count(x) > 1}):
        issues.append(_issue("error", "schema", "duplicate-stage-name", f"Stage '{dup}' is defined more than once."))
    return issues


# ----------------------------------------------------------------------------- security
def _images(pipe: Node) -> list[tuple[str, Node]]:
    out = []
    for n in pipe.walk():
        if n.kind == "stmt" and n.name == "image" and n.parent is not None and n.parent.name == "docker":
            lit = first_literal(n.text)
            if lit:
                out.append((lit, n))
        elif n.kind == "stmt" and n.name == "docker" and n.parent is not None and n.parent.name == "agent":
            lit = first_literal(n.text)
            if lit:
                out.append((lit, n))
        for m in re.finditer(r"\bdocker\.image\(\s*['\"]([^'\"]+)['\"]", n.text if n.kind == "stmt" else n.text):
            out.append((m.group(1), n))
        s = script_of(n)
        if s:
            for line in s[0].splitlines():
                for m in re.findall(r"docker\s+run\b.*?\s([a-z0-9./_-]+(?::[\w.-]+)?(?:@sha256:\w+)?)\s+"
                                    r"(?:image|fs|repo)\b", line):
                    out.append((m, n))
    return out


def security(root: Node, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    pipe = pipeline_of(root)
    if pipe is None:
        return issues
    pipe_timeout = any("timeout(" in s.text for o in pipe.blocks("options") for s in o.stmts())
    if agent_of(pipe) not in (None, "none") and not pipe_timeout:
        issues.append(_issue("warning", "workflow", "no-timeout",
                             "The pipeline has no timeout option; a hung build holds an executor indefinitely."))
    for st in stages(pipe):
        own_agent = agent_of(st)
        has_scripts = any(True for _ in scripts(st))
        if agent_of(pipe) == "none" and has_scripts and \
                all(agent_of(a) in (None, "none") for a in [st] + [x for x in st.ancestors() if is_stage(x)]):
            if not st.blocks("stages") and not st.blocks("parallel"):
                issues.append(_issue("error", "workflow", "missing-agent",
                                     "The stage runs shell steps but neither it nor a parent stage allocates an agent "
                                     "(the pipeline uses `agent none`).", loc(st)))
        timed = pipe_timeout or any("timeout(" in s.text for a in [st] + [x for x in st.ancestors() if is_stage(x)]
                                    for o in a.blocks("options") for s in o.stmts()) or \
            any(b.name == "timeout" for b in st.walk())
        if own_agent not in (None, "none") and not timed:
            issues.append(_issue("warning", "workflow", "no-timeout",
                                 "Stage allocates an agent without a timeout option.", loc(st)))
        if CHECK_NAME.search(stage_name(st)) and not is_deploy(st) and has_scripts:
            for n, s, _ in scripts(st):
                swallow = next((a for a in n.ancestors() if a.name in SWALLOWERS and a.kind == "block"), None)
                if swallow is not None or "returnStatus" in n.text:
                    issues.append(_issue("error", "security", "check-disabled",
                                         f"A check's failure is swallowed ({swallow.name if swallow else 'returnStatus'}"
                                         "); later stages, including deployments, would still run.", loc(n)))
            for n in st.walk():
                if n.kind == "stmt" and n.name == "junit" and re.search(r"skipMarkingBuildUnstable\s*:\s*true", n.text):
                    issues.append(_issue("error", "security", "check-disabled",
                                         "junit skipMarkingBuildUnstable hides failing tests.", loc(n)))
    secrets_all = {r.name for r in plan.required if r.kind == "secret"} if plan else set()
    for n, s, quote in scripts(pipe):
        st = stage_of(n)
        tier = _tier(environment_of(st, plan), plan) if st is not None and is_deploy(st) else None
        for line in s.splitlines():
            issues += policy.check_command(line, loc(n), environment_tier=tier)
        bound = _bound_secrets(n)
        if quote == '"':
            raw = raw_script(n) or ""
            refs = {(a or b).strip() for a, b in GSTRING_REF.findall(raw)}
            refs = {r[4:] if r.startswith("env.") else r for r in refs}
            inline = sorted(r for r in refs if r in bound or (r in secrets_all) or
                            (SENSITIVE_NAME.search(r) and re.fullmatch(r"[A-Z_][A-Z0-9_]*", r)))
            if inline:
                issues.append(_issue("error", "security", "secret-inline-in-script",
                                     f"{inline} are interpolated by Groovy into the script text (visible in the build "
                                     "record and process list). Use a single-quoted script and let the shell read the "
                                     "environment variable.", loc(n)))
            untrusted = sorted(r for r in refs if UNTRUSTED_ENV.match(r) or r.startswith("params."))
            if untrusted:
                issues.append(_issue("error", "security", "script-injection",
                                     f"{untrusted} are interpolated by Groovy into a shell script (script injection). "
                                     "Use a single-quoted script and read the environment variable instead.", loc(n)))
        for var in bound:
            if re.search(r"\b(echo|printf|cat)\b[^|\n]*\$\{?" + re.escape(var) + r"\b(?![^\n]*\|)", s):
                issues.append(_issue("error", "security", "secret-printed",
                                     f"Credential variable {var} is written to the build log.", loc(n)))
        if s.startswith("#!") and not re.search(r"(^#![^\n]*\s-[a-z]*e)|(\n\s*set\s+-[a-z]*e)", s):
            deploying = bool(DEPLOY_HINT.search(s))
            issues.append(_issue("error" if deploying else "warning", "workflow", "no-errexit",
                                 "The script sets its own interpreter without -e, so only the last command's exit "
                                 "code is checked (Jenkins' default is sh -xe).", loc(n)))
        if re.search(r"(^|\n)\s*set\s+\+e\b", s) and CHECK_NAME.search(stage_name(st) if st else ""):
            issues.append(_issue("warning", "security", "check-disabled",
                                 "`set +e` in a check stage can hide failures.", loc(n)))
    for n in _credential_nodes(pipe):
        if not restricted(n, branch):
            where = "the whole pipeline" if n.parent is not None and n.parent.parent is pipe else loc(n)
            issues.append(_issue("error", "security", "secrets-on-pull-request",
                                 f"Credentials {sorted(credential_bindings(n)[0]) or ''} are bound where builds of "
                                 f"pull requests or other branches can reach them ({where}). Restrict the stage with "
                                 f"`when {{ branch '{branch}' }}` (and `not {{ changeRequest() }}`).", loc(n)))
    for img, n in sorted({(i, id(n)): (i, n) for i, n in _images(pipe)}.values(), key=lambda x: x[0]):
        if "$" in img:
            continue
        ref = img.split("@", 1)[0]
        tag = ref.rsplit(":", 1)[1] if ":" in ref.rsplit("/", 1)[-1] else None
        if "@" in img:
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", img.split("@", 1)[1]):
                issues.append(_issue("error", "security", "malformed-image-digest",
                                     f"Image '{img}' has a digest that is not sha256:<64 hex>.", loc(n)))
            continue
        if tag is None or tag == "latest":
            issues.append(_issue("error", "security", "unpinned-image",
                                 f"Image '{img}' has no version tag (or uses 'latest').", loc(n)))
        else:
            issues.append(_issue("warning", "security", "image-not-digest-pinned",
                                 f"Image '{img}' is pinned to a tag, not a digest; tags can be re-pointed.", loc(n)))
    return issues


# ----------------------------------------------------------------------------- workflow
def workflow(root: Node, plan: PipelinePlan | None, branch: str) -> list[Issue]:
    issues: list[Issue] = []
    pipe = pipeline_of(root)
    if pipe is None:
        return issues
    order = _order(pipe)
    all_stages = stages(pipe)
    options = [s.text for o in pipe.blocks("options") for s in o.stmts()]
    stashes = {first_literal(n.text) or named_literal(n.text, "name") for n in pipe.walk()
               if n.kind == "stmt" and n.name == "stash"}
    stashes |= {named_literal(n.text, "name") for n in pipe.walk() if n.kind == "stmt" and n.name == "stash"}
    for n in pipe.walk():
        if n.kind == "stmt" and n.name == "unstash":
            name = first_literal(n.text)
            if name and name not in stashes:
                issues.append(_issue("error", "workflow", "unknown-stash",
                                     f"'{name}' is unstashed but never stashed.", loc(n)))
            producer = next((s for s in pipe.walk() if s.kind == "stmt" and s.name == "stash" and
                             name in (first_literal(s.text), named_literal(s.text, "name"))), None)
            if producer is not None and (order[id(producer)] > order[id(n)] or _concurrent(producer, n)):
                issues.append(_issue("error", "workflow", "unknown-stash",
                                     f"'{name}' is unstashed before (or in parallel with) the stage that stashes it.",
                                     loc(n)))
    # deployments placed in post sections run after failures
    for n, s, _ in scripts(pipe):
        post = _in_post(n)
        if post is not None and DEPLOY_HINT.search(s):
            cond = next((a.name for a in n.ancestors() if a.parent is post), "")
            if cond in FAILURE_POST:
                issues.append(_issue("error", "workflow", "deploy-after-failure",
                                     f"Deployment command in a `post {{ {cond} }}` section runs after failed builds.",
                                     loc(n)))
    gates = [s for s in all_stages if CHECK_NAME.search(stage_name(s)) and not is_deploy(s)
             and any(True for _ in scripts(s))]
    inputs = [n for n in pipe.walk() if n.name == "input" and _in_post(n) is None and
              (n.kind == "stmt" or (n.kind == "block" and n.parent is not None and is_stage(n.parent)))]
    seen_envs: list[tuple[str, str | None]] = []
    for st in all_stages:
        if not is_deploy(st) or st.blocks("stages") or st.blocks("parallel"):
            continue
        where = loc(st)
        env = environment_of(st, plan)
        tier = _tier(env, plan)
        seen_envs.append((env, tier))
        if not restricted(st, branch):
            issues.append(_issue("error", "security", "deploy-not-branch-restricted",
                                 f"Deployment is not restricted to builds of '{branch}' (add `when {{ branch '{branch}' "
                                 "}` and `not { changeRequest() }`).", where))
        missing = [stage_name(g) for g in gates if order[id(g)] > order[id(st)] or _concurrent(g, st)]
        if missing:
            issues.append(_issue("error", "workflow", "deploy-without-gates",
                                 f"Deployment does not wait for {missing}.", where))
        if gates and not any("skipStagesAfterUnstable" in o for o in options):
            issues.append(_issue("warning", "workflow", "deploy-after-unstable",
                                 "Without options { skipStagesAfterUnstable() } a build marked UNSTABLE (failing test "
                                 "reports) still runs the deployment stages.", where))
        if not any("disableConcurrentBuilds" in o for o in options) and \
                not any(a.name == "lock" for a in [st] + list(st.ancestors())) and \
                not any("lock(" in s.text for o in st.blocks("options") for s in o.stmts()):
            issues.append(_issue("warning", "workflow", "deploy-not-serialised",
                                 "No disableConcurrentBuilds() or lock(): concurrent builds may deploy out of order.",
                                 where))
        if tier == Tier.PRODUCTION.value:
            before = [i for i in inputs if (order[id(i)] < order[id(st)] or stage_of(i) is st)
                      and not _concurrent(i, st)]
            if not before:
                # Unlike Azure/GitHub environments, Jenkins has no approval gate outside the Jenkinsfile.
                issues.append(_issue("error", "security", "production-without-approval",
                                     "Production deployment has no preceding `input` approval in the Jenkinsfile.",
                                     where))
            for i in before:
                istage = stage_of(i)
                if not re.search(r"\bsubmitter\s*:", i.text + " ".join(c.text for c in i.children)):
                    issues.append(_issue("warning", "security", "approval-unrestricted",
                                         "The `input` has no submitter: anyone with Build permission, including the "
                                         "person who triggered the build, can approve.", loc(i)))
                if any(a.name in SWALLOWERS and a.kind == "block" for a in i.ancestors()):
                    issues.append(_issue("error", "security", "approval-auto-resumes",
                                         "The approval is wrapped in catchError/try: a rejection or timeout would let "
                                         "the build continue to production.", loc(i)))
                if istage is not None:
                    agents = [agent_of(a) for a in [istage] + [x for x in istage.ancestors() if is_stage(x)]]
                    effective = next((a for a in agents if a is not None), agent_of(pipe))
                    if effective not in (None, "none"):
                        issues.append(_issue("warning", "workflow", "approval-holds-executor",
                                             "The approval waits inside an agent, holding an executor (and workspace) "
                                             "until someone responds; use `agent none` for the approval stage.",
                                             loc(i)))
                    timed = any("timeout(" in s.text for o in istage.blocks("options") for s in o.stmts()) or \
                        any(a.name == "timeout" for a in i.ancestors()) or \
                        any("timeout(" in o for o in options)
                    if not timed:
                        issues.append(_issue("warning", "workflow", "approval-no-timeout",
                                             "The approval has no timeout; the build waits indefinitely.", loc(i)))
            if plan is not None and not any(e.name == env and e.requires_approval for e in plan.requirements.environments):
                issues.append(_issue("error", "security", "production-without-approval",
                                     "Production environment is not marked as requiring approval.", where))
            issues.append(_issue("warning", "security", "approval-configured-outside-jenkinsfile",
                                 "Who may approve (MANUAL_APPROVERS / Jenkins users and groups), credential scopes, "
                                 "folder permissions and SCM branch protection are configured in Jenkins and the SCM; "
                                 "Jenkins administrators can always approve. Static validation cannot verify them.",
                                 where))
    rank = {Tier.DEVELOPMENT.value: 0, Tier.STAGING.value: 1, Tier.PRODUCTION.value: 2}
    tiers = [rank[t] for _, t in seen_envs if t in rank]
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
def _wd(n: Node) -> str | None:
    parts = []
    for a in n.ancestors():
        if a.kind == "block" and a.name == "dir":
            lit = first_literal(a.text)
            if lit is None or "$" in lit:
                return None
            parts.append(lit)
    return normalize("/".join(reversed(parts)) or ".")


def repository(root: Node, inv: RepoInventory, check_cmd) -> list[Issue]:
    from .validator import _split_commands
    issues: list[Issue] = []
    pipe = pipeline_of(root)
    if pipe is None:
        return issues
    for n, s, _ in scripts(pipe):
        if n.name != "sh" or _in_post(n) is not None:
            continue
        st = stage_of(n)
        if st is not None and is_deploy(st):
            continue
        wd = _wd(n)
        if wd is None:
            continue
        if wd != "." and not inv.is_dir(wd):
            issues.append(_issue("error", "repository", "missing-working-directory",
                                 f"Directory '{wd}' does not exist.", loc(n)))
            continue
        for c in _split_commands(s):
            if c.startswith("corepack "):
                c = c[len("corepack "):]
            c = re.sub(r'^npx --yes "?pnpm@[^\s"]*"?\s', "pnpm ", c)
            issues += check_cmd(c, wd, inv, loc(n))
        for f in re.findall(r"docker\s+build\b[^\n]*?\s-f\s+(\S+)", s):
            if "$" not in f and not inv.exists(normalize(f)):
                issues.append(_issue("error", "repository", "missing-dockerfile",
                                     f"Dockerfile '{f}' does not exist.", loc(n)))
    return issues


# ----------------------------------------------------------------------------- variables
def required_variables(root: Node, plan: PipelinePlan | None) -> tuple[list[str], list[str], list[Issue]]:
    """(environment variables, credential IDs, issues) the Jenkinsfile expects to be configured in Jenkins."""
    pipe = pipeline_of(root)
    if pipe is None:
        return [], [], []
    declared: set[str] = set()
    for env in (n for n in pipe.walk() if n.kind == "block" and n.name == "environment"):
        for s in env.stmts():
            m = re.match(r"\s*([A-Za-z_]\w*)\s*=", s.text)
            if m:
                declared |= {m.group(1), m.group(1) + "_USR", m.group(1) + "_PSW"}
    for params in (n for n in pipe.walk() if n.kind == "block" and n.name == "parameters"):
        for s in params.stmts():
            nm = named_literal(s.text, "name")
            if nm:
                declared.add(nm)
    creds: set[str] = set()
    used: set[str] = set()
    for n in pipe.walk():
        if n.kind == "block" and n.name == "withCredentials" or (n.kind == "stmt" and "credentials(" in n.text):
            creds |= credential_bindings(n)[0]
        text = n.text
        if script_of(n) is None:
            used |= {m for m in GROOVY_ENV.findall(text) if not PREDEFINED_ENV.match(m)}
    for n, s, quote in scripts(pipe):
        bound = _bound_secrets(n)
        assigned = set(re.findall(r"(?:^|[\s;(])([A-Za-z_][A-Za-z0-9_]*)=", s))
        assigned |= set(re.findall(r"\bexport\s+([A-Za-z_][A-Za-z0-9_]*)", s))
        body = s
        if quote == '"':
            body = GSTRING_REF.sub("", raw_script(n) or "")  # Groovy-interpolated parts are not shell variables
            used |= {m for m in GROOVY_ENV.findall(raw_script(n) or "") if not PREDEFINED_ENV.match(m)}
        used |= {v for v in ENV_USE.findall(body) if v not in assigned and v not in bound and not PREDEFINED_ENV.match(v)}
    variables = sorted(used - declared)
    issues: list[Issue] = []
    if plan is not None:
        from .providers.jenkins import jenkins_names
        exp_creds, exp_vars = jenkins_names(plan)
        for v in variables:
            if v not in exp_vars:
                issues.append(_issue("warning", "placeholder", "undeclared-variable",
                                     f"Variable '{v}' is referenced but not listed as a requirement."))
        for c in sorted(creds - exp_creds):
            issues.append(_issue("error", "placeholder", "undeclared-secret",
                                 f"Credential '{c}' is referenced but not declared in the plan."))
    for v in variables:
        issues.append(_issue("info", "placeholder", "requires-user-input",
                             f"Environment variable '{v}' must be defined in Jenkins (folder properties or global "
                             "properties) before this pipeline can run."))
    for c in sorted(creds):
        issues.append(_issue("info", "placeholder", "requires-user-input",
                             f"Credential '{c}' must exist in Jenkins before this pipeline can run."))
    return variables, sorted(creds), issues


def strip_comments(content: str) -> str:
    """Content with `//` comment lines blanked (for the placeholder scan)."""
    return "\n".join("" if ln.lstrip().startswith("//") else ln for ln in content.splitlines())


__all__ = ["structure", "security", "workflow", "repository", "required_variables", "strip_comments",
           "pipeline_of", "stages", "stage_name", "scripts", "SCRIPT_STEPS", "literals"]
