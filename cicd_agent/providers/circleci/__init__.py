"""CircleCI adapter (implemented): `.circleci/config.yml` (config version 2.1, Docker executor).

Design choices, all deliberate:
- Two workflows over one set of job definitions. `ci` runs every gate (quality, tests, audits,
  builds, image build + scan) for every branch except the default branch and for pull requests,
  with no context attached, so it never sees a secret. `ci-cd` runs only on the default branch:
  the same gates, then image push, deployments and notifications. Which one runs is decided
  at config-compile time with a workflow `when` on `pipeline.git.branch`.
- Shared jobs take boolean parameters (`push`, `notify`); the push and Slack steps sit inside
  `when: << parameters.X >>` blocks, so the `ci` workflow compiles them away.
- Every job runs in a digest-pinned image (providers/image-pins.json): official node/python/.NET
  images, cimg/openjdk for Java (JDK + Maven + Gradle + git + ssh), cimg/base for image jobs
  (Docker CLI) and cimg/deploy for deploy jobs (kubectl). CircleCI does not expand environment
  variables in image names, so an undeclared runtime version blocks generation.
- Secrets come from CircleCI contexts: `<project>-registry` (image push), `<project>-notify`
  (Slack) and `<project>-deploy-<environment>` (kubeconfig and deploy settings). Each context is
  attached only to the jobs that need it, and only in the default-branch workflow.
- Production waits for an approval job (`type: approval`). Who may approve, and which branches
  may use each context, are context restrictions (security groups, expression restrictions)
  that YAML cannot set; the validator reports them as approval-configured-outside-yaml.
- Images are built on a remote Docker engine (setup_remote_docker, which cannot mount volumes),
  so the image is saved to a tarball, copied into a digest-pinned Trivy container with
  `docker cp`, and scanned there before anything is pushed.
- Failure notifications and rollback guidance are `when: on_fail` steps; nothing deploys or
  rolls back from them.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from jsonschema.exceptions import best_match

from ... import __version__
from ...model import RepoProfile
from ...plan import PipelinePlan, Stage
from ...planner import env_var_name, slug
from ...yamlutil import DuplicateKeyError, dump, strict_load
from ..base import GeneratedPipeline, Issue, Mapping, PipelineProvider
from ..images import pin_image

HERE = Path(__file__).parent
SCHEMA_SOURCE = ("https://github.com/CircleCI-Public/circleci-yaml-language-server/blob/main/schema.json "
                 "(CircleCI's official language-server schema)")
BASE = "cimg/base:2026.11"
DEPLOY = "cimg/deploy:2026.11"
TRIVY = "aquasec/trivy:0.77.0"
BRANCH_VALUE = "<< pipeline.git.branch >>"
TOP_LEVEL_KEYS = frozenset({"version", "setup", "orbs", "executors", "commands", "parameters", "jobs", "workflows",
                            "job-groups", "experimental", "examples", "display", "functions"})
WORKFLOW_KEYS = frozenset({"triggers", "when", "unless", "jobs", "max_auto_reruns"})

# (environment exports, cache path) per package manager; caches are keyed on the lockfile checksum.
CACHE = {
    "npm": ([], "~/.npm"),
    "yarn": ([("YARN_CACHE_FOLDER", "$HOME/.cache/yarn")], "~/.cache/yarn"),
    "pnpm": ([("npm_config_store_dir", "$HOME/.pnpm-store")], "~/.pnpm-store"),
    "pip": ([], "~/.cache/pip"),
    "poetry": ([("POETRY_VIRTUALENVS_CREATE", "false")], "~/.cache/pip"),
    "maven": ([], "~/.m2/repository"),
    "gradle": ([], "~/.gradle/caches"),
    "dotnet": ([], "~/.nuget/packages"),
}


class GenerationBlocked(ValueError):
    pass


# ECMAScript Unicode property escapes used by the official schema, as Python `re` classes.
_ECMA_PROPERTIES = {r"\p{Cc}": r"\x00-\x1f\x7f-\x9f"}


def _python_patterns(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: (_translate(v) if k == "pattern" and isinstance(v, str) else _python_patterns(v))
                for k, v in node.items()}
    if isinstance(node, list):
        return [_python_patterns(v) for v in node]
    return node


def _translate(pattern: str) -> str:
    for ecma, py in _ECMA_PROPERTIES.items():
        pattern = pattern.replace(ecma, py)
    return pattern


@lru_cache
def schema() -> dict:
    """The vendored schema (byte-identical to the official file) with its regexes made Python-compatible."""
    return _python_patterns(json.loads((HERE / "circleci-config.schema.json").read_text(encoding="utf-8")))


def _numeric(v: str | None) -> bool:
    return bool(v) and bool(re.fullmatch(r"\d+(\.\d+){0,2}(\.x)?", v or ""))


def job_image(ecosystem: str | None, version: str) -> str:
    """Image (tag) for a runtime version. Every image has git and ssh for `checkout`, except the
    .NET SDK image, which gets openssh-client installed before checkout."""
    v = version.removesuffix(".x")
    if ecosystem == "node":
        return f"node:{v}"
    if ecosystem == "python":
        return f"python:{v}"
    if ecosystem == "java":
        return f"cimg/openjdk:{v.split('.')[0]}.0"
    if ecosystem == "dotnet":
        return f"mcr.microsoft.com/dotnet/sdk:{v}"
    raise GenerationBlocked(f"No CircleCI job image for ecosystem '{ecosystem}'.")


def pipeline_url() -> str:
    return "$CIRCLE_BUILD_URL"


def _safe(text: str) -> str:
    """Text that can sit inside a double-quoted shell string and a JSON string unescaped."""
    return re.sub(r"[^A-Za-z0-9 _.:/()-]", "", text)


def contexts(plan: PipelinePlan) -> dict[str, str]:
    """Context name per role: 'registry', 'notify' and 'deploy:<environment>'."""
    p = slug(plan.repository)
    out = {"registry": f"{p}-registry", "notify": f"{p}-notify"}
    for s in plan.stages:
        if s.category == "deploy" and s.environment:
            out[f"deploy:{s.environment}"] = f"{p}-deploy-{slug(s.environment)}"
    return out


class CircleCIProvider(PipelineProvider):
    id = "circleci"
    display_name = "CircleCI"

    def output_path(self, plan: PipelinePlan) -> str:
        return ".circleci/config.yml"

    # ------------------------------------------------------------------ generation
    def generate_pipeline(self, plan: PipelinePlan, profile: RepoProfile) -> GeneratedPipeline:
        if plan.blocking_issues:
            raise GenerationBlocked("; ".join(plan.blocking_issues))
        self._plan, self._profile = plan, profile
        self._branch = plan.requirements.default_branch
        self._notify = any(s.category == "notify" for s in plan.stages)
        self._rollback = next((s for s in plan.stages if s.category == "verify"), None)
        self._ctx = contexts(plan)
        jobs: dict[str, Any] = {}
        gate_ids: list[str] = []
        for st in plan.stages:
            if st.category in ("quality", "test", "security", "build"):
                jobs[st.id] = self._job(st)
                gate_ids.append(st.id)
            elif st.category == "package":
                jobs[st.id] = self._image_job(st)
                gate_ids.append(st.id)
            elif st.category == "deploy":
                jobs[st.id] = self._deploy_job(st)
            elif st.category == "notify":
                jobs[st.id] = self._notify_job(st)
        doc: dict[str, Any] = {"version": 2.1, "jobs": jobs, "workflows": self._workflows(gate_ids)}
        content = self._header(plan) + dump(doc)
        return GeneratedPipeline(provider=self.id, path=self.output_path(plan), content=content, plan=plan,
                                 generator_version=__version__)

    def _header(self, plan: PipelinePlan) -> str:
        lines = [
            f"# Generated by cicd-agent {__version__} (CircleCI adapter).",
            "# CANDIDATE FILE: review before committing. This pipeline has NOT been executed.",
            f"# REQUIRED project settings: keep 'Pass secrets to builds from forked pull requests' OFF; protect "
            f"'{self._branch}' in the VCS.",
            "# REQUIRED contexts (Organization Settings > Contexts; REQUIRES USER INPUT, no values stored here).",
            f"#   Add an expression restriction  pipeline.git.branch == \"{self._branch}\"  to every context below.",
        ]
        used = self._used_contexts()
        for role, name in self._ctx.items():
            if name not in used:
                continue
            names = self._context_vars(role)
            lines.append(f"#   {name}: {', '.join(names)}")
        approvals = [s.environment for s in plan.stages if s.category == "deploy" and s.approval_required]
        if approvals:
            lines.append("#   Restrict " + ", ".join(self._ctx[f"deploy:{e}"] for e in approvals) +
                         " to a security group of approvers: the deploy job only runs if the person who approved "
                         "the hold job belongs to it.")
        project_vars = [r.name for r in plan.required if r.scope == "repository" and r.kind == "variable"
                        and not r.name.startswith("REGISTRY_")]
        if project_vars:
            lines.append("# REQUIRED project environment variables (non-secret; Project Settings > Environment "
                         "Variables): " + ", ".join(project_vars))
        return "\n".join(lines) + "\n"

    def _context_vars(self, role: str) -> list[str]:
        plan = self._plan
        if role == "registry":
            return [r.name for r in plan.required if r.scope == "repository" and r.name.startswith("REGISTRY_")]
        if role == "notify":
            return [r.name for r in plan.required if r.name == "SLACK_WEBHOOK_URL"]
        env = role.split(":", 1)[1]
        return [r.name + (" (base64 kubeconfig)" if r.name == "KUBE_CONFIG" else "")
                for r in plan.required if r.scope == env]

    def _used_contexts(self) -> set[str]:
        used = set()
        if any(s.category == "package" for s in self._plan.stages):
            used.add(self._ctx["registry"])
        if self._notify:
            used.add(self._ctx["notify"])
        used |= {v for k, v in self._ctx.items() if k.startswith("deploy:")}
        return used

    # ------------------------------------------------------------------ helpers
    def _image(self, st: Stage) -> str:
        v = st.extra.get("runtime_version")
        if not _numeric(v):  # the planner blocks this case for CircleCI
            raise GenerationBlocked(f"{st.component}: runtime version is required for the job image.")
        return pin_image(job_image(st.ecosystem, v))

    def _declares_package_manager(self, comp_path: str) -> bool:
        root = Path(self._profile.root)
        for p in (root / comp_path / "package.json", root / "package.json"):
            try:
                if json.loads(p.read_text(encoding="utf-8")).get("packageManager"):
                    return True
            except (OSError, ValueError):
                continue
        return False

    @staticmethod
    def _cache_key(st: Stage) -> str | None:
        pm, lock = st.extra.get("package_manager"), st.extra.get("lockfile")
        if st.category not in ("quality", "test", "build", "security") or pm not in CACHE or not lock:
            return None
        comp = re.sub(r"[^a-z0-9-]+", "-", (st.component or "app").lower())
        return f'v1-{comp}-{pm}-{{{{ checksum "{lock}" }}}}'

    @staticmethod
    def _run(name: str, command: str, wd: str | None = None, timeout: int | None = None,
             when: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"name": name}
        if wd and wd != ".":
            body["working_directory"] = wd
        body["command"] = command
        if timeout:
            body["no_output_timeout"] = f"{timeout}m"
        if when:
            body["when"] = when
        return {"run": body}

    def _setup_steps(self, st: Stage) -> list[dict[str, Any]]:
        pm = st.extra.get("package_manager")
        exports = CACHE.get(pm or "", ([], ""))[0]
        lines = [f"echo 'export {k}=\"{v}\"' >> \"$BASH_ENV\"" for k, v in exports]
        if pm == "pnpm":
            if self._declares_package_manager(st.extra.get("component_path", ".")):
                lines.append("corepack enable")
            else:
                lines.append('npm install -g "pnpm@${PNPM_VERSION}"')
        if pm == "poetry":
            lines.append("python -m pip install poetry")
        return [self._run("Configure package manager", "\n".join(lines))] if lines else []

    def _checkout(self, st: Stage | None) -> list[Any]:
        if st is not None and st.ecosystem == "dotnet":
            # The .NET SDK image has git but no ssh client, which CircleCI's checkout needs.
            return [self._run("Install SSH client for checkout",
                              "apt-get update && apt-get install -y --no-install-recommends openssh-client"),
                    "checkout"]
        return ["checkout"]

    def _slack_failure(self, label: str) -> dict[str, Any]:
        cmd = "\n".join([
            'if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then',
            f'  payload=$(printf \'{{"text":"%s/%s pipeline #%s failed in job {_safe(label)}: %s"}}\' '
            f'"$CIRCLE_PROJECT_USERNAME" "$CIRCLE_PROJECT_REPONAME" "$CIRCLE_BUILD_NUM" "{pipeline_url()}")',
            '  curl --fail --silent --show-error --retry 3 -X POST -H "Content-Type: application/json" '
            '--data "$payload" "$SLACK_WEBHOOK_URL" || echo "Slack notification failed."',
            "else",
            '  echo "SLACK_WEBHOOK_URL is not configured; Slack notification skipped."',
            "fi",
        ])
        return self._run("Notify Slack (failure)", cmd, when="on_fail")

    def _with_notify_param(self, job: dict[str, Any], st: Stage) -> None:
        if not self._notify:
            return
        job.setdefault("parameters", {})["notify"] = {
            "type": "boolean", "default": False,
            "description": "Post a Slack message if this job fails (default-branch workflow only)."}
        job["steps"].append({"when": {"condition": "<< parameters.notify >>",
                                      "steps": [self._slack_failure(st.name)]}})

    # ------------------------------------------------------------------ jobs
    def _job(self, st: Stage) -> dict[str, Any]:
        x = st.extra
        steps: list[Any] = self._checkout(st)
        key = self._cache_key(st)
        steps += self._setup_steps(st)
        if key:
            steps.append({"restore_cache": {"name": "Restore dependency cache", "keys": [key]}})
        if st.category == "security":
            for c in st.commands:
                if c.run.startswith("pipx run "):
                    steps.append(self._run("Install pip-audit", "python -m pip install pip-audit"))
                    steps.append(self._run(st.name, c.run.replace("pipx run ", "", 1), c.working_dir,
                                           st.timeout_minutes))
                else:
                    steps.append(self._run(st.name, c.run, c.working_dir, st.timeout_minutes))
        else:
            steps.append(self._run("Install dependencies", x["install"], x["install_dir"], st.timeout_minutes))
            for c in st.commands:
                steps.append(self._run(c.run if len(c.run) <= 60 else c.run[:57] + "...", c.run, c.working_dir,
                                       st.timeout_minutes))
        if key:
            steps.append({"save_cache": {"name": "Save dependency cache", "key": key,
                                         "paths": [CACHE[x["package_manager"]][1]]}})
        for r in st.reports:
            junit = r.endswith(".xml") or r.rstrip("/").endswith(("surefire-reports", "test-results/test"))
            if junit:
                steps.append({"store_test_results": {"path": r.rstrip("/"), "when": "always"}})
            else:
                steps.append({"store_artifacts": {"path": r.rstrip("/"), "when": "always"}})
        if st.category == "build" and st.extra.get("component_path") is not None and \
                any(s.extra.get("needs_build_artifact") and s.component == st.component
                    for s in self._plan.stages if s.category == "package"):
            steps.append({"persist_to_workspace": {"root": ".", "paths": list(st.artifacts_out)}})
        elif st.category == "build" and st.artifacts_out:
            for a in st.artifacts_out:
                if "*" not in a:
                    steps.append({"store_artifacts": {"path": a.rstrip("/")}})
        job: dict[str, Any] = {"docker": [{"image": self._image(st)}], "steps": steps}
        self._with_notify_param(job, st)
        return job

    def _image_job(self, st: Stage) -> dict[str, Any]:
        x = st.extra
        name = x["image_name"]
        local = f'"{name}:$CIRCLE_SHA1"'
        steps: list[Any] = ["checkout"]
        if x.get("needs_build_artifact"):
            steps.append({"attach_workspace": {"at": "."}})
        steps.append("setup_remote_docker")
        steps.append(self._run("Build image", f"docker build --pull -f {x['dockerfile']} -t {local} {x['context']}",
                               timeout=st.timeout_minutes))
        if x.get("container_scan"):
            steps.append(self._run("Scan image (Trivy, fails on fixable HIGH/CRITICAL)", "\n".join([
                "set -eu",
                f'docker save -o "/tmp/{name}.tar" {local}',
                f"docker create --name trivy-{name} {pin_image(TRIVY)} image --input /tmp/{name}.tar "
                "--exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed --no-progress",
                f'docker cp "/tmp/{name}.tar" "trivy-{name}:/tmp/{name}.tar"',
                "status=0",
                f"docker start -a trivy-{name} || status=$?",
                f"docker rm trivy-{name} >/dev/null",
                'exit "$status"',
            ]), timeout=st.timeout_minutes))
        push = "\n".join([
            "set -eu",
            "missing=0",
            *[f'test -n "${{{v}:-}}" || {{ echo "Context variable {v} is not set (REQUIRES USER INPUT)"; '
              "missing=1; }" for v in ("REGISTRY_HOST", "REGISTRY_USERNAME", "REGISTRY_PASSWORD")],
            'if [ "$missing" -ne 0 ]; then exit 1; fi',
            f'IMAGE="$REGISTRY_HOST/{name}:$CIRCLE_SHA1"',
            'printf \'%s\' "$REGISTRY_PASSWORD" | docker login "${REGISTRY_HOST%%/*}" -u "$REGISTRY_USERNAME" '
            "--password-stdin",
            f'docker tag {local} "$IMAGE"',
            'docker push "$IMAGE"',
        ])
        steps.append({"when": {"condition": "<< parameters.push >>",
                               "steps": [self._run("Push image", push, timeout=st.timeout_minutes)]}})
        job: dict[str, Any] = {
            "parameters": {"push": {"type": "boolean", "default": False,
                                    "description": "Log in and push the scanned image (default-branch workflow "
                                                   "only)."}},
            "docker": [{"image": pin_image(BASE)}], "steps": steps}
        self._with_notify_param(job, st)
        return job

    def _deploy_job(self, st: Stage) -> dict[str, Any]:
        x = st.extra
        if x["target"] != "kubernetes":
            raise GenerationBlocked(f"Deployment target '{x['target']}' is not implemented for CircleCI.")
        env = st.environment
        lines = ["set -eu", "missing=0"]
        for v in [v for v in st.variables if v != "MANUAL_APPROVERS"] + ["KUBE_CONFIG"]:
            lines.append(f'test -n "${{{v}:-}}" || {{ echo "Context variable {v} is not set for {env} '
                         '(REQUIRES USER INPUT)"; missing=1; }')
        lines += ['if [ "$missing" -ne 0 ]; then exit 1; fi',
                  "umask 077",
                  'KUBECONFIG="$(mktemp)"',
                  "export KUBECONFIG",
                  "trap 'rm -f \"$KUBECONFIG\"' EXIT",
                  'printf \'%s\' "$KUBE_CONFIG" | base64 -d > "$KUBECONFIG"']
        for comp, name in x["images"].items():
            v = env_var_name(comp)
            lines.append(f'kubectl -n "$K8S_NAMESPACE" set image "deployment/$K8S_DEPLOYMENT_{v}" '
                         f'"$K8S_CONTAINER_{v}=$REGISTRY_HOST/{name}:$CIRCLE_SHA1"')
            lines.append(f'kubectl -n "$K8S_NAMESPACE" rollout status "deployment/$K8S_DEPLOYMENT_{v}" '
                         "--timeout=300s")
        lines.append('curl --fail --silent --show-error --output /dev/null --max-time 10 '
                     '--retry 5 --retry-delay 10 --retry-all-errors "$HEALTHCHECK_URL"')
        steps: list[Any] = [self._run(st.name, "\n".join(lines), timeout=st.timeout_minutes)]
        if self._rollback is not None:
            text = (f"Deployment to {env} failed. If it was partially applied, roll back manually; no automatic "
                    "rollback was performed. After approval, an authorised operator reverts the Deployment to its "
                    "previous revision (this environment's K8S_NAMESPACE and K8S_DEPLOYMENT variables) or re-runs "
                    "the deploy job of the last successful workflow. Database migrations, if any, are not reversed "
                    "automatically.")
            steps.append(self._run("Rollback guidance", f"echo {json.dumps(text)}", when="on_fail"))
        if self._notify:
            steps.append(self._slack_failure(st.name))
        return {"docker": [{"image": pin_image(DEPLOY)}], "steps": steps}

    def _notify_job(self, st: Stage) -> dict[str, Any]:
        cmd = "\n".join([
            'if [ -z "${SLACK_WEBHOOK_URL:-}" ]; then',
            '  echo "SLACK_WEBHOOK_URL is not configured; Slack notification skipped."',
            "  exit 0",
            "fi",
            'payload=$(printf \'{"text":"%s/%s pipeline #%s succeeded: %s"}\' "$CIRCLE_PROJECT_USERNAME" '
            f'"$CIRCLE_PROJECT_REPONAME" "$CIRCLE_BUILD_NUM" "{pipeline_url()}")',
            'curl --fail --silent --show-error --retry 3 -X POST -H "Content-Type: application/json" '
            '--data "$payload" "$SLACK_WEBHOOK_URL" || echo "Slack notification failed."',
        ])
        return {"docker": [{"image": pin_image(BASE)}],
                "steps": [self._run("Notify Slack (success)", cmd, timeout=st.timeout_minutes)]}

    # ------------------------------------------------------------------ workflows
    def _workflows(self, gate_ids: list[str]) -> dict[str, Any]:
        stages = {s.id: s for s in self._plan.stages}
        gates = set(gate_ids)

        def requires(st: Stage, allowed: set[str]) -> list[str]:
            return [n for n in st.needs if n in allowed]

        ci_jobs: list[Any] = []
        for sid in gate_ids:
            req = requires(stages[sid], gates)
            ci_jobs.append({sid: {"requires": req}} if req else sid)
        cd_jobs: list[Any] = []
        for sid in gate_ids:
            st = stages[sid]
            body: dict[str, Any] = {}
            req = requires(st, gates)
            if req:
                body["requires"] = req
            ctx = []
            if st.category == "package":
                body["push"] = True
                ctx.append(self._ctx["registry"])
            if self._notify:
                body["notify"] = True
                ctx.append(self._ctx["notify"])
            if ctx:
                body["context"] = ctx
            cd_jobs.append({sid: body} if body else sid)
        known = set(gates)
        for st in self._plan.stages:
            if st.category != "deploy":
                continue
            req = requires(st, known)
            if st.approval_required:
                hold = f"hold-{slug(st.environment or st.id)}"
                cd_jobs.append({hold: {"type": "approval", "requires": req}})
                req = [hold]
                known.add(hold)
            ctx = [self._ctx[f"deploy:{st.environment}"]] + ([self._ctx["notify"]] if self._notify else [])
            cd_jobs.append({st.id: {"requires": req, "context": ctx, "serial-group":
                                    f"<< pipeline.project.slug >>/deploy-{slug(st.environment or st.id)}"}})
            known.add(st.id)
        for st in self._plan.stages:
            if st.category == "notify":
                req = [n for n in st.needs if n in known]
                cd_jobs.append({st.id: {"requires": req, "context": [self._ctx["notify"]]}})
        on_default = {"equal": [self._branch, BRANCH_VALUE]}
        return {"ci": {"when": {"not": on_default}, "jobs": ci_jobs},
                "ci-cd": {"when": on_default, "jobs": cd_jobs}}

    # ------------------------------------------------------------------ parsing & syntax
    def parse(self, content: str) -> Any:
        return strict_load(content)

    def validate_syntax(self, content: str) -> list[Issue]:
        try:
            doc = strict_load(content)
        except DuplicateKeyError as e:
            return [Issue(severity="error", category="structure", rule="yaml-duplicate-key", message=str(e))]
        except yaml.YAMLError as e:
            return [Issue(severity="error", category="structure", rule="yaml-syntax", message=str(e).splitlines()[0])]
        if not isinstance(doc, dict):
            return [Issue(severity="error", category="structure", rule="not-a-mapping",
                          message=".circleci/config.yml must be a YAML mapping.")]
        issues: list[Issue] = []
        validator = jsonschema.Draft7Validator(schema())
        for err in sorted(validator.iter_errors(doc), key=lambda e: [str(p) for p in e.path]):
            if err.context:
                err = best_match(err.context) or err
            loc = "/".join(str(p) for p in err.absolute_path) or "(root)"
            issues.append(Issue(severity="error", category="schema", rule="circleci-schema",
                                message=err.message[:300], location=loc))
        from ...validator_circleci import structure
        issues += structure(doc)
        issues.append(Issue(severity="info", category="schema", rule="circleci-validation-not-run",
                            message=f"Validated against {SCHEMA_SOURCE}, vendored, plus the agent's checks. "
                                    "`circleci config validate` (config compilation, orb resolution) and the "
                                    "existence of contexts and their restrictions were not checked."))
        return issues

    # ------------------------------------------------------------------ mappings
    @staticmethod
    def _where(plan: PipelinePlan, r) -> tuple[str, str]:
        ctx = contexts(plan)
        if r.scope != "repository":
            return f"context {ctx.get('deploy:' + r.scope, r.scope)}", f"only the deploy job for {r.scope}"
        if r.name.startswith("REGISTRY_"):
            return f"context {ctx['registry']}", "only the image jobs of the default-branch workflow"
        if r.name == "SLACK_WEBHOOK_URL":
            return f"context {ctx['notify']}", "only jobs of the default-branch workflow"
        return "Project Settings > Environment Variables", "every job of the project, including pull requests " \
                                                            "from branches of this repository"

    def map_secrets(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for r in plan.required:
            where, visible = self._where(plan, r)
            out.append(Mapping(
                name=r.name, provider_construct=f"${r.name}",
                details={"kind": r.kind, "scope": r.scope, "configure_at": where, "visible_to": visible,
                         "format": "base64-encoded kubeconfig" if r.name == "KUBE_CONFIG" else None,
                         "restriction": f"expression restriction pipeline.git.branch == "
                                        f"\"{plan.requirements.default_branch}\"" if where.startswith("context")
                         else None,
                         "purpose": r.purpose, "used_by": r.used_by}))
        return out

    def map_environments(self, plan: PipelinePlan) -> list[Mapping]:
        ctx = contexts(plan)
        return [Mapping(name=s.environment, provider_construct="deploy job + context",
                        details={"job": s.id, "context": ctx[f"deploy:{s.environment}"],
                                 "type": s.environment_tier.value if s.environment_tier else "test",
                                 "serial_group": f"<< pipeline.project.slug >>/deploy-{slug(s.environment)}"})
                for s in plan.stages if s.environment]

    def map_approvals(self, plan: PipelinePlan) -> list[Mapping]:
        ctx = contexts(plan)
        return [Mapping(name=s.environment, provider_construct="approval job (type: approval)",
                        details={"job": f"hold-{slug(s.environment)}", "required": True,
                                 "enforced_by": "workflow YAML (approval job); who may approve is the security "
                                                f"group restriction on context {ctx[f'deploy:{s.environment}']}",
                                 "branch_restriction": plan.requirements.default_branch})
                for s in plan.stages if s.environment and s.approval_required]

    def map_caching(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=self._cache_key(s), provider_construct="restore_cache / save_cache",
                        details={"key_from": s.extra.get("lockfile"), "path": CACHE[s.extra["package_manager"]][1]})
                for s in plan.stages if self._cache_key(s)]

    def map_artifacts(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for s in plan.stages:
            if s.reports:
                out.append(Mapping(name=s.id, provider_construct="store_test_results / store_artifacts",
                                   details={"paths": s.reports}))
            if s.category == "build" and s.artifacts_out:
                out.append(Mapping(name=s.id, provider_construct="persist_to_workspace / store_artifacts",
                                   details={"paths": s.artifacts_out}))
            if s.category == "package":
                out.append(Mapping(name=s.id, provider_construct="registry image", details={"ref": s.artifacts_out}))
        return out
