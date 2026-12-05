"""Bitbucket Pipelines adapter (implemented): `bitbucket-pipelines.yml` for Bitbucket Cloud.

Design choices, all deliberate:
- Two pipelines. `pull-requests: '**'` runs every gate (quality, tests, audits, builds,
  image build + scan) and never references a secret. `branches: <default>` runs the same
  gates, then pushes images, deploys and notifies. Nothing runs for other branch pushes.
- Every step runs in an official, digest-pinned image (providers/image-pins.json). Bitbucket
  cannot take a step image from a variable, so an undeclared runtime version blocks
  generation instead of being guessed.
- Phases run in order; components run in parallel groups with fail-fast. A failing step
  stops the pipeline, so deployments only start after every gate passed.
- Images are built with the Docker service, saved to a tarball inside the clone directory
  (the only place Bitbucket allows volume mounts) and scanned there with a digest-pinned
  Trivy container before anything is pushed.
- Secrets: REGISTRY_PASSWORD and SLACK_WEBHOOK_URL are secured repository variables used
  only by default-branch steps; KUBE_CONFIG is a secured *deployment* variable of each
  deployment environment (base64), so only the step deploying there receives it.
- Production is a `trigger: manual` step: the pipeline pauses until a person runs it. Who may
  run it is the environment's deployment permissions (Bitbucket Premium), not YAML.
- Failure notifications and rollback guidance run in `after-script` (which sees
  BITBUCKET_EXIT_CODE); nothing deploys or rolls back from an after-script.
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
from ...planner import env_var_name
from ...yamlutil import DuplicateKeyError, dump, strict_load
from ..base import GeneratedPipeline, Issue, Mapping, PipelineProvider
from ..images import pin_image, runtime_image

HERE = Path(__file__).parent
SCHEMA_SOURCE = "https://api.bitbucket.org/schemas/pipelines-configuration"
ALPINE = "alpine:3.22"
DOCKER_CLI = "docker:27-cli"
TRIVY = "aquasec/trivy:0.77.0"
PHASES = [("quality", "Quality"), ("test", "Tests"), ("security", "Security"), ("build", "Build"),
          ("e2e", "End-to-end tests"), ("package", "Container images")]

# (environment exports, cache path) per package manager; caches are keyed on the lockfile.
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


@lru_cache
def schema() -> dict:
    return json.loads((HERE / "bitbucket-pipelines.schema.json").read_text(encoding="utf-8"))


@lru_cache
def step_keys() -> frozenset[str]:
    d = schema()["definitions"]
    return frozenset(d["step_base"]["properties"]) | {"condition"}


@lru_cache
def top_level_keys() -> frozenset[str]:
    return frozenset(schema()["definitions"]["pipelines_configuration"]["properties"])


def _numeric(v: str | None) -> bool:
    return bool(v) and bool(re.fullmatch(r"\d+(\.\d+){0,2}(\.x)?", v or ""))


def pipeline_url() -> str:
    return "https://bitbucket.org/$BITBUCKET_REPO_FULL_NAME/pipelines/results/$BITBUCKET_BUILD_NUMBER"


def _safe(text: str) -> str:
    """Text that can sit inside a double-quoted shell string and a JSON string unescaped."""
    return re.sub(r"[^A-Za-z0-9 _.:/()-]", "", text)


class BitbucketPipelinesProvider(PipelineProvider):
    id = "bitbucket-pipelines"
    display_name = "Bitbucket Pipelines"

    def output_path(self, plan: PipelinePlan) -> str:
        return "bitbucket-pipelines.yml"

    # ------------------------------------------------------------------ generation
    def generate_pipeline(self, plan: PipelinePlan, profile: RepoProfile) -> GeneratedPipeline:
        if plan.blocking_issues:
            raise GenerationBlocked("; ".join(plan.blocking_issues))
        self._plan, self._profile = plan, profile
        self._branch = plan.requirements.default_branch
        self._notify = any(s.category == "notify" for s in plan.stages)
        self._rollback = next((s for s in plan.stages if s.category == "verify"), None)
        doc: dict[str, Any] = {}
        caches = self._caches(plan)
        if caches:
            doc["definitions"] = {"caches": caches}
        doc["pipelines"] = {"pull-requests": {"**": self._items(main=False)},
                            "branches": {self._branch: self._items(main=True)}}
        content = self._header(plan) + dump(doc)
        return GeneratedPipeline(provider=self.id, path=self.output_path(plan), content=content, plan=plan,
                                 generator_version=__version__)

    def _header(self, plan: PipelinePlan) -> str:
        lines = [
            f"# Generated by cicd-agent {__version__} (Bitbucket Pipelines adapter).",
            "# CANDIDATE FILE: review before committing. This pipeline has NOT been executed.",
            f"# REQUIRED: restrict pushes to '{self._branch}' (branch restrictions) and keep pipelines for fork "
            "pull requests disabled.",
        ]
        repo_vars = [r for r in plan.required if r.scope == "repository"]
        if repo_vars:
            lines.append("# REQUIRED repository variables (Repository settings > Pipelines > Repository variables; "
                         "REQUIRES USER INPUT, no values stored here):")
            for r in repo_vars:
                lines.append(f"#   {r.name}  [{'secured' if r.kind == 'secret' else 'plain'}]")
        envs = [s for s in plan.stages if s.category == "deploy"]
        if envs:
            lines.append("# REQUIRED deployment environments (Repository settings > Deployments) and their "
                         "deployment variables (REQUIRES USER INPUT):")
            for s in envs:
                tier = s.environment_tier.value if s.environment_tier else "test"
                names = [f"{r.name}{' [secured, base64 kubeconfig]' if r.name == 'KUBE_CONFIG' else ''}"
                         for r in plan.required if r.scope == s.environment]
                lines.append(f"#   {s.environment} ({tier}): {', '.join(names)}")
            lines.append("#   Set each environment's deployment permissions to allow only this branch (admins or "
                         "named users for production; Bitbucket Premium).")
        return "\n".join(lines) + "\n"

    def _caches(self, plan: PipelinePlan) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for st in plan.stages:
            name = self._cache_name(st)
            if name:
                out[name] = {"key": {"files": [st.extra["lockfile"]]}, "path": CACHE[st.extra["package_manager"]][1]}
        return out

    @staticmethod
    def _cache_name(st: Stage) -> str | None:
        pm, lock = st.extra.get("package_manager"), st.extra.get("lockfile")
        if st.category not in ("quality", "test", "build", "security") or pm not in CACHE or not lock:
            return None
        return f"{re.sub(r'[^a-z0-9-]+', '-', (st.component or 'app').lower())}-{pm}"

    @staticmethod
    def _phase(st: Stage) -> str | None:
        if st.category == "test" and st.id.endswith("-e2e-tests"):
            return "e2e"
        return st.category if st.category in ("quality", "test", "security", "build", "package") else None

    def _items(self, main: bool) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for cat, _ in PHASES:
            steps = [self._step(s, main) for s in self._plan.stages if self._phase(s) == cat]
            if len(steps) == 1:
                items.append({"step": steps[0]})
            elif steps:
                items.append({"parallel": {"fail-fast": True, "steps": [{"step": s} for s in steps]}})
        if main:
            for st in self._plan.stages:
                if st.category == "deploy":
                    items.append({"step": self._deploy(st)})
            if self._notify:
                items.append({"step": self._notify_success()})
        return items

    # ------------------------------------------------------------------ steps
    def _image(self, st: Stage) -> str:
        x = st.extra
        v = x.get("runtime_version")
        if not _numeric(v):  # the planner blocks this case for Bitbucket
            raise GenerationBlocked(f"{st.component}: runtime version is required for the step image.")
        root = Path(self._profile.root) / x.get("component_path", ".")
        wrapper = (x.get("install") or "").startswith("./") or (root / "mvnw").exists() or (root / "gradlew").exists()
        return pin_image(runtime_image(st.ecosystem, v, x.get("package_manager"), wrapper))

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
    def _with_dirs(pairs: list[tuple[str, str]]) -> list[str]:
        out: list[str] = []
        cur = "."
        for cmd, wd in pairs:
            wd = wd or "."
            if wd != cur:
                out.append('cd "$BITBUCKET_CLONE_DIR"' if wd == "." else f'cd "$BITBUCKET_CLONE_DIR/{wd}"')
                cur = wd
            out.append(cmd)
        return out

    def _setup(self, st: Stage) -> list[tuple[str, str]]:
        pm = st.extra.get("package_manager")
        pairs = [(f'export {k}="{v}"', ".") for k, v in CACHE.get(pm or "", ([], ""))[0]]
        if pm == "pnpm":
            if self._declares_package_manager(st.extra.get("component_path", ".")):
                pairs.append(("corepack enable", "."))
            else:
                pairs.append(('npm install -g "pnpm@${PNPM_VERSION}"', "."))
        if pm == "poetry":
            pairs.append(("python -m pip install poetry", "."))
        return pairs

    def _step(self, st: Stage, main: bool) -> dict[str, Any]:
        if st.category == "package":
            return self._image_step(st, main)
        x = st.extra
        step: dict[str, Any] = {"name": st.name, "image": self._image(st), "max-time": st.timeout_minutes}
        cache = self._cache_name(st)
        if cache:
            step["caches"] = [cache]
        pairs = self._setup(st)
        if st.category == "security":
            for c in st.commands:
                if c.run.startswith("pipx run "):
                    pairs.append(("python -m pip install pip-audit", "."))
                    pairs.append((c.run.replace("pipx run ", "", 1), c.working_dir))
                else:
                    pairs.append((c.run, c.working_dir))
        else:
            pairs.append((x["install"], x["install_dir"]))
            pairs += [(c.run, c.working_dir) for c in st.commands]
        step["script"] = self._with_dirs(pairs)
        paths = [r.rstrip("/") + "/**" for r in st.reports if not r.endswith(".xml")
                 and not r.rstrip("/").endswith(("surefire-reports", "test-results/test", "TestResults"))]
        if st.category == "build":
            paths += [a if "*" in a else a.rstrip("/") + "/**" for a in st.artifacts_out]
        if paths:
            step["artifacts"] = paths
        if main:
            self._after(step, st)
        return step

    def _image_step(self, st: Stage, main: bool) -> dict[str, Any]:
        x = st.extra
        name = x["image_name"]
        local = f'"{name}:$BITBUCKET_COMMIT"'
        script = [f"docker build --pull -f {x['dockerfile']} -t {local} {x['context']}"]
        if x.get("container_scan"):
            script += [
                "mkdir -p .image-scan",
                f'docker save -o ".image-scan/{name}.tar" {local}',
                f'docker run --rm -v "$BITBUCKET_CLONE_DIR/.image-scan:/scan" {pin_image(TRIVY)} image '
                f"--input /scan/{name}.tar --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed --no-progress",
            ]
        if main:
            script.append("\n".join([
                "set -eu",
                "missing=0",
                *[f'test -n "${{{v}:-}}" || {{ echo "Repository variable {v} is not set (REQUIRES USER INPUT)"; '
                  "missing=1; }" for v in ("REGISTRY_HOST", "REGISTRY_USERNAME", "REGISTRY_PASSWORD")],
                'if [ "$missing" -ne 0 ]; then exit 1; fi',
                f'IMAGE="$REGISTRY_HOST/{name}:$BITBUCKET_COMMIT"',
                'printf \'%s\' "$REGISTRY_PASSWORD" | docker login "${REGISTRY_HOST%%/*}" -u "$REGISTRY_USERNAME" '
                "--password-stdin",
                f'docker tag {local} "$IMAGE"',
                'docker push "$IMAGE"',
            ]))
        step: dict[str, Any] = {"name": st.name + (" (build, scan, push)" if main else " (build, scan)"),
                                "image": pin_image(DOCKER_CLI), "services": ["docker"],
                                "max-time": st.timeout_minutes, "script": script}
        if main:
            self._after(step, st)
        return step

    def _deploy(self, st: Stage) -> dict[str, Any]:
        x = st.extra
        if x["target"] != "kubernetes":
            raise GenerationBlocked(f"Deployment target '{x['target']}' is not implemented for Bitbucket Pipelines.")
        env = st.environment
        plain = [v for v in st.variables if v != "MANUAL_APPROVERS"]
        lines = ["set -eu", "missing=0"]
        for v in plain + ["KUBE_CONFIG"]:
            lines.append(f'test -n "${{{v}:-}}" || {{ echo "Deployment variable {v} is not set for {env} '
                         '(REQUIRES USER INPUT)"; missing=1; }')
        lines.append('test -n "${REGISTRY_HOST:-}" || { echo "Repository variable REGISTRY_HOST is not set '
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
                         f'"$K8S_CONTAINER_{v}=$REGISTRY_HOST/{name}:$BITBUCKET_COMMIT"')
            lines.append(f'kubectl -n "$K8S_NAMESPACE" rollout status "deployment/$K8S_DEPLOYMENT_{v}" '
                         "--timeout=300s")
        lines.append('curl --fail --silent --show-error --output /dev/null --max-time 10 '
                     '--retry 5 --retry-delay 10 --retry-all-errors "$HEALTHCHECK_URL"')
        step: dict[str, Any] = {"name": st.name, "deployment": env, "image": pin_image(ALPINE),
                                "max-time": st.timeout_minutes}
        if st.approval_required:
            step["trigger"] = "manual"
        step["artifacts"] = {"download": False}
        step["script"] = ["apk add --no-cache kubectl curl", "\n".join(lines)]
        self._after(step, st)
        return step

    # ------------------------------------------------------------------ after-script / notifications
    def _slack(self, outcome: str) -> list[str]:
        return [
            'if [ -z "${SLACK_WEBHOOK_URL:-}" ]; then',
            '  echo "SLACK_WEBHOOK_URL is not configured; Slack notification skipped."',
            "elif command -v curl >/dev/null 2>&1 || { command -v apk >/dev/null 2>&1 && "
            "apk add --no-cache curl >/dev/null 2>&1; }; then",
            f'  payload=$(printf \'{{"text":"%s pipeline #%s {outcome}: %s"}}\' "$BITBUCKET_REPO_FULL_NAME" '
            f'"$BITBUCKET_BUILD_NUMBER" "{pipeline_url()}")',
            '  curl --fail --silent --show-error --retry 3 -X POST -H "Content-Type: application/json" '
            '--data "$payload" "$SLACK_WEBHOOK_URL" || echo "Slack notification failed."',
            "else",
            '  echo "curl is not available in this image; Slack notification skipped."',
            "fi",
        ]

    def _after(self, step: dict[str, Any], st: Stage) -> None:
        body: list[str] = []
        if st.category == "deploy" and self._rollback is not None:
            text = (f"Deployment to {st.environment} failed. If it was partially applied, roll back manually; no "
                    "automatic rollback was performed. After approval, an authorised operator reverts the Deployment "
                    "to its previous revision (this environment's K8S_NAMESPACE and K8S_DEPLOYMENT variables) or "
                    "re-runs the deployment step of the last successful pipeline. Database migrations, if any, are "
                    "not reversed automatically.")
            body.append(f"  echo {json.dumps(text)}")
        if self._notify:
            body += [
                '  if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then',
                "    command -v curl >/dev/null 2>&1 || apk add --no-cache curl >/dev/null 2>&1 || true",
                f'    payload=$(printf \'{{"text":"%s pipeline #%s failed in step {_safe(st.name)}: %s"}}\' '
                f'"$BITBUCKET_REPO_FULL_NAME" "$BITBUCKET_BUILD_NUMBER" "{pipeline_url()}")',
                '    curl --fail --silent --show-error --retry 3 -X POST -H "Content-Type: application/json" '
                '--data "$payload" "$SLACK_WEBHOOK_URL" || echo "Slack notification failed."',
                "  fi",
            ]
        if body:
            step["after-script"] = ["\n".join(['if [ "${BITBUCKET_EXIT_CODE:-0}" -ne 0 ]; then', *body, "fi"])]

    def _notify_success(self) -> dict[str, Any]:
        st = next(s for s in self._plan.stages if s.category == "notify")
        return {"name": "Notify Slack (success)", "image": pin_image(ALPINE), "max-time": st.timeout_minutes,
                "artifacts": {"download": False}, "script": ["\n".join(self._slack("succeeded"))]}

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
                          message="bitbucket-pipelines.yml must be a YAML mapping.")]
        issues: list[Issue] = []
        if not isinstance(doc.get("pipelines"), dict) or not doc["pipelines"]:
            issues.append(Issue(severity="error", category="schema", rule="no-pipelines",
                                message="The file defines no pipelines."))
        validator = jsonschema.Draft7Validator(schema())
        for err in sorted(validator.iter_errors(doc), key=lambda e: [str(p) for p in e.path]):
            if err.context:
                err = best_match(err.context) or err
            loc = "/".join(str(p) for p in err.absolute_path) or "(root)"
            issues.append(Issue(severity="error", category="schema", rule="bitbucket-pipelines-schema",
                                message=err.message[:300], location=loc))
        from ...validator_bitbucket import structure
        issues += structure(doc)
        issues.append(Issue(severity="info", category="schema", rule="bitbucket-validation-not-run",
                            message="Validated against Atlassian's published Bitbucket Pipelines schema "
                                    f"({SCHEMA_SOURCE}, vendored) plus the agent's checks. Bitbucket's own "
                                    "validator (and the existence of deployment environments and variables) is "
                                    "only checked when Bitbucket runs the pipeline."))
        return issues

    # ------------------------------------------------------------------ mappings
    def map_secrets(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for r in plan.required:
            repo = r.scope == "repository"
            out.append(Mapping(
                name=r.name, provider_construct=f"${r.name}",
                details={"kind": r.kind, "scope": r.scope, "secured": r.kind == "secret",
                         "configure_at": "Repository settings > Pipelines > Repository variables" if repo else
                         f"Repository settings > Deployments > {r.scope} > Variables",
                         "format": "base64-encoded kubeconfig" if r.name == "KUBE_CONFIG" else None,
                         "visible_to": "every pipeline of the repository, including pull-request pipelines"
                         if repo else f"only steps with deployment: {r.scope}",
                         "purpose": r.purpose, "used_by": r.used_by}))
        return out

    def map_environments(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.environment, provider_construct="deployment environment (step `deployment:`)",
                        details={"step": s.name, "type": s.environment_tier.value if s.environment_tier else "test",
                                 "variables": "deployment variables (no suffix)"})
                for s in plan.stages if s.environment]

    def map_approvals(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.environment, provider_construct="trigger: manual",
                        details={"step": s.name, "enforced_by": "pipeline YAML (manual step); who may run it is the "
                                 "environment's deployment permissions (Bitbucket Premium)",
                                 "required": True, "branch_restriction": plan.requirements.default_branch})
                for s in plan.stages if s.environment and s.approval_required]

    def map_caching(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=self._cache_name(s), provider_construct="definitions.caches (key: files)",
                        details={"key_from": s.extra.get("lockfile"), "path": CACHE[s.extra["package_manager"]][1]})
                for s in plan.stages if self._cache_name(s)]

    def map_artifacts(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for s in plan.stages:
            if s.reports:
                out.append(Mapping(name=s.id, provider_construct="test reports (auto-detected) / artifacts",
                                   details={"paths": s.reports}))
            if s.category == "build" and s.artifacts_out:
                out.append(Mapping(name=s.id, provider_construct="artifacts (downloaded by later steps)",
                                   details={"paths": s.artifacts_out}))
            if s.category == "package":
                out.append(Mapping(name=s.id, provider_construct="registry image", details={"ref": s.artifacts_out}))
        return out
