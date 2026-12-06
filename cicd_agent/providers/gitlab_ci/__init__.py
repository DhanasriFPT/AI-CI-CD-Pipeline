"""GitLab CI/CD adapter (implemented).

Design choices, all deliberate:
- Jobs run in official container images chosen from the detected runtime version.
  Images listed in providers/image-pins.json (resolved by tools/refresh_image_pins.py) are
  emitted as `image:tag@sha256:...`; any other image stays tag-pinned and the
  validator reports it.
- Secrets are GitLab CI/CD variables marked Protected (exposed only to protected
  branches) and Masked, scoped to environments. Secret-using jobs only run on
  pushes to the default branch.
- Deployment jobs have no `needs:`, so they wait for every job in every earlier
  stage. Environments get their own ordered stages.
- Production deployment is a manual job (`when: manual`, blocking the pipeline)
  with `manual_confirmation`. Protected-environment approvals (GitLab Premium)
  should be configured on top; YAML cannot enforce who approves.
- Security scanning uses GitLab's official templates.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from ... import __version__
from ...model import RepoProfile
from ...plan import PipelinePlan, Stage, Tier
from ...planner import env_var_name
from ...yamlutil import DuplicateKeyError, dump, strict_load
from ..base import GeneratedPipeline, Issue, Mapping, PipelineProvider
from ..images import image_pins, pin_image, runtime_image  # noqa: F401 - re-exported

HERE = Path(__file__).parent

ALPINE = "alpine:3.22"
DOCKER_CLI = "docker:27-cli"
DOCKER_DIND = "docker:27-dind"

CACHE_ENV = {
    "npm": ("npm_config_cache", ".cache/npm"),
    "yarn": ("YARN_CACHE_FOLDER", ".cache/yarn"),
    "pnpm": ("npm_config_store_dir", ".cache/pnpm-store"),
    "pip": ("PIP_CACHE_DIR", ".cache/pip"),
    "poetry": ("POETRY_CACHE_DIR", ".cache/pypoetry"),
    "gradle": ("GRADLE_USER_HOME", ".cache/gradle"),
    "dotnet": ("NUGET_PACKAGES", ".cache/nuget"),
}
RESERVED_KEYS = {"default", "include", "stages", "variables", "workflow", "image", "services", "cache",
                 "before_script", "after_script", "spec"}
TRANSIENT_RETRY = {"max": 2, "when": ["runner_system_failure", "stuck_or_timeout_failure", "scheduler_failure",
                                      "api_failure"]}
DEPLOYMENT_TIER = {Tier.DEVELOPMENT: "development", Tier.STAGING: "staging", Tier.PRODUCTION: "production"}
TEMPLATE_STAGE_OVERRIDES = {"sast": "test", "secret-detection": "test"}


class GenerationBlocked(ValueError):
    pass


@lru_cache
def schema() -> dict:
    return json.loads((HERE / "gitlab-ci.schema.json").read_text(encoding="utf-8"))


def _pin_images(ci: dict[str, Any]) -> None:
    for key, job in ci.items():
        if not isinstance(job, dict) or key in ("include", "workflow", "variables"):
            continue
        if isinstance(job.get("image"), str):
            job["image"] = pin_image(job["image"])
        if isinstance(job.get("services"), list):
            job["services"] = [pin_image(s) if isinstance(s, str) else s for s in job["services"]]


def is_job_key(key: Any, value: Any) -> bool:
    return isinstance(key, str) and key not in RESERVED_KEYS and not key.startswith(".") and isinstance(value, dict)


def _numeric(v: str | None) -> bool:
    return bool(v) and bool(re.fullmatch(r"\d+(\.\d+){0,2}(\.x)?", v or ""))


class GitLabCIProvider(PipelineProvider):
    id = "gitlab-ci"
    display_name = "GitLab CI/CD"

    def output_path(self, plan: PipelinePlan) -> str:
        return ".gitlab-ci.yml"

    # ------------------------------------------------------------------ generation
    def generate_pipeline(self, plan: PipelinePlan, profile: RepoProfile) -> GeneratedPipeline:
        if plan.blocking_issues:
            raise GenerationBlocked("; ".join(plan.blocking_issues))
        req = plan.requirements
        self._branch = req.default_branch
        self._profile = profile
        deploys = [s for s in plan.stages if s.category == "deploy"]
        stages = ["quality", "test", "security", "build", "e2e", "package"]
        if any(s.category == "package" and s.extra.get("container_scan") for s in plan.stages):
            stages.append("image-scan")
        stages += [s.id for s in deploys]
        stages += ["verify", "notify"]

        templates = [s.extra["template"] for s in plan.stages if s.extra.get("template")]
        if any(s.extra.get("container_scan") for s in plan.stages if s.category == "package"):
            templates.append("Jobs/Container-Scanning.gitlab-ci.yml")

        ci: dict[str, Any] = {}
        if templates:
            ci["include"] = [{"template": t} for t in templates]
        ci["workflow"] = {
            "rules": [
                {"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'},
                # Avoid duplicate branch + MR pipelines for the same commit.
                {"if": '$CI_COMMIT_BRANCH && $CI_OPEN_MERGE_REQUESTS && $CI_PIPELINE_SOURCE == "push"',
                 "when": "never"},
                {"if": f'$CI_COMMIT_BRANCH == "{self._branch}"'},
                {"if": '$CI_PIPELINE_SOURCE == "web"'},
            ],
            "auto_cancel": {"on_new_commit": "interruptible"},
        }
        ci["stages"] = stages
        ci["default"] = {"interruptible": True, "retry": TRANSIENT_RETRY}
        for st in plan.stages:
            if st.category in ("security",) and st.extra.get("template"):
                continue  # jobs come from the included template
            for jid, job in self._jobs(st, plan).items():
                ci[jid] = job
        for st in plan.stages:
            if st.category == "package" and st.extra.get("container_scan"):
                ci.setdefault("container_scanning", {"rules": [{"when": "never"}], "timeout": "30 minutes"})
                ci[f"{st.extra['image_name']}-container-scan"] = {
                    "extends": "container_scanning", "stage": "image-scan", "needs": [st.id],
                    "variables": {"CS_IMAGE": f"$CI_REGISTRY_IMAGE/{st.extra['image_name']}:$CI_COMMIT_SHA"},
                    "rules": [{"if": self._default_push()}],
                    "timeout": "30 minutes",
                }
        _pin_images(ci)
        content = self._header(plan) + dump(ci)
        return GeneratedPipeline(provider=self.id, path=self.output_path(plan), content=content, plan=plan,
                                 generator_version=__version__)

    def _header(self, plan: PipelinePlan) -> str:
        lines = [
            f"# Generated by cicd-agent {__version__} (GitLab CI/CD adapter).",
            "# CANDIDATE FILE: review before committing. This pipeline has NOT been executed.",
            f"# REQUIRED: '{plan.requirements.default_branch}' must be a protected branch; secrets below must be "
            "Protected + Masked CI/CD variables.",
        ]
        if any(s.environment_tier == Tier.PRODUCTION for s in plan.stages):
            lines.append("# Production deploy is a manual, blocking job. Also configure a protected environment "
                         "with deployment approvals (GitLab Premium) to restrict approvers.")
        if any(s.category == "package" for s in plan.stages):
            lines.append("# Image builds use Docker-in-Docker and need a runner with privileged mode enabled.")
        if plan.required:
            lines.append("# REQUIRED CI/CD variables (REQUIRES USER INPUT, no values are stored here):")
            for r in plan.required:
                flags = "protected, masked" if r.kind == "secret" else "plain"
                if r.name == "KUBE_CONFIG":
                    flags = "protected, File type"
                lines.append(f"#   {r.name}  [{flags}; environment scope: {r.scope if r.scope != 'repository' else '*'}]")
        return "\n".join(lines) + "\n"

    def _default_push(self) -> str:
        return f'$CI_COMMIT_BRANCH == "{self._branch}" && $CI_PIPELINE_SOURCE == "push"'

    def _stage_name(self, st: Stage) -> str:
        if st.category == "deploy":
            return st.id
        if st.category == "test" and st.id.endswith("-e2e-tests"):
            return "e2e"
        return {"quality": "quality", "test": "test", "security": "security", "build": "build",
                "package": "package", "verify": "verify", "notify": "notify"}[st.category]

    def _base(self, st: Stage) -> dict[str, Any]:
        job: dict[str, Any] = {"stage": self._stage_name(st)}
        return job

    def _jobs(self, st: Stage, plan: PipelinePlan) -> dict[str, dict]:
        if st.category in ("quality", "test", "build"):
            return {st.id: self._component_job(st)}
        if st.category == "security":
            return {st.id: self._audit_job(st)}
        if st.category == "package":
            return {st.id: self._image_job(st)}
        if st.category == "deploy":
            return {st.id: self._deploy_job(st)}
        if st.category == "verify":
            return {st.id: self._rollback_job(st)}
        if st.category == "notify":
            return self._notify_jobs(st)
        raise ValueError(st.category)

    # ------------------------------------------------------------------ runtime images
    def _image(self, st: Stage) -> str:
        x = st.extra
        v = x.get("runtime_version")
        if not _numeric(v):
            v = "${%s}" % x["runtime_version_var"]
        wrapper = (x.get("install") or "").startswith("./") or self._has_wrapper(st)
        return runtime_image(st.ecosystem, v, x.get("package_manager"), wrapper)

    def _has_wrapper(self, st: Stage) -> bool:
        root = Path(self._profile.root) / st.extra.get("component_path", ".")
        return (root / "mvnw").exists() or (root / "gradlew").exists()

    def _cache(self, st: Stage) -> tuple[dict[str, str], dict[str, Any] | None]:
        pm, lock = st.extra.get("package_manager"), st.extra.get("lockfile")
        variables: dict[str, str] = {}
        if pm == "maven":
            variables["MAVEN_OPTS"] = "-Dmaven.repo.local=$CI_PROJECT_DIR/.cache/m2"
            path = ".cache/m2"
        elif pm in CACHE_ENV:
            var, path = CACHE_ENV[pm]
            variables[var] = f"$CI_PROJECT_DIR/{path}"
            if pm == "poetry":
                variables["PIP_CACHE_DIR"] = "$CI_PROJECT_DIR/.cache/pip"
        else:
            return variables, None
        if not lock:
            return variables, None  # no lockfile: no stable cache key
        return variables, {"key": {"files": [lock], "prefix": st.component or "deps"},
                           "paths": [path], "policy": "pull-push"}

    @staticmethod
    def _cd(wd: str) -> str | None:
        return None if wd in (".", "") else f'cd "$CI_PROJECT_DIR/{wd}"'

    def _with_dirs(self, pairs: list[tuple[str, str]]) -> list[str]:
        out: list[str] = []
        cur = "."
        for cmd, wd in pairs:
            if wd != cur:
                out.append(self._cd(wd) or 'cd "$CI_PROJECT_DIR"')
                cur = wd
            out.append(cmd)
        return out

    def _pm_setup(self, st: Stage) -> list[tuple[str, str]]:
        pm = st.extra.get("package_manager")
        if pm == "pnpm":
            if self._declares_package_manager(st.extra.get("component_path", ".")):
                return [("corepack enable", ".")]
            return [('npm install -g "pnpm@${PNPM_VERSION}"', ".")]
        if pm == "poetry":
            return [("python -m pip install poetry", ".")]
        return []

    def _declares_package_manager(self, comp_path: str) -> bool:
        root = Path(self._profile.root)
        for p in (root / comp_path / "package.json", root / "package.json"):
            try:
                if json.loads(p.read_text(encoding="utf-8")).get("packageManager"):
                    return True
            except (OSError, ValueError):
                continue
        return False

    # ------------------------------------------------------------------ job builders
    def _component_job(self, st: Stage) -> dict[str, Any]:
        x = st.extra
        job = self._base(st)
        job["image"] = self._image(st)
        if st.needs:
            job["needs"] = list(st.needs)
        variables, cache = self._cache(st)
        if variables:
            job["variables"] = variables
        if cache:
            job["cache"] = cache
        pairs = self._pm_setup(st) + [(x["install"], x["install_dir"])]
        pairs += [(c.run, c.working_dir) for c in st.commands]
        job["script"] = self._with_dirs(pairs)
        job["timeout"] = f"{st.timeout_minutes} minutes"
        artifacts: dict[str, Any] = {}
        junit = [r for r in st.reports if r.endswith(".xml")]
        junit += [r.rstrip("/") + "/TEST-*.xml" for r in st.reports
                  if r.rstrip("/").endswith(("surefire-reports", "test-results/test"))]
        other = [r for r in st.reports if not r.endswith(".xml") and r not in
                 [j.rsplit("/TEST-", 1)[0] + "/" for j in junit] and
                 not r.rstrip("/").endswith(("surefire-reports", "test-results/test"))]
        if junit:
            artifacts["reports"] = {"junit": junit}
        if other:
            artifacts["paths"] = other
        if st.category == "build" and st.artifacts_out:
            artifacts["paths"] = artifacts.get("paths", []) + list(st.artifacts_out)
            artifacts["expire_in"] = "1 week"
        elif artifacts:
            artifacts["when"] = "always"
            artifacts["expire_in"] = "2 weeks"
        if artifacts:
            job["artifacts"] = artifacts
        return job

    def _audit_job(self, st: Stage) -> dict[str, Any]:
        job = self._base(st)
        job["image"] = self._image(st)
        job["needs"] = []
        pairs: list[tuple[str, str]] = []
        for c in st.commands:
            if c.run.startswith("pipx run "):
                pairs.append(("python -m pip install pip-audit", "."))
                pairs.append((c.run.replace("pipx run ", "", 1), c.working_dir))
            else:
                pairs.append((c.run, c.working_dir))
        job["script"] = self._with_dirs(pairs)
        job["timeout"] = f"{st.timeout_minutes} minutes"
        return job

    def _image_job(self, st: Stage) -> dict[str, Any]:
        x = st.extra
        job = self._base(st)
        job.update({"image": DOCKER_CLI, "services": [DOCKER_DIND],
                    "variables": {"DOCKER_TLS_CERTDIR": "/certs"}, "needs": list(st.needs)})
        push = (f'if [ "$CI_COMMIT_BRANCH" = "{self._branch}" ] && [ "$CI_PIPELINE_SOURCE" = "push" ]; then\n'
                '  printf \'%s\' "$CI_REGISTRY_PASSWORD" | docker login -u "$CI_REGISTRY_USER" --password-stdin '
                '"$CI_REGISTRY"\n'
                '  docker push "$IMAGE"\n'
                'else\n'
                '  echo "Not a push to the default branch: image built but not pushed."\n'
                'fi')
        job["script"] = [
            f'IMAGE="$CI_REGISTRY_IMAGE/{x["image_name"]}:$CI_COMMIT_SHA"',
            f'docker build --pull -f {x["dockerfile"]} -t "$IMAGE" {x["context"]}',
            push,
        ]
        job["timeout"] = f"{st.timeout_minutes} minutes"
        return job

    def _require_vars(self, names: list[str]) -> str:
        checks = [f'test -n "${n}" || {{ echo "CI/CD variable {n} is not set for this environment '
                  f'(REQUIRES USER INPUT)"; missing=1; }}' for n in names]
        # Never `exit 0` here: GitLab runs all script lines in one shell, so it would end the job early.
        return "missing=0\n" + "\n".join(checks) + '\nif [ "$missing" -ne 0 ]; then exit 1; fi'

    def _deploy_job(self, st: Stage) -> dict[str, Any]:
        x = st.extra
        if x["target"] != "kubernetes":
            raise GenerationBlocked(f"Deployment target '{x['target']}' is not implemented for GitLab CI/CD.")
        job = self._base(st)
        rule: dict[str, Any] = {"if": self._default_push()}
        if st.approval_required:
            rule["when"] = "manual"
            job["manual_confirmation"] = (f"Deploy commit $CI_COMMIT_SHORT_SHA to {st.environment}? "
                                          "Confirm that required checks and approvals are complete.")
        job.update({
            "image": ALPINE,
            "environment": {"name": st.environment,
                            "deployment_tier": DEPLOYMENT_TIER[st.environment_tier or Tier.DEVELOPMENT]},
            "resource_group": st.environment,
            "interruptible": False,
            "dependencies": [],  # ordering still comes from stages; skip downloading earlier artifacts
            "rules": [rule],
        })
        job["before_script"] = ["apk add --no-cache kubectl curl"]
        script = [self._require_vars(st.variables),
                  'test -s "$KUBE_CONFIG" || { echo "KUBE_CONFIG (File-type variable) is not set"; exit 1; }',
                  'export KUBECONFIG="$KUBE_CONFIG"']
        for comp, name in x["images"].items():
            v = env_var_name(comp)
            script.append(f'kubectl -n "$K8S_NAMESPACE" set image "deployment/$K8S_DEPLOYMENT_{v}" '
                          f'"$K8S_CONTAINER_{v}=$CI_REGISTRY_IMAGE/{name}:$CI_COMMIT_SHA"')
            script.append(f'kubectl -n "$K8S_NAMESPACE" rollout status "deployment/$K8S_DEPLOYMENT_{v}" '
                          "--timeout=300s")
        script.append('curl --fail --silent --show-error --output /dev/null --max-time 10 '
                      '--retry 5 --retry-delay 10 --retry-all-errors "$HEALTHCHECK_URL"')
        job["script"] = script
        job["retry"] = 0  # deployments are never retried automatically
        job["timeout"] = f"{st.timeout_minutes} minutes"
        return job

    def _rollback_job(self, st: Stage) -> dict[str, Any]:
        job = self._base(st)
        job.update({"image": ALPINE, "rules": [{"if": self._default_push(), "when": "on_failure"}],
                    "interruptible": False})
        text = ("A job in this pipeline failed. If a deployment ran or was partially applied, roll back "
                "manually; no automatic rollback was performed. After approval, an authorised operator reverts the affected Deployment to its previous revision "
                "(namespace and name are the K8S_NAMESPACE and K8S_DEPLOYMENT_* variables), or re-runs the deploy "
                "job of the last successful pipeline. Database migrations, if any, are not reversed automatically.")
        job["script"] = [f"echo {json.dumps(text)}"]
        job["timeout"] = f"{st.timeout_minutes} minutes"
        return job

    def _notify_jobs(self, st: Stage) -> dict[str, dict]:
        jobs = {}
        for outcome, when in (("success", "on_success"), ("failure", "on_failure")):
            jobs[f"{st.id}-{outcome}"] = {
                "stage": "notify", "image": ALPINE, "interruptible": False,
                "rules": [{"if": self._default_push(), "when": when}],
                "before_script": ["apk add --no-cache curl jq"],
                "script": [
                    'if [ -z "$SLACK_WEBHOOK_URL" ]; then echo "SLACK_WEBHOOK_URL not configured; skipping."; '
                    'exit 0; fi',
                    f'payload=$(jq -n --arg t "$CI_PROJECT_PATH@$CI_COMMIT_REF_NAME pipeline {outcome}: '
                    '$CI_PIPELINE_URL" \'{text: $t}\')',
                    'curl --fail --silent --show-error --retry 3 -X POST -H "Content-Type: application/json" '
                    '--data "$payload" "$SLACK_WEBHOOK_URL"',
                ],
                "timeout": f"{st.timeout_minutes} minutes",
            }
        return jobs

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
                          message="GitLab CI configuration must be a YAML mapping.")]
        issues: list[Issue] = []
        if not any(is_job_key(k, v) for k, v in doc.items()) and "include" not in doc:
            issues.append(Issue(severity="error", category="structure", rule="no-jobs",
                                message="Configuration defines no jobs."))
        validator = jsonschema.Draft7Validator(schema())
        for err in sorted(validator.iter_errors(doc), key=lambda e: [str(p) for p in e.path]):
            loc = "/".join(str(p) for p in err.path) or "(root)"
            issues.append(Issue(severity="error", category="schema", rule="gitlab-ci-schema",
                                message=err.message[:300], location=loc))
        issues.append(Issue(severity="info", category="schema", rule="gitlab-lint-not-run",
                            message="Validated against GitLab's published CI JSON schema. Included templates and "
                                    "server-side rules are only resolved by GitLab's CI Lint, which was not run."))
        return issues

    # ------------------------------------------------------------------ mappings
    def map_secrets(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for r in plan.required:
            secret = r.kind == "secret"
            out.append(Mapping(
                name=r.name, provider_construct=f"${r.name}",
                details={"kind": r.kind, "scope": r.scope,
                         "configure_at": "Settings > CI/CD > Variables (environment scope: "
                                         f"{'*' if r.scope == 'repository' else r.scope})",
                         "protected": secret, "masked": secret and r.name != "KUBE_CONFIG",
                         "type": "File" if r.name == "KUBE_CONFIG" else "Variable",
                         "purpose": r.purpose, "used_by": r.used_by}))
        out.append(Mapping(name="CI_REGISTRY_PASSWORD / CI_JOB_TOKEN", provider_construct="$CI_REGISTRY_PASSWORD",
                           details={"kind": "secret", "scope": "automatic", "configure_at": "provided by GitLab",
                                    "purpose": "Short-lived job token; restrict it with the job token allowlist."}))
        return out

    def map_environments(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.environment, provider_construct="environment:name + deployment_tier",
                        details={"job": s.id, "tier": s.environment_tier.value if s.environment_tier else None,
                                 "resource_group": s.environment})
                for s in plan.stages if s.environment]

    def map_approvals(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.environment, provider_construct="when: manual (blocking) + manual_confirmation",
                        details={"job": s.id, "enforced_by": "pipeline YAML (manual job); approver restrictions "
                                 "need a protected environment (GitLab Premium)",
                                 "required": True, "branch_restriction": plan.requirements.default_branch})
                for s in plan.stages if s.environment and s.approval_required]

    def map_caching(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for s in plan.stages:
            if s.category in ("quality", "test", "build"):
                _, cache = self._cache(s)
                if cache:
                    out.append(Mapping(name=s.id, provider_construct="cache:key:files",
                                       details={"key_from": s.extra.get("lockfile"), "paths": cache["paths"]}))
        return out

    def map_artifacts(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for s in plan.stages:
            if s.reports:
                out.append(Mapping(name=s.id, provider_construct="artifacts:reports / artifacts:paths",
                                   details={"paths": s.reports, "expire_in": "2 weeks"}))
            if s.category == "build" and s.artifacts_out:
                out.append(Mapping(name=s.id, provider_construct="artifacts:paths",
                                   details={"paths": s.artifacts_out, "expire_in": "1 week"}))
            if s.category == "package":
                out.append(Mapping(name=s.id, provider_construct="GitLab Container Registry image",
                                   details={"ref": s.artifacts_out}))
        return out
