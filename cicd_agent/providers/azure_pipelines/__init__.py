"""Azure DevOps Pipelines adapter (implemented).

Design choices, all deliberate:
- Microsoft-hosted `ubuntu-24.04` agents (a pinned image, not ubuntu-latest).
  Runtimes come from the built-in tool installer tasks (NodeTool@0,
  UsePythonVersion@0, JavaToolInstaller@0 with the preinstalled JDK,
  UseDotNet@2); Docker, kubectl, curl and jq are preinstalled on the image.
- One `ci` stage holds every quality, test, build, security and image job, so a
  deploy stage that depends on `ci` waits for all of them.
- Secrets are never exposed implicitly: Azure only gives a step a secret that is
  mapped in that step's `env:`. Secret-using steps/stages run only for CI pushes
  (IndividualCI/BatchedCI) to the default branch, never for pull requests.
- Environment-scoped values live in one variable group per environment, named
  `<pipeline name>-<environment>` and linked only to that deploy stage.
- Production: an agentless ManualValidation@1 gate (self-approval disabled,
  rejects on timeout) must pass before the deployment job. Approvals and checks
  on the Azure DevOps environment remain the authoritative control and cannot be
  expressed in YAML; the validator reports that.
- Built-in tasks are pinned to their major version (the only form Azure accepts).
  Container images that are run (Trivy) are digest-pinned from image-pins.json.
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
from ..images import pin_image

HERE = Path(__file__).parent
VM_IMAGE = "ubuntu-24.04"
TRIVY = "aquasec/trivy:0.77.0"
CI_STAGE = "ci"
APPROVAL_TIMEOUT_MINUTES = 4320  # 3 days, then the gate rejects

CACHE_ENV = {
    "npm": ("npm_config_cache", ".cache/npm"),
    "yarn": ("YARN_CACHE_FOLDER", ".cache/yarn"),
    "pnpm": ("npm_config_store_dir", ".cache/pnpm-store"),
    "pip": ("PIP_CACHE_DIR", ".cache/pip"),
    "poetry": ("POETRY_CACHE_DIR", ".cache/pypoetry"),
    "gradle": ("GRADLE_USER_HOME", ".cache/gradle"),
    "dotnet": ("NUGET_PACKAGES", ".cache/nuget"),
}


class GenerationBlocked(ValueError):
    pass


@lru_cache
def schema() -> dict:
    return json.loads((HERE / "azure-pipelines.schema.json").read_text(encoding="utf-8-sig"))


@lru_cache
def _validator() -> jsonschema.Draft7Validator:
    """Document validator. Task steps are validated one by one (_task_validators) and stubbed out here, so the
    huge 'task' anyOf is replaced by a trivial shape that every other step alternative fails fast."""
    full = schema()
    defs = dict(full["definitions"])
    defs["task"] = {"type": "object", "required": ["task"], "properties": {"task": {"type": "string"}}}
    return jsonschema.Draft7Validator({**full, "definitions": defs})


@lru_cache
def _task_validators() -> dict[str, jsonschema.Draft7Validator]:
    """One validator per task (e.g. 'cache@2'): checking a step against all ~260 task signatures is slow."""
    full = schema()
    task = full["definitions"]["task"]
    base = {k: v for k, v in task.items() if k not in ("anyOf", "firstProperty")}
    out = {}
    for entry in task["anyOf"]:
        pat = entry.get("properties", {}).get("task", {}).get("pattern", "")
        m = re.fullmatch(r"\^(.+)\$", pat)
        if m:
            out[m.group(1).replace("\\", "").lower()] = jsonschema.Draft7Validator(
                {**base, "allOf": [entry], "definitions": full["definitions"]})
    return out


_STUB_STEP = {"checkout": "none"}


def _split_tasks(node: Any, path: tuple = ()) -> tuple[Any, list[tuple[tuple, dict]]]:
    """Copy of the document with task steps stubbed out, plus the task steps and their paths."""
    found: list[tuple[tuple, dict]] = []

    def walk(n: Any, p: tuple) -> Any:
        if isinstance(n, dict):
            if isinstance(n.get("task"), str) and p and p[-2:-1] == ("steps",):
                found.append((p, n))
                return dict(_STUB_STEP)
            return {k: walk(v, p + (k,)) for k, v in n.items()}
        if isinstance(n, list):
            return [walk(v, p + (i,)) for i, v in enumerate(n)]
        return n
    return walk(node, path), found


def ident(stage_id: str) -> str:
    """Azure stage/job names allow [A-Za-z0-9_] only."""
    s = re.sub(r"[^A-Za-z0-9_]", "_", stage_id)
    return s if s[0].isalpha() or s[0] == "_" else f"_{s}"


def push_condition(branch: str) -> str:
    return (f"eq(variables['Build.SourceBranch'], 'refs/heads/{branch}'), "
            "in(variables['Build.Reason'], 'IndividualCI', 'BatchedCI')")


def _numeric(v: str | None) -> bool:
    return bool(v) and bool(re.fullmatch(r"\d+(\.\d+){0,2}(\.x)?", v or ""))


def _secret_guard(name: str, *, optional: bool = False) -> str:
    """An unmapped/undefined Azure secret arrives as the literal text `$(NAME)`; treat that as unset."""
    action = (f'echo "{name} is not configured; skipping."; exit 0' if optional else
              f'echo "Secret {name} is not set (REQUIRES USER INPUT)"; exit 1')
    return f'case "${{{name}:-}}" in ""|"$("*) {action};; esac'


class AzurePipelinesProvider(PipelineProvider):
    id = "azure-pipelines"
    display_name = "Azure DevOps Pipelines"

    def output_path(self, plan: PipelinePlan) -> str:
        return "azure-pipelines.yml"

    def group_name(self, plan: PipelinePlan, environment: str) -> str:
        return f"{plan.requirements.pipeline_name}-{environment}"

    # ------------------------------------------------------------------ generation
    def generate_pipeline(self, plan: PipelinePlan, profile: RepoProfile) -> GeneratedPipeline:
        if plan.blocking_issues:
            raise GenerationBlocked("; ".join(plan.blocking_issues))
        req = plan.requirements
        self._branch = req.default_branch
        self._profile = profile
        self._plan = plan
        ids = {s.id: ident(s.id) for s in plan.stages}

        ci_jobs: list[dict[str, Any]] = []
        for st in plan.stages:
            if st.category in ("quality", "test", "build"):
                ci_jobs.append(self._component_job(st, ids))
            elif st.category == "security":
                ci_jobs.append(self._audit_job(st))
            elif st.category == "package":
                ci_jobs.append(self._image_job(st, ids))

        doc: dict[str, Any] = {
            "name": "$(Date:yyyyMMdd)$(Rev:.r)",
            "trigger": {"batch": True, "branches": {"include": [self._branch]}},
            "pr": {"branches": {"include": [self._branch]}},
            "pool": {"vmImage": VM_IMAGE},
            "stages": [{"stage": CI_STAGE, "displayName": "Build, test and scan", "jobs": ci_jobs}],
        }
        deploy_stage_ids: list[str] = []
        for st in plan.stages:
            if st.category == "deploy":
                stage = self._deploy_stage(st, deploy_stage_ids[-1] if deploy_stage_ids else None)
                doc["stages"].append(stage)
                deploy_stage_ids.append(stage["stage"])
        all_stage_ids = [CI_STAGE] + deploy_stage_ids
        for st in plan.stages:
            if st.category == "verify":
                doc["stages"].append(self._rollback_stage(st, deploy_stage_ids))
        for st in plan.stages:
            if st.category == "notify":
                doc["stages"] += self._notify_stages(st, all_stage_ids)
        content = self._header(plan) + dump(doc)
        return GeneratedPipeline(provider=self.id, path=self.output_path(plan), content=content, plan=plan,
                                 generator_version=__version__)

    def _header(self, plan: PipelinePlan) -> str:
        b = plan.requirements.default_branch
        lines = [
            f"# Generated by cicd-agent {__version__} (Azure DevOps Pipelines adapter).",
            "# CANDIDATE FILE: review before committing. This pipeline has NOT been executed.",
            f"# REQUIRED: protect '{b}' with a branch policy. For Azure Repos, add a build-validation policy "
            "(the 'pr' trigger below only applies to GitHub/Bitbucket repositories).",
            "# Keep 'Make secrets available to builds of forks' disabled.",
        ]
        envs = [s for s in plan.stages if s.category == "deploy"]
        if envs:
            lines.append("# REQUIRED Azure DevOps environments (Pipelines > Environments); add an 'Exclusive lock' "
                         "check to each, and an 'Approvals' check to:")
            lines.append("#   " + ", ".join(s.environment for s in envs if s.approval_required) or "#   (none)")
            lines.append("# REQUIRED variable groups (Pipelines > Library), one per environment, authorised for "
                         "this pipeline only:")
            for s in envs:
                names = [f"{n} (secret)" for n in s.secrets] + list(s.variables)
                lines.append(f"#   {self.group_name(plan, s.environment)}: {', '.join(names)}")
        repo_level = [r for r in plan.required if r.scope == "repository"]
        if repo_level:
            lines.append("# REQUIRED pipeline variables (Edit > Variables; REQUIRES USER INPUT, no values stored here):")
            for r in repo_level:
                lines.append(f"#   {r.name}  [{'secret' if r.kind == 'secret' else 'plain'}]")
        return "\n".join(lines) + "\n"

    def _push(self) -> str:
        return push_condition(self._branch)

    # ------------------------------------------------------------------ tool setup
    def _version(self, st: Stage) -> str:
        v = st.extra.get("runtime_version")
        if not _numeric(v):
            return f"$({st.extra['runtime_version_var']})"
        return v

    def _setup_steps(self, st: Stage) -> list[dict[str, Any]]:
        v = self._version(st)
        eco = st.ecosystem
        if eco == "node":
            spec = v if v.startswith("$(") or v.endswith(".x") or v.count(".") == 2 else f"{v}.x"
            return [{"task": "NodeTool@0", "displayName": f"Use Node.js {spec}", "inputs": {"versionSpec": spec}}]
        if eco == "python":
            return [{"task": "UsePythonVersion@0", "displayName": f"Use Python {v}", "inputs": {"versionSpec": v}}]
        if eco == "java":
            return [{"task": "JavaToolInstaller@0", "displayName": f"Use JDK {v} (preinstalled)",
                     "inputs": {"versionSpec": v.removesuffix(".x"), "jdkArchitectureOption": "x64",
                                "jdkSourceOption": "PreInstalled"}}]
        if eco == "dotnet":
            spec = v if v.startswith("$(") or v.endswith(".x") or v.count(".") == 2 else f"{v}.x"
            return [{"task": "UseDotNet@2", "displayName": f"Use .NET SDK {spec}",
                     "inputs": {"packageType": "sdk", "version": spec}}]
        raise ValueError(eco)

    def _pm_setup(self, st: Stage) -> list[dict[str, Any]]:
        pm = st.extra.get("package_manager")
        if pm == "pnpm":
            if self._declares_package_manager(st.extra.get("component_path", ".")):
                return [self._bash("corepack enable", ".", "Enable corepack (pnpm)")]
            return [self._bash('npm install -g "pnpm@${PNPM_VERSION}"', ".", "Install pnpm")]
        if pm == "poetry":
            return [self._bash("python -m pip install poetry", ".", "Install Poetry")]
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

    def _cache(self, st: Stage) -> tuple[dict[str, str], dict[str, Any] | None]:
        pm, lock = st.extra.get("package_manager"), st.extra.get("lockfile")
        variables: dict[str, str] = {}
        if pm == "maven":
            path = "$(Pipeline.Workspace)/.cache/m2"
            variables["MAVEN_OPTS"] = f"-Dmaven.repo.local={path}"
        elif pm in CACHE_ENV:
            var, rel = CACHE_ENV[pm]
            path = f"$(Pipeline.Workspace)/{rel}"
            variables[var] = path
            if pm == "poetry":
                variables["PIP_CACHE_DIR"] = "$(Pipeline.Workspace)/.cache/pip"
        else:
            return variables, None
        if not lock:
            return variables, None  # no lockfile: no stable cache key
        # Quoted segments are literals; the unquoted lockfile segment is hashed (it must exist).
        key_prefix = f'"{pm}" | "$(Agent.OS)" | "{st.component or "deps"}"'
        return variables, {"task": "Cache@2", "displayName": "Cache dependencies",
                           "inputs": {"key": f"{key_prefix} | {lock}", "restoreKeys": key_prefix, "path": path}}

    @staticmethod
    def _wd(wd: str) -> str:
        return "$(System.DefaultWorkingDirectory)" + ("" if wd in (".", "") else f"/{wd}")

    def _bash(self, cmd: str, wd: str, name: str | None = None) -> dict[str, Any]:
        step: dict[str, Any] = {"bash": cmd, "displayName": name or cmd[:80]}
        if wd not in (".", ""):
            step["workingDirectory"] = self._wd(wd)
        return step

    @staticmethod
    def _checkout() -> dict[str, Any]:
        # persistCredentials defaults to false: the job's OAuth token is not left in .git/config.
        return {"checkout": "self", "fetchDepth": "1"}

    # ------------------------------------------------------------------ CI jobs
    def _needs(self, st: Stage, ids: dict[str, str]) -> list[str]:
        return [ids[n] for n in st.needs if n in ids]

    def _component_job(self, st: Stage, ids: dict[str, str]) -> dict[str, Any]:
        x = st.extra
        job: dict[str, Any] = {"job": ident(st.id), "displayName": st.name}
        needs = self._needs(st, ids)
        if needs:
            job["dependsOn"] = needs
        job["timeoutInMinutes"] = st.timeout_minutes
        variables, cache = self._cache(st)
        if variables:
            job["variables"] = variables
        steps = [self._checkout()] + self._setup_steps(st)
        if cache:
            steps.append(cache)
        steps += self._pm_setup(st)
        steps.append(self._bash(x["install"], x["install_dir"], "Install dependencies"))
        steps += [self._bash(c.run, c.working_dir) for c in st.commands]
        for r in st.reports:
            if r.endswith(".xml"):
                steps.append(self._test_results("JUnit", r))
            elif r.rstrip("/").endswith(("surefire-reports", "test-results/test")):
                steps.append(self._test_results("JUnit", r.rstrip("/") + "/TEST-*.xml"))
            elif r.rstrip("/").endswith("TestResults"):
                steps.append(self._test_results("VSTest", r.rstrip("/") + "/**/*.trx"))
            else:
                steps.append({"task": "PublishPipelineArtifact@1", "displayName": f"Publish {r}",
                              "condition": "succeededOrFailed()",
                              "inputs": {"targetPath": self._wd(r.rstrip("/")), "artifact": f"{ident(st.id)}_report"}})
        if st.category == "build" and st.artifacts_out:
            target = st.artifacts_out[0]
            if "*" in target:
                target = target.rsplit("/", 1)[0]
            steps.append({"task": "PublishPipelineArtifact@1", "displayName": "Publish build output",
                          "inputs": {"targetPath": self._wd(target), "artifact": f"{ident(st.id)}_output"}})
        job["steps"] = steps
        return job

    @staticmethod
    def _test_results(fmt: str, files: str) -> dict[str, Any]:
        return {"task": "PublishTestResults@2", "displayName": "Publish test results",
                "condition": "succeededOrFailed()",
                "inputs": {"testResultsFormat": fmt, "testResultsFiles": files, "failTaskOnMissingResultsFile": False}}

    def _audit_job(self, st: Stage) -> dict[str, Any]:
        steps = [self._checkout()] + self._setup_steps(st)
        for c in st.commands:
            if c.run.startswith("pipx run "):
                steps.append(self._bash("python -m pip install pip-audit", ".", "Install pip-audit"))
                steps.append(self._bash(c.run.replace("pipx run ", "", 1), c.working_dir))
            else:
                steps.append(self._bash(c.run, c.working_dir))
        return {"job": ident(st.id), "displayName": st.name, "timeoutInMinutes": st.timeout_minutes,
                "steps": steps}

    def _image_job(self, st: Stage, ids: dict[str, str]) -> dict[str, Any]:
        x = st.extra
        name = x["image_name"]
        local = f'{name}:"$BUILD_SOURCEVERSION"'
        steps: list[dict[str, Any]] = [self._checkout()]
        if x.get("needs_build_artifact"):
            build_id = next(n for n in st.needs if n.endswith("-build"))
            dest = st.artifacts_in[0].rsplit("/", 1)[0] if st.artifacts_in else "."
            steps.append({"task": "DownloadPipelineArtifact@2", "displayName": "Download build output",
                          "inputs": {"artifactName": f"{ident(build_id)}_output",
                                     "targetPath": self._wd(dest)}})
        steps.append(self._bash(f'docker build --pull -f {x["dockerfile"]} -t {local} {x["context"]}', ".",
                                "Build image"))
        if x.get("container_scan"):
            steps.append(self._bash(
                f"docker run --rm -v /var/run/docker.sock:/var/run/docker.sock {pin_image(TRIVY)} image "
                f"--exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed --no-progress {local}",
                ".", "Scan image (Trivy, fail on HIGH/CRITICAL)"))
        push = "\n".join([
            "set -euo pipefail",
            'test -n "${ACR_LOGIN_SERVER:-}" || { echo "ACR_LOGIN_SERVER is not set (REQUIRES USER INPUT)"; exit 1; }',
            'test -n "${ACR_USERNAME:-}" || { echo "ACR_USERNAME is not set (REQUIRES USER INPUT)"; exit 1; }',
            _secret_guard("ACR_PASSWORD"),
            f'IMAGE="$ACR_LOGIN_SERVER/{name}:$BUILD_SOURCEVERSION"',
            'printf \'%s\' "$ACR_PASSWORD" | docker login "$ACR_LOGIN_SERVER" -u "$ACR_USERNAME" --password-stdin',
            f'docker tag {local} "$IMAGE"',
            'docker push "$IMAGE"',
            'docker logout "$ACR_LOGIN_SERVER"',
        ])
        steps.append({"bash": push, "displayName": "Push image (default branch only)",
                      "condition": f"and(succeeded(), {self._push()})",
                      "env": {"ACR_PASSWORD": "$(ACR_PASSWORD)"}})
        job: dict[str, Any] = {"job": ident(st.id), "displayName": st.name}
        needs = self._needs(st, ids)
        if needs:
            job["dependsOn"] = needs
        job["timeoutInMinutes"] = st.timeout_minutes
        job["steps"] = steps
        return job

    # ------------------------------------------------------------------ deployment
    def _deploy_stage(self, st: Stage, prev: str | None) -> dict[str, Any]:
        x = st.extra
        if x["target"] != "kubernetes":
            raise GenerationBlocked(f"Deployment target '{x['target']}' is not implemented for Azure Pipelines.")
        sid = ident(st.id)
        jobs: list[dict[str, Any]] = []
        deploy: dict[str, Any] = {"deployment": sid, "displayName": st.name, "environment": st.environment,
                                  "timeoutInMinutes": st.timeout_minutes}
        if st.approval_required:
            gate = f"approve_{ident(st.environment)}"
            jobs.append({
                "job": gate, "displayName": f"Approve deployment to {st.environment}", "pool": "server",
                "timeoutInMinutes": APPROVAL_TIMEOUT_MINUTES,
                "steps": [{"task": "ManualValidation@1", "displayName": "Manual approval",
                           "inputs": {"notifyUsers": "$(MANUAL_APPROVERS)", "approvers": "$(MANUAL_APPROVERS)",
                                      "allowApproversToApproveTheirOwnRuns": False,
                                      "instructions": f"Deploy commit $(Build.SourceVersion) to {st.environment}? "
                                                      "Confirm that required checks and approvals are complete.",
                                      "onTimeout": "reject"}}]})
            deploy["dependsOn"] = gate
        plain = [v for v in st.variables if v != "MANUAL_APPROVERS"]
        script = ["set -euo pipefail", "missing=0"]
        script += [f'test -n "${{{n}:-}}" || {{ echo "Variable {n} is not set in variable group '
                   f'{self.group_name(self._plan, st.environment)} (REQUIRES USER INPUT)"; missing=1; }}'
                   for n in plain]
        script.append('test -n "${ACR_LOGIN_SERVER:-}" || { echo "ACR_LOGIN_SERVER is not set"; missing=1; }')
        script.append('if [ "$missing" -ne 0 ]; then exit 1; fi')
        script.append(_secret_guard("KUBE_CONFIG"))
        script += ["umask 077", 'KUBECONFIG="$AGENT_TEMPDIRECTORY/kubeconfig"',
                   'printf \'%s\' "$KUBE_CONFIG" | base64 -d > "$KUBECONFIG"', "export KUBECONFIG"]
        for comp, name in x["images"].items():
            v = env_var_name(comp)
            script.append(f'kubectl -n "$K8S_NAMESPACE" set image "deployment/$K8S_DEPLOYMENT_{v}" '
                          f'"$K8S_CONTAINER_{v}=$ACR_LOGIN_SERVER/{name}:$BUILD_SOURCEVERSION"')
            script.append(f'kubectl -n "$K8S_NAMESPACE" rollout status "deployment/$K8S_DEPLOYMENT_{v}" '
                          "--timeout=300s")
        script.append('curl --fail --silent --show-error --output /dev/null --max-time 10 '
                      '--retry 5 --retry-delay 10 --retry-all-errors "$HEALTHCHECK_URL"')
        script.append('rm -f "$KUBECONFIG"')
        deploy["strategy"] = {"runOnce": {"deploy": {"steps": [
            {"download": "none"},
            {"bash": "\n".join(script), "displayName": "Rolling deploy and health check",
             "env": {s: f"$({s})" for s in st.secrets}},
        ]}}}
        jobs.append(deploy)
        return {
            "stage": sid, "displayName": st.name,
            "dependsOn": [CI_STAGE] + ([prev] if prev else []),
            "condition": f"and(succeeded(), {self._push()})",
            "lockBehavior": "sequential",
            "variables": [{"group": self.group_name(self._plan, st.environment)}],
            "jobs": jobs,
        }

    def _rollback_stage(self, st: Stage, deploy_stage_ids: list[str]) -> dict[str, Any]:
        text = ("A deployment stage failed. No automatic rollback was performed. After approval, an authorised "
                "operator reverts the affected Deployment to its previous revision (namespace and name are the "
                "K8S_NAMESPACE and K8S_DEPLOYMENT_* variables of that environment's variable group), or re-runs "
                "the deploy stage of the last successful run. Database migrations, if any, are not reversed "
                "automatically.")
        return {"stage": ident(st.id), "displayName": st.name, "dependsOn": deploy_stage_ids,
                "condition": f"and(failed(), {self._push()})",
                "jobs": [{"job": "guidance", "displayName": "Publish rollback guidance",
                          "timeoutInMinutes": st.timeout_minutes,
                          "steps": [{"checkout": "none"},
                                    {"bash": f"echo {json.dumps(text)}", "displayName": "Rollback guidance"}]}]}

    def _notify_stages(self, st: Stage, depends: list[str]) -> list[dict[str, Any]]:
        out = []
        for outcome, status in (("success", "succeeded()"), ("failure", "failed()")):
            script = "\n".join([
                "set -euo pipefail",
                _secret_guard("SLACK_WEBHOOK_URL", optional=True),
                'url="${SYSTEM_COLLECTIONURI}${SYSTEM_TEAMPROJECT}/_build/results?buildId=${BUILD_BUILDID}"',
                f'payload=$(jq -n --arg t "$BUILD_REPOSITORY_NAME@$BUILD_SOURCEBRANCHNAME pipeline {outcome}: '
                '$url" \'{text: $t}\')',
                'curl --fail --silent --show-error --retry 3 -X POST -H "Content-Type: application/json" '
                '--data "$payload" "$SLACK_WEBHOOK_URL"',
            ])
            out.append({"stage": f"{ident(st.id)}_{outcome}", "displayName": f"Slack notification ({outcome})",
                        "dependsOn": depends, "condition": f"and({status}, {self._push()})",
                        "jobs": [{"job": "notify", "timeoutInMinutes": st.timeout_minutes,
                                  "steps": [{"checkout": "none"},
                                            {"bash": script, "displayName": f"Notify Slack ({outcome})",
                                             "env": {"SLACK_WEBHOOK_URL": "$(SLACK_WEBHOOK_URL)"}}]}]})
        return out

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
                          message="Azure Pipelines configuration must be a YAML mapping.")]
        issues: list[Issue] = []
        if not any(k in doc for k in ("stages", "jobs", "steps", "extends")):
            issues.append(Issue(severity="error", category="structure", rule="no-jobs",
                                message="Pipeline defines no stages, jobs or steps."))
        stubbed, tasks = _split_tasks(_as_azure_parses(doc))
        for err in _validator().iter_errors(stubbed):
            for leaf in _deepest(err):
                loc = "/".join(str(p) for p in leaf.absolute_path) or "(root)"
                issues.append(Issue(severity="error", category="schema", rule="azure-pipelines-schema",
                                    message=leaf.message[:300], location=loc))
        validators = _task_validators()
        for path, step in tasks:
            name = step["task"].lower()
            where = "/".join(str(p) for p in path)
            v = validators.get(name)
            if v is None:
                issues.append(Issue(severity="warning", category="schema", rule="unknown-task",
                                    message=f"Task '{step['task']}' is not a built-in task in the published schema "
                                            "(marketplace extension or typo); its inputs were not checked.",
                                    location=where))
                continue
            for err in v.iter_errors(step):
                for leaf in _deepest(err):
                    loc = "/".join(str(p) for p in path + tuple(leaf.absolute_path))
                    issues.append(Issue(severity="error", category="schema", rule="azure-pipelines-schema",
                                        message=leaf.message[:300], location=loc))
        issues.append(Issue(severity="info", category="schema", rule="azure-validation-not-run",
                            message="Validated against Microsoft's published Azure Pipelines YAML schema "
                                    "(azure-pipelines-vscode). Templates, expressions and resource authorisation "
                                    "are only resolved by Azure DevOps (e.g. the 'Validate' action in the "
                                    "pipeline editor), which was not run."))
        return issues

    # ------------------------------------------------------------------ mappings
    def map_secrets(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for r in plan.required:
            env_scoped = r.scope != "repository"
            where = (f"Pipelines > Library > variable group '{self.group_name(plan, r.scope)}'" if env_scoped
                     else "Pipeline > Edit > Variables")
            details: dict[str, Any] = {"kind": r.kind, "scope": r.scope, "configure_at": where,
                                       "secret": r.kind == "secret", "purpose": r.purpose, "used_by": r.used_by}
            if r.name == "KUBE_CONFIG":
                details["format"] = "base64-encoded kubeconfig (single line), e.g. base64 -w0 kubeconfig"
            construct = f"$({r.name})" + (" mapped via step env:" if r.kind == "secret" else "")
            out.append(Mapping(name=r.name, provider_construct=construct, details=details))
        return out

    def map_environments(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.environment, provider_construct="deployment job environment + variable group",
                        details={"stage": ident(s.id), "tier": s.environment_tier.value if s.environment_tier else None,
                                 "variable_group": self.group_name(plan, s.environment),
                                 "serialised_by": "lockBehavior: sequential + Exclusive lock check"})
                for s in plan.stages if s.environment]

    def map_approvals(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.environment, provider_construct="ManualValidation@1 (agentless job) + environment "
                                                               "Approvals check",
                        details={"stage": ident(s.id), "approvers_variable": "MANUAL_APPROVERS",
                                 "self_approval": False, "on_timeout": "reject",
                                 "enforced_by": "pipeline YAML gate; the environment Approvals check (configured in "
                                                "Azure DevOps) is authoritative",
                                 "required": True, "branch_restriction": plan.requirements.default_branch})
                for s in plan.stages if s.environment and s.approval_required]

    def map_caching(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for s in plan.stages:
            if s.category in ("quality", "test", "build"):
                _, cache = self._cache(s)
                if cache:
                    out.append(Mapping(name=s.id, provider_construct="Cache@2",
                                       details={"key_from": s.extra.get("lockfile"), "path": cache["inputs"]["path"]}))
        return out

    def map_artifacts(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for s in plan.stages:
            if s.reports:
                out.append(Mapping(name=s.id, provider_construct="PublishTestResults@2 / PublishPipelineArtifact@1",
                                   details={"paths": s.reports}))
            if s.category == "build" and s.artifacts_out:
                out.append(Mapping(name=s.id, provider_construct="PublishPipelineArtifact@1",
                                   details={"paths": s.artifacts_out, "artifact": f"{ident(s.id)}_output"}))
            if s.category == "package":
                out.append(Mapping(name=s.id, provider_construct="Azure Container Registry image",
                                   details={"ref": s.artifacts_out}))
        return out


def _as_azure_parses(node: Any, in_inputs: bool = False) -> Any:
    """Azure's YAML parser reads scalars as strings (the schema is written that way); task inputs are typed."""
    if isinstance(node, dict):
        return {k: _as_azure_parses(v, in_inputs or k == "inputs") for k, v in node.items()}
    if isinstance(node, list):
        return [_as_azure_parses(v, in_inputs) for v in node]
    if in_inputs:
        return node
    if isinstance(node, bool):
        return "true" if node else "false"
    if isinstance(node, (int, float)):
        return str(node)
    return node


def _depth(e: jsonschema.ValidationError) -> int:
    return max([len(e.absolute_path)] + [_depth(c) for c in e.context])


def _deepest(err: jsonschema.ValidationError) -> list[jsonschema.ValidationError]:
    """The schema is mostly anyOf/oneOf. At each one, follow the alternative that matched furthest into the
    document (the one the author meant) and report all of its errors, not the root mismatch."""
    if err.validator in ("anyOf", "oneOf") and err.context:
        groups: dict[Any, list[jsonschema.ValidationError]] = {}
        for c in err.context:
            groups.setdefault(c.relative_schema_path[0], []).append(c)
        best = max(groups.values(), key=lambda g: (max(_depth(c) for c in g), -len(g)))
        out: list[jsonschema.ValidationError] = []
        for c in best:
            out += _deepest(c)
        # "task does not match ^OtherTask@N$" style noise
        out = [e for e in out if not (e.validator == "pattern" and list(e.absolute_path)[-1:] == ["task"])] or out
        return out[:5]
    return [err]
