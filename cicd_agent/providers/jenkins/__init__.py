"""Jenkins adapter (implemented): a declarative `Jenkinsfile`.

Design choices, all deliberate:
- Multibranch Pipeline job: `branch '<default>'` plus `not { changeRequest() }`
  identify default-branch builds; everything that touches a credential, the
  registry or a cluster is gated that way (with `beforeAgent true`).
- `agent none` at the top: build and test stages run in official,
  digest-pinned container images (Docker Pipeline plugin) as the Jenkins user.
  HOME, caches and Python virtualenvs live in the workspace's @tmp directory, so
  nothing needs root and the checkout stays clean. Image and deploy stages run on
  `agent any` (Docker, kubectl, curl and jq on the agent).
- Stages run in phases (quality -> tests -> security -> build -> package ->
  deployments); components run in parallel inside a phase. A later phase only
  starts when every earlier stage passed, so deployments wait for every gate.
- Secrets are Jenkins credentials bound with `withCredentials` around the few
  commands that need them, in single-quoted (non-interpolated) `sh` scripts.
  Credential IDs follow `<pipeline>-[<environment>-]<name>`; plain
  per-environment values are environment variables suffixed `_<ENVIRONMENT>`.
- Production waits for an `input` step in a stage without an agent (no
  executor is held), restricted to MANUAL_APPROVERS_<ENV>, with a 3-day timeout.
"""

from __future__ import annotations

import json
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ... import __version__
from ...model import RepoProfile
from ...plan import PipelinePlan, SecretRequirement, Stage
from ...planner import env_var_name, slug
from ..base import GeneratedPipeline, Issue, Mapping, PipelineProvider
from ..images import pin_image, runtime_image
from .groovy import GroovyParseError, Node, parse, q, q3

TRIVY = "aquasec/trivy:0.77.0"
APPROVAL_TIMEOUT_DAYS = 3
CI_TMP = 'CI_TMP="${WORKSPACE_TMP:-${WORKSPACE}@tmp}"'

CACHE_ENV = {
    "npm": [("npm_config_cache", "$CI_TMP/cache/npm")],
    "yarn": [("YARN_CACHE_FOLDER", "$CI_TMP/cache/yarn")],
    "pnpm": [("npm_config_store_dir", "$CI_TMP/cache/pnpm-store")],
    "pip": [("PIP_CACHE_DIR", "$CI_TMP/cache/pip")],
    "poetry": [("POETRY_CACHE_DIR", "$CI_TMP/cache/pypoetry"), ("POETRY_VIRTUALENVS_CREATE", "false"),
               ("PIP_CACHE_DIR", "$CI_TMP/cache/pip")],
    "maven": [("MAVEN_OPTS", "-Dmaven.repo.local=$CI_TMP/cache/m2")],
    "gradle": [("GRADLE_USER_HOME", "$CI_TMP/cache/gradle")],
    "dotnet": [("NUGET_PACKAGES", "$CI_TMP/cache/nuget"), ("DOTNET_CLI_HOME", "$HOME")],
}
PHASES = [("quality", "Quality"), ("test", "Tests"), ("security", "Security"), ("build", "Build"),
          ("e2e", "End-to-end tests"), ("package", "Container images")]


class GenerationBlocked(ValueError):
    pass


def _numeric(v: str | None) -> bool:
    return bool(v) and bool(re.fullmatch(r"\d+(\.\d+){0,2}(\.x)?", v or ""))


def credential_id(plan: PipelinePlan, r: SecretRequirement) -> str:
    base = plan.requirements.pipeline_name
    name = r.name.lower().replace("_", "-")
    return f"{base}-{name}" if r.scope == "repository" else f"{base}-{slug(r.scope)}-{name}"


def env_variable(r: SecretRequirement) -> str:
    return r.name if r.scope == "repository" else f"{r.name}_{env_var_name(r.scope)}"


def jenkins_names(plan: PipelinePlan) -> tuple[set[str], set[str]]:
    """(credential IDs, environment variable names) the generated Jenkinsfile expects."""
    creds = {credential_id(plan, r) for r in plan.required if r.kind == "secret"}
    variables = {env_variable(r) for r in plan.required if r.kind != "secret"}
    return creds, variables


class _W:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.depth = 0

    def __call__(self, text: str = "") -> None:
        self.lines.append(("    " * self.depth + text) if text else "")

    @contextmanager
    def block(self, head: str) -> Iterator[None]:
        self(f"{head} {{")
        self.depth += 1
        yield
        self.depth -= 1
        self("}")


class JenkinsProvider(PipelineProvider):
    id = "jenkins"
    display_name = "Jenkins"

    def output_path(self, plan: PipelinePlan) -> str:
        return "Jenkinsfile"

    # ------------------------------------------------------------------ generation
    def generate_pipeline(self, plan: PipelinePlan, profile: RepoProfile) -> GeneratedPipeline:
        if plan.blocking_issues:
            raise GenerationBlocked("; ".join(plan.blocking_issues))
        self._plan, self._profile = plan, profile
        self._branch = plan.requirements.default_branch
        self._req = {(r.name, r.scope): r for r in plan.required}
        w = _W()
        for line in self._header(plan):
            w(line)
        with w.block("pipeline"):
            w("agent none")
            with w.block("options"):
                w("disableConcurrentBuilds()")
                w("skipStagesAfterUnstable()")
                w("buildDiscarder(logRotator(numToKeepStr: '50'))")
            with w.block("stages"):
                for cat, title in PHASES:
                    group = [s for s in plan.stages if self._phase(s) == cat]
                    if not group:
                        continue
                    if len(group) == 1:
                        self._stage(w, group[0])
                    else:
                        with w.block(f"stage({q(title)})"):
                            w("failFast true")
                            with w.block("parallel"):
                                for st in group:
                                    self._stage(w, st)
                for st in plan.stages:
                    if st.category == "deploy":
                        self._deploy(w, st)
            self._post(w, plan)
        content = "\n".join(w.lines) + "\n"
        return GeneratedPipeline(provider=self.id, path=self.output_path(plan), content=content, plan=plan,
                                 generator_version=__version__)

    def _header(self, plan: PipelinePlan) -> list[str]:
        lines = [
            f"// Generated by cicd-agent {__version__} (Jenkins adapter, declarative pipeline).",
            "// CANDIDATE FILE: review before committing. This pipeline has NOT been executed.",
            f"// REQUIRED: a Multibranch Pipeline job; protect '{plan.requirements.default_branch}' in the SCM and do "
            "not let untrusted forks change this Jenkinsfile.",
            "// REQUIRED plugins: Pipeline, Docker Pipeline, Credentials Binding, JUnit, Pipeline: Input Step.",
        ]
        creds = [r for r in plan.required if r.kind == "secret"]
        if creds:
            lines.append("// REQUIRED credentials (folder-scoped, REQUIRES USER INPUT, no values stored here):")
            for r in creds:
                lines.append(f"//   {credential_id(plan, r)}  [{self._cred_kind(r)}] {r.name} ({r.scope})")
        plain = [r for r in plan.required if r.kind != "secret"]
        if plain:
            lines.append("// REQUIRED environment variables (folder or global properties, REQUIRES USER INPUT):")
            for r in plain:
                lines.append(f"//   {env_variable(r)}  ({r.scope})")
        return lines

    @staticmethod
    def _cred_kind(r: SecretRequirement) -> str:
        if r.name == "KUBE_CONFIG":
            return "Secret file"
        if r.name == "REGISTRY_CREDENTIALS":
            return "Username with password"
        return "Secret text"

    @staticmethod
    def _phase(st: Stage) -> str | None:
        if st.category == "test" and st.id.endswith("-e2e-tests"):
            return "e2e"
        return st.category if st.category in ("quality", "test", "security", "build", "package") else None

    def _restrict(self, w: _W) -> None:
        with w.block("when"):
            w("beforeAgent true")
            with w.block("allOf"):
                w(f"branch {q(self._branch)}")
                with w.block("not"):
                    w("changeRequest()")

    @staticmethod
    def _timeout(w: _W, minutes: int, unit: str = "MINUTES") -> None:
        with w.block("options"):
            w(f"timeout(time: {minutes}, unit: {q(unit)})")

    # ------------------------------------------------------------------ build / test stages
    def _image(self, st: Stage) -> str:
        x = st.extra
        v = x.get("runtime_version")
        variable = not _numeric(v)
        if variable:
            v = "${env.%s}" % x["runtime_version_var"]
        root = Path(self._profile.root) / x.get("component_path", ".")
        wrapper = (x.get("install") or "").startswith("./") or (root / "mvnw").exists() or (root / "gradlew").exists()
        ref = runtime_image(st.ecosystem, v, x.get("package_manager"), wrapper)
        return f'"{ref}"' if variable else q(pin_image(ref))

    def _venv(self, st: Stage) -> str:
        return f'$CI_TMP/venv/{slug(st.component or "app")}'

    def _preamble(self, st: Stage) -> list[str]:
        lines = ["set -eu", CI_TMP, 'export HOME="$CI_TMP/home"', 'mkdir -p "$HOME"']
        for var, val in CACHE_ENV.get(st.extra.get("package_manager") or "", []):
            lines.append(f'export {var}="{val}"')
        if st.ecosystem == "python":
            lines.append(f'. "{self._venv(st)}/bin/activate"')
        return lines

    def _sh(self, w: _W, st: Stage, cmd: str, wd: str, label: str | None = None) -> None:
        script = "\n".join(self._preamble(st) + [cmd])
        line = f"sh label: {q(label or cmd[:80])}, script: {q3(script)}"
        if wd not in (".", ""):
            with w.block(f"dir({q(wd)})"):
                w(line)
        else:
            w(line)

    def _setup(self, w: _W, st: Stage) -> None:
        if st.ecosystem == "python":
            pre = [p for p in self._preamble(st) if not p.startswith(". ")]
            w(f"sh label: 'Create virtualenv', script: {q3(chr(10).join(pre + [f'python -m venv --clear \"{self._venv(st)}\"']))}")
        pm = st.extra.get("package_manager")
        if pm == "poetry":
            self._sh(w, st, "python -m pip install poetry", ".", "Install Poetry")

    def _command(self, st: Stage, cmd: str) -> str:
        if st.extra.get("package_manager") == "pnpm" and cmd.startswith("pnpm "):
            if self._declares_package_manager(st.extra.get("component_path", ".")):
                return "corepack " + cmd  # no global install (no root): corepack runs the declared pnpm
            return 'npx --yes "pnpm@${PNPM_VERSION}" ' + cmd[len("pnpm "):]
        return cmd

    def _declares_package_manager(self, comp_path: str) -> bool:
        root = Path(self._profile.root)
        for p in (root / comp_path / "package.json", root / "package.json"):
            try:
                if json.loads(p.read_text(encoding="utf-8")).get("packageManager"):
                    return True
            except (OSError, ValueError):
                continue
        return False

    def _stage(self, w: _W, st: Stage) -> None:
        if st.category == "package":
            self._image_stage(w, st)
            return
        with w.block(f"stage({q(st.name)})"):
            with w.block("agent"):
                with w.block("docker"):
                    w(f"image {self._image(st)}")
            self._timeout(w, st.timeout_minutes)
            with w.block("steps"):
                self._setup(w, st)
                x = st.extra
                if st.category == "security":
                    for c in st.commands:
                        if c.run.startswith("pipx run "):
                            self._sh(w, st, "python -m pip install pip-audit", ".", "Install pip-audit")
                            self._sh(w, st, c.run.replace("pipx run ", "", 1), c.working_dir)
                        else:
                            self._sh(w, st, self._command(st, c.run), c.working_dir)
                else:
                    self._sh(w, st, self._command(st, x["install"]), x["install_dir"], "Install dependencies")
                    for c in st.commands:
                        self._sh(w, st, self._command(st, c.run), c.working_dir)
                if st.category == "build" and st.artifacts_out:
                    globs = [a if "*" in a else a.rstrip("/") + "/**" for a in st.artifacts_out]
                    w(f"archiveArtifacts artifacts: {q(','.join(globs))}, fingerprint: true")
                    if self._stash_needed(st):
                        w(f"stash name: {q(st.id)}, includes: {q(','.join(globs))}")
            junit = [r for r in st.reports if r.endswith(".xml")]
            junit += [r.rstrip("/") + "/TEST-*.xml" for r in st.reports
                      if r.rstrip("/").endswith(("surefire-reports", "test-results/test"))]
            other = [r.rstrip("/") + "/**" for r in st.reports if not r.endswith(".xml") and
                     not r.rstrip("/").endswith(("surefire-reports", "test-results/test"))]
            if junit or other:
                with w.block("post"):
                    with w.block("always"):
                        if junit:
                            w(f"junit allowEmptyResults: true, testResults: {q(','.join(junit))}")
                        if other:
                            w(f"archiveArtifacts artifacts: {q(','.join(other))}, allowEmptyArchive: true")

    def _stash_needed(self, st: Stage) -> bool:
        return any(s.category == "package" and s.extra.get("needs_build_artifact") and st.id in s.needs
                   for s in self._plan.stages)

    # ------------------------------------------------------------------ images
    def _image_stage(self, w: _W, st: Stage) -> None:
        x = st.extra
        name = x["image_name"]
        local = f'{name}:"$GIT_COMMIT"'
        cred = credential_id(self._plan, self._req[("REGISTRY_CREDENTIALS", "repository")])
        with w.block(f"stage({q(st.name)})"):
            w("agent any")
            self._timeout(w, st.timeout_minutes)
            with w.block("stages"):
                with w.block(f"stage({q(f'{st.component}: build image')})"):
                    with w.block("steps"):
                        if x.get("needs_build_artifact"):
                            build_id = next(n for n in st.needs if n.endswith("-build"))
                            w(f"unstash {q(build_id)}")
                        w(f"sh label: 'docker build', script: "
                          f"{q3(f'docker build --pull -f {x['dockerfile']} -t {local} {x['context']}')}")
                if x.get("container_scan"):
                    with w.block(f"stage({q(f'{st.component}: scan image')})"):
                        with w.block("steps"):
                            scan = (f"docker run --rm -v /var/run/docker.sock:/var/run/docker.sock {pin_image(TRIVY)} "
                                    f"image --exit-code 1 --severity CRITICAL,HIGH --ignore-unfixed --no-progress {local}")
                            w(f"sh label: 'Trivy (fail on HIGH/CRITICAL)', script: {q3(scan)}")
                with w.block(f"stage({q(f'{st.component}: push image')})"):
                    self._restrict(w)
                    with w.block("steps"):
                        binding = (f"usernamePassword(credentialsId: {q(cred)}, usernameVariable: 'REGISTRY_USERNAME', "
                                   "passwordVariable: 'REGISTRY_PASSWORD')")
                        with w.block(f"withCredentials([{binding}])"):
                            script = "\n".join([
                                "set -eu",
                                'test -n "${REGISTRY_HOST:-}" || { echo "REGISTRY_HOST is not set (REQUIRES USER INPUT)"; exit 1; }',
                                'DOCKER_CONFIG="$(mktemp -d)"',
                                "export DOCKER_CONFIG",
                                "trap 'rm -rf \"$DOCKER_CONFIG\"' EXIT",
                                f'IMAGE="$REGISTRY_HOST/{name}:$GIT_COMMIT"',
                                'printf \'%s\' "$REGISTRY_PASSWORD" | docker login "${REGISTRY_HOST%%/*}" '
                                '-u "$REGISTRY_USERNAME" --password-stdin',
                                f'docker tag {local} "$IMAGE"',
                                'docker push "$IMAGE"',
                            ])
                            w(f"sh label: 'docker push', script: {q3(script)}")

    # ------------------------------------------------------------------ deployments
    def _deploy(self, w: _W, st: Stage) -> None:
        x = st.extra
        if x["target"] != "kubernetes":
            raise GenerationBlocked(f"Deployment target '{x['target']}' is not implemented for Jenkins.")
        env = st.environment
        suffix = env_var_name(env)
        if st.approval_required:
            approvers = f"MANUAL_APPROVERS_{suffix}"
            with w.block(f"stage({q(f'Approve {env}')})"):
                self._restrict(w)
                w("agent none")  # waiting for a person must not hold an executor
                self._timeout(w, APPROVAL_TIMEOUT_DAYS, "DAYS")
                with w.block("steps"):
                    with w.block("script"):
                        with w.block(f"if (!env.{approvers}?.trim())"):
                            w(f"error({q(f'{approvers} is not set (REQUIRES USER INPUT)')})")
                    w(f'input message: "Deploy build ${{env.BUILD_NUMBER}} of ${{env.BRANCH_NAME}} to {env}?", '
                      f"ok: 'Deploy', submitter: env.{approvers}")
        kube = credential_id(self._plan, self._req[("KUBE_CONFIG", env)])
        plain = [v for v in st.variables if v != "MANUAL_APPROVERS"]
        script = ["set -eu", "missing=0"]
        for v in plain:
            script.append(f'{v}="${{{v}_{suffix}:-}}"')
            script.append(f'test -n "${v}" || {{ echo "{v}_{suffix} is not set (REQUIRES USER INPUT)"; missing=1; }}')
        script.append('test -n "${REGISTRY_HOST:-}" || { echo "REGISTRY_HOST is not set (REQUIRES USER INPUT)"; missing=1; }')
        script.append('if [ "$missing" -ne 0 ]; then exit 1; fi')
        for comp, name in x["images"].items():
            v = env_var_name(comp)
            script.append(f'kubectl -n "$K8S_NAMESPACE" set image "deployment/$K8S_DEPLOYMENT_{v}" '
                          f'"$K8S_CONTAINER_{v}=$REGISTRY_HOST/{name}:$GIT_COMMIT"')
            script.append(f'kubectl -n "$K8S_NAMESPACE" rollout status "deployment/$K8S_DEPLOYMENT_{v}" '
                          "--timeout=300s")
        script.append('curl --fail --silent --show-error --output /dev/null --max-time 10 '
                      '--retry 5 --retry-delay 10 --retry-all-errors "$HEALTHCHECK_URL"')
        with w.block(f"stage({q(st.name)})"):
            self._restrict(w)
            w("agent any")
            self._timeout(w, st.timeout_minutes)
            with w.block("steps"):
                with w.block(f"withCredentials([file(credentialsId: {q(kube)}, variable: 'KUBECONFIG')])"):
                    w(f"sh label: 'Rolling deploy and health check', script: {q3(chr(10).join(script))}")

    def _post(self, w: _W, plan: PipelinePlan) -> None:
        guard = f"if (env.BRANCH_NAME == {q(self._branch)} && env.CHANGE_ID == null)"
        rollback = next((s for s in plan.stages if s.category == "verify"), None)
        notify = next((s for s in plan.stages if s.category == "notify"), None)
        if not rollback and not notify:
            return
        slack = credential_id(plan, self._req[("SLACK_WEBHOOK_URL", "repository")]) if notify else None

        def send(outcome: str) -> None:
            script = "\n".join([
                "set -eu",
                f'payload=$(jq -n --arg t "$JOB_NAME #$BUILD_NUMBER {outcome}: $BUILD_URL" \'{{text: $t}}\')',
                'curl --fail --silent --show-error --retry 3 -X POST -H "Content-Type: application/json" '
                '--data "$payload" "$SLACK_WEBHOOK_URL"',
            ])
            with w.block("node"):  # top-level agent none: allocate an executor only for this short step
                with w.block(f"withCredentials([string(credentialsId: {q(slack)}, variable: 'SLACK_WEBHOOK_URL')])"):
                    w(f"sh label: 'Notify Slack', script: {q3(script)}")

        with w.block("post"):
            if notify:
                with w.block("success"):
                    with w.block("script"):
                        with w.block(guard):
                            send("succeeded")
            with w.block("unsuccessful"):
                with w.block("script"):
                    with w.block(guard):
                        if rollback:
                            text = ("A stage failed. If a deployment ran or was partially applied, roll back manually; "
                                    "no automatic rollback was performed. After approval, an authorised operator "
                                    "reverts the Deployment to its previous revision (the per-environment "
                                    "K8S_NAMESPACE and K8S_DEPLOYMENT variables) or re-runs the last successful "
                                    "build. Database "
                                    "migrations, if any, are not reversed automatically.")
                            w(f"echo {q(text)}")
                        if notify:
                            send("failed")

    # ------------------------------------------------------------------ parsing & syntax
    def parse(self, content: str) -> Any:
        return parse(content)

    def validate_syntax(self, content: str) -> list[Issue]:
        try:
            root = parse(content)
        except GroovyParseError as e:
            return [Issue(severity="error", category="structure", rule="groovy-syntax", message=str(e))]
        from ...validator_jenkins import structure
        issues = structure(root)
        issues.append(Issue(severity="info", category="schema", rule="jenkins-linter-not-run",
                            message="Checked with the agent's declarative-pipeline parser (blocks, directives, "
                                    "sections, strings). Jenkins' own declarative linter needs a Jenkins server and "
                                    "was not run; plugin-specific step arguments are not checked."))
        return issues

    # ------------------------------------------------------------------ mappings
    def map_secrets(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for r in plan.required:
            if r.kind == "secret":
                out.append(Mapping(name=r.name, provider_construct=f"withCredentials(credentialsId: '{credential_id(plan, r)}')",
                                   details={"kind": r.kind, "scope": r.scope, "credential_id": credential_id(plan, r),
                                            "credential_type": self._cred_kind(r),
                                            "configure_at": "Jenkins > folder > Credentials", "purpose": r.purpose,
                                            "used_by": r.used_by}))
            else:
                out.append(Mapping(name=r.name, provider_construct=f"env.{env_variable(r)}",
                                   details={"kind": r.kind, "scope": r.scope, "variable": env_variable(r),
                                            "configure_at": "Jenkins > folder > Properties (environment variables) "
                                                            "or Manage Jenkins > System > Global properties",
                                            "purpose": r.purpose, "used_by": r.used_by}))
        return out

    def map_environments(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.environment, provider_construct="stage + when { branch } + per-environment credentials",
                        details={"stage": s.name, "tier": s.environment_tier.value if s.environment_tier else None,
                                 "variable_suffix": f"_{env_var_name(s.environment)}",
                                 "serialised_by": "disableConcurrentBuilds()"})
                for s in plan.stages if s.environment]

    def map_approvals(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.environment, provider_construct="input step (agent none, timeout)",
                        details={"stage": f"Approve {s.environment}",
                                 "submitters_variable": f"MANUAL_APPROVERS_{env_var_name(s.environment)}",
                                 "timeout_days": APPROVAL_TIMEOUT_DAYS,
                                 "enforced_by": "Jenkinsfile input step; Jenkins administrators can always approve",
                                 "required": True, "branch_restriction": plan.requirements.default_branch})
                for s in plan.stages if s.environment and s.approval_required]

    def map_caching(self, plan: PipelinePlan) -> list[Mapping]:
        return [Mapping(name=s.id, provider_construct="workspace@tmp cache directory (per branch workspace)",
                        details={"variables": [v for v, _ in CACHE_ENV[s.extra["package_manager"]]]})
                for s in plan.stages if s.category in ("quality", "test", "build")
                and s.extra.get("package_manager") in CACHE_ENV]

    def map_artifacts(self, plan: PipelinePlan) -> list[Mapping]:
        out = []
        for s in plan.stages:
            if s.reports:
                out.append(Mapping(name=s.id, provider_construct="junit / archiveArtifacts", details={"paths": s.reports}))
            if s.category == "build" and s.artifacts_out:
                out.append(Mapping(name=s.id, provider_construct="archiveArtifacts (+ stash when an image needs it)",
                                   details={"paths": s.artifacts_out}))
            if s.category == "package":
                out.append(Mapping(name=s.id, provider_construct="registry image", details={"ref": s.artifacts_out}))
        return out


def find_pipeline(root: Node) -> Node | None:
    blocks = root.blocks("pipeline")
    return blocks[0] if blocks else None
