"""Pipeline planner: RepoProfile + Requirements -> provider-neutral PipelinePlan.

Deterministic. Every command in the plan comes from repository evidence, a
user correction, or a clearly labelled tool invocation (origin="tool").
"""

from __future__ import annotations

import re

from .model import CommandKind, Component, RepoProfile, Status
from .plan import (ALL_DEPLOYMENT_TARGETS, TIER_ORDER, PipelinePlan, Requirements, SecretRequirement, Stage,
                   StageCommand, Tier, capabilities)
from .scanner import join

CODEQL_LANG = {"node": "javascript-typescript", "python": "python", "java": "java-kotlin", "dotnet": "csharp"}
SUPPORTED_PMS = {"npm", "yarn", "pnpm", "pip", "poetry", "maven", "gradle", "dotnet"}


class PlanningError(ValueError):
    pass


def slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-") or "app"
    return s if s[0].isalpha() else f"c-{s}"


def env_var_name(name: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")


def _cmd(c, origin="repository") -> StageCommand:
    return StageCommand(run=c.run, working_dir=c.working_dir, kind=c.kind, evidence=c.evidence,
                        origin="user" if c.evidence and c.evidence[0].file == "(user correction)" else origin)


def _tool(run: str, working_dir: str = ".") -> StageCommand:
    return StageCommand(run=run, working_dir=working_dir, origin="tool")


_PLAIN_PART = re.compile(r"[A-Za-z0-9._@+-]+")
_GLOB_PART = re.compile(r"[A-Za-z0-9._@+*-]+")  # artifact paths are globs (target/*.jar)
# A command word: plain characters, optionally with double-quoted parts that cannot expand anything
# (no $, backquote, quotes, backslash or braces), e.g. --logger "trx;LogFileName=test-results.trx" or
# pip's extras ".[dev,test]". Brackets are literal inside double quotes in every shell, and without $ they
# form no provider expression (Azure's $[ ] needs the $).
_WORD = r'(?:[A-Za-z0-9._/:=@+,%-]|"[A-Za-z0-9._/:=@+,%;\[\] -]*")+'
_PLAIN_COMMAND = re.compile(rf"\s*{_WORD}(?:\s+(?:{_WORD}|&&))*\s*")


def _plain_path(value: str, part: re.Pattern = _PLAIN_PART) -> bool:
    return value == "." or all(part.fullmatch(p) and p not in (".", "..") for p in value.split("/"))


def unsafe_repository_values(c: Component) -> list[str]:
    """Repository-derived values of a component that are not plain names or plain command words.

    Component names, paths, file names and detected commands are written into shell commands,
    Groovy strings, provider expressions (`$(...)`, `${{ }}`, `{{ }}`) and YAML. Repository content is
    untrusted, so anything beyond plain characters blocks generation instead of being escaped six ways.
    Commands the user supplied as corrections are the user's own input and are left to the validator.
    """
    problems = []
    for label, value in (("name", c.name), ("path", c.path), ("Dockerfile path", c.dockerfile or ".")):
        if not _plain_path(value):
            problems.append(f"{label} {value!r} has characters outside A-Z a-z 0-9 . _ @ + - /")
    for value in c.artifact_paths:
        if not _plain_path(value, _GLOB_PART):
            problems.append(f"artifact path {value!r} has characters outside A-Z a-z 0-9 . _ @ + - / *")
    for cmd in c.commands.values():
        if any(e.file == "(user correction)" for e in cmd.evidence):
            continue
        if not _plain_path(cmd.working_dir or "."):
            problems.append(f"{cmd.kind.value} working directory {cmd.working_dir!r} is not a plain path")
        if not _PLAIN_COMMAND.fullmatch(cmd.run):
            problems.append(f"detected {cmd.kind.value} command {cmd.run!r} has characters outside plain "
                            "words, double-quoted literals and &&")
    return problems


def build_plan(profile: RepoProfile, req: Requirements) -> PipelinePlan:
    plan = PipelinePlan(repository=profile.name, provider=req.provider, requirements=req, stages=[])
    from .providers import registry
    registry.get(req.provider)  # raises for unknown/unimplemented providers
    caps = capabilities(req.provider)
    gitlab = req.provider == "gitlab-ci"
    azure = req.provider == "azure-pipelines"
    jenkins = req.provider == "jenkins"
    bitbucket = req.provider == "bitbucket-pipelines"
    circleci = req.provider == "circleci"
    scans = req.scans()

    comps = [c for c in profile.components if c.role != "workspace-root"]
    if req.components is not None:
        unknown = set(req.components) - {c.name for c in comps}
        if unknown:
            raise PlanningError(f"Unknown components selected: {sorted(unknown)}")
        comps = [c for c in comps if c.name in req.components]
    if not comps:
        plan.blocking_issues.append("No supported application component detected or selected; "
                                    "there is nothing to build or test.")
        return plan

    if gitlab:
        plan.assumptions.append("Runners: GitLab runners with the Docker executor (jobs run in container images).")
        plan.assumptions.append(f"Merge requests target and pushes land on '{req.default_branch}', which is a "
                                "protected branch (protected CI/CD variables are only exposed there).")
    elif jenkins:
        plan.assumptions.append("Jenkins Multibranch Pipeline (or organization folder) job: BRANCH_NAME and "
                                "change-request detection come from the branch source.")
        plan.assumptions.append("Plugins: Pipeline (declarative), Docker Pipeline, Credentials Binding, JUnit, "
                                "Pipeline: Input Step. Agents run Docker; image and deploy stages also need "
                                "kubectl, curl and jq on the agent.")
        plan.assumptions.append(f"Pull requests target and pushes land on '{req.default_branch}'. Untrusted fork "
                                "pull requests must not be allowed to change the Jenkinsfile (branch source trust "
                                "setting).")
    elif bitbucket:
        plan.assumptions.append("Bitbucket Cloud with Atlassian-hosted Linux runners: every step runs as root in "
                                "the container image it names; image builds use the Docker service.")
        plan.assumptions.append(f"Pull requests target and pushes land on '{req.default_branch}'. Pull-request "
                                "pipelines run for branches of this repository; pipelines for fork pull requests "
                                "stay disabled.")
    elif circleci:
        plan.assumptions.append("CircleCI cloud with the Docker executor: every job runs in the digest-pinned image "
                                "it names; image builds use setup_remote_docker. The project builds a GitHub or "
                                "Bitbucket repository.")
        plan.assumptions.append(f"Pull requests target and pushes land on '{req.default_branch}'. 'Pass secrets to "
                                "builds from forked pull requests' stays disabled; contexts are restricted to "
                                f"'{req.default_branch}' with expression restrictions.")
    elif azure:
        plan.assumptions.append("Agents: Microsoft-hosted ubuntu-24.04 (tool installer tasks; kubectl and Docker "
                                "are preinstalled).")
        plan.assumptions.append(f"Pull requests target and pushes land on '{req.default_branch}'. For Azure Repos, "
                                "PR validation comes from a branch policy (the YAML 'pr' trigger applies to "
                                "GitHub/Bitbucket repositories only).")
    else:
        plan.assumptions.append("Runners: GitHub-hosted ubuntu-latest.")
        plan.assumptions.append(f"Pull requests target and pushes land on '{req.default_branch}'.")
    unsupported_scans = [s for s in scans if s not in caps["scans"]]
    if unsupported_scans:
        plan.blocking_issues.append(f"Security scan(s) {unsupported_scans} are not available for {req.provider}. "
                                    f"Available: {', '.join(caps['scans'])}.")

    quality_gates: list[str] = []
    builds: dict[str, str] = {}
    comp_gates: dict[str, list[str]] = {}
    planned_comps: list[Component] = []

    for c in comps:
        unsafe = unsafe_repository_values(c)
        if unsafe:
            plan.blocking_issues.append(
                f"{c.name!r}: {'; '.join(unsafe)}. These values come from the repository and would be "
                "interpreted by the shell, Groovy or the provider's template syntax in the generated pipeline. "
                "Rename the file or directory, exclude the component, or supply the command as a correction.")
            continue
        sid = slug(c.name)
        install = c.commands.get(CommandKind.INSTALL)
        if c.package_manager not in SUPPORTED_PMS or install is None:
            plan.skipped.append(f"{c.name}: package manager '{c.package_manager}' is not supported for generation.")
            continue
        planned_comps.append(c)
        non_numeric = (gitlab or azure or jenkins or bitbucket or circleci) and c.runtime_version is not None and \
            not re.fullmatch(r"\d+(\.\d+){0,2}(\.x)?", c.runtime_version)
        if non_numeric:
            plan.warnings.append(f"{c.name}: runtime version '{c.runtime_version}' cannot be used as a "
                                 f"{'tool installer version' if azure else 'container image tag'}; a numeric "
                                 "version is required (REQUIRES USER INPUT).")
        if (bitbucket or circleci) and (c.runtime_version is None or
                                        c.runtime_version_status == Status.REQUIRES_USER_INPUT or non_numeric):
            plan.blocking_issues.append(
                f"{c.name}: the {c.runtime} version is not declared in the repository (REQUIRES USER INPUT). "
                f"{'Bitbucket step' if bitbucket else 'CircleCI job'} images cannot come from a variable; supply "
                "the version as a correction (runtime_version) and generate again.")
        if c.runtime_version is None or c.runtime_version_status == Status.REQUIRES_USER_INPUT or non_numeric:
            var = f"{env_var_name(c.name)}_{c.runtime.upper()}_VERSION"
            plan.required.append(SecretRequirement(
                name=var, kind="variable", scope="repository",
                purpose=f"{c.runtime} version for {c.name} (REQUIRES USER INPUT: not declared in repository)"))
            c = c.model_copy(update={"runtime_version": None})
        if c.package_manager == "pnpm" and not _declares_package_manager(profile.root, c.path):
            plan.required.append(SecretRequirement(
                name="PNPM_VERSION", kind="variable", scope="repository", used_by=[],
                purpose="pnpm version (REQUIRES USER INPUT: package.json has no packageManager field)."))
        common = dict(component=c.name, ecosystem=c.ecosystem,
                      extra={"component_path": c.path, "runtime_version": c.runtime_version,
                             "runtime_version_var": None if c.runtime_version else
                             f"{env_var_name(c.name)}_{c.runtime.upper()}_VERSION",
                             "package_manager": c.package_manager, "lockfile": c.lockfile, "install": install.run,
                             "install_dir": install.working_dir})
        gates: list[str] = []
        q_cmds = [_cmd(c.commands[k]) for k in (CommandKind.FORMAT, CommandKind.LINT, CommandKind.TYPECHECK)
                  if k in c.commands]
        if q_cmds:
            plan.stages.append(Stage(
                id=f"{sid}-quality", name=f"{c.name}: quality checks", category="quality",
                purpose="Run the repository's own formatting, lint and type checks.",
                reason="Fails fast on style and static errors before spending time on tests and builds.",
                commands=q_cmds, timeout_minutes=15, **common))
            gates.append(f"{sid}-quality")
        else:
            plan.warnings.append(f"{c.name}: no lint/format/type-check command detected; quality stage omitted.")

        unit = c.commands.get(CommandKind.UNIT_TEST)
        if unit:
            reports = []
            ucmd = _cmd(unit)
            if c.ecosystem == "python" and "pytest" in unit.run:
                ucmd.run = unit.run + " --junitxml=test-reports/junit.xml"
                reports.append(join(unit.working_dir, "test-reports/junit.xml"))
            elif c.ecosystem == "java":
                reports.append(join(c.path, "target/surefire-reports/" if c.package_manager == "maven"
                                    else "build/test-results/test/"))
            elif c.ecosystem == "dotnet":
                reports.append(join(c.path, "TestResults/"))
            plan.stages.append(Stage(
                id=f"{sid}-unit-tests", name=f"{c.name}: unit tests", category="test",
                purpose="Run the repository's unit test command.",
                reason="Prevents regressions from reaching the build and any deployment.",
                commands=[ucmd], reports=reports, timeout_minutes=20, **common,
                failure_behavior="Fails the workflow; build, packaging and deployment do not run. "
                                 "Tests are never retried to mask flakiness."))
            gates.append(f"{sid}-unit-tests")
        else:
            plan.warnings.append(f"{c.name}: no unit test command detected. The pipeline cannot verify behaviour; "
                                 "add tests or provide the command as a correction.")

        integ = c.commands.get(CommandKind.INTEGRATION_TEST)
        if integ and req.run_integration_tests:
            icmd = _cmd(integ)
            reports = []
            if c.ecosystem == "python" and "pytest" in integ.run:
                icmd.run = integ.run + " --junitxml=test-reports/integration-junit.xml"
                reports.append(join(integ.working_dir, "test-reports/integration-junit.xml"))
            plan.stages.append(Stage(
                id=f"{sid}-integration-tests", name=f"{c.name}: integration tests", category="test",
                purpose="Run integration tests detected in the repository.",
                reason="Verifies components work together before packaging.",
                commands=[icmd], reports=reports, timeout_minutes=30, **common,
                failure_behavior="Fails the workflow; packaging and deployment do not run."))
            gates.append(f"{sid}-integration-tests")
            if profile.databases:
                plan.warnings.append(
                    f"{c.name}: integration tests may need {', '.join(d.value for d in profile.databases)}. "
                    "No service container was generated because connection settings are not defined in the "
                    "repository (REQUIRES USER INPUT).")
        comp_gates[c.name] = gates
        quality_gates.extend(gates)

        build = c.commands.get(CommandKind.BUILD)
        if build:
            plan.stages.append(Stage(
                id=f"{sid}-build", name=f"{c.name}: build", category="build",
                purpose="Produce the build output using the repository's build command.",
                reason="Builds only after quality gates pass so broken code is never packaged.",
                commands=[_cmd(build)], needs=list(gates), artifacts_out=list(c.artifact_paths),
                timeout_minutes=20, **common))
            builds[c.name] = f"{sid}-build"
        e2e = c.commands.get(CommandKind.E2E_TEST)
        if e2e and req.run_e2e_tests:
            needs = [builds[c.name]] if c.name in builds else list(gates)
            stage = Stage(
                id=f"{sid}-e2e-tests", name=f"{c.name}: end-to-end tests", category="test",
                purpose="Run the repository's end-to-end test command.",
                reason="Exercises user journeys before any deployment.",
                commands=[_cmd(e2e)], needs=needs, timeout_minutes=30, **common,
                reports=[join(c.path, "playwright-report/")] if "Playwright" in c.test_frameworks else [])
            if "Playwright" in c.test_frameworks:
                stage.commands.insert(0, _tool("npx playwright install --with-deps", c.path))
                if jenkins:
                    plan.blocking_issues.append(
                        f"{c.name}: Playwright E2E tests are not implemented for Jenkins (installing browser system "
                        "dependencies needs root, and Jenkins runs Docker agents as the Jenkins user). Run without "
                        "E2E tests, or use another provider.")
            plan.stages.append(stage)
            comp_gates[c.name].append(stage.id)
            quality_gates.append(stage.id)
            plan.warnings.append(f"{c.name}: E2E tests may require a running application or base URL; "
                                 "confirm the test configuration starts its own server.")
        elif e2e:
            plan.skipped.append(f"{c.name}: E2E command detected but E2E tests were not selected.")

    if not planned_comps:
        plan.blocking_issues.append("No component has a supported package manager and install command.")
        return plan

    # --------------------------------------------------------------- security
    security_ids: list[str] = []
    if "dependency-review" in scans:
        plan.stages.append(Stage(
            id="dependency-review", name="Dependency review (pull requests)", category="security",
            purpose="Block pull requests that introduce dependencies with known vulnerabilities.",
            reason="Selected security scan. Official GitHub action; requires the dependency graph to be enabled.",
            trigger="pull_request", commands=[_tool("actions/dependency-review-action (fail-on-severity: high)")],
            optional_recommendation=True, mandatory=False, timeout_minutes=10,
            security_notes=["Requires GitHub dependency graph (public repos, or GitHub Advanced Security for private)."]))
    if "codeql" in scans:
        langs = sorted({CODEQL_LANG[c.ecosystem] for c in planned_comps if c.ecosystem in CODEQL_LANG})
        plan.stages.append(Stage(
            id="codeql", name="Static analysis (CodeQL)", category="security",
            purpose=f"Static application security testing for: {', '.join(langs)}.",
            reason="Selected security scan. Official GitHub action, build-mode none (no build required).",
            commands=[_tool(f"github/codeql-action init+analyze languages={','.join(langs)}")],
            permissions={"security-events": "write", "contents": "read", "actions": "read"},
            optional_recommendation=True, mandatory=False, timeout_minutes=30, extra={"languages": langs},
            security_notes=["security-events: write is granted to this job only, to upload results.",
                            "Private repositories require GitHub Advanced Security / Code Security."]))
        security_ids.append("codeql")
    for scan_id, name, template, purpose in (
            ("sast", "Static analysis (GitLab SAST)", "Jobs/SAST.gitlab-ci.yml",
             "Static application security testing with GitLab's analyzers for the detected languages."),
            ("secret-detection", "Secret detection (GitLab)", "Jobs/Secret-Detection.gitlab-ci.yml",
             "Detect credentials committed to the repository.")):
        if scan_id in scans and gitlab:
            plan.stages.append(Stage(
                id=scan_id, name=name, category="security", purpose=purpose,
                reason=f"Selected security scan. Official GitLab template '{template}' (versioned with the "
                       "GitLab instance).",
                commands=[_tool(f"include: template {template}")], optional_recommendation=True,
                mandatory=False, timeout_minutes=30, extra={"template": template},
                security_notes=["GitLab security templates publish findings as reports; they do not fail the "
                                "pipeline unless security policies / MR approval rules (GitLab Ultimate) are set."]))
            security_ids.append(scan_id)
    if "dependency-audit" in scans:
        for c in planned_comps:
            audit = {"npm": "npm audit --audit-level=high", "yarn": "yarn audit --level high",
                     "pnpm": "pnpm audit --audit-level high"}.get(c.package_manager or "")
            cmds: list[StageCommand] = []
            note = ""
            if audit:
                cmds = [_tool(audit, c.commands[CommandKind.INSTALL].working_dir)]
            elif c.package_manager == "pip" and c.lockfile and c.lockfile.endswith("requirements.txt"):
                cmds = [_tool(f"pipx run pip-audit -r {c.lockfile.rsplit('/', 1)[-1]}", c.path)]
                note = "pip-audit is not a repository dependency; it is run with pipx as an OPTIONAL RECOMMENDATION."
            else:
                plan.skipped.append(f"{c.name}: no dependency-audit implementation for {c.package_manager}.")
                continue
            sid = f"{slug(c.name)}-dependency-audit"
            plan.stages.append(Stage(
                id=sid, name=f"{c.name}: dependency audit", category="security",
                purpose="Fail on known high-severity vulnerabilities in dependencies.",
                reason="Selected security scan." + (f" {note}" if note else ""),
                commands=cmds, component=c.name, ecosystem=c.ecosystem, mandatory=False,
                optional_recommendation=True, timeout_minutes=10,
                extra={"component_path": c.path, "runtime_version": c.runtime_version,
                       "package_manager": c.package_manager, "lockfile": c.lockfile, "install": None,
                       "runtime_version_var": None if c.runtime_version else
                       f"{env_var_name(c.name)}_{c.runtime.upper()}_VERSION"}))
            security_ids.append(sid)

    # --------------------------------------------------------------- deployment validation
    deploying = bool(req.environments) or req.deployment_target is not None
    if deploying:
        if req.deployment_target is None:
            plan.blocking_issues.append("Deployment environments were selected but the deployment target is "
                                        "missing (REQUIRES USER INPUT). Deployment stages were not generated.")
        elif req.deployment_target in ALL_DEPLOYMENT_TARGETS and \
                req.deployment_target not in caps["deployment_targets"]:
            plan.blocking_issues.append(f"Deployment target '{req.deployment_target}' is recognised but its "
                                        f"pipeline generation is not implemented for {req.provider}. Implemented: "
                                        f"{', '.join(caps['deployment_targets'])}.")
        elif req.deployment_target not in caps["deployment_targets"]:
            plan.blocking_issues.append(f"Unknown deployment target '{req.deployment_target}'.")
        if not req.environments:
            plan.blocking_issues.append("A deployment target was selected but no environments were defined.")
        if req.registry is None:
            plan.blocking_issues.append("A container registry is required for deployment (REQUIRES USER INPUT).")
        elif req.registry not in caps["registries"]:
            plan.blocking_issues.append(f"Registry '{req.registry}' is not implemented for {req.provider}. "
                                        f"Implemented: {', '.join(caps['registries'])}.")
        if req.deployment_strategy != "rolling":
            plan.blocking_issues.append("Deployment strategy must be 'rolling' (the only implemented strategy) "
                                        "when deploying.")
        names = [e.name for e in req.environments]
        if len(set(names)) != len(names):
            plan.blocking_issues.append("Environment names must be unique.")
        tiers = [e.tier for e in req.environments]
        if tiers != sorted(tiers, key=TIER_ORDER.__getitem__):
            plan.blocking_issues.append("Environments must be ordered development -> staging -> production.")
    elif req.registry and req.registry not in caps["registries"]:
        plan.blocking_issues.append(f"Registry '{req.registry}' is not implemented for {req.provider}.")

    # --------------------------------------------------------------- container images
    images: dict[str, str] = {}
    if req.registry in caps["registries"]:
        for c in planned_comps:
            if not c.dockerfile:
                continue
            sid = f"{slug(c.name)}-image"
            needs = list(comp_gates.get(c.name, []))
            if c.name in builds:
                needs.append(builds[c.name])
            context = c.dockerfile.rsplit("/", 1)[0] if "/" in c.dockerfile else "."
            st = Stage(
                id=sid, name=f"{c.name}: container image", category="package",
                purpose="Build the container image from the repository Dockerfile; push only from the default branch.",
                reason="Deployments use immutable, commit-tagged images.",
                component=c.name, ecosystem=c.ecosystem, needs=needs,
                commands=[_tool(f"docker build -f {c.dockerfile} {context}")],
                permissions={"contents": "read", "packages": "write"},
                artifacts_out=[_image_ref(req.registry, slug(c.name))],
                timeout_minutes=30, retry="Registry push is retried by the Docker tooling for transient network errors only.",
                extra={"dockerfile": c.dockerfile, "context": context, "image_name": slug(c.name),
                       "container_scan": "container-scan" in scans,
                       "needs_build_artifact": c.name in builds and c.ecosystem == "java"},
                security_notes=[("Uses the job token (CI_REGISTRY_PASSWORD); merge-request pipelines build "
                                 "but never push. Requires a runner that allows privileged Docker-in-Docker.")
                                if gitlab else
                                ("ACR_PASSWORD is mapped only into the push step, which runs only for pushes to "
                                 "the default branch; pull requests build but never log in or push.")
                                if azure else
                                ("The registry credential is bound only in the push stage, which runs only for the "
                                 "default branch (never for change requests); docker login uses a throw-away "
                                 "DOCKER_CONFIG directory.")
                                if jenkins else
                                ("REGISTRY_PASSWORD is used only by the push commands, which exist only in the "
                                 "default-branch pipeline; pull-request pipelines build and scan but never log in "
                                 "or push. Bitbucket repository variables are nevertheless available to every "
                                 "pipeline of the repository, including pull-request pipelines.")
                                if bitbucket else
                                ("REGISTRY_PASSWORD lives in a CircleCI context attached only to the image job of "
                                 "the default-branch workflow; the workflow for other branches and pull requests "
                                 "builds and scans but has no context, so it never logs in or pushes.")
                                if circleci else
                                "packages: write is scoped to this job; pull requests build but never push.",
                                "Image tags are the commit SHA (immutable); no 'latest' tag."])
            if c.ecosystem == "java" and c.name in builds:
                st.artifacts_in = list(c.artifact_paths)
            plan.stages.append(st)
            images[c.name] = sid
            if req.registry == "acr":
                for name, kind, purpose in (
                        ("ACR_LOGIN_SERVER", "variable", "Registry login server, e.g. the ACR's *.azurecr.io name "
                                                         "(REQUIRES USER INPUT)."),
                        ("ACR_USERNAME", "variable", "Username of a repository-scoped ACR token or service principal "
                                                     "with push rights (REQUIRES USER INPUT)."),
                        ("ACR_PASSWORD", "secret", "Password of that ACR token / service principal.")):
                    plan.required.append(SecretRequirement(name=name, kind=kind, scope="repository",
                                                           used_by=[sid], purpose=purpose))
            if req.registry == "docker-registry" and (bitbucket or circleci):
                for name, kind, purpose in (
                        ("REGISTRY_HOST", "variable", "Registry host (and optional path prefix) to push to "
                                                      "(REQUIRES USER INPUT)."),
                        ("REGISTRY_USERNAME", "variable", "Username of a registry account or token with push "
                                                          "rights (REQUIRES USER INPUT)."),
                        ("REGISTRY_PASSWORD", "secret", "Password or token for REGISTRY_USERNAME (secured "
                                                        "repository variable).")):
                    plan.required.append(SecretRequirement(name=name, kind=kind, scope="repository",
                                                           used_by=[sid], purpose=purpose))
            elif req.registry == "docker-registry":
                for name, kind, purpose in (
                        ("REGISTRY_HOST", "variable", "Registry host (and optional path prefix) to push to "
                                                      "(REQUIRES USER INPUT)."),
                        ("REGISTRY_CREDENTIALS", "secret", "Username/password (or token) with push rights to "
                                                           "that registry.")):
                    plan.required.append(SecretRequirement(name=name, kind=kind, scope="repository",
                                                           used_by=[sid], purpose=purpose))
        if deploying and not images:
            plan.blocking_issues.append("Deployment requested, but no selected component has a Dockerfile.")
        for c in planned_comps:
            if not c.dockerfile and c.role in ("backend", "frontend", "fullstack") and deploying:
                plan.warnings.append(f"{c.name}: no Dockerfile; it is built and tested but not deployed.")

    # --------------------------------------------------------------- deployments
    if deploying and not plan.blocking_issues:
        target = req.deployment_target
        prev: str | None = None
        deploy_ids: list[str] = []
        # Every quality gate, test, build and security stage must pass before any deployment.
        gate_needs = sorted(set(images.values()) | set(security_ids) | set(quality_gates) | set(builds.values()))
        for env in req.environments:
            sid = f"deploy-{slug(env.name)}"
            needs = gate_needs + ([prev] if prev else [])
            secrets: list[str] = []
            variables = ["HEALTHCHECK_URL"]
            permissions = {"contents": "read"}
            if target == "kubernetes":
                secrets = ["KUBE_CONFIG"]
                variables += ["K8S_NAMESPACE"] + [f"K8S_DEPLOYMENT_{env_var_name(n)}" for n in images] + \
                             [f"K8S_CONTAINER_{env_var_name(n)}" for n in images]
            else:  # azure-app-service
                secrets = ["AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID"]
                variables += [f"AZURE_WEBAPP_NAME_{env_var_name(n)}" for n in images]
                permissions["id-token"] = "write"
            notes = ["Runs only on push to the default branch; never on pull/merge requests.",
                     "Secrets are environment-scoped; values are never echoed."]
            if gitlab:
                notes.append("KUBE_CONFIG must be a File-type, protected CI/CD variable scoped to this environment.")
            if jenkins:
                notes.append("KUBE_CONFIG is a Jenkins File credential for this environment, bound with "
                             "withCredentials only around the deploy commands (Jenkins removes the file afterwards).")
                if env.requires_approval:
                    variables.append("MANUAL_APPROVERS")
            if bitbucket:
                notes.append("KUBE_CONFIG is a secured deployment variable of this Bitbucket deployment "
                             "environment (base64-encoded kubeconfig), available only to the step that deploys to "
                             "it, decoded to a temp file and deleted after the deploy.")
                notes.append("Restrict the environment's deployment permissions to this branch (and, on Premium, "
                             "to admins or named users); otherwise anyone with write access can add a step that "
                             "deploys to it from another branch.")
            if circleci:
                variables.append("REGISTRY_HOST")
                notes.append("KUBE_CONFIG (base64 kubeconfig) and this environment's variables live in a CircleCI "
                             "context attached only to this deploy job; it is decoded to a temp file and deleted "
                             "after the deploy.")
                notes.append("Restrict the context with an expression restriction on the default branch (and a "
                             "security group for production); otherwise any project member who can push a branch "
                             "can change .circleci/config.yml to use it.")
            if azure:
                notes.append("KUBE_CONFIG is a base64-encoded kubeconfig stored as a secret in this environment's "
                             "variable group, mapped into the deploy step only and decoded to a temp file.")
                if env.requires_approval:
                    variables.append("MANUAL_APPROVERS")
            if env.tier == Tier.PRODUCTION:
                if bitbucket:
                    notes.append("The production step has `trigger: manual`: the pipeline pauses until a person "
                                 "runs it. Who may run it is set by the environment's deployment permissions "
                                 "(Bitbucket Premium); YAML cannot restrict it.")
                elif circleci:
                    notes.append("An approval job (`type: approval`) holds the workflow until someone approves it in "
                                 "the CircleCI UI. Anyone with write access can approve unless the production "
                                 "context is restricted to a security group: then the deploy job only runs if the "
                                 "approver belongs to it. Configure that restriction; YAML cannot.")
                elif jenkins:
                    notes.append("An `input` step (submitters from MANUAL_APPROVERS, 3-day timeout, no executor held) "
                                 "must be approved before the deploy stage runs. Jenkins administrators can always "
                                 "approve inputs; restrict who can configure the job and its folder.")
                elif azure:
                    notes.append("A ManualValidation@1 gate (agentless job, approvers from MANUAL_APPROVERS, "
                                 "self-approval disabled, rejects on timeout) must pass before the deployment job. "
                                 "Also add an Approvals check on the Azure DevOps environment: it is the "
                                 "authoritative control and YAML cannot enforce it.")
                elif gitlab:
                    notes.append("Production deployment is a manual job: a person must start it, and the pipeline "
                                 "waits until they do. Also configure a protected environment with deployment "
                                 "approvals (GitLab Premium/Ultimate) to restrict who may approve.")
                else:
                    notes.append("Production approval is enforced by the GitHub environment protection rule "
                                 "'Required reviewers' on this environment. It must be configured in repository "
                                 "settings; YAML cannot enforce it on its own.")
            if target == "azure-app-service":
                notes.append("Uses OpenID Connect (federated credentials); no long-lived Azure secret is stored.")
            stage = Stage(
                id=sid, name=f"Deploy to {env.name}", category="deploy",
                purpose=f"Rolling deployment of {', '.join(images)} to the '{env.name}' {env.tier.value} environment, "
                        "followed by a health check.",
                reason="Promotes the same immutable images through environments in order.",
                needs=needs, trigger="default_branch_push", environment=env.name, environment_tier=env.tier,
                approval_required=env.requires_approval, secrets=secrets, variables=variables,
                permissions=permissions, timeout_minutes=30,
                commands=[_tool(f"{target} rolling deploy"), _tool("curl --fail health check on $HEALTHCHECK_URL")],
                artifacts_in=[_image_ref(req.registry, slug(n)) for n in images],
                retry="Health check retries 5 times (transient start-up only). Deployment itself is not retried.",
                failure_behavior="Fails the workflow; later environments are not deployed; rollback guidance is "
                                 "published. No automatic rollback.",
                security_notes=notes, extra={"target": target, "images": {n: slug(n) for n in images}})
            plan.stages.append(stage)
            for s in secrets:
                plan.required.append(SecretRequirement(name=s, kind="secret", scope=env.name, used_by=[sid],
                                                       purpose=_SECRET_PURPOSE[s]))
            for v in variables:
                plan.required.append(SecretRequirement(name=v, kind="variable", scope=env.name, used_by=[sid],
                                                       purpose=_var_purpose(v)))
            deploy_ids.append(sid)
            prev = sid
        if profile.migrations:
            plan.warnings.append("Database migrations detected (" + ", ".join(profile.migrations[:3]) + "). "
                                 "Migrations are HIGH RISK and were NOT automated. Run them through an approved "
                                 "runbook before deploying dependent code.")
        plan.stages.append(Stage(
            id="rollback-guidance", name="Rollback guidance on failure", category="verify",
            purpose="If any deployment fails, publish manual rollback instructions to the run summary.",
            reason="Rollbacks require human approval; the pipeline never rolls back production on its own.",
            needs=deploy_ids, trigger="default_branch_push", mandatory=True, timeout_minutes=5,
            commands=[_tool("publish manual rollback instructions (run summary / job log)")],
            failure_behavior="Informational only.",
            extra={"if": "failure()", "target": target}))
        if not any(e.tier == Tier.PRODUCTION for e in req.environments):
            plan.assumptions.append("No production environment selected; nothing is deployed to production.")

    # --------------------------------------------------------------- notification
    if req.notification == "slack":
        all_ids = [s.id for s in plan.stages if s.id not in ("dependency-review",)]
        plan.stages.append(Stage(
            id="notify-slack", name="Slack notification", category="notify",
            purpose="Post the workflow result to Slack.",
            reason="Selected notification channel.", needs=all_ids, trigger="default_branch_push",
            secrets=["SLACK_WEBHOOK_URL"], timeout_minutes=5, mandatory=False,
            commands=[_tool("curl POST to Slack incoming webhook")],
            failure_behavior="Does not affect deployment outcome.",
            retry="curl retries 3 times on transient network errors.",
            extra={"if": "always()"},
            security_notes=["Webhook URL is a secret; only status, repository, ref and run URL are sent."]))
        plan.required.append(SecretRequirement(name="SLACK_WEBHOOK_URL", kind="secret", scope="repository",
                                               used_by=["notify-slack"], purpose="Slack incoming webhook URL."))

    _dedupe_required(plan)
    return plan


_SECRET_PURPOSE = {
    "KUBE_CONFIG": "kubeconfig for a deploy-only service account scoped to the target namespace.",
    "AZURE_CLIENT_ID": "Client ID of the Entra ID app / managed identity with a federated credential for this "
                       "environment.",
    "AZURE_TENANT_ID": "Entra ID tenant ID.",
    "AZURE_SUBSCRIPTION_ID": "Azure subscription ID containing the App Service.",
}


def _image_ref(registry: str | None, name: str) -> str:
    if registry == "docker-registry":
        return f"$REGISTRY_HOST/{name}:<commit-sha>"
    if registry == "acr":
        return f"$(ACR_LOGIN_SERVER)/{name}:<commit-sha>"
    if registry == "gitlab":
        return f"$CI_REGISTRY_IMAGE/{name}:<commit-sha>"
    return f"ghcr.io/<owner>/<repo>/{name}:<git-sha>"


def _var_purpose(v: str) -> str:
    if v == "HEALTHCHECK_URL":
        return "Full URL of the application's health endpoint in this environment (REQUIRES USER INPUT)."
    if v == "K8S_NAMESPACE":
        return "Kubernetes namespace to deploy into (REQUIRES USER INPUT)."
    if v.startswith("K8S_DEPLOYMENT_"):
        return "Name of the Kubernetes Deployment to update (REQUIRES USER INPUT)."
    if v.startswith("K8S_CONTAINER_"):
        return "Container name inside the Deployment (REQUIRES USER INPUT)."
    if v == "MANUAL_APPROVERS":
        return ("Users or groups allowed to approve this deployment, comma-separated (REQUIRES USER INPUT).")
    if v.startswith("AZURE_WEBAPP_NAME_"):
        return "Azure App Service name for this environment (REQUIRES USER INPUT)."
    return "REQUIRES USER INPUT"


def _declares_package_manager(root: str, comp_path: str) -> bool:
    from pathlib import Path

    from . import pkgjson
    return pkgjson.declares_package_manager(Path(root) / comp_path / "package.json", Path(root) / "package.json")


def _dedupe_required(plan: PipelinePlan) -> None:
    merged: dict[tuple[str, str, str], SecretRequirement] = {}
    for r in plan.required:
        key = (r.name, r.kind, r.scope)
        if key in merged:
            merged[key].used_by = sorted(set(merged[key].used_by) | set(r.used_by))
        else:
            merged[key] = r
    plan.required = list(merged.values())
