"""Node.js / JavaScript / TypeScript detection."""

from __future__ import annotations

import json
import re

from .. import pkgjson
from ..model import CommandKind, Component, Status
from ..scanner import RepoInventory, join
from .base import cmd, component_name, ev, finding

LOCKFILES = {
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "yarn.lock": "yarn",
    "pnpm-lock.yaml": "pnpm",
}

INSTALL = {
    "npm": "npm ci",
    "yarn": "yarn install --frozen-lockfile",
    "pnpm": "pnpm install --frozen-lockfile",
}

FRONTEND_FRAMEWORKS = [
    ("next", "Next.js"), ("@angular/core", "Angular"), ("vue", "Vue"),
    ("react", "React"), ("vite", "Vite"),
]
BACKEND_FRAMEWORKS = [("@nestjs/core", "NestJS"), ("express", "Express"), ("fastify", "Fastify")]
TEST_FRAMEWORKS = [
    ("jest", "Jest"), ("vitest", "Vitest"), ("@playwright/test", "Playwright"),
    ("cypress", "Cypress"), ("mocha", "Mocha"),
]

# script names -> command kind, in priority order
SCRIPT_KINDS: list[tuple[CommandKind, list[str]]] = [
    (CommandKind.FORMAT, ["format:check", "prettier:check", "fmt:check", "check-format"]),
    (CommandKind.LINT, ["lint"]),
    (CommandKind.TYPECHECK, ["typecheck", "type-check", "tsc", "types", "check-types"]),
    (CommandKind.UNIT_TEST, ["test:unit", "test"]),
    (CommandKind.INTEGRATION_TEST, ["test:integration", "test:int", "integration"]),
    (CommandKind.E2E_TEST, ["test:e2e", "e2e", "playwright", "cypress:run", "test:playwright"]),
    (CommandKind.BUILD, ["build"]),
]

PLACEHOLDER_TEST = re.compile(r"no test specified", re.I)


def _run_script(pm: str, script: str) -> str:
    if pm == "npm":
        return "npm test" if script == "test" else f"npm run {script}"
    return f"{pm} run {script}"


def _version_from(inv: RepoInventory, base: str, pkg: dict, pkg_file: str, pkg_text: str):
    for name in (".nvmrc", ".node-version"):
        for cand in (join(base, name), name):
            if inv.exists(cand):
                v = (inv.read_text(cand) or "").strip().lstrip("v")
                if v:
                    return v, Status.CONFIRMED, ev(cand, detail="Node version file")
    engines = (pkg.get("engines") or {}).get("node")
    if engines:
        m = re.search(r"(\d+)", engines)
        if m:
            return m.group(1), Status.INFERRED, ev(pkg_file, pkg_text, '"node"', f'engines.node "{engines}"')
    return None, Status.REQUIRES_USER_INPUT, None


def detect(inv: RepoInventory) -> list[Component]:
    components: list[Component] = []
    pkg_files = sorted(inv.glob_name("package.json"))
    # Detect workspace roots so we can treat their lockfiles as shared.
    for pkg_file in pkg_files:
        base = pkg_file.rsplit("/", 1)[0] if "/" in pkg_file else "."
        text = inv.read_text(pkg_file) or ""
        pkg = pkgjson.parse(text)  # only well-typed fields; None unless a JSON object
        if pkg is None:
            comp = Component(name=component_name(base, "root"), path=base, ecosystem="node")
            comp.warnings.append(f"{pkg_file} is not a valid JSON object; component skipped for generation.")
            components.append(comp)
            continue

        name = component_name(base, pkg.get("name") or "root")
        comp = Component(name=name, path=base, ecosystem="node", runtime="node")
        deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
        scripts: dict[str, str] = pkg.get("scripts") or {}
        comp.language = "TypeScript" if ("typescript" in deps or inv.exists(join(base, "tsconfig.json"))) else "JavaScript"

        # Package manager -----------------------------------------------------
        pm, lock = None, None
        search_dirs = [base]
        parent = base
        while parent not in (".", ""):  # workspace lockfile in an ancestor
            parent = parent.rsplit("/", 1)[0] if "/" in parent else "."
            search_dirs.append(parent)
        for d in search_dirs:
            for lf, manager in LOCKFILES.items():
                if inv.exists(join(d, lf)):
                    pm, lock = manager, join(d, lf)
                    break
            if pm:
                break
        declared = pkg.get("packageManager")
        if declared:
            declared_pm = declared.split("@", 1)[0]
            if pm and declared_pm != pm:
                comp.warnings.append(
                    f'packageManager "{declared}" in {pkg_file} disagrees with lockfile {lock}.')
            pm = pm or declared_pm
        if lock:
            comp.findings.append(finding("Package Manager", pm, Status.CONFIRMED, 0.95,
                                         ev(lock, detail="lockfile"), component=name))
        elif declared:
            comp.findings.append(finding("Package Manager", pm, Status.INFERRED, 0.7,
                                         ev(pkg_file, text, '"packageManager"', "packageManager field"),
                                         component=name))
            comp.warnings.append("No lockfile found: dependency installation is not reproducible.")
        else:
            pm = "npm"
            comp.findings.append(finding("Package Manager", "npm", Status.INFERRED, 0.5,
                                         ev(pkg_file, detail="package.json without lockfile"),
                                         component=name))
            comp.warnings.append("No lockfile found: dependency installation is not reproducible. "
                                 "Commit a lockfile to enable 'npm ci' and caching.")
        comp.package_manager = pm
        comp.lockfile = lock

        install_dir = lock.rsplit("/", 1)[0] if lock and "/" in lock else ("." if lock else base)
        if lock:
            comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, INSTALL[pm], install_dir,
                                                     Status.CONFIRMED, 0.95, ev(lock, detail="lockfile"))
        else:
            install = "npm install" if pm == "npm" else f"{pm} install"
            comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, install, base,
                                                     Status.INFERRED, 0.5,
                                                     ev(pkg_file, detail="no lockfile; non-reproducible install"))

        # Frameworks ------------------------------------------------------------
        for dep, label in FRONTEND_FRAMEWORKS + BACKEND_FRAMEWORKS:
            if dep in deps:
                comp.frameworks.append(label)
                comp.findings.append(finding("Framework", label, Status.CONFIRMED, 0.9,
                                             ev(pkg_file, text, f'"{dep}"', f"dependency {dep}"),
                                             component=name))
        for dep, label in TEST_FRAMEWORKS:
            if dep in deps:
                comp.test_frameworks.append(label)
        fe = any(f in comp.frameworks for f in ("React", "Next.js", "Angular", "Vue", "Vite"))
        be = any(f in comp.frameworks for f in ("NestJS", "Express", "Fastify"))
        comp.role = "frontend" if fe and not be else "backend" if be else "library"
        if fe and be:
            comp.role = "fullstack"

        # Runtime version -------------------------------------------------------
        version, vstatus, vev = _version_from(inv, base, pkg, pkg_file, text)
        comp.runtime_version, comp.runtime_version_status = version, vstatus
        if vev:
            comp.findings.append(finding("Runtime", f"Node.js {version}", vstatus,
                                         0.95 if vstatus == Status.CONFIRMED else 0.7, vev, component=name))
        else:
            comp.findings.append(finding("Runtime", "Node.js (version unknown)", Status.REQUIRES_USER_INPUT,
                                         0.3, ev(pkg_file, detail="no .nvmrc/.node-version/engines.node"),
                                         component=name))

        # Commands from scripts -------------------------------------------------
        for kind, names in SCRIPT_KINDS:
            for script in names:
                body = scripts.get(script)
                if body is None:
                    continue
                if kind == CommandKind.UNIT_TEST and PLACEHOLDER_TEST.search(body):
                    comp.warnings.append(f'"test" script in {pkg_file} is the npm placeholder; no unit tests detected.')
                    break
                if kind == CommandKind.UNIT_TEST and script == "test" and re.search(r"\b(playwright|cypress)\b", body):
                    # 'test' that only runs e2e is not a unit test command
                    continue
                comp.commands[kind] = cmd(kind, _run_script(pm, script), base, Status.CONFIRMED, 0.95,
                                          ev(pkg_file, text, f'"{script}"', f'script "{script}": {body}'))
                break
        if CommandKind.E2E_TEST not in comp.commands and "Playwright" in comp.test_frameworks:
            pw_cfg = next((f for f in inv.in_dir(base) if re.search(r"playwright\.config\.(t|j|mj|cj)s$", f)), None)
            if pw_cfg:
                comp.commands[CommandKind.E2E_TEST] = cmd(
                    CommandKind.E2E_TEST, "npx playwright test", base, Status.INFERRED, 0.7,
                    ev(pw_cfg, detail="Playwright config present; no e2e script"))

        # Build output ----------------------------------------------------------
        if CommandKind.BUILD in comp.commands:
            if "Next.js" in comp.frameworks:
                comp.artifact_paths.append(join(base, ".next"))
            elif "Angular" in comp.frameworks:
                comp.artifact_paths.append(join(base, "dist"))
            elif "Vite" in comp.frameworks or "Vue" in comp.frameworks:
                comp.artifact_paths.append(join(base, "dist"))
            elif "React" in comp.frameworks:
                build_body = scripts.get("build", "")
                comp.artifact_paths.append(join(base, "build" if "react-scripts" in build_body else "dist"))
            elif comp.language == "TypeScript":
                comp.artifact_paths.append(join(base, "dist"))

        df = join(base, "Dockerfile")
        if inv.exists(df):
            comp.dockerfile = df
        components.append(comp)

    # A root package.json that only orchestrates workspaces is not a deployable app.
    roots = [c for c in components if c.path == "."]
    if roots and len(components) > 1:
        root_text = inv.read_text("package.json") or "{}"
        try:
            raw = json.loads(root_text)
        except ValueError:
            raw = None
        if isinstance(raw, dict) and raw.get("workspaces"):
            roots[0].role = "workspace-root"
    return components
