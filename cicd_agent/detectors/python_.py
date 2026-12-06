"""Python detection (pip, Poetry; FastAPI, Django, Flask; pytest, ruff, flake8, black, mypy)."""

from __future__ import annotations

import re
import tomllib

from ..model import CommandKind, Component, Status
from ..scanner import RepoInventory, join
from .base import cmd, component_name, ev, finding

FRAMEWORKS = [("fastapi", "FastAPI"), ("django", "Django"), ("flask", "Flask")]
REQ_NAME = re.compile(r"^\s*([A-Za-z0-9_.\-]+)")
DEV_REQ_FILES = ["requirements-dev.txt", "requirements_dev.txt", "dev-requirements.txt",
                 "requirements-test.txt", "requirements/dev.txt", "requirements/test.txt"]


def _req_names(text: str) -> dict[str, tuple[int, str]]:
    out: dict[str, tuple[int, str]] = {}
    for i, line in enumerate(text.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith(("#", "-")):
            continue
        m = REQ_NAME.match(s)
        if m:
            out[m.group(1).lower().replace("_", "-")] = (i, s)
    return out


def _dep_name(spec: str) -> str:
    m = REQ_NAME.match(spec)
    return m.group(1).lower().replace("_", "-") if m else spec.lower()


def detect(inv: RepoInventory) -> list[Component]:
    roots: set[str] = set()
    for f in inv.files:
        name = f.rsplit("/", 1)[-1]
        if name in ("pyproject.toml", "requirements.txt", "setup.py", "Pipfile", "manage.py"):
            roots.add(f.rsplit("/", 1)[0] if "/" in f else ".")
    # A directory is a component when it has a project/requirements file. A
    # manage.py-only directory is a component only when no ancestor is one.
    projects = {r for r in roots if _is_project(inv, r)}

    def has_project_ancestor(r: str) -> bool:
        return any(p == "." or r.startswith(p + "/") for p in projects if p != r)

    selected = sorted(projects | {r for r in roots - projects if not has_project_ancestor(r)},
                      key=lambda p: (p.count("/"), p))

    comps = []
    for base in selected:
        comp = _detect_one(inv, base)
        if comp:
            comps.append(comp)
    return comps


def _is_project(inv: RepoInventory, base: str) -> bool:
    return any(inv.exists(join(base, n)) for n in ("pyproject.toml", "requirements.txt", "setup.py", "Pipfile"))


def _table(value) -> dict:
    """A TOML table from the repository, or {} if the value has another type (e.g. `project = "x"`)."""
    return value if isinstance(value, dict) else {}


def _strings(value) -> list[str]:
    """The strings in a TOML array from the repository; anything else is ignored."""
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _detect_one(inv: RepoInventory, base: str) -> Component | None:
    pyproject_f = join(base, "pyproject.toml")
    req_f = join(base, "requirements.txt")
    pyproject: dict = {}
    pyproject_text = ""
    if inv.exists(pyproject_f):
        pyproject_text = inv.read_text(pyproject_f) or ""
        try:
            pyproject = tomllib.loads(pyproject_text)
        except tomllib.TOMLDecodeError:
            pyproject = {}
    project = _table(pyproject.get("project"))
    poetry = _table(_table(pyproject.get("tool")).get("poetry"))
    declared_name = project.get("name") or poetry.get("name")
    name = component_name(base, declared_name if isinstance(declared_name, str) and declared_name else "root")
    comp = Component(name=name, path=base, ecosystem="python", runtime="python", language="Python")

    # Dependencies with evidence ------------------------------------------------
    deps: dict[str, tuple[str, str]] = {}  # name -> (file, needle)
    req_text = inv.read_text(req_f) if inv.exists(req_f) else None
    if req_text is not None:
        for n, (_, s) in _req_names(req_text).items():
            deps[n] = (req_f, s)
    dev_req_files = [join(base, d) for d in DEV_REQ_FILES if inv.exists(join(base, d))]
    for drf in dev_req_files:
        for n, (_, s) in _req_names(inv.read_text(drf) or "").items():
            deps.setdefault(n, (drf, s))
    for spec in _strings(project.get("dependencies")):
        deps.setdefault(_dep_name(spec), (pyproject_f, spec))
    for group in _table(project.get("optional-dependencies")).values():
        for spec in _strings(group):
            deps.setdefault(_dep_name(spec), (pyproject_f, spec))
    for group in _table(pyproject.get("dependency-groups")).values():
        for spec in _strings(group):
            deps.setdefault(_dep_name(spec), (pyproject_f, spec))
    for section in (_table(poetry.get("dependencies")), _table(poetry.get("dev-dependencies"))):
        for n in section:
            deps.setdefault(n.lower(), (pyproject_f, n))
    for g in _table(poetry.get("group")).values():
        for n in _table(_table(g).get("dependencies")):
            deps.setdefault(n.lower(), (pyproject_f, n))

    def dep_ev(n: str, detail: str):
        f, needle = deps[n]
        return ev(f, inv.read_text(f), needle, detail)

    # Package manager -----------------------------------------------------------
    poetry_lock = join(base, "poetry.lock")
    if poetry or inv.exists(poetry_lock):
        comp.package_manager = "poetry"
        if inv.exists(poetry_lock):
            comp.lockfile = poetry_lock
            comp.findings.append(finding("Package Manager", "Poetry", Status.CONFIRMED, 0.95,
                                         ev(poetry_lock, detail="lockfile"), component=name))
            comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, "poetry install --no-interaction",
                                                     base, Status.CONFIRMED, 0.9, ev(poetry_lock, detail="lockfile"))
        else:
            comp.findings.append(finding("Package Manager", "Poetry", Status.INFERRED, 0.7,
                                         ev(pyproject_f, pyproject_text, "[tool.poetry]"), component=name))
            comp.warnings.append("Poetry project without poetry.lock: installs are not reproducible.")
            comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, "poetry install --no-interaction",
                                                     base, Status.INFERRED, 0.6, ev(pyproject_f, detail="[tool.poetry]"))
    elif req_text is not None:
        comp.package_manager = "pip"
        comp.lockfile = req_f
        parts = ["python -m pip install -r requirements.txt"]
        parts += [f"python -m pip install -r {d[len(base) + 1:] if base != '.' else d}" for d in dev_req_files]
        comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, " && ".join(parts), base,
                                                 Status.CONFIRMED, 0.9, ev(req_f, detail="requirements file"))
        comp.findings.append(finding("Package Manager", "pip", Status.CONFIRMED, 0.9,
                                     ev(req_f, detail="requirements.txt"), component=name))
        unpinned = [s for _, s in _req_names(req_text).values() if "==" not in s and "@" not in s]
        if unpinned:
            comp.warnings.append(f"{len(unpinned)} requirement(s) in {req_f} are not pinned with '=='; "
                                 "builds may not be reproducible.")
    elif project:
        comp.package_manager = "pip"
        extras = [e for e in ("dev", "test", "tests") if e in _table(project.get("optional-dependencies"))]
        target = f'.[{",".join(extras)}]' if extras else "."
        comp.commands[CommandKind.INSTALL] = cmd(CommandKind.INSTALL, f'python -m pip install "{target}"', base,
                                                 Status.INFERRED, 0.7, ev(pyproject_f, detail="[project] table"))
        comp.findings.append(finding("Package Manager", "pip (pyproject)", Status.INFERRED, 0.7,
                                     ev(pyproject_f, pyproject_text, "[project]"), component=name))
        comp.warnings.append("No lockfile or pinned requirements: installs are not reproducible.")
    elif inv.exists(join(base, "Pipfile")):
        comp.package_manager = "pipenv"
        comp.warnings.append("Pipenv detected; Pipenv pipeline generation is not implemented.")
    else:
        comp.package_manager = None

    # Frameworks ------------------------------------------------------------------
    for dep, label in FRAMEWORKS:
        if dep in deps:
            comp.frameworks.append(label)
            comp.findings.append(finding("Framework", label, Status.CONFIRMED, 0.9,
                                         dep_ev(dep, f"dependency {dep}"), component=name))
    if "Django" not in comp.frameworks and inv.exists(join(base, "manage.py")):
        comp.frameworks.append("Django")
        comp.findings.append(finding("Framework", "Django", Status.INFERRED, 0.6,
                                     ev(join(base, "manage.py"), detail="manage.py"), component=name))
    comp.role = "backend" if comp.frameworks else "library"

    # Runtime version -------------------------------------------------------------
    pv = join(base, ".python-version")
    if inv.exists(pv) or inv.exists(".python-version"):
        f = pv if inv.exists(pv) else ".python-version"
        v = (inv.read_text(f) or "").strip().splitlines()[0] if (inv.read_text(f) or "").strip() else ""
        m = re.match(r"(\d+\.\d+)", v)
        if m:
            comp.runtime_version, comp.runtime_version_status = m.group(1), Status.CONFIRMED
            comp.findings.append(finding("Runtime", f"Python {m.group(1)}", Status.CONFIRMED, 0.95,
                                         ev(f, detail=".python-version"), component=name))
    if not comp.runtime_version:
        rp = project.get("requires-python") or _table(poetry.get("dependencies")).get("python")
        rp = rp if isinstance(rp, str) else ""
        m = re.search(r"(\d+\.\d+)", rp)
        if m:
            comp.runtime_version, comp.runtime_version_status = m.group(1), Status.INFERRED
            comp.findings.append(finding("Runtime", f"Python {m.group(1)}", Status.INFERRED, 0.7,
                                         ev(pyproject_f, pyproject_text, m.group(1), f"requires {rp}"),
                                         component=name))
    if not comp.runtime_version:
        comp.findings.append(finding("Runtime", "Python (version unknown)", Status.REQUIRES_USER_INPUT, 0.3,
                                     ev(req_f if req_text is not None else pyproject_f,
                                        detail="no .python-version / requires-python"), component=name))

    run_prefix = "poetry run " if comp.package_manager == "poetry" else ""
    tool = _table(pyproject.get("tool"))

    # Tests -----------------------------------------------------------------------
    test_files = [f for f in inv.in_dir(base)
                  if re.search(r"(^|/)(test_[^/]+|[^/]+_test)\.py$", f)]
    has_pytest_cfg = "pytest" in tool or inv.exists(join(base, "pytest.ini")) or \
        ("[tool:pytest]" in (inv.read_text(join(base, "setup.cfg")) or ""))
    if "pytest" in deps or has_pytest_cfg:
        comp.test_frameworks.append("Pytest")
        evidence = dep_ev("pytest", "pytest dependency") if "pytest" in deps else \
            ev(pyproject_f if "pytest" in tool else join(base, "pytest.ini"), detail="pytest config")
        if test_files:
            unit_dirs = [f for f in test_files if "/integration/" not in f and "/e2e/" not in f]
            int_files = [f for f in test_files if "/integration/" in f]
            status = Status.CONFIRMED
            if int_files and unit_dirs:
                unit_root = _common_dir(unit_dirs, base)
                int_root = _common_dir(int_files, base)
                comp.commands[CommandKind.UNIT_TEST] = cmd(
                    CommandKind.UNIT_TEST, f"{run_prefix}python -m pytest {unit_root} --ignore={int_root}",
                    base, status, 0.85, evidence, ev(unit_dirs[0], detail="test file"))
                comp.commands[CommandKind.INTEGRATION_TEST] = cmd(
                    CommandKind.INTEGRATION_TEST, f"{run_prefix}python -m pytest {int_root}", base,
                    Status.INFERRED, 0.75, ev(int_files[0], detail="integration test directory"))
            else:
                comp.commands[CommandKind.UNIT_TEST] = cmd(
                    CommandKind.UNIT_TEST, f"{run_prefix}python -m pytest", base, status, 0.9,
                    evidence, ev(test_files[0], detail="test file"))
        else:
            comp.warnings.append("pytest is configured but no test files were found.")
    elif test_files:
        if "Django" in comp.frameworks:
            comp.commands[CommandKind.UNIT_TEST] = cmd(
                CommandKind.UNIT_TEST, "python manage.py test", base, Status.INFERRED, 0.7,
                ev(test_files[0], detail="Django test files, no pytest"))
        else:
            comp.warnings.append("Test files found but pytest is not declared as a dependency; "
                                 "test command REQUIRES USER INPUT.")

    # Lint / format / types -------------------------------------------------------
    if "ruff" in deps or "ruff" in tool or inv.exists(join(base, "ruff.toml")) or inv.exists(join(base, ".ruff.toml")):
        src = dep_ev("ruff", "ruff dependency") if "ruff" in deps else ev(pyproject_f, detail="ruff config")
        comp.commands[CommandKind.LINT] = cmd(CommandKind.LINT, f"{run_prefix}ruff check .", base,
                                              Status.CONFIRMED if "ruff" in deps else Status.INFERRED, 0.85, src)
        if "ruff" in deps and ("format" in (tool.get("ruff") or {})):
            comp.commands[CommandKind.FORMAT] = cmd(CommandKind.FORMAT, f"{run_prefix}ruff format --check .", base,
                                                    Status.INFERRED, 0.7, ev(pyproject_f, detail="[tool.ruff.format]"))
    elif "flake8" in deps:
        comp.commands[CommandKind.LINT] = cmd(CommandKind.LINT, f"{run_prefix}flake8", base, Status.CONFIRMED,
                                              0.85, dep_ev("flake8", "flake8 dependency"))
    if CommandKind.FORMAT not in comp.commands and "black" in deps:
        comp.commands[CommandKind.FORMAT] = cmd(CommandKind.FORMAT, f"{run_prefix}black --check .", base,
                                                Status.CONFIRMED, 0.85, dep_ev("black", "black dependency"))
    if "mypy" in deps:
        comp.commands[CommandKind.TYPECHECK] = cmd(CommandKind.TYPECHECK, f"{run_prefix}mypy .", base,
                                                   Status.INFERRED, 0.7, dep_ev("mypy", "mypy dependency"))

    df = join(base, "Dockerfile")
    if inv.exists(df):
        comp.dockerfile = df
    # Only emit a package build when the repository can actually run it.
    if comp.role == "library" and "build-system" in pyproject:
        if comp.package_manager == "poetry":
            comp.commands[CommandKind.BUILD] = cmd(CommandKind.BUILD, "poetry build", base, Status.INFERRED, 0.7,
                                                   ev(pyproject_f, pyproject_text, "[build-system]"))
            comp.artifact_paths.append(join(base, "dist"))
        elif "build" in deps:
            comp.commands[CommandKind.BUILD] = cmd(CommandKind.BUILD, "python -m build", base, Status.CONFIRMED, 0.85,
                                                   dep_ev("build", "build dependency"))
            comp.artifact_paths.append(join(base, "dist"))
    return comp


def _common_dir(files: list[str], base: str) -> str:
    rels = [f[len(base) + 1:] if base != "." else f for f in files]
    parts = [r.split("/")[:-1] for r in rels]
    common: list[str] = []
    for segs in zip(*parts):
        if all(s == segs[0] for s in segs):
            common.append(segs[0])
        else:
            break
    return "/".join(common) if common else "."
