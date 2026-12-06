"""Unit tests: scanner and stack detection on small synthetic repos."""

from __future__ import annotations

import json

import pytest

from cicd_agent.corrections import Correction, CorrectionError, apply
from cicd_agent.detectors import analyze, discovery_report
from cicd_agent.model import CommandKind, Status
from cicd_agent.scanner import ScanError, scan


def make(tmp_path, files: dict[str, str | dict]):
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(content) if isinstance(content, dict) else content, encoding="utf-8")
    return tmp_path


# ---------------------------------------------------------------- scanner
def test_scanner_ignores_dependency_and_build_dirs(tmp_path):
    make(tmp_path, {"a.py": "", "node_modules/x/index.js": "", ".venv/lib/x.py": "", "dist/app.js": "",
                    "src/b.ts": "", "logo.png": ""})
    inv = scan(tmp_path)
    assert sorted(inv.files) == ["a.py", "src/b.ts"]
    assert {"node_modules", ".venv", "dist"} <= inv.skipped_dirs


def test_scanner_rejects_missing_path(tmp_path):
    with pytest.raises(ScanError):
        scan(tmp_path / "nope")


# ---------------------------------------------------------------- package managers
@pytest.mark.parametrize("lock,pm,install", [
    ("package-lock.json", "npm", "npm ci"),
    ("yarn.lock", "yarn", "yarn install --frozen-lockfile"),
    ("pnpm-lock.yaml", "pnpm", "pnpm install --frozen-lockfile"),
])
def test_node_package_manager_from_lockfile(tmp_path, lock, pm, install):
    make(tmp_path, {"package.json": {"name": "x", "scripts": {"test": "jest"}}, lock: "{}"})
    p, _ = analyze(tmp_path)
    c = p.components[0]
    assert c.package_manager == pm
    assert c.commands[CommandKind.INSTALL].run == install
    assert c.commands[CommandKind.INSTALL].status == Status.CONFIRMED


def test_node_without_lockfile_is_inferred_and_warned(tmp_path):
    make(tmp_path, {"package.json": {"name": "x", "scripts": {"build": "vite build"}}})
    p, _ = analyze(tmp_path)
    c = p.components[0]
    assert c.commands[CommandKind.INSTALL].status == Status.INFERRED
    assert any("lockfile" in w for w in c.warnings)


def test_poetry_detection(tmp_path):
    make(tmp_path, {"pyproject.toml": '[tool.poetry]\nname="w"\n[tool.poetry.dependencies]\npython="^3.11"\n'
                                      '[tool.poetry.group.dev.dependencies]\npytest="^8"\n',
                    "poetry.lock": "", "tests/test_a.py": "def test_a(): pass\n"})
    c = analyze(tmp_path)[0].components[0]
    assert c.package_manager == "poetry"
    assert c.commands[CommandKind.UNIT_TEST].run == "poetry run python -m pytest"
    assert c.runtime_version == "3.11"


# ---------------------------------------------------------------- commands
def test_build_and_test_commands_come_from_scripts(tmp_path):
    make(tmp_path, {"package.json": {"name": "x", "scripts": {"build": "vite build", "test": "vitest run",
                                                              "lint": "eslint .", "test:e2e": "playwright test"},
                                     "devDependencies": {"vite": "1", "vitest": "1", "@playwright/test": "1"}},
                    "package-lock.json": "{}"})
    c = analyze(tmp_path)[0].components[0]
    assert c.commands[CommandKind.BUILD].run == "npm run build"
    assert c.commands[CommandKind.UNIT_TEST].run == "npm test"
    assert c.commands[CommandKind.E2E_TEST].run == "npm run test:e2e"
    assert c.commands[CommandKind.LINT].run == "npm run lint"
    ev = c.commands[CommandKind.BUILD].evidence[0]
    assert ev.file == "package.json" and ev.line is not None


def test_npm_placeholder_test_script_is_not_a_test(tmp_path):
    make(tmp_path, {"package.json": {"name": "x", "scripts": {"test": 'echo "Error: no test specified" && exit 1'}},
                    "package-lock.json": "{}"})
    c = analyze(tmp_path)[0].components[0]
    assert CommandKind.UNIT_TEST not in c.commands


def test_pytest_not_declared_means_no_fabricated_command(tmp_path):
    make(tmp_path, {"requirements.txt": "flask==3.0\n", "tests/test_a.py": "def test_a(): pass\n"})
    c = analyze(tmp_path)[0].components[0]
    assert CommandKind.UNIT_TEST not in c.commands
    assert any("REQUIRES USER INPUT" in w for w in c.warnings)


def test_frameworks_have_evidence(tmp_path):
    make(tmp_path, {"requirements.txt": "fastapi==0.115\npytest==8\n", "tests/test_a.py": ""})
    c = analyze(tmp_path)[0].components[0]
    f = next(f for f in c.findings if f.area == "Framework")
    assert f.value == "FastAPI" and f.status == Status.CONFIRMED and f.evidence[0].line == 1


# ---------------------------------------------------------------- monorepo / pipelines
def test_monorepo_detection(tmp_path):
    make(tmp_path, {"web/package.json": {"name": "web", "dependencies": {"react": "1"}},
                    "web/package-lock.json": "{}", "api/requirements.txt": "fastapi==1\n"})
    p, _ = analyze(tmp_path)
    assert p.monorepo is True
    assert {c.role for c in p.components} == {"frontend", "backend"}


def test_existing_pipeline_detection(tmp_path):
    make(tmp_path, {".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: []\n",
                    ".gitlab-ci.yml": "stages: [test]\n", "Jenkinsfile": "pipeline {}\n"})
    p, _ = analyze(tmp_path)
    assert {e.provider for e in p.existing_pipelines} == {"GitHub Actions", "GitLab CI/CD", "Jenkins"}
    gha = next(e for e in p.existing_pipelines if e.provider == "GitHub Actions")
    assert gha.summary["jobs"] == ["a"]


def test_env_file_values_are_never_read(tmp_path):
    make(tmp_path, {".env": "SECRET_TOKEN=abcdefgh12345678XYZ\n", ".env.example": "SECRET_TOKEN=\nPORT=\n",
                    "requirements.txt": "flask==3\n"})
    p, _ = analyze(tmp_path)
    assert p.env_templates == {".env.example": ["SECRET_TOKEN", "PORT"]}
    assert not p.secret_hits  # .env not scanned
    assert "abcdefgh" not in p.model_dump_json()


def test_report_rows_have_status_and_confidence(fixture_path):
    p, _ = analyze(fixture_path("react-vite"))
    rows = {r["area"]: r for r in discovery_report(p)}
    assert rows["Frontend"]["status"] == "CONFIRMED"
    assert rows["Deployment Target"]["status"] == "REQUIRES USER INPUT"
    assert rows["Existing Pipeline"]["status"] == "NOT FOUND"
    assert all(0 <= r["confidence"] <= 1 for r in rows.values())


# ---------------------------------------------------------------- corrections
def test_user_can_correct_detection(fixture_path):
    p, _ = analyze(fixture_path("react-vite"))
    fixed = apply(p, [Correction(component="web", field="command", kind=CommandKind.BUILD, value="npm run build"),
                      Correction(component="web", field="runtime_version", value="22")])
    c = fixed.component("web")
    assert c.runtime_version == "22" and c.commands[CommandKind.BUILD].evidence[0].file == "(user correction)"
    assert len(fixed.corrections) == 2
    assert p.component("web").runtime_version == "20"  # original untouched


def test_correction_rejects_unknown_component(fixture_path):
    p, _ = analyze(fixture_path("react-vite"))
    with pytest.raises(CorrectionError):
        apply(p, [Correction(component="nope", field="role", value="backend")])
