"""Repository-derived names, paths and commands must not reach generated pipelines as code.

Component names, directories, file names and detected commands end up in shell commands, Groovy
strings and provider expressions ($(...), ${{ }}, {{ }}). A crafted directory such as
`web$(touch pwned)` previously produced `cd "$CI_PROJECT_DIR/web$(touch pwned)"`, which a CI shell
would execute. Such values now block generation with an explanation.
"""

from __future__ import annotations

import json

import pytest

from cicd_agent.corrections import Correction
from cicd_agent.model import CommandKind
from cicd_agent.plan import Requirements
from cicd_agent.planner import unsafe_repository_values
from cicd_agent.service import AgentService

PROVIDERS = ["github-actions", "gitlab-ci", "azure-pipelines", "jenkins", "bitbucket-pipelines", "circleci"]
NODE = {"name": "w", "scripts": {"test": "jest"}, "devDependencies": {"jest": "1"}, "engines": {"node": "20"}}


def _node(dir_):
    dir_.mkdir(parents=True, exist_ok=True)
    (dir_ / "package.json").write_text(json.dumps(NODE))
    (dir_ / "package-lock.json").write_text("{}")


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("dirname", ["web$(touch pwned)", "web`id`", "web'q", "web${{x}}", "web{{x}}", "web x"])
def test_hostile_directory_names_block_generation_for_every_provider(tmp_path, provider, dirname):
    repo = tmp_path / "repo"
    _node(repo / dirname)
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider=provider))
    assert res.pipeline is None, "nothing is generated"
    assert any("come from the repository" in b and repr(dirname) in b for b in res.plan.blocking_issues)


def test_hostile_solution_file_name_blocks_the_dotnet_command(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "x$(id).sln").write_text("")
    (repo / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
                                     "<TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="gitlab-ci"))
    assert res.pipeline is None and any("detected install command" in b for b in res.plan.blocking_issues)


def test_excluding_the_hostile_component_unblocks_the_rest(tmp_path):
    repo = tmp_path / "repo"
    _node(repo / "web$(touch pwned)")
    _node(repo / "api")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    bad = next(c.name for c in profile.components if "$(" in c.name)
    profile, inv = svc.analyze(str(repo), corrections=[Correction(component=bad, field="exclude", value=True)])
    res = svc.generate(profile, inv, Requirements(provider="gitlab-ci"))
    assert res.pipeline is not None and "$(touch" not in res.pipeline.content


def test_plain_values_quoted_literals_and_user_commands_are_accepted(tmp_path):
    repo = tmp_path / "repo"
    _node(repo / "services" / "web-app_2.0")
    svc = AgentService(tmp_path / "state")
    profile, _ = svc.analyze(str(repo))
    comp = profile.components[0]
    assert unsafe_repository_values(comp) == []
    test_cmd = comp.commands[CommandKind.UNIT_TEST]
    comp.commands[CommandKind.UNIT_TEST] = test_cmd.model_copy(
        update={"run": 'dotnet test A.sln --logger "trx;LogFileName=test-results.trx" && echo done'})
    assert unsafe_repository_values(comp) == [], "template-quoted literal without expansion characters"
    comp.commands[CommandKind.UNIT_TEST] = test_cmd.model_copy(update={"run": 'npm test -- "$(id)"'})
    assert unsafe_repository_values(comp), "a quoted $(...) still expands in a shell"
    profile, _ = svc.analyze(str(repo), corrections=[Correction(
        component=comp.name, field="command", kind=CommandKind.UNIT_TEST, value="npm test -- --ci | tee out.txt")])
    assert unsafe_repository_values(profile.components[0]) == [], "user-supplied commands are the user's own"


PYPROJECT_WITH_EXTRAS = """[project]
name = "svc"
version = "0.1.0"
requires-python = ">=3.11"
dependencies = ["fastapi"]

[project.optional-dependencies]
dev = ["pytest"]
"""


@pytest.mark.parametrize("provider", PROVIDERS)
def test_pip_extras_install_is_not_blocked(tmp_path, provider):
    # The agent writes `python -m pip install ".[dev]"` itself; its own check used to block it.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(PYPROJECT_WITH_EXTRAS)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_x.py").write_text("def test_x():\n    assert True\n")
    svc = AgentService(tmp_path / "state")
    profile, inv = svc.analyze(str(repo))
    comp = profile.components[0]
    assert comp.commands[CommandKind.INSTALL].run == 'python -m pip install ".[dev]"'
    assert unsafe_repository_values(comp) == []
    res = svc.generate(profile, inv, Requirements(provider=provider))
    assert res.pipeline is not None, res.plan.blocking_issues
    assert ".[dev]" in res.pipeline.content and res.validation.status != "INVALID"


@pytest.mark.parametrize("run", ['pip install "$[x]"', 'pip install ".[dev]$(id)"', "pip install .[dev]",
                                 'pip install ".[${{x}}]"', 'pip install "[`id`]"'])
def test_brackets_do_not_open_expressions(tmp_path, run):
    repo = tmp_path / "repo"
    _node(repo / "web")
    profile, _ = AgentService(tmp_path / "state").analyze(str(repo))
    comp = profile.components[0]
    comp.commands[CommandKind.INSTALL] = comp.commands[CommandKind.INSTALL].model_copy(update={"run": run})
    assert unsafe_repository_values(comp), f"{run!r} must still be blocked"
