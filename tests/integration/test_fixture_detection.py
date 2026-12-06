"""Integration: detection against complete fixture repositories (demonstration data)."""

from __future__ import annotations

import pytest

from cicd_agent.detectors import analyze
from cicd_agent.model import CommandKind

pytestmark = pytest.mark.integration


def test_react_vite(fixture_path):
    p, _ = analyze(fixture_path("react-vite"))
    (c,) = p.components
    assert c.frameworks == ["React", "Vite"] and c.package_manager == "npm"
    assert c.runtime_version == "20" and c.artifact_paths == ["dist"]
    assert {CommandKind.LINT, CommandKind.TYPECHECK, CommandKind.UNIT_TEST, CommandKind.BUILD, CommandKind.FORMAT} \
        <= set(c.commands)


def test_fastapi(fixture_path):
    p, _ = analyze(fixture_path("fastapi-service"))
    (c,) = p.components
    assert c.frameworks == ["FastAPI"] and c.runtime_version == "3.12"
    assert c.commands[CommandKind.UNIT_TEST].run == "python -m pytest tests --ignore=tests/integration"
    assert c.commands[CommandKind.INTEGRATION_TEST].run == "python -m pytest tests/integration"
    assert "requirements-dev.txt" in c.commands[CommandKind.INSTALL].run
    assert c.dockerfile == "Dockerfile"


def test_react_fastapi_monorepo(fixture_path):
    p, _ = analyze(fixture_path("react-fastapi-monorepo"))
    assert p.monorepo
    names = {c.name: c for c in p.components}
    assert names["frontend"].commands[CommandKind.E2E_TEST].run == "npm run test:e2e"
    assert names["backend"].dockerfile == "backend/Dockerfile"
    assert [d.value for d in p.databases] == ["PostgreSQL"]
    assert "backend/alembic/versions" in p.migrations


def test_spring_boot(fixture_path):
    (c,) = analyze(fixture_path("spring-boot-app"))[0].components
    assert c.frameworks == ["Spring Boot"] and c.runtime_version == "21"
    assert c.commands[CommandKind.UNIT_TEST].run == "./mvnw -B -ntp test"


def test_dotnet(fixture_path):
    (c,) = analyze(fixture_path("dotnet-api"))[0].components
    assert c.runtime_version == "8.0.x" and c.test_frameworks == ["NUnit"]
    assert c.commands[CommandKind.BUILD].run.startswith("dotnet build Shop.sln")


def test_existing_pipeline(fixture_path):
    p, _ = analyze(fixture_path("existing-pipeline"))
    assert [e.path for e in p.existing_pipelines] == [".github/workflows/ci.yml"]


def test_no_tests(fixture_path):
    (c,) = analyze(fixture_path("no-tests"))[0].components
    assert CommandKind.UNIT_TEST not in c.commands


def test_missing_lockfile(fixture_path):
    (c,) = analyze(fixture_path("no-lockfile"))[0].components
    assert c.lockfile is None and c.commands[CommandKind.INSTALL].run == "npm install"


def test_fake_secrets_masked(fixture_path):
    p, _ = analyze(fixture_path("fake-secrets"))
    assert {(h.file, h.rule) for h in p.secret_hits} == {("config.py", "aws-access-key-id"),
                                                        ("config.py", "db-url-with-password")}
    dumped = p.model_dump_json()
    assert "AKIAIOSFODNN7EXAMPLE" not in dumped and "Pr0dPassw0rd9" not in dumped


def test_multi_service(fixture_path):
    p, _ = analyze(fixture_path("multi-service"))
    assert {c.package_manager for c in p.components} == {"npm", "pnpm", "poetry"}
    assert p.kubernetes_manifests == ["k8s/api-deployment.yaml"]
    assert any(f.value == "Azure Kubernetes Service" and f.status.value == "INFERRED" for f in p.findings)


def test_unsupported_and_empty(fixture_path, tmp_path):
    p, _ = analyze(fixture_path("unsupported-go"))
    assert p.components == [] and any("No supported" in w for w in p.warnings)
    p, _ = analyze(tmp_path)
    assert p.components == [] and any("empty" in w for w in p.warnings)
