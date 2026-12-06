"""Materialise the sample repositories used by the test-suite.

The fixtures are DEMONSTRATION DATA. Secret-looking strings in `fake-secrets`
are public documentation examples (for example AWS's AKIAIOSFODNN7EXAMPLE) and
are intentionally harmless.

Run:  python tests/fixtures/build_fixtures.py
The repos are written to tests/fixtures/repos/ and committed so tests do not
depend on this script, but it documents exactly how they were produced.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).parent / "repos"


def w(repo: str, rel: str, content: str | dict) -> None:
    p = ROOT / repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, dict):
        content = json.dumps(content, indent=2) + "\n"
    p.write_text(content, encoding="utf-8", newline="\n")


def npm_lock(name: str) -> dict:
    return {"name": name, "version": "1.0.0", "lockfileVersion": 3, "requires": True,
            "packages": {"": {"name": name, "version": "1.0.0"}}}


def react_vite(repo: str, base: str = "", e2e: bool = False) -> None:
    pre = f"{base}/" if base else ""
    scripts = {"dev": "vite", "build": "tsc -b && vite build", "lint": "eslint .",
               "typecheck": "tsc --noEmit", "test": "vitest run", "format:check": "prettier --check ."}
    dev = {"vite": "^5.4.0", "vitest": "^2.1.0", "typescript": "^5.6.0", "eslint": "^9.0.0",
           "prettier": "^3.3.0", "@vitejs/plugin-react": "^4.3.0"}
    if e2e:
        scripts["test:e2e"] = "playwright test"
        dev["@playwright/test"] = "^1.48.0"
        w(repo, f"{pre}playwright.config.ts", "import { defineConfig } from '@playwright/test';\nexport default defineConfig({ testDir: './e2e' });\n")
        w(repo, f"{pre}e2e/home.spec.ts", "import { test, expect } from '@playwright/test';\ntest('home', async ({ page }) => { await page.goto('/'); await expect(page).toHaveTitle(/App/); });\n")
    w(repo, f"{pre}package.json", {"name": "web", "private": True, "version": "1.0.0", "type": "module",
                                   "engines": {"node": ">=20"}, "scripts": scripts,
                                   "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1"},
                                   "devDependencies": dev})
    w(repo, f"{pre}package-lock.json", npm_lock("web"))
    w(repo, f"{pre}.nvmrc", "20\n")
    w(repo, f"{pre}tsconfig.json", {"compilerOptions": {"strict": True, "jsx": "react-jsx"}})
    w(repo, f"{pre}vite.config.ts", "import { defineConfig } from 'vite';\nimport react from '@vitejs/plugin-react';\nexport default defineConfig({ plugins: [react()] });\n")
    w(repo, f"{pre}index.html", "<!doctype html><html><head><title>App</title></head><body><div id=\"root\"></div></body></html>\n")
    w(repo, f"{pre}src/App.tsx", "export default function App() { return <h1>App</h1>; }\n")
    w(repo, f"{pre}src/App.test.tsx", "import { test, expect } from 'vitest';\ntest('adds', () => expect(1 + 1).toBe(2));\n")
    w(repo, f"{pre}eslint.config.js", "export default [];\n")


def fastapi(repo: str, base: str = "", migrations: bool = False) -> None:
    pre = f"{base}/" if base else ""
    w(repo, f"{pre}requirements.txt", "fastapi==0.115.0\nuvicorn==0.30.6\npsycopg2-binary==2.9.9\n")
    w(repo, f"{pre}requirements-dev.txt", "pytest==8.3.3\nhttpx==0.27.2\nruff==0.6.9\n")
    w(repo, f"{pre}pyproject.toml", '[tool.ruff]\nline-length = 100\n\n[tool.pytest.ini_options]\ntestpaths = ["tests"]\n')
    w(repo, f"{pre}.python-version", "3.12\n")
    w(repo, f"{pre}app/__init__.py", "")
    w(repo, f"{pre}app/main.py", "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get('/health')\ndef health():\n    return {'status': 'ok'}\n")
    w(repo, f"{pre}tests/test_main.py", "from fastapi.testclient import TestClient\nfrom app.main import app\n\n\ndef test_health():\n    assert TestClient(app).get('/health').json() == {'status': 'ok'}\n")
    w(repo, f"{pre}tests/integration/test_api.py", "def test_placeholder_integration():\n    assert True\n")
    w(repo, f"{pre}Dockerfile", "FROM python:3.12-slim\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\nCOPY app ./app\nUSER 10001\nCMD [\"uvicorn\", \"app.main:app\", \"--host\", \"0.0.0.0\", \"--port\", \"8000\"]\n")
    w(repo, f"{pre}.env.example", "DATABASE_URL=\nAPP_SECRET_KEY=\nLOG_LEVEL=info\n")
    if migrations:
        w(repo, f"{pre}alembic.ini", "[alembic]\nscript_location = alembic\n")
        w(repo, f"{pre}alembic/versions/0001_init.py", "revision = '0001'\ndown_revision = None\n\n\ndef upgrade():\n    pass\n")


def build() -> None:
    # 1. React + Vite
    react_vite("react-vite")
    w("react-vite", "README.md", "# React Vite sample (demonstration data)\n")

    # 2. FastAPI
    fastapi("fastapi-service")
    w("fastapi-service", "README.md", "# FastAPI sample (demonstration data)\n")

    # 3. React + FastAPI monorepo
    react_vite("react-fastapi-monorepo", "frontend", e2e=True)
    fastapi("react-fastapi-monorepo", "backend", migrations=True)
    w("react-fastapi-monorepo", "docker-compose.yml",
      "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}\n"
      "  api:\n    build: ./backend\n    depends_on: [db]\n")
    w("react-fastapi-monorepo", "README.md", "# React + FastAPI monorepo (demonstration data)\n")

    # 4. Spring Boot (Maven wrapper)
    r = "spring-boot-app"
    w(r, "pom.xml", """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.3.4</version>
  </parent>
  <groupId>com.example</groupId>
  <artifactId>orders</artifactId>
  <version>0.0.1-SNAPSHOT</version>
  <properties>
    <java.version>21</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.postgresql</groupId>
      <artifactId>postgresql</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-test</artifactId>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
""")
    w(r, "mvnw", "#!/bin/sh\n# Maven wrapper placeholder for fixture purposes\nexec mvn \"$@\"\n")
    w(r, ".mvn/wrapper/maven-wrapper.properties", "distributionUrl=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.zip\n")
    w(r, "src/main/java/com/example/orders/OrdersApplication.java", "package com.example.orders;\npublic class OrdersApplication {}\n")
    w(r, "src/test/java/com/example/orders/OrdersApplicationTests.java", "package com.example.orders;\nclass OrdersApplicationTests {}\n")
    w(r, "src/main/resources/db/migration/V1__init.sql", "CREATE TABLE orders (id BIGINT PRIMARY KEY);\n")
    w(r, "Dockerfile", "FROM eclipse-temurin:21-jre\nCOPY target/*.jar /app.jar\nUSER 10001\nENTRYPOINT [\"java\",\"-jar\",\"/app.jar\"]\n")

    # 5. .NET
    r = "dotnet-api"
    w(r, "Shop.sln", "Microsoft Visual Studio Solution File, Format Version 12.00\n")
    w(r, "src/Shop.Api/Shop.Api.csproj", '<Project Sdk="Microsoft.NET.Sdk.Web">\n  <PropertyGroup>\n    <TargetFramework>net8.0</TargetFramework>\n  </PropertyGroup>\n</Project>\n')
    w(r, "src/Shop.Api/Program.cs", "var app = WebApplication.CreateBuilder(args).Build();\napp.MapGet(\"/health\", () => \"ok\");\napp.Run();\n")
    w(r, "tests/Shop.Api.Tests/Shop.Api.Tests.csproj", '<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup>\n    <TargetFramework>net8.0</TargetFramework>\n  </PropertyGroup>\n  <ItemGroup>\n    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.11.1" />\n    <PackageReference Include="NUnit" Version="4.2.2" />\n  </ItemGroup>\n</Project>\n')
    w(r, "tests/Shop.Api.Tests/HealthTests.cs", "using NUnit.Framework;\npublic class HealthTests { [Test] public void Ok() => Assert.Pass(); }\n")

    # 6. Repository with an existing pipeline
    r = "existing-pipeline"
    w(r, "package.json", {"name": "svc", "version": "1.0.0", "scripts": {"test": "jest", "lint": "eslint ."},
                          "dependencies": {"express": "^4.21.0"}, "devDependencies": {"jest": "^29.7.0", "eslint": "^9.0.0"}})
    w(r, "package-lock.json", npm_lock("svc"))
    w(r, "index.js", "require('express')().listen(3000);\n")
    w(r, "index.test.js", "test('x', () => expect(1).toBe(1));\n")
    w(r, ".github/workflows/ci.yml", "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm ci\n      - run: npm test\n")

    # 7. Repository without tests
    r = "no-tests"
    w(r, "package.json", {"name": "notests", "version": "1.0.0",
                          "scripts": {"start": "node index.js", "test": "echo \"Error: no test specified\" && exit 1"},
                          "dependencies": {"express": "^4.21.0"}})
    w(r, "package-lock.json", npm_lock("notests"))
    w(r, "index.js", "require('express')().listen(3000);\n")

    # 8. Missing lockfile
    r = "no-lockfile"
    w(r, "package.json", {"name": "nolock", "version": "1.0.0", "scripts": {"test": "vitest run", "build": "vite build"},
                          "dependencies": {"react": "^18.3.1"}, "devDependencies": {"vite": "^5.4.0", "vitest": "^2.1.0"}})
    w(r, "src/main.jsx", "export {};\n")

    # 9. Harmless fake secret patterns (public documentation examples)
    r = "fake-secrets"
    w(r, "requirements.txt", "flask==3.0.3\npytest==8.3.3\n")
    w(r, "app.py", "from flask import Flask\napp = Flask(__name__)\n")
    w(r, "config.py", "# DEMO ONLY: AWS documentation example key, not a real credential\n"
                      "AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'\n"
                      "DATABASE_URL = 'postgresql://demo:Pr0dPassw0rd9@db.example.invalid:5432/app'\n"
                      "API_TOKEN = '${API_TOKEN}'\n")
    w(r, "tests/test_app.py", "def test_ok():\n    assert True\n")

    # 10. Multi-service repository
    r = "multi-service"
    w(r, "services/api/package.json", {"name": "api", "version": "1.0.0",
                                       "scripts": {"test": "jest", "lint": "eslint .", "build": "tsc -p ."},
                                       "dependencies": {"@nestjs/core": "^10.4.0", "express": "^4.21.0"},
                                       "devDependencies": {"jest": "^29.7.0", "typescript": "^5.6.0", "eslint": "^9.0.0"}})
    w(r, "services/api/package-lock.json", npm_lock("api"))
    w(r, "services/api/src/main.ts", "export {};\n")
    w(r, "services/api/Dockerfile", "FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nRUN npm ci && npm run build\nUSER node\nCMD [\"node\",\"dist/main.js\"]\n")
    w(r, "services/web/package.json", {"name": "web", "version": "1.0.0",
                                       "scripts": {"build": "next build", "lint": "next lint", "test": "jest"},
                                       "dependencies": {"next": "^14.2.0", "react": "^18.3.1"},
                                       "devDependencies": {"jest": "^29.7.0"}})
    w(r, "services/web/pnpm-lock.yaml", "lockfileVersion: '9.0'\n")
    w(r, "services/web/pages/index.js", "export default function Home() { return null; }\n")
    w(r, "services/worker/pyproject.toml", '[tool.poetry]\nname = "worker"\nversion = "0.1.0"\n\n'
                                           '[tool.poetry.dependencies]\npython = "^3.11"\ncelery = "^5.4"\n\n'
                                           '[tool.poetry.group.dev.dependencies]\npytest = "^8.3"\n')
    w(r, "services/worker/poetry.lock", "# demo lockfile\n")
    w(r, "services/worker/worker/__init__.py", "")
    w(r, "services/worker/tests/test_worker.py", "def test_ok():\n    assert True\n")
    w(r, "k8s/api-deployment.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  replicas: 2\n"
                                    "  selector:\n    matchLabels: {app: api}\n  template:\n    metadata:\n      labels: {app: api}\n"
                                    "    spec:\n      containers:\n        - name: api\n          image: REPLACE_ME/api:latest\n")
    w(r, "infra/main.tf", 'resource "azurerm_kubernetes_cluster" "main" {\n  name = "demo"\n}\n')

    # 11. Unsupported stack (Go)
    w("unsupported-go", "go.mod", "module example.com/demo\n\ngo 1.22\n")
    w("unsupported-go", "main.go", "package main\n\nfunc main() {}\n")


if __name__ == "__main__":
    build()
    print(f"Fixtures written to {ROOT}")
