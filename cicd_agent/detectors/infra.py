"""Containers, orchestration, IaC, databases, env templates and existing CI/CD."""

from __future__ import annotations

import re

import yaml

from ..model import ExistingPipeline, Finding, RepoProfile, Status
from ..scanner import RepoInventory
from .base import ev, finding

DB_IMAGES = {
    "postgres": "PostgreSQL", "postgis": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB",
    "mongo": "MongoDB", "redis": "Redis", "mcr.microsoft.com/mssql": "SQL Server",
}
DB_DEPS = {
    "psycopg": "PostgreSQL", "psycopg2": "PostgreSQL", "psycopg2-binary": "PostgreSQL", "asyncpg": "PostgreSQL",
    '"pg"': "PostgreSQL", "pymysql": "MySQL", "mysqlclient": "MySQL", '"mysql2"': "MySQL",
    "pymongo": "MongoDB", '"mongoose"': "MongoDB", "postgresql</artifactId>": "PostgreSQL",
    "Npgsql": "PostgreSQL", "Microsoft.EntityFrameworkCore.SqlServer": "SQL Server",
}
ENV_TEMPLATES = (".env.example", ".env.sample", ".env.template", ".env.dist", "example.env")
CI_FILES = {
    ".gitlab-ci.yml": "GitLab CI/CD",
    "azure-pipelines.yml": "Azure DevOps Pipelines",
    "azure-pipelines.yaml": "Azure DevOps Pipelines",
    "Jenkinsfile": "Jenkins",
    "bitbucket-pipelines.yml": "Bitbucket Pipelines",
    ".circleci/config.yml": "CircleCI",
}


def _load_yaml_docs(text: str):
    try:
        return [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError:
        return None


def detect(inv: RepoInventory, profile: RepoProfile) -> None:
    # Docker ------------------------------------------------------------------
    profile.dockerfiles = [f for f in inv.files
                           if re.search(r"(^|/)(Dockerfile|[^/]+\.Dockerfile|Dockerfile\.[^/]+)$", f)]
    profile.compose_files = [f for f in inv.files
                             if re.search(r"(^|/)(docker-)?compose(\.[^/]+)?\.ya?ml$", f)]

    # Databases from compose ----------------------------------------------------
    seen_db: set[str] = set()
    for cf in profile.compose_files:
        text = inv.read_text(cf) or ""
        docs = _load_yaml_docs(text) or []
        for doc in docs:
            services = doc.get("services") if isinstance(doc, dict) else None
            if not isinstance(services, dict):  # compose files from the repository can have any shape
                continue
            for svc_name, svc in services.items():
                if not isinstance(svc, dict):
                    continue
                image = str(svc.get("image") or "")
                for key, label in DB_IMAGES.items():
                    if image.split(":")[0].endswith(key) or image.startswith(key):
                        if label not in seen_db:
                            seen_db.add(label)
                            profile.databases.append(finding("Database", label, Status.CONFIRMED, 0.9,
                                                             ev(cf, text, image, f"service '{svc_name}' image {image}")))
    # Databases from dependency manifests (inferred) ----------------------------
    manifests = [f for f in inv.files if f.rsplit("/", 1)[-1] in
                 ("requirements.txt", "pyproject.toml", "package.json", "pom.xml") or f.endswith(".csproj")]
    for mf in manifests:
        text = inv.read_text(mf) or ""
        for needle, label in DB_DEPS.items():
            if needle in text and label not in seen_db:
                seen_db.add(label)
                profile.databases.append(finding("Database", label, Status.INFERRED, 0.6,
                                                 ev(mf, text, needle, f"driver {needle.strip(chr(34))}")))

    # Migrations ------------------------------------------------------------------
    mig: set[str] = set()
    for f in inv.files:
        if f.endswith("alembic.ini"):
            mig.add(f)
        m = re.match(r"(.*/)?(migrations|alembic/versions|db/migrate|Migrations)/", f)
        if m:
            mig.add(f[: m.end() - 1])
        if re.search(r"(^|/)(flyway|liquibase)", f, re.I) or re.search(r"db/migration/V\d+__", f):
            mig.add(f.rsplit("/", 1)[0])
    profile.migrations = sorted(mig)

    # Kubernetes / Helm / Terraform --------------------------------------------------
    for f in inv.with_suffix(".yaml", ".yml"):
        if "/templates/" in f:  # Helm templates are not plain YAML
            continue
        if f.startswith(".github/") or f.rsplit("/", 1)[-1] in CI_FILES or f in profile.compose_files:
            continue
        text = inv.read_text(f) or ""
        if "apiVersion:" not in text or "kind:" not in text:
            continue
        docs = _load_yaml_docs(text) or []
        if any(isinstance(d, dict) and "apiVersion" in d and "kind" in d for d in docs):
            profile.kubernetes_manifests.append(f)
    profile.helm_charts = sorted(f.rsplit("/", 1)[0] if "/" in f else "." for f in inv.glob_name("Chart.yaml"))
    profile.terraform_dirs = sorted({f.rsplit("/", 1)[0] if "/" in f else "." for f in inv.with_suffix(".tf")})

    # Deployment-target hints (never treated as confirmed configuration) ----------
    tf_text = "\n".join(inv.read_text(f) or "" for f in inv.with_suffix(".tf"))
    hints = [("azurerm_linux_web_app", "Azure App Service"), ("azurerm_container_app", "Azure Container Apps"),
             ("azurerm_kubernetes_cluster", "Azure Kubernetes Service"), ("aws_ecs_service", "AWS ECS"),
             ("aws_eks_cluster", "AWS EKS"), ("google_container_cluster", "Google Kubernetes Engine")]
    for needle, label in hints:
        if needle in tf_text:
            tf_file = next(f for f in inv.with_suffix(".tf") if needle in (inv.read_text(f) or ""))
            profile.findings.append(finding("Deployment Target", label, Status.INFERRED, 0.5,
                                            ev(tf_file, inv.read_text(tf_file), needle, "Terraform resource")))
    if profile.kubernetes_manifests or profile.helm_charts:
        src = profile.kubernetes_manifests[0] if profile.kubernetes_manifests else profile.helm_charts[0] + "/Chart.yaml"
        profile.findings.append(finding("Deployment Target", "Kubernetes (cluster not identified)", Status.INFERRED, 0.5,
                                        ev(src, detail="Kubernetes manifest / Helm chart")))

    # Env templates: key names only, values are never stored --------------------------
    for f in inv.files:
        name = f.rsplit("/", 1)[-1]
        if name in ENV_TEMPLATES:
            keys = []
            for line in (inv.read_text(f) or "").splitlines():
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
                if m:
                    keys.append(m.group(1))
            profile.env_templates[f] = keys
        elif name.startswith(".env") and name not in ENV_TEMPLATES:
            profile.warnings.append(f"{f} looks like a real environment file; it was not read. "
                                    "Ensure it is git-ignored.")

    # Existing CI/CD --------------------------------------------------------------------
    for f in inv.files:
        provider = None
        if re.match(r"\.github/workflows/[^/]+\.ya?ml$", f):
            provider = "GitHub Actions"
        elif f in CI_FILES:
            provider = CI_FILES[f]
        if provider:
            summary = {}
            if provider != "Jenkins":
                docs = _load_yaml_docs(inv.read_text(f) or "")
                if docs and isinstance(docs[0], dict):
                    d = docs[0]
                    summary["top_level_keys"] = [str(k) for k in d.keys()][:20]
                    if provider == "GitHub Actions":
                        on = d.get("on", d.get(True))
                        summary["triggers"] = list(on.keys()) if isinstance(on, dict) else on
                        jobs = d.get("jobs")
                        summary["jobs"] = [str(k) for k in jobs] if isinstance(jobs, dict) else []
                elif docs is None:
                    summary["parse_error"] = True
            profile.existing_pipelines.append(ExistingPipeline(provider=provider, path=f, summary=summary))


def existing_pipeline_findings(profile: RepoProfile) -> list[Finding]:
    return [finding("Existing Pipeline", p.provider, Status.CONFIRMED, 1.0, ev(p.path)) for p in profile.existing_pipelines]
