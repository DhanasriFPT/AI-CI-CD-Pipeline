"""Stack detection entry point: scan a repository and build a RepoProfile."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from .. import secret_patterns
from ..model import CommandKind, Evidence, Finding, RepoProfile, SecretHit, Status
from ..scanner import RepoInventory, scan
from . import infra, jvm_dotnet, node, python_

LOCKFILE_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "packages.lock.json"}


def analyze(path: str | os.PathLike[str]) -> tuple[RepoProfile, RepoInventory]:
    inv = scan(path)
    root = Path(path).resolve()
    profile = RepoProfile(root=str(root), name=root.name, files_scanned=len(inv.files))
    if not inv.files:
        profile.warnings.append("Repository is empty: nothing to build or test.")
        return profile, inv

    comps = node.detect(inv) + python_.detect(inv) + jvm_dotnet.detect_java(inv) + jvm_dotnet.detect_dotnet(inv)
    # Unique, stable component names.
    seen: dict[str, int] = {}
    for c in comps:
        if c.name in seen:
            seen[c.name] += 1
            c.name = f"{c.name}-{c.ecosystem}"
        else:
            seen[c.name] = 1
    profile.components = comps
    infra.detect(inv, profile)
    for c in comps:
        if not c.dockerfile:
            # Root-level Dockerfile belongs to a sole buildable component.
            if inv.exists("Dockerfile") and len([x for x in comps if x.role != "workspace-root"]) == 1 \
                    and c.role != "workspace-root":
                c.dockerfile = "Dockerfile"
    deployable = [c for c in comps if c.role not in ("workspace-root",)]
    profile.monorepo = len(deployable) > 1

    # Possible hard-coded secrets in the repository (masked; real .env files are never read).
    for f in inv.files:
        name = f.rsplit("/", 1)[-1]
        if name.startswith(".env") and name not in infra.ENV_TEMPLATES:
            continue
        if name in LOCKFILE_NAMES or not f.endswith(secret_patterns.SCANNABLE_SUFFIXES):
            continue
        text = inv.read_text(f)
        if not text:
            continue
        for h in secret_patterns.scan_text(text):
            profile.secret_hits.append(SecretHit(file=f, line=h.line, rule=h.rule, masked=h.masked))
    if profile.secret_hits:
        profile.warnings.append(f"{len(profile.secret_hits)} possible hard-coded secret(s) found in the repository. "
                                "Review and rotate if real; they are never copied into generated pipelines.")
    for c in comps:
        profile.warnings.extend(f"[{c.name}] {w}" for w in c.warnings)
    if not comps:
        profile.warnings.append("No supported application stack detected (Node.js, Python, Java, .NET).")
    return profile, inv


# ---------------------------------------------------------------------------
# Discovery report (Phase 1 table)
# ---------------------------------------------------------------------------

def _cmd_row(profile: RepoProfile, area: str, kind: CommandKind) -> dict[str, Any]:
    vals, evid, statuses, confs = [], [], [], []
    for c in profile.components:
        cmd = c.commands.get(kind)
        if cmd:
            vals.append(f"[{c.name}] {cmd.run}" + (f" (in {cmd.working_dir})" if cmd.working_dir != "." else ""))
            evid.extend(str(e) for e in cmd.evidence[:1])
            statuses.append(cmd.status)
            confs.append(cmd.confidence)
    if not vals:
        return {"area": area, "value": "-", "evidence": "No matching script/config found",
                "status": Status.NOT_FOUND.value, "confidence": 0.9 if profile.components else 0.0}
    status = Status.CONFIRMED if all(s == Status.CONFIRMED for s in statuses) else Status.INFERRED
    return {"area": area, "value": "; ".join(vals), "evidence": "; ".join(evid), "status": status.value,
            "confidence": round(min(confs), 2)}


def _row_from_findings(area: str, findings: list[Finding], not_found_status=Status.NOT_FOUND,
                       not_found_value="-") -> dict[str, Any]:
    if not findings:
        return {"area": area, "value": not_found_value, "evidence": "-", "status": not_found_status.value,
                "confidence": 0.0}
    status = Status.CONFIRMED if all(f.status == Status.CONFIRMED for f in findings) else \
        (Status.REQUIRES_USER_INPUT if any(f.status == Status.REQUIRES_USER_INPUT for f in findings) else Status.INFERRED)
    return {
        "area": area,
        "value": "; ".join((f"[{f.component}] " if f.component else "") + f.value for f in findings),
        "evidence": "; ".join(str(e) for f in findings for e in f.evidence[:1]),
        "status": status.value,
        "confidence": round(min(f.confidence for f in findings), 2),
    }


def discovery_report(profile: RepoProfile) -> list[dict[str, Any]]:
    def comp_findings(area: str, roles: tuple[str, ...] | None = None) -> list[Finding]:
        return [f for c in profile.components if roles is None or c.role in roles
                for f in c.findings if f.area == area]

    rows = [
        _row_from_findings("Frontend", comp_findings("Framework", ("frontend", "fullstack"))),
        _row_from_findings("Backend", comp_findings("Framework", ("backend", "fullstack"))),
        _row_from_findings("Runtime", comp_findings("Runtime")),
        _row_from_findings("Package Manager", comp_findings("Package Manager")),
        _cmd_row(profile, "Build Command", CommandKind.BUILD),
        _cmd_row(profile, "Unit Test Command", CommandKind.UNIT_TEST),
        _cmd_row(profile, "Integration Test Command", CommandKind.INTEGRATION_TEST),
        _cmd_row(profile, "E2E Test Command", CommandKind.E2E_TEST),
        _cmd_row(profile, "Lint Command", CommandKind.LINT),
        _row_from_findings("Docker", [Finding(area="Docker", value=d, status=Status.CONFIRMED, confidence=1.0,
                                              evidence=[Evidence(file=d)]) for d in profile.dockerfiles]),
        _row_from_findings("Database", profile.databases),
        _row_from_findings("Deployment Target", [f for f in profile.findings if f.area == "Deployment Target"],
                           not_found_status=Status.REQUIRES_USER_INPUT, not_found_value="Not configured in repository"),
        _row_from_findings("Existing Pipeline", infra.existing_pipeline_findings(profile)),
    ]
    return rows


def render_report_markdown(profile: RepoProfile) -> str:
    lines = [f"# Repository Discovery Report: {profile.name}", "",
             f"Files scanned: {profile.files_scanned}  |  Components: {len(profile.components)}  |  "
             f"Monorepo: {'yes' if profile.monorepo else 'no'}", "",
             "| Area | Detected Value | Evidence | Status | Confidence |",
             "|------|----------------|----------|--------|------------|"]
    for r in discovery_report(profile):
        lines.append(f"| {r['area']} | {r['value']} | {r['evidence']} | {r['status']} | {r['confidence']:.2f} |")
    if profile.components:
        lines += ["", "## Components", ""]
        for c in profile.components:
            lines.append(f"- **{c.name}** (`{c.path}`): {c.ecosystem}, role={c.role}, "
                         f"frameworks={', '.join(c.frameworks) or '-'}, tests={', '.join(c.test_frameworks) or '-'}")
    if profile.secret_hits:
        lines += ["", "## Possible hard-coded secrets (values masked)", ""]
        lines += [f"- {h.file}:{h.line} [{h.rule}] {h.masked}" for h in profile.secret_hits]
    if profile.env_templates:
        lines += ["", "## Environment templates (key names only)", ""]
        lines += [f"- {f}: {', '.join(k) or '-'}" for f, k in profile.env_templates.items()]
    if profile.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in profile.warnings]
    return "\n".join(lines) + "\n"
