"""Security policy engine: provider-independent, deterministic rules on pipeline text and commands."""

from __future__ import annotations

import re

from .providers.base import Issue
from .secret_patterns import scan_text

RISKY_SHELL: list[tuple[str, re.Pattern[str], str, str]] = [
    ("pipe-to-shell", re.compile(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|k)?sh\b"), "error",
     "Downloads and executes a remote script without verification."),
    ("rm-rf-root", re.compile(r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(/|~|\$HOME)(\s|$)"), "error",
     "Recursive delete of a root/home directory."),
    ("chmod-777", re.compile(r"\bchmod\s+(-R\s+)?777\b"), "error", "World-writable permissions."),
    ("tls-disabled", re.compile(r"(\bcurl\b[^\n]*\s(-k|--insecure)\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|"
                                r"--trusted-host|GIT_SSL_NO_VERIFY|strict-ssl\s+false)"), "error",
     "TLS verification disabled."),
    ("sudo", re.compile(r"(^|[;&|]\s*)sudo\s"), "warning", "Uses sudo; confirm elevated privileges are required."),
    ("eval", re.compile(r"(^|[;&|]\s*)eval\s"), "warning", "Uses eval on dynamic input."),
    ("shell-trace", re.compile(r"\bset\s+-[a-z]*x"), "warning",
     "Shell tracing (set -x) can print secret values into logs."),
    ("ignored-failure", re.compile(r"\b(test|lint|audit|pytest|jest|vitest|mvn|gradle|dotnet\s+test|npm\s+(run|test)|"
                                   r"ruff|eslint|scan)\b[^\n]*\|\|\s*(true|:|exit\s+0)\b"), "error",
     "A quality/security command's failure is suppressed."),
]

DESTRUCTIVE_DB = re.compile(r"(?i)\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*;?\s*$|"
                            r"db:drop|db:reset|migrate\s+reset|--force-reset|flyway\s+clean|database\s+drop)\b")
MIGRATION = re.compile(r"(?i)\b(alembic\s+upgrade|manage\.py\s+migrate|flyway\s+migrate|liquibase\s+update|"
                       r"prisma\s+migrate\s+deploy|db:migrate|ef\s+database\s+update|knex\s+migrate|"
                       r"sequelize\s+db:migrate|rake\s+db:migrate)\b")
SECRET_ECHO = re.compile(r"(?i)\b(echo|printf|cat|print)\b[^\n]*\$\{\{\s*secrets\.")
UNTRUSTED_CTX = re.compile(r"\$\{\{\s*github\.(event\.(pull_request\.(title|body|head\.ref|head\.label)|issue\.(title|body)|"
                           r"comment\.body|review\.body|review_comment\.body|head_commit\.(message|author)|commits|"
                           r"pages)|head_ref)")


def scan_secrets(content: str) -> list[Issue]:
    return [Issue(severity="error", category="security", rule=f"hardcoded-secret:{h.rule}",
                  message=f"Possible hard-coded secret ({h.masked}). Use the provider's secret store.",
                  location=f"line {h.line}") for h in scan_text(content)]


def check_command(run: str, location: str, *, environment_tier: str | None = None,
                  migrations_approved: bool = False) -> list[Issue]:
    issues: list[Issue] = []
    for rule, rx, sev, msg in RISKY_SHELL:
        if rx.search(run):
            issues.append(Issue(severity=sev, category="security", rule=rule, message=msg, location=location))
    if DESTRUCTIVE_DB.search(run):
        issues.append(Issue(severity="error", category="security", rule="destructive-database-command",
                            message="Destructive database command in pipeline.", location=location))
    if MIGRATION.search(run):
        if environment_tier == "production" and not migrations_approved:
            issues.append(Issue(severity="error", category="security", rule="production-migration",
                                message="Database migration in a production job. Migrations are high risk and must "
                                        "run through an approved, separately gated process.", location=location))
        else:
            issues.append(Issue(severity="warning", category="security", rule="database-migration",
                                message="Database migration step: high risk; ensure backups and approval.",
                                location=location))
    if SECRET_ECHO.search(run):
        issues.append(Issue(severity="error", category="security", rule="secret-printed",
                            message="A secret is passed to an output command and may be printed to logs.",
                            location=location))
    elif "${{ secrets." in run.replace("${{secrets.", "${{ secrets."):
        issues.append(Issue(severity="warning", category="security", rule="secret-inline-in-script",
                            message="Secret interpolated directly into a script; pass it via env instead.",
                            location=location))
    if UNTRUSTED_CTX.search(run):
        issues.append(Issue(severity="error", category="security", rule="script-injection",
                            message="Untrusted event data interpolated into a shell script (script injection). "
                                    "Pass it through an environment variable.", location=location))
    return issues
