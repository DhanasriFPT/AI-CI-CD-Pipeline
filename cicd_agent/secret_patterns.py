"""Deterministic secret-pattern detection. Values are never returned unmasked."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key-id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github-fine-grained-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+")),
    ("anthropic-api-key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b")),
    ("openai-api-key", re.compile(r"\bsk-(proj-)?[A-Za-z0-9]{32,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("private-key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----")),
    ("azure-storage-connection-string", re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}")),
    ("db-url-with-password", re.compile(r"\b[a-z][a-z0-9+]*://[^\s:/@]+:[^\s@/$]{3,}@[^\s/]+")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("generic-secret-assignment", re.compile(
        r"(?i)\b([A-Z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_?SECRET))\b"
        r"\s*[:=]\s*['\"]?([^\s'\"$#{}<>]{8,})")),
]

# Values that are clearly references or placeholders rather than secrets.
SAFE_VALUE = re.compile(
    r"^(\$\{\{.*\}\}|\$\{?[A-Z_][A-Z0-9_]*\}?|<[^>]+>|%[A-Z_]+%|changeme|placeholder|example|dummy|"
    r"xxx+|\*+|REPLACE_ME.*|TODO.*|secrets\.[A-Za-z0-9_]+|vars\.[A-Za-z0-9_]+|env\.[A-Za-z0-9_]+|true|false|null|none)$",
    re.I)


@dataclass(frozen=True)
class Hit:
    line: int
    rule: str
    masked: str


def mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * min(len(value) - 4, 12)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def scan_text(text: str) -> list[Hit]:
    hits: list[Hit] = []
    for i, line in enumerate(text.splitlines(), start=1):
        # `${{ secrets.X }}` is a reference, not a value: blank only those spans (keeping columns) so a
        # literal secret elsewhere on the same line is still found.
        line = re.sub(r"\$\{\{.*?\}\}", lambda m: " " * len(m.group(0)), line)
        for rule, rx in RULES:
            for m in rx.finditer(line):
                if rule == "generic-secret-assignment":
                    value = m.group(3)
                    if SAFE_VALUE.match(value) or shannon_entropy(value) < 3.0:
                        continue
                elif rule == "db-url-with-password":
                    pw = m.group(0).split("://", 1)[1].split("@", 1)[0].split(":", 1)[1]
                    if SAFE_VALUE.match(pw) or pw.startswith("$"):
                        continue
                    value = m.group(0)
                else:
                    value = m.group(0)
                hits.append(Hit(line=i, rule=rule, masked=mask(value)))
    return hits


SCANNABLE_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg",
                      ".env", ".properties", ".xml", ".cs", ".java", ".kt", ".tf", ".tfvars", ".sh", ".ps1",
                      ".md", ".txt", ".conf", ".config", "Dockerfile", "Jenkinsfile")
