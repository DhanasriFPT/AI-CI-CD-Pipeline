"""Append-only audit log (JSON Lines). Never stores secret values."""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .secret_patterns import scan_text

SENSITIVE_KEY = re.compile(r"(?i)(password|passwd|secret|token|api[_-]?key|credential|private[_-]?key|webhook)")


def _redact(value: Any, key: str = "") -> Any:
    if isinstance(value, dict):
        return {k: _redact(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(v, key) for v in value]
    if isinstance(value, str):
        # Names of secrets are fine; values that look like secrets are not.
        if SENSITIVE_KEY.search(key) and key not in ("required_secrets", "secret_names", "security_warnings") \
                and not re.fullmatch(r"[A-Z][A-Z0-9_]*", value):
            return "[REDACTED]"
        if scan_text(value):
            return "[REDACTED: matched secret pattern]"
    return value


class AuditLog:
    def __init__(self, state_dir: str | os.PathLike[str]):
        self.path = Path(state_dir) / "audit.jsonl"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: str, *, user: str | None = None, repository: str | None = None,
               **fields: Any) -> dict[str, Any]:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event": event,
            "user": user or _current_user(),
            "repository": repository,
            **_redact(fields),
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def entries(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]


def content_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - user lookup is best-effort
        return "unknown"
