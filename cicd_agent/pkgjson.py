"""Read package.json from an untrusted repository without trusting its shape.

json.loads accepts any JSON value, so `[]`, `null` or `"engines": "node>=18"` would otherwise reach code
that calls `.get` or `.items` and crash analysis. Only well-typed fields are kept; anything else is dropped.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _str_map(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {k: v for k, v in value.items() if isinstance(k, str) and isinstance(v, str)}


def parse(text: str) -> dict[str, Any] | None:
    """The package.json fields the agent uses, each of the expected type; None if it is not a JSON object."""
    try:
        raw = json.loads(text)
    except ValueError:  # includes JSONDecodeError
        return None
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    for key in ("name", "packageManager"):
        if isinstance(raw.get(key), str):
            out[key] = raw[key]
    for key in ("dependencies", "devDependencies", "scripts", "engines"):
        out[key] = _str_map(raw.get(key))
    return out


def declares_package_manager(*files: Path) -> bool:
    """True if any of `files` is a package.json with a non-empty string `packageManager`."""
    for p in files:
        try:
            pkg = parse(p.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
        if pkg and pkg.get("packageManager"):
            return True
    return False
