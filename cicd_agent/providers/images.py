"""Container image digest pins shared by adapters (resolved by tools/refresh_image_pins.py)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

PINS_FILE = Path(__file__).parent / "image-pins.json"


@lru_cache
def image_pins() -> dict[str, str]:
    return json.loads(PINS_FILE.read_text(encoding="utf-8"))["pins"] if PINS_FILE.exists() else {}


def pin_image(ref: str) -> str:
    """`node:20` -> `node:20@sha256:...` when a verified digest exists; otherwise unchanged."""
    d = image_pins().get(ref)
    return f"{ref}@{d}" if d and "@" not in ref else ref


def runtime_image(ecosystem: str | None, version: str, package_manager: str | None, has_wrapper: bool) -> str:
    """Official image for a runtime version (the tags tools/refresh_image_pins.py resolves)."""
    v = version.removesuffix(".x")
    if ecosystem == "node":
        return f"node:{v}"
    if ecosystem == "python":
        return f"python:{v}"
    if ecosystem == "java":
        if package_manager == "maven":
            return f"eclipse-temurin:{v}-jdk" if has_wrapper else f"maven:3-eclipse-temurin-{v}"
        return f"eclipse-temurin:{v}-jdk" if has_wrapper else f"gradle:jdk{v}"
    if ecosystem == "dotnet":
        return f"mcr.microsoft.com/dotnet/sdk:{v}"
    raise ValueError(ecosystem)
