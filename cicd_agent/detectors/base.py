"""Helpers shared by detectors."""

from __future__ import annotations

import re

from ..model import Command, CommandKind, Evidence, Finding, Status


def line_of(text: str, needle: str) -> int | None:
    """1-based line number of the first line containing needle."""
    for i, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return i
    return None


def line_of_regex(text: str, pattern: str) -> int | None:
    rx = re.compile(pattern)
    for i, line in enumerate(text.splitlines(), start=1):
        if rx.search(line):
            return i
    return None


def ev(file: str, text: str | None = None, needle: str | None = None, detail: str = "") -> Evidence:
    line = line_of(text, needle) if text is not None and needle else None
    return Evidence(file=file, line=line, detail=detail)


def finding(area: str, value: str, status: Status, confidence: float, *evidence: Evidence,
            component: str | None = None) -> Finding:
    return Finding(area=area, value=value, status=status, confidence=confidence,
                   evidence=list(evidence), component=component)


def cmd(kind: CommandKind, run: str, working_dir: str, status: Status, confidence: float,
        *evidence: Evidence) -> Command:
    return Command(kind=kind, run=run, working_dir=working_dir, status=status,
                   confidence=confidence, evidence=list(evidence))


def component_name(path: str, fallback: str) -> str:
    if path in (".", ""):
        return fallback
    return path.replace("/", "-")
