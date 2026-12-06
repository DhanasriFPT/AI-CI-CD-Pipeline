"""User corrections to detected configuration. Every correction is recorded."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from .model import Command, CommandKind, Component, Evidence, RepoProfile, Status
from .scanner import normalize


class CorrectionError(ValueError):
    pass


class Correction(BaseModel):
    component: str
    field: str  # role | runtime_version | package_manager | command | remove_command | dockerfile | exclude
    value: Any = None
    kind: CommandKind | None = None
    working_dir: str | None = None


EDITABLE_FIELDS = {"role", "runtime_version", "package_manager", "dockerfile"}
ROLES = {"frontend", "backend", "fullstack", "library", "workspace-root", "unknown"}


def apply(profile: RepoProfile, corrections: list[Correction]) -> RepoProfile:
    p = profile.model_copy(deep=True)
    for c in corrections:
        comp: Component | None = p.component(c.component)
        if comp is None:
            raise CorrectionError(f"Unknown component '{c.component}'.")
        if c.field == "exclude":
            p.components = [x for x in p.components if x.name != comp.name]
        elif c.field in EDITABLE_FIELDS:
            if c.field == "role" and c.value not in ROLES:
                raise CorrectionError(f"role must be one of {sorted(ROLES)}")
            if c.field == "dockerfile" and c.value is not None and not isinstance(c.value, str):
                raise CorrectionError("dockerfile must be a repository-relative path")
            setattr(comp, c.field, c.value)
            if c.field == "runtime_version":
                comp.runtime_version_status = Status.CONFIRMED if c.value else Status.REQUIRES_USER_INPUT
        elif c.field == "command":
            if c.kind is None or not isinstance(c.value, str) or not c.value.strip():
                raise CorrectionError("command corrections need 'kind' and a non-empty 'value'.")
            if "\n" in c.value:
                raise CorrectionError("command corrections must be a single line.")
            comp.commands[c.kind] = Command(
                kind=c.kind, run=c.value.strip(), working_dir=normalize(c.working_dir or comp.path),
                status=Status.CONFIRMED, confidence=1.0,
                evidence=[Evidence(file="(user correction)", detail="provided by user; verified by validator")])
        elif c.field == "remove_command":
            if c.kind is None:
                raise CorrectionError("remove_command needs 'kind'.")
            comp.commands.pop(c.kind, None)
        else:
            raise CorrectionError(f"Unsupported correction field '{c.field}'.")
        p.corrections.append(c.model_dump(mode="json"))
    p.monorepo = len([x for x in p.components if x.role != "workspace-root"]) > 1
    return p
