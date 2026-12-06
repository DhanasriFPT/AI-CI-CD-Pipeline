"""Resolve GitHub Action tags to full commit SHAs with `git ls-remote`.

Writes cicd_agent/providers/github_actions/action-pins.json. The generator only
emits actions listed there, so every `uses:` is pinned to a SHA that was
resolved from a real upstream tag (annotated tags are peeled to the commit).

Usage: python tools/refresh_action_pins.py
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "cicd_agent" / "providers" / "github_actions" / "action-pins.json"

# action repository -> major version to track (latest tag inside that major is used)
ACTIONS = {
    "actions/checkout": "v7",
    "actions/setup-node": "v7",
    "actions/setup-python": "v7",
    "actions/setup-java": "v6",
    "actions/setup-dotnet": "v6",
    "actions/upload-artifact": "v7",
    "actions/download-artifact": "v8",
    "actions/dependency-review-action": "v5",
    "github/codeql-action": "v4",
    "pnpm/action-setup": None,
    "docker/setup-buildx-action": "v4",
    "docker/login-action": "v4",
    "docker/build-push-action": "v7",
    "azure/login": "v3",
    "azure/webapps-deploy": "v3",
    "azure/setup-kubectl": "v5",
    "aquasecurity/trivy-action": None,
}

TAG = re.compile(r"^refs/tags/(v\d+(?:\.\d+){0,2})(\^\{\})?$")


def vkey(tag: str) -> tuple[int, ...]:
    return tuple(int(x) for x in tag[1:].split("."))


def resolve(repo: str, major: str | None) -> dict:
    out = subprocess.run(["git", "ls-remote", "--tags", f"https://github.com/{repo}.git"],
                         capture_output=True, text=True, check=True, timeout=60).stdout
    tags: dict[str, dict[str, str]] = {}
    for line in out.splitlines():
        sha, ref = line.split("\t")
        m = TAG.match(ref)
        if not m:
            continue
        entry = tags.setdefault(m.group(1), {})
        entry["peeled" if m.group(2) else "ref"] = sha
    candidates = [t for t in tags if t.count(".") == 2 and (major is None or t.split(".")[0] == major)]
    if not candidates:
        raise RuntimeError(f"No semver tags for {repo} (major={major})")
    best = max(candidates, key=vkey)
    sha = tags[best].get("peeled") or tags[best]["ref"]
    return {"tag": best, "sha": sha}


def main() -> int:
    pins = {}
    for repo, major in ACTIONS.items():
        pins[repo] = resolve(repo, major)
        print(f"{repo:40s} {pins[repo]['tag']:10s} {pins[repo]['sha']}")
    OUT.write_text(json.dumps({"resolved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "method": "git ls-remote --tags (annotated tags peeled)",
                               "pins": pins}, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
