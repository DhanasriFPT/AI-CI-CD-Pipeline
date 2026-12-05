"""Resolve container image tags used by the adapters to registry digests.

Writes cicd_agent/providers/image-pins.json. The generators append the
digest (`image:tag@sha256:...`) to every image listed there; images not listed
stay tag-pinned and the validator keeps warning about them.

The digest recorded is the one the registry returns for the tag itself (for
multi-arch images, the image index), read with an anonymous HEAD request: no
image is pulled and no credentials are used.

Usage: python tools/refresh_image_pins.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx

OUT = Path(__file__).resolve().parents[1] / "cicd_agent" / "providers" / "image-pins.json"

# Tags the GitLab adapter can emit for the runtime versions it supports.
IMAGES = (
    [f"node:{v}" for v in ("18", "20", "22", "24")]
    + [f"python:{v}" for v in ("3.10", "3.11", "3.12", "3.13", "3.14")]
    + [f"eclipse-temurin:{v}-jdk" for v in ("17", "21", "25")]
    + [f"maven:3-eclipse-temurin-{v}" for v in ("17", "21", "25")]
    + [f"gradle:jdk{v}" for v in ("17", "21", "25")]
    + [f"mcr.microsoft.com/dotnet/sdk:{v}" for v in ("8.0", "9.0", "10.0")]
    + ["alpine:3.22", "docker:27-cli", "docker:27-dind"]
    + ["aquasec/trivy:0.77.0"]  # Azure Pipelines container scan
    # CircleCI: convenience images where official images lack the tools CircleCI jobs need
    # (git + ssh for checkout; kubectl for deploys; Docker CLI for remote Docker).
    + [f"cimg/openjdk:{v}.0" for v in ("17", "21", "25")]
    + ["cimg/base:2026.11", "cimg/deploy:2026.11"]
)

ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


def split(ref: str) -> tuple[str, str, str]:
    name, tag = ref.rsplit(":", 1)
    first = name.split("/", 1)[0]
    if "." in first:
        return first, name.split("/", 1)[1], tag
    return "registry-1.docker.io", (name if "/" in name else f"library/{name}"), tag


def digest(client: httpx.Client, ref: str) -> str:
    registry, repo, tag = split(ref)
    headers = {"Accept": ACCEPT}
    if registry == "registry-1.docker.io":
        tok = client.get("https://auth.docker.io/token",
                         params={"service": "registry.docker.io", "scope": f"repository:{repo}:pull"})
        tok.raise_for_status()
        headers["Authorization"] = f"Bearer {tok.json()['token']}"
    r = client.head(f"https://{registry}/v2/{repo}/manifests/{tag}", headers=headers)
    r.raise_for_status()
    d = r.headers.get("Docker-Content-Digest", "")
    if not d.startswith("sha256:") or len(d) != 71:
        raise ValueError(f"{ref}: registry returned no usable digest")
    return d


def main() -> int:
    pins, failed = {}, []
    with httpx.Client(timeout=30, follow_redirects=True) as client:
        for ref in IMAGES:
            try:
                pins[ref] = digest(client, ref)
                print(f"{ref:40s} {pins[ref]}")
            except Exception as exc:  # noqa: BLE001 - report and continue; the tag stays unpinned
                failed.append(ref)
                print(f"{ref:40s} FAILED: {exc}", file=sys.stderr)
    OUT.write_text(json.dumps({"resolved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                               "source": "registry HEAD /v2/<repo>/manifests/<tag> (Docker-Content-Digest)",
                               "pins": pins}, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {len(pins)} pins to {OUT}" + (f"; {len(failed)} failed (left tag-pinned)" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
