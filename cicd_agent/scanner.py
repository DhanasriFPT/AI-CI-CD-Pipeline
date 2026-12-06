"""Repository scanner: builds a read-only inventory of relevant files."""

from __future__ import annotations

import os
import stat
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

IGNORED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", ".env.d", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".nox", "dist", "build",
    "out", "target", "bin", "obj", ".next", ".nuxt", ".angular", ".svelte-kit",
    "coverage", ".gradle", ".idea", ".vscode", ".terraform", "site-packages",
    ".cicd-agent", ".cicd-agent-state", "vendor", ".turbo", ".cache",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".pdf", ".zip", ".gz",
    ".tgz", ".jar", ".war", ".class", ".dll", ".exe", ".so", ".dylib", ".pyc",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".lock.bin", ".db", ".sqlite",
}

MAX_TEXT_BYTES = 512 * 1024


class ScanError(Exception):
    pass


@dataclass
class RepoInventory:
    root: Path
    files: list[str] = field(default_factory=list)  # posix relative paths
    skipped_dirs: set[str] = field(default_factory=set)

    def exists(self, rel: str) -> bool:
        return normalize(rel) in self._fileset

    def is_dir(self, rel: str) -> bool:
        rel = normalize(rel)
        if rel in ("", "."):
            return True
        prefix = rel.rstrip("/") + "/"
        return any(f.startswith(prefix) for f in self.files)

    def read_text(self, rel: str) -> str | None:
        p = self.root / rel
        try:
            if p.stat().st_size > MAX_TEXT_BYTES:
                return None
            return p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def glob_name(self, name: str) -> list[str]:
        return [f for f in self.files if f.rsplit("/", 1)[-1] == name]

    def with_suffix(self, *suffixes: str) -> list[str]:
        return [f for f in self.files if f.lower().endswith(suffixes)]

    def in_dir(self, rel_dir: str) -> list[str]:
        rel_dir = normalize(rel_dir)
        if rel_dir in ("", "."):
            return list(self.files)
        prefix = rel_dir.rstrip("/") + "/"
        return [f for f in self.files if f.startswith(prefix)]

    @property
    def _fileset(self) -> set[str]:
        cache = getattr(self, "_fs_cache", None)
        if cache is None or len(cache) != len(self.files):
            cache = set(self.files)
            object.__setattr__(self, "_fs_cache", cache)
        return cache


class RemoteReadError(Exception):
    """A file listed by the host could not be read; the remote check must not guess its content."""


@dataclass
class RemoteInventory(RepoInventory):
    """Inventory of a remote branch: the file list comes from the host's tree listing and file contents
    are fetched on demand (only the files the validator reads), cached, and capped like local files.

    `fetch(rel)` returns the text or raises RemoteReadError; it never returns a guess.
    """

    fetch: Callable[[str], str] | None = None
    sizes: dict[str, int] = field(default_factory=dict)
    source: str = ""

    def read_text(self, rel: str) -> str | None:
        rel = normalize(rel)
        if rel not in self._fileset or self.sizes.get(rel, 0) > MAX_TEXT_BYTES or self.fetch is None:
            return None
        cache = self.__dict__.setdefault("_text_cache", {})
        if rel not in cache:
            text = self.fetch(rel)
            cache[rel] = None if len(text.encode("utf-8", errors="replace")) > MAX_TEXT_BYTES else text
        return cache[rel]


def is_link(p: str | os.PathLike[str]) -> bool:
    """True for a symbolic link or a Windows junction (Path.is_symlink() does not report junctions,
    and Path.is_junction() only exists from Python 3.12)."""
    p = Path(p)
    if p.is_symlink():
        return True
    if os.name != "nt":
        return False
    try:
        st = os.lstat(p)
    except OSError:
        return False
    is_reparse_point = bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    return is_reparse_point and getattr(st, "st_reparse_tag", 0) == stat.IO_REPARSE_TAG_MOUNT_POINT


def included(rel: str) -> bool:
    """The local scan's filter (ignored directories, binary files) applied to a repository-relative path."""
    parts = normalize(rel).split("/")
    if any(d in IGNORED_DIRS or d.endswith(".egg-info") for d in parts[:-1]):
        return False
    return Path(parts[-1]).suffix.lower() not in BINARY_EXTENSIONS


def normalize(rel: str) -> str:
    rel = rel.replace("\\", "/").strip()
    while rel.startswith("./"):
        rel = rel[2:]
    return "." if rel in ("", ".") else rel.rstrip("/")


def join(base: str, rel: str) -> str:
    base = normalize(base)
    rel = normalize(rel)
    if base == ".":
        return rel
    if rel == ".":
        return base
    return f"{base}/{rel}"


def scan(root: str | os.PathLike[str], max_files: int = 50_000) -> RepoInventory:
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise ScanError(f"Repository path does not exist: {root_path}")
    if not root_path.is_dir():
        raise ScanError(f"Repository path is not a directory: {root_path}")

    inv = RepoInventory(root=root_path)
    for dirpath, dirnames, filenames in os.walk(root_path):
        rel_dir = Path(dirpath).relative_to(root_path).as_posix()
        kept = []
        for d in dirnames:
            if d in IGNORED_DIRS or d.endswith(".egg-info"):
                inv.skipped_dirs.add(d)
            elif is_link(Path(dirpath) / d):
                inv.skipped_dirs.add(d)
            else:
                kept.append(d)
        dirnames[:] = sorted(kept)
        for fn in sorted(filenames):
            if Path(fn).suffix.lower() in BINARY_EXTENSIONS:
                continue
            full = Path(dirpath) / fn
            if is_link(full):
                continue
            rel = fn if rel_dir == "." else f"{rel_dir}/{fn}"
            inv.files.append(rel)
            if len(inv.files) >= max_files:
                raise ScanError(f"Repository exceeds {max_files} files; narrow the scan root.")
    return inv
