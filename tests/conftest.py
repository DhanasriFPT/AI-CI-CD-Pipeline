from __future__ import annotations

import shutil
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures" / "repos"


@pytest.fixture
def fixture_path():
    def _get(name: str) -> Path:
        p = FIXTURES / name
        assert p.is_dir(), f"missing fixture {name}; run python tests/fixtures/build_fixtures.py"
        return p
    return _get


@pytest.fixture
def repo_copy(tmp_path, fixture_path):
    """Copy a fixture into a temp dir so tests can prove nothing is modified/overwritten."""
    def _copy(name: str) -> Path:
        dst = tmp_path / name
        shutil.copytree(fixture_path(name), dst)
        return dst
    return _copy


def snapshot(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}
