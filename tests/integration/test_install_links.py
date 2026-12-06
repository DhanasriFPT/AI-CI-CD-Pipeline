"""Installing a candidate never writes through a symbolic link or junction in the analysed repository.

A repository can commit `Jenkinsfile` (or `.github`, `.circleci`) as a link pointing outside the
working tree. The scanner skips links, so such a path looked like a new file and install wrote the
pipeline wherever the link pointed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from cicd_agent.plan import Requirements
from cicd_agent.service import AgentService, ApprovalError


def _dir_link(link: Path, target: Path) -> None:
    """Directory link: a real symlink where allowed, else a Windows junction (no privilege needed)."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except OSError:
        pass
    if sys.platform != "win32":
        pytest.skip("cannot create directory links here")
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True)
    if r.returncode != 0:
        pytest.skip(f"cannot create a junction: {r.stdout or r.stderr}")


def _file_symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except OSError as e:
        pytest.skip(f"symbolic links not permitted here ({e.__class__.__name__}); covered by the patched test")


def _saved_run(tmp_path, repo_copy, provider="github-actions"):
    svc = AgentService(tmp_path / "state")
    repo = repo_copy("fastapi-service")
    profile, inv = svc.analyze(str(repo))
    run = svc.save_candidate(svc.generate(profile, inv, Requirements(provider=provider)), profile.root)
    return svc, repo, run


def _refused_events(svc):
    import json
    lines = (svc.state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    return [e for e in map(json.loads, lines) if e.get("event") == "install_refused"]


def test_linked_directory_on_the_output_path_is_refused_and_nothing_is_written_outside(tmp_path, repo_copy):
    svc, repo, run = _saved_run(tmp_path, repo_copy)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    _dir_link(repo / ".github", outside)  # appears after the candidate was saved
    with pytest.raises(ApprovalError, match=r"\.github is a symbolic link or junction"):
        svc.install(run.run_id, approved_by="lead", approve=True, overwrite_existing_approved=True)
    assert not any(outside.rglob("*")), "nothing written through the link"
    assert _refused_events(svc)[-1]["reason"].startswith(".github is a symbolic link")
    assert svc.get_run(run.run_id).status == "candidate"


def test_generation_marks_a_linked_output_path_invalid_so_it_cannot_be_saved(tmp_path, repo_copy):
    svc = AgentService(tmp_path / "state")
    repo = repo_copy("fastapi-service")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    _dir_link(repo / ".github", outside)
    profile, inv = svc.analyze(str(repo))
    res = svc.generate(profile, inv, Requirements(provider="github-actions"))
    assert res.validation.status == "INVALID" and not res.existing_file
    assert any(i.rule == "output-path-link" for i in res.validation.errors)
    with pytest.raises(ApprovalError, match="INVALID"):
        svc.save_candidate(res, profile.root)


def test_dangling_file_symlink_is_refused(tmp_path, repo_copy):
    svc, repo, run = _saved_run(tmp_path, repo_copy, provider="jenkins")
    target = tmp_path / "outside-created-file"
    _file_symlink(repo / "Jenkinsfile", target)
    with pytest.raises(ApprovalError, match="Jenkinsfile is a symbolic link"):
        svc.install(run.run_id, approved_by="lead", approve=True)
    assert not target.exists()


def test_file_symlink_check_runs_on_every_platform(tmp_path, repo_copy, monkeypatch):
    svc, repo, run = _saved_run(tmp_path, repo_copy, provider="jenkins")
    real = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self.name == "Jenkinsfile" or real(self))
    with pytest.raises(ApprovalError, match="Jenkinsfile is a symbolic link or junction"):
        svc.install(run.run_id, approved_by="lead", approve=True)
    assert not (repo / "Jenkinsfile").exists()


def test_plain_install_still_works_and_writes_lf(tmp_path, repo_copy):
    svc, repo, run = _saved_run(tmp_path, repo_copy)
    svc.install(run.run_id, approved_by="lead", approve=True)
    written = (repo / run.output_path).read_bytes()
    assert written == svc.candidate_content(run.run_id).encode("utf-8") and b"\r\n" not in written
