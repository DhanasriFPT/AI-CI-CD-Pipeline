from __future__ import annotations

import re

from cicd_agent.audit import AuditLog
from cicd_agent.cli import main
from cicd_agent.detectors import analyze
from cicd_agent.explain import explain_plan, llm_narrative, render_markdown
from cicd_agent.plan import Requirements
from cicd_agent.planner import build_plan

REQUIRED_FIELDS = {"name", "purpose", "trigger", "commands", "input_artifacts", "output_artifacts",
                   "required_secrets", "failure_behavior", "retry_behavior", "approval_required",
                   "security_considerations"}


def test_explanation_covers_every_stage(fixture_path):
    plan = build_plan(analyze(fixture_path("react-fastapi-monorepo"))[0], Requirements())
    ex = explain_plan(plan)
    assert len(ex) == len(plan.stages) and all(REQUIRED_FIELDS <= set(e) for e in ex)
    assert "## backend: unit tests" in render_markdown(plan)


def test_llm_narrative_is_opt_in(monkeypatch, fixture_path):
    monkeypatch.delenv("CICD_AGENT_LLM", raising=False)
    plan = build_plan(analyze(fixture_path("react-vite"))[0], Requirements())
    assert llm_narrative(plan)["available"] is False


def test_audit_redacts_secret_values(tmp_path):
    log = AuditLog(tmp_path)
    log.record("x", repository="r", api_token="ghp_" + "a1B2" * 9, note="key AKIAIOSFODNN7EXAMPLE",
               required_secrets=["KUBE_CONFIG"])
    text = (tmp_path / "audit.jsonl").read_text()
    assert "AKIAIOSFODNN7EXAMPLE" not in text and "a1B2a1B2" not in text and "KUBE_CONFIG" in text


def test_cli_generate_and_validate(fixture_path, tmp_path, capsys):
    state = str(tmp_path / "state")
    assert main(["--state-dir", state, "generate", str(fixture_path("react-vite"))]) == 0
    out = capsys.readouterr().out
    assert "Candidate saved" in out and "pipeline executed" in out and "NOT EXECUTED" in out
    assert main(["--state-dir", state, "providers"]) == 0
    out = capsys.readouterr().out
    assert re.search(r"^circleci\s+CircleCI\s+implemented$", out, re.M)
    assert "planned (not implemented)" not in out
    bad = tmp_path / "bad.yml"
    bad.write_text("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@v4\n")
    assert main(["validate", str(bad)]) == 1


def test_cli_blocked_generation(fixture_path, tmp_path):
    assert main(["--state-dir", str(tmp_path), "generate", str(fixture_path("unsupported-go"))]) == 2


def test_cli_provider_lint_is_opt_in(tmp_path, fixture_path, capsys, monkeypatch):
    for var in ("JENKINS_URL", "JENKINS_USER", "JENKINS_API_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    jf = tmp_path / "Jenkinsfile"
    jf.write_text("pipeline {\n  agent any\n  stages {\n    stage('a') {\n      steps {\n        echo 'a'\n      }\n"
                  "    }\n  }\n}\n")
    state = str(tmp_path / "state")
    main(["--state-dir", state, "validate", str(jf)])
    assert "not requested" in capsys.readouterr().out
    main(["--state-dir", state, "validate", str(jf), "--provider-lint"])
    out = capsys.readouterr().out
    assert "NOT EXECUTED - not configured: needs JENKINS_URL" in out
    assert '"event": "provider_lint"' in (tmp_path / "state" / "audit.jsonl").read_text()
