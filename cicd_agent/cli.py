"""Command-line interface.

  cicd-agent analyze  <repo>                       discovery report (markdown)
  cicd-agent generate <repo> [options]             plan + generate + validate; saves a candidate
  (<repo>: a local directory, or an https:// URL on GitHub, GitLab or Bitbucket, which is cloned first)
  cicd-agent validate <workflow.yml> [--repo DIR]  validate any GitHub Actions workflow
  cicd-agent providers                             list providers and implementation status
  cicd-agent history | audit                       candidate runs / audit log
  cicd-agent serve [--port 8765]                   web UI on 127.0.0.1
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import explain
from .detectors import render_report_markdown
from .plan import EnvironmentSpec, Requirements
from .providers import ProviderNotImplemented, UnknownProvider, registry
from .scanner import ScanError, scan
from .service import AgentService, ApprovalError
from .validator import validate

DEFAULT_STATE = os.environ.get("CICD_AGENT_STATE_DIR", ".cicd-agent-state")


def _env(spec: str) -> EnvironmentSpec:
    name, _, tier = spec.partition(":")
    if not tier:
        raise argparse.ArgumentTypeError("environment must be NAME:TIER (tier = development|staging|production)")
    return EnvironmentSpec(name=name, tier=tier)


def _print_report(report, file=None) -> None:
    file = file or sys.stdout
    print(f"\nValidation: {report.status}", file=file)
    for k, v in report.levels.items():
        print(f"  {k.replace('_', ' '):42s} {v}", file=file)
    for i in report.issues:
        if i.severity != "info":
            print(f"  [{i.severity.upper():7s}] {i.rule}: {i.message}" + (f" ({i.location})" if i.location else ""),
                  file=file)


def _provider_for(path: str) -> str:
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    if name == ".gitlab-ci.yml":
        return "gitlab-ci"
    if name in ("azure-pipelines.yml", "azure-pipelines.yaml"):
        return "azure-pipelines"
    if name == "Jenkinsfile" or name.endswith(".Jenkinsfile"):
        return "jenkins"
    if name == "bitbucket-pipelines.yml":
        return "bitbucket-pipelines"
    if path.replace("\\", "/").endswith(".circleci/config.yml"):
        return "circleci"
    return "github-actions"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cicd-agent", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--state-dir", default=DEFAULT_STATE)
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze")
    a.add_argument("repo")
    a.add_argument("--json", action="store_true")

    g = sub.add_parser("generate")
    g.add_argument("repo")
    g.add_argument("--provider", default="github-actions")
    g.add_argument("--name", default="ci")
    g.add_argument("--branch", default="main")
    g.add_argument("--env", type=_env, action="append", default=[], help="NAME:TIER, in promotion order")
    g.add_argument("--target", default=None)
    g.add_argument("--registry", default=None)
    g.add_argument("--strategy", default="none", choices=["none", "rolling"])
    g.add_argument("--scan", action="append", default=None, help="security scan (repeatable)")
    g.add_argument("--e2e", action="store_true")
    g.add_argument("--no-integration", action="store_true")
    g.add_argument("--notify", default="none", choices=["none", "slack"])
    g.add_argument("--user", default=None)
    g.add_argument("--stdout", action="store_true", help="print the pipeline instead of saving a candidate")
    g.add_argument("--explain", action="store_true")
    g.add_argument("--provider-lint", action="store_true",
                   help="also check the result with the provider's own linter (GitLab CI Lint API, Jenkins "
                        "declarative linter, CircleCI CLI); SENDS the pipeline to that service")

    v = sub.add_parser("validate")
    v.add_argument("file")
    v.add_argument("--repo", default=None)
    v.add_argument("--branch", default="main")
    v.add_argument("--provider-lint", action="store_true",
                   help="also check with the provider's own linter; SENDS the file to that service")
    v.add_argument("--provider", default=None,
                   help="github-actions, gitlab-ci, azure-pipelines, jenkins, bitbucket-pipelines or circleci (default: from the file name)")

    sub.add_parser("providers")
    sub.add_parser("history")
    sub.add_parser("audit")
    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8765)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "analyze":
            svc = AgentService(args.state_dir)
            profile, _ = svc.analyze(args.repo)
            print(profile.model_dump_json(indent=2) if args.json else render_report_markdown(profile))
            return 0

        if args.cmd == "generate":
            svc = AgentService(args.state_dir)
            profile, inv = svc.analyze(args.repo, user=args.user)
            kw = dict(provider=args.provider, pipeline_name=args.name, default_branch=args.branch,
                      environments=args.env, deployment_target=args.target, registry=args.registry,
                      deployment_strategy=args.strategy, run_e2e_tests=args.e2e,
                      run_integration_tests=not args.no_integration, notification=args.notify)
            if args.scan is not None:
                kw["security_scans"] = args.scan
            res = svc.generate(profile, inv, Requirements(**kw), user=args.user)
            if res.pipeline is None:
                print("Generation blocked:", *[f"  - {b}" for b in res.plan.blocking_issues], sep="\n", file=sys.stderr)
                return 2
            if args.provider_lint:
                svc.provider_lint(res.validation, res.pipeline.content, args.provider, user=args.user,
                                  repository=profile.name)
            if args.stdout:
                print(res.pipeline.content)
            if args.explain:
                print(explain.render_markdown(res.plan))
            # With --stdout and no --explain, stdout is only the pipeline so it can be redirected to a file.
            _print_report(res.validation, file=sys.stderr if args.stdout and not args.explain else None)
            if res.existing_file:
                print(f"\nNOTE: {res.pipeline.path} already exists; it was NOT modified. Diff:\n{res.diff}")
            if not args.stdout:
                if res.validation.status == "INVALID":
                    print("\nCandidate NOT saved because validation failed.", file=sys.stderr)
                    return 1
                run = svc.save_candidate(res, profile.root, user=args.user,
                                         source_url=(profile.source or {}).get("url"))
                print(f"\nCandidate saved: {svc.state_dir / 'candidates' / run.run_id / run.output_path}")
                print("The repository was not modified. Review, then propose it as a pull request via the web UI "
                      "or API with approval." if run.source_url else
                      "The repository was not modified. Review, then install via the web UI or API with approval.")
            return 1 if res.validation.status == "INVALID" else 0

        if args.cmd == "validate":
            with open(args.file, encoding="utf-8") as fh:
                content = fh.read()
            provider = args.provider or _provider_for(args.file)
            report = validate(content, provider_id=provider, inventory=scan(args.repo) if args.repo else None,
                              default_branch=args.branch)
            if args.provider_lint:
                AgentService(args.state_dir).provider_lint(report, content, provider, repository=args.file)
            _print_report(report)
            return 1 if report.status == "INVALID" else 0

        if args.cmd == "providers":
            for p in registry.all_providers():
                print(f"{p.id:22s} {p.display_name:26s} {'implemented' if p.implemented else 'planned (not implemented)'}")
            return 0

        if args.cmd == "history":
            for r in AgentService(args.state_dir).runs():
                print(f"{r.run_id}  {r.repository:24s} {r.output_path:32s} {r.validation_status:20s} {r.status}")
            return 0

        if args.cmd == "audit":
            for e in AgentService(args.state_dir).audit.entries():
                print(json.dumps(e, sort_keys=True))
            return 0

        if args.cmd == "serve":
            import uvicorn
            from .api import create_app
            from .api import api_token_from_env
            extra = []
            token = api_token_from_env()  # ValueError (exit 2) if set but too short
            if args.host not in ("127.0.0.1", "localhost", "::1"):
                if not token:
                    print("error: refusing to serve on a non-loopback interface without authentication. The API "
                          "can install pipelines and open pull requests with the server's tokens, and the Host "
                          "check (CICD_AGENT_ALLOWED_HOSTS) authenticates nobody: any client can send any Host "
                          "header. Set CICD_AGENT_API_TOKEN (32+ characters) or serve on 127.0.0.1.",
                          file=sys.stderr)
                    return 2
                print("WARNING: serving on a non-loopback interface. Every API request must carry the API token "
                      "(CICD_AGENT_API_TOKEN). Plain HTTP sends it unencrypted: put the server behind HTTPS. "
                      "Host names allowed: loopback, CICD_AGENT_ALLOWED_HOSTS"
                      + ("" if args.host in ("0.0.0.0", "::") else f" and {args.host}") + ".", file=sys.stderr)
                if args.host not in ("0.0.0.0", "::"):
                    extra.append(args.host)
            uvicorn.run(create_app(args.state_dir, extra_hosts=extra), host=args.host, port=args.port)
            return 0
    except (ScanError, UnknownProvider, ProviderNotImplemented, ApprovalError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
