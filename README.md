# CI/CD Pipeline Generator Agent

Analyses a repository, detects its stack with file-level evidence, plans a pipeline from the
repository's own commands, generates a provider-native file, validates it statically and
explains every stage. Generated files are saved as **candidates** in the agent's state
directory. Nothing is written into the repository, committed, pushed or deployed without
explicit approval.

Deterministic code does detection, generation, validation and policy enforcement. An LLM
(Claude) is used only for an optional, opt-in, clearly labelled prose summary.

## What is supported today

| Area | Implemented | Not implemented |
|---|---|---|
| CI/CD provider | GitHub Actions, GitLab CI/CD, Azure DevOps Pipelines, Jenkins (declarative Jenkinsfile, Multibranch Pipeline), Bitbucket Pipelines (Bitbucket Cloud), CircleCI (cloud, Docker executor) | Travis CI, TeamCity, others (the planned-provider slot refuses to generate) |
| Ecosystems | Node.js (npm, yarn, pnpm), Python (pip, Poetry), Java (Maven, Gradle), .NET | Pipenv, Go, others |
| Frameworks detected | React, Vite, Next.js, Angular, Vue, Express, NestJS, FastAPI, Django, Flask, Spring Boot, ASP.NET Core | |
| Test tools detected | Jest, Vitest, Playwright, Cypress, Pytest, JUnit, NUnit, xUnit, MSTest | |
| Deployment targets | Kubernetes via kubectl + kubeconfig (AKS/EKS/GKE/any; all six providers), Azure App Service for Containers (OIDC; GitHub Actions only) | Azure Container Apps, AWS ECS, native EKS/GKE auth, Azure App Service on GitLab/Azure Pipelines/Jenkins/Bitbucket/CircleCI, Kubernetes service connections, Jenkins Kubernetes plugin agents |
| Registry | GitHub Container Registry (GitHub Actions), GitLab Container Registry (GitLab), Azure Container Registry via token/service-principal login (Azure Pipelines), any Docker registry via a Jenkins username/password credential (Jenkins) or REGISTRY_* repository variables (Bitbucket) or a CircleCI context (CircleCI) | ECR, ACR service connections |
| Security stages | GitHub Actions: dependency-review, CodeQL, package audit, Trivy image scan. GitLab: SAST, Secret Detection, Container Scanning (GitLab templates), package audit. Azure Pipelines: package audit, Trivy image scan (digest-pinned container). Jenkins, Bitbucket and CircleCI: package audit, Trivy image scan (digest-pinned container) | SAST/secret scanning on Azure Pipelines (GitHub Advanced Security for Azure DevOps), Jenkins, Bitbucket and CircleCI; orbs (CircleCI); Playwright E2E on Jenkins |
| Integrations | GitHub (draft PRs, also for Azure Pipelines, Jenkins and CircleCI candidates), GitLab (draft merge requests), Bitbucket Cloud (draft PRs for Bitbucket Pipelines candidates, and Azure Pipelines, Jenkins and CircleCI candidates of Bitbucket-hosted repos), Azure Repos and Azure DevOps Server 2019+ (draft PRs for Azure Pipelines candidates), Bitbucket Data Center (draft PRs for Jenkins candidates), Jira (read, comment, custom field), Slack | Azure Boards, Jenkins job configuration, CircleCI project/context configuration, Teams, Email, observability tools |

Java and .NET pipelines are generated and validated against the repository, but their builds
have not been run on this machine (Maven, Gradle and the .NET SDK are not installed here).

## Setup

Requires Python 3.11+.

```bash
python -m pip install -e ".[test]"          # add ,llm for the optional AI summary
python -m pytest                            # 630 tests (2 skips: symlinks where they cannot be created; the live clone test unless CICD_AGENT_NETWORK_TESTS=1)
```

Optional: put [`actionlint`](https://github.com/rhysd/actionlint) on `PATH`. The validator uses
it automatically for expression and type checks beyond the JSON schema. Without it, the report
says so.

Optional, opt-in: check a pipeline with the provider's own linter. Pass `--provider-lint` to
`generate` or `validate`, call `POST /api/sessions/<id>/provider-lint` with `{"confirm_send": true}`,
or use the button on the UI's validation screen. This **sends the pipeline** to that service, so it
never happens automatically, content with a suspected hard-coded secret is never sent, and each
attempt is audited.

| Provider | Linter | Needs |
|---|---|---|
| GitLab CI/CD | CI Lint API (`POST /projects/:id/ci/lint`, static check) | `GITLAB_TOKEN`, `GITLAB_LINT_PROJECT` (project ID or full path), optional `GITLAB_URL` |
| Jenkins | Declarative linter (`POST /pipeline-model-converter/validate`) | `JENKINS_URL`, `JENKINS_USER`, `JENKINS_API_TOKEN` |
| CircleCI | `circleci config validate - --json` | the `circleci` CLI on `PATH`; `CIRCLE_TOKEN` only for private orbs |

GitHub Actions uses actionlint (above). Azure Pipelines and Bitbucket Pipelines have no provider
linter here. A linter rejection makes the report INVALID. A result counts as PASSED only when the
tool's documented success signal is seen; anything else is `NOT EXECUTED` with the reason.

## Usage

### CLI

```bash
cicd-agent analyze path/to/repo                           # discovery report with evidence
cicd-agent analyze https://github.com/owner/repo          # or a URL: cloned (shallow) into the state dir
cicd-agent generate path/to/repo                          # CI-only pipeline -> candidate
cicd-agent generate path/to/repo --stdout --explain       # print pipeline + stage explanations
cicd-agent generate path/to/repo \
    --env staging:staging --env production:production \
    --target kubernetes --registry ghcr --strategy rolling \
    --scan dependency-review --scan codeql --scan container-scan --notify slack
cicd-agent generate path/to/repo --provider gitlab-ci \
    --env staging:staging --env production:production \
    --target kubernetes --registry gitlab --strategy rolling \
    --scan sast --scan secret-detection --scan container-scan
cicd-agent generate path/to/repo --provider azure-pipelines \
    --env staging:staging --env production:production \
    --target kubernetes --registry acr --strategy rolling \
    --scan dependency-audit --scan container-scan
cicd-agent generate path/to/repo --provider jenkins \
    --env staging:staging --env production:production \
    --target kubernetes --registry docker-registry --strategy rolling \
    --scan dependency-audit --scan container-scan --notify slack
cicd-agent generate path/to/repo --provider bitbucket-pipelines \
    --env staging:staging --env production:production \
    --target kubernetes --registry docker-registry --strategy rolling \
    --scan dependency-audit --scan container-scan --notify slack
cicd-agent generate path/to/repo --provider circleci \
    --env staging:staging --env production:production \
    --target kubernetes --registry docker-registry --strategy rolling \
    --scan dependency-audit --scan container-scan --notify slack
cicd-agent validate .github/workflows/ci.yml --repo .     # validate any existing workflow
cicd-agent validate .gitlab-ci.yml --repo .               # provider inferred from the file name
cicd-agent validate azure-pipelines.yml --repo .          # (or pass --provider explicitly)
cicd-agent validate Jenkinsfile --repo .
cicd-agent validate bitbucket-pipelines.yml --repo .
cicd-agent validate .circleci/config.yml --repo .
cicd-agent providers | history | audit
```

Exit codes: `0` success, `1` validation INVALID, `2` blocked (missing input, unsupported stack or provider).

### Web UI

```bash
set CICD_AGENT_ALLOWED_ROOTS=C:\src          # PowerShell: $env:CICD_AGENT_ALLOWED_ROOTS="C:\src"
cicd-agent serve                              # http://127.0.0.1:8765
```

The UI walks through 12 screens: connect, analysis, review/correct detections, provider,
configuration, plan, preview (tabs: Pipeline, Explanation, Secrets, Validation, Security,
Changes), validation, secrets, approval and save, history, audit. Saving requires two
acknowledgements. Installing into the working tree requires an approver name. Overwriting an
existing file needs a separate approval. Draft PRs and MRs need the host's token on the server
(`GITHUB_TOKEN`, `GITLAB_TOKEN`, `BITBUCKET_TOKEN`, `AZURE_DEVOPS_TOKEN`, `AZURE_DEVOPS_SERVER_TOKEN` or `BITBUCKET_DC_TOKEN`). GitLab candidates go
only to GitLab and Bitbucket Pipelines candidates only to Bitbucket Cloud. Azure Pipelines, Jenkins
and CircleCI candidates go to GitHub by default; pick Bitbucket Cloud (or, for Azure Pipelines,
Azure Repos) in the UI, or send `"scm": "bitbucket"` / `"scm": "azure-repos"` to the API, when the
repository lives there. For Azure Repos the owner is `<organization>/<project>`. Jenkins
candidates can also go to Bitbucket Data Center (`"scm": "bitbucket-dc"`; owner = project key,
repository = slug). Azure Pipelines candidates can also go to Azure DevOps Server
(`"scm": "azure-devops-server"`; owner = project, the collection is part of the server URL).
Scans, targets and registries offered in the UI follow the selected provider.

### Configuration (environment variables)

| Variable | Purpose |
|---|---|
| `CICD_AGENT_STATE_DIR` | Candidates, backups and `audit.jsonl` (default `.cicd-agent-state`) |
| `CICD_AGENT_ALLOWED_ROOTS` | Paths the web UI may scan (default: current directory) |
| `CICD_AGENT_GIT_CREDENTIALS=1` | Let `git clone` of a repository URL use this machine's Git credential helper (private repositories). Off by default: only public repositories can be cloned. The agent never reads the credentials |
| `CICD_AGENT_GIT_HOSTS` | Extra hosts for repository URLs, as `host=github\|gitlab\|bitbucket` pairs, comma-separated (default: github.com, gitlab.com, bitbucket.org) |
| `CICD_AGENT_CLONE_TIMEOUT` | Seconds a clone may take (default 300) |
| `CICD_AGENT_MAX_SESSIONS`, `CICD_AGENT_SESSION_TTL_SECONDS` | Web UI analysis sessions kept in memory: at most 50 by default (the least recently used is dropped) and expired after 7200 s idle (minimum 60). An expired session answers 404; analyse again. Saved candidates and runs are on disk and unaffected |
| `CICD_AGENT_API_TOKEN` | Optional API token (32+ characters). When set, every `/api/` request needs `Authorization: Bearer <token>`; the web UI has a field for it. Required for `serve --host` on anything but loopback, which is otherwise refused. Generate one with `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `CICD_AGENT_ALLOWED_HOSTS` | Comma-separated host names the web server answers besides `localhost`, `127.0.0.1` and `::1` (needed only when serving beyond loopback; `serve --host <name>` adds that name). Other `Host` headers get 400, which blocks DNS-rebinding pages |
| `CICD_AGENT_LLM=1` | Enable the optional Claude summary (sends the plan, never secret values, to the Anthropic API) |
| `GITHUB_TOKEN` | Enables draft pull-request creation (needs contents + pull-requests write on the target repo) |
| `AZURE_DEVOPS_TOKEN`, `AZURE_DEVOPS_URL` | Enables draft pull-request creation on Azure Repos: an organization-scoped personal access token with Code (read and write) (`vso.code_write`), sent as Basic auth with an empty user name. `AZURE_DEVOPS_URL` defaults to `https://dev.azure.com` |
| `AZURE_DEVOPS_SERVER_URL`, `AZURE_DEVOPS_SERVER_TOKEN`, `AZURE_DEVOPS_SERVER_API_VERSION` | Enables draft pull-request creation on Azure DevOps Server (on-premises). The URL is the collection URL (for example `https://server/tfs/DefaultCollection`); there is no default. The token is a PAT with Code (read and write), sent as Basic auth with an empty user name. The API version defaults to `5.0`, which Azure DevOps Server 2019 and later accept; set `6.0` (2020), `7.0` (2022), `7.1` (2022.1) or `7.2` only if the server supports it. An unsupported value leaves the integration unconfigured and is reported in `config_errors` |
| `BITBUCKET_DC_URL`, `BITBUCKET_DC_TOKEN` | Enables draft pull-request creation on Bitbucket Data Center. Both are required (there is no default server URL). The token must be a personal HTTP access token with repository write permission, sent as Bearer: Bitbucket refuses file edits made with project or repository access tokens. Draft PRs need Bitbucket Data Center 8.19 or later |
| `BITBUCKET_TOKEN`, `BITBUCKET_EMAIL` | Enables draft pull-request creation on Bitbucket Cloud. Either a repository or workspace access token (sent as Bearer; leave `BITBUCKET_EMAIL` unset), or an Atlassian API token with `BITBUCKET_EMAIL` set to its account email (sent as Basic). Needs repository write and pull-request write permission (`write:repository:bitbucket`, `write:pullrequest:bitbucket` for API tokens). `BITBUCKET_API_URL` overrides `https://api.bitbucket.org/2.0` |
| `GITLAB_TOKEN`, `GITLAB_URL` | Enables draft merge-request creation for GitLab candidates (token with `api` scope, Developer role or higher; `GITLAB_URL` defaults to `https://gitlab.com`) |
| `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN` | Enables Jira issue lookup and comments |
| `JIRA_ACCEPTANCE_CRITERIA_FIELD`, `JIRA_CICD_STATUS_FIELD` | Optional custom field IDs |
| `SLACK_WEBHOOK_URL` | Enables Slack notifications from the agent |
| `GITLAB_LINT_PROJECT`, `JENKINS_URL`, `JENKINS_USER`, `JENKINS_API_TOKEN` | Enable the opt-in provider linters (see above) |

## How results are reported

Every validation report separates what was checked from what was run:

```
syntax validated                         PASSED
structure validated                      PASSED      (vendored GitHub / GitLab / Azure Pipelines / Bitbucket / CircleCI JSON schema; Jenkins: declarative-structure parser)
commands validated against repository    PASSED
provider linted                          NOT EXECUTED - not requested (opt-in; sends the content to the provider)
pipeline executed                        NOT EXECUTED - validation never runs the pipeline
deployment executed                      NOT EXECUTED - the agent never deploys
```

Status is `VALID`, `VALID WITH WARNINGS` or `INVALID`. INVALID candidates cannot be saved,
installed or proposed.

## Repository layout

```
cicd_agent/
  scanner.py, detectors/     repository scan and stack detection (evidence + confidence)
  corrections.py             user corrections, recorded and re-validated
  plan.py, planner.py        requirements and provider-neutral plan
  providers/                 adapter interface, registry, GitHub Actions adapter
                             (SHA pins in action-pins.json, vendored workflow schema),
                             GitLab CI/CD adapter (vendored gitlab-ci.schema.json),
                             Azure Pipelines adapter (vendored azure-pipelines.schema.json),
                             Jenkins adapter (jenkins/groovy.py: declarative Jenkinsfile parser),
                             Bitbucket Pipelines adapter (vendored bitbucket-pipelines.schema.json),
                             CircleCI adapter (vendored circleci-config.schema.json),
                             images.py + image-pins.json (shared container image digests)
  policy.py, validator.py    security policy engine and validator
  provider_lint.py           opt-in provider linters (GitLab CI Lint, Jenkins linter, CircleCI CLI)
  validator_gitlab.py        GitLab-specific security, workflow and repository checks
  validator_azure.py         Azure Pipelines-specific security, workflow and repository checks
  validator_jenkins.py       Jenkinsfile structure, security, workflow and repository checks
  validator_bitbucket.py     Bitbucket Pipelines structure, security, workflow and repository checks
  validator_circleci.py      CircleCI structure, security, workflow and repository checks
  explain.py                 stage explanations (+ optional LLM summary)
  audit.py, service.py       audit log, candidate store, approval flow
  integrations/              GitHub, Jira, Slack adapters + planned interfaces
  api.py, web/, cli.py       HTTP API, browser UI, command line
tests/                       unit, integration, e2e, negative; fixtures/repos = demonstration data
tools/refresh_action_pins.py resolves action tags to commit SHAs via git ls-remote
tools/refresh_image_pins.py  resolves container image tags (GitLab jobs, Trivy) to registry digests
docs/                        security model, troubleshooting
```
#   F l o w p i l o t  
 