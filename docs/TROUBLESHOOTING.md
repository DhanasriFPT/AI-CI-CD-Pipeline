# Troubleshooting

| Symptom | Cause | What to do |
|---|---|---|
| `Generation blocked: deployment target is missing` | Environments selected without `--target` | Pass `--target kubernetes` or `azure-app-service`, or drop `--env` for a CI-only pipeline |
| `... is recognised but its pipeline generation is not implemented` | e.g. `aws-ecs`, `azure-container-apps` | Use an implemented target, or extend `planner.py` and the provider adapter |
| `ProviderNotImplemented` | A provider whose adapter slot exists but is not implemented | Use one of the providers `cicd-agent providers` lists as implemented |
| `Unknown CI/CD provider` | Provider id misspelt | Use `github-actions`, `gitlab-ci`, `azure-pipelines`, `jenkins`, `bitbucket-pipelines` or `circleci` |
| `... is not implemented for circleci` (blocked) | CircleCI with `azure-app-service`, `ghcr`/`gitlab`/`acr`, `codeql`, `sast` or `dependency-review` | Use `kubernetes`, `--registry docker-registry`, `--scan dependency-audit`/`container-scan` |
| CircleCI: `... version is not declared in the repository` (blocked) | No `.nvmrc`/`engines`/`.python-version`/… for a component; job images can't come from variables | Add the version file to the repository, or supply a `runtime_version` correction (UI review screen) and generate again |
| CircleCI: `Context variable ... is not set` | Context missing the variable, or the context name differs from the one in the config header | Create the context with that exact name (Organization Settings > Contexts) and add the variables |
| CircleCI: job fails with `unauthorized` / context not allowed | Context restricted to a security group or expression the run doesn't satisfy | Expected for the production context unless an allowed approver approved the hold job; check the context's restrictions |
| CircleCI: `base64: invalid input` in a deploy job | `KUBE_CONFIG` stored as plain YAML | Store `base64 -w0 kubeconfig` output as `KUBE_CONFIG` in the environment's context |
| CircleCI: production never deploys | `hold-production` approval job waiting | Approve it in the CircleCI UI as a member of the production context's security group |
| CircleCI: only the `ci` workflow runs on the default branch | `default_branch` requirement differs from the repository's default branch | Generate again with the right `default_branch` |
| CircleCI: `unpinned-orb` | Orb referenced as `@1`, `@1.2` or `@volatile` | Pin it to an exact `x.y.z` version and review the orb's source |
| `... is not implemented for azure-pipelines` (blocked) | Azure Pipelines with `azure-app-service`, `ghcr`/`gitlab`, `codeql`, `sast` or `dependency-review` | Use `kubernetes`, `--registry acr`, `--scan dependency-audit`/`container-scan` |
| Azure: `This pipeline needs permission to access a resource` | First run uses the variable groups / environments | An admin authorises them for this pipeline only (do not open them to all pipelines) |
| Azure: `Secret KUBE_CONFIG is not set` | Secret missing in the `<pipeline>-<env>` group, or not base64 | `base64 -w0 kubeconfig`, store the output as a secret named `KUBE_CONFIG` in that group |
| Azure: production stage waits forever / rejected after 3 days | ManualValidation gate not approved | An approver from `MANUAL_APPROVERS` resumes the run; set the variable in the production group |
| Azure: `unknown-task` warning | Marketplace extension task or a typo | Check the task name; extension inputs are not schema-checked |
| Azure: `no-errexit` | Multi-line bash without `set -e` | Start the script with `set -euo pipefail` |
| `... is not implemented for jenkins` (blocked) | Jenkins with `azure-app-service`, `ghcr`/`gitlab`/`acr`, `codeql`, `sast`, `dependency-review` or Playwright E2E | Use `kubernetes`, `--registry docker-registry`, `--scan dependency-audit`/`container-scan`; run without E2E tests |
| Jenkins: `No such DSL method 'docker'` / `Invalid agent type "docker"` | Docker Pipeline plugin missing | Install the plugins listed in the Jenkinsfile header |
| Jenkins: `CredentialNotFoundException` / `Could not find credentials entry with ID` | Credential not created, or created in a folder the job can't see | Create it in the job's folder with the exact ID and type from the header (Secret file for `*-kube-config`, Username with password for `*-registry-credentials`) |
| Jenkins: `... is not set (REQUIRES USER INPUT)` | Environment variable missing | Define it in the folder's properties (environment variables) or as a global property; per-environment values use the `_<ENV>` suffix |
| Jenkins: push/deploy stages always skipped | Not a Multibranch job, or building a branch other than the default | Use a Multibranch Pipeline; `branch` and `changeRequest` conditions need `BRANCH_NAME`/`CHANGE_ID` |
| Jenkins: production waits, then aborts after 3 days | `input` not approved | A user or group in `MANUAL_APPROVERS_PRODUCTION` approves it from the build page |
| Jenkins: `permission denied` on `/var/run/docker.sock` | Agent user can't reach Docker | Add the agent user to the `docker` group on a dedicated image-build agent |
| `... is not implemented for bitbucket-pipelines` (blocked) | Bitbucket with `azure-app-service`, `ghcr`/`gitlab`/`acr`, `codeql`, `sast` or `dependency-review` | Use `kubernetes`, `--registry docker-registry`, `--scan dependency-audit`/`container-scan` |
| Bitbucket: `... version is not declared in the repository` (blocked) | No `.nvmrc`/`engines`/`.python-version`/… for a component; step images can't come from variables | Add the version file to the repository, or supply a `runtime_version` correction (UI review screen) and generate again |
| Bitbucket: `Deployment variable ... is not set for <env>` | Variable missing in that deployment environment, or the environment name in Bitbucket differs from `deployment:` | Create the environment with the same name (Repository settings > Deployments) and add the variables there |
| Bitbucket: `base64: invalid input` in a deploy step | `KUBE_CONFIG` stored as plain YAML | Store `base64 -w0 kubeconfig` output as the secured `KUBE_CONFIG` deployment variable |
| Bitbucket: `Container 'docker' exceeded memory limit` | Image build needs more than the Docker service's 1 GB | Add `size: 2x` to the image step and a `definitions.services.docker.memory` value |
| Bitbucket: production step never runs | `trigger: manual` step waiting | A user allowed by the production environment's deployment permissions runs it from the pipeline page |
| `Create draft pull request` disabled for Bitbucket | `BITBUCKET_TOKEN` not set on the server | Set `BITBUCKET_TOKEN` (and `BITBUCKET_EMAIL` for an Atlassian API token) and restart |
| Bitbucket PR fails with `(401)` / `(403)` | Wrong auth form, or token lacks repository/pull-request write | Access tokens: leave `BITBUCKET_EMAIL` unset. API tokens: set it to the token's account email; add `write:repository:bitbucket` and `write:pullrequest:bitbucket` |
| Bitbucket PR fails with `Could not commit ... (409)` | The new branch moved between branch creation and commit | Delete the stale `cicd-agent/<run>` branch and try again |
| `... can be proposed to github, bitbucket, not gitlab` | Host not valid for that provider | Pick a host the provider can build from |
| `Candidate is INVALID against the current repository; not proposing it (missing-file, ...)` | The repository changed after the candidate was saved | Analyze the repository again and generate a new candidate |
| `Candidate is INVALID against 'main' on GitHub (missing-file, ...)` | A file the pipeline uses is not on the target branch (often committed locally but not pushed) | Push the missing files, or open the PR against a branch that has them |
| `NOT EXECUTED - Could not list the files of 'main' (555)` on Bitbucket Cloud | The listing timed out (Bitbucket answers 555 when the recursion is too deep or large) | The local check still ran; review the PR's CI run |
| `NOT EXECUTED - Unrecognised file listing from Bitbucket Data Center` | The server's `/files` response is not a list of paths (its format is undocumented) | The local check still ran; report the server version |
| `NOT EXECUTED - Bitbucket returned a next-page link outside the configured API URL` | A proxy or `BITBUCKET_API_URL` mismatch | Set `BITBUCKET_API_URL` to the URL Bitbucket uses in its links |
| `NOT EXECUTED - GitHub truncated the file listing` | The repository exceeds GitHub's recursive tree limit (100,000 entries / 7 MB) | The local check still ran; review the PR's CI run |
| CircleCI `script-injection`: `<< pipeline.git.branch >> is contributor-controlled text ...` | A branch, tag, commit message or PR value is used directly in a `run` command | Set it under the step's `environment:` and use `"$VAR"`, or use `$CIRCLE_BRANCH` / `$CIRCLE_TAG` |
| Generation blocked: `'<component>': ... These values come from the repository and would be interpreted by the shell, Groovy or the provider's template syntax` | A directory, file or component name contains characters such as spaces, `$`, quotes, backquotes or braces | Rename it, exclude the component (correction `exclude`), or supply the command as a correction |
| `output-path-link` / `... is a symbolic link or junction in the repository; refusing to write ...` | The pipeline's output file or one of its directories is a link in the repository | Replace the link with a real file or directory (after checking where it pointed), then generate again |
| `Unknown or expired session; analyse the repository again.` | The session was idle longer than `CICD_AGENT_SESSION_TTL_SECONDS`, more than `CICD_AGENT_MAX_SESSIONS` newer sessions were opened, or the server restarted | Analyse the repository again; saved candidates are still listed in Pipeline history |
| `serve` exits with `refusing to serve on a non-loopback interface without authentication` | `--host` is not loopback and `CICD_AGENT_API_TOKEN` is not set | Set `CICD_AGENT_API_TOKEN` (32+ characters) and put the server behind HTTPS, or serve on `127.0.0.1` |
| UI or API answers `API token required` (401) | The server has `CICD_AGENT_API_TOKEN` set | Enter the token in the UI's API token field, or send `Authorization: Bearer <token>` |
| UI or API answers `Host not allowed; add it to CICD_AGENT_ALLOWED_HOSTS` | The server was opened by a name other than `localhost`/`127.0.0.1`/`::1` (for example the machine name, or behind a proxy) | Set `CICD_AGENT_ALLOWED_HOSTS` to that name, or use `http://127.0.0.1:8765` |
| `Invalid owner` / `Invalid repo` / `Invalid base_branch` | A name contains `..`, an empty or `.` part, a leading or trailing `/`, or the wrong number of `/` parts for the host (GitHub, Bitbucket and the on-premises hosts: one part; Azure Repos: `organization/project`) | Enter the plain names; a repository never contains `/` |
| `Cannot re-validate the candidate: Repository path does not exist` | The analysed working tree was moved or deleted | Analyze the repository at its new location and generate a new candidate |
| `No Bitbucket Data Center integration configured` | `BITBUCKET_DC_URL` or `BITBUCKET_DC_TOKEN` not set | Set both (the server's base URL, and a personal HTTP access token with repository write) and restart |
| Bitbucket Data Center: `refused the commit (403)` | A project or repository access token was used | Use a personal HTTP access token |
| Bitbucket Data Center: `Could not commit ... (409)` | The file exists and overwrite was not approved, the file changed since the base commit, or the repository is archived | Review the existing file and approve the overwrite, or save a new candidate |
| Bitbucket Data Center PR has `draft: false`, or PR creation fails on an older server | The `draft` field is in Bitbucket's 8.19+ API descriptions but not in 8.9; how older servers react is not documented | Treat the PR as not ready to merge until reviewed, or upgrade |
| `No Azure DevOps Server integration configured` | `AZURE_DEVOPS_SERVER_URL` or `AZURE_DEVOPS_SERVER_TOKEN` not set | Set the collection URL and a PAT with Code (read and write), then restart |
| `Unsupported Azure DevOps Server api-version` | `AZURE_DEVOPS_SERVER_API_VERSION` is not 5.0, 6.0, 7.0, 7.1 or 7.2 | Unset it (5.0 default) or use the version your server supports. A version newer than the server makes requests fail; the status is not documented |
| Azure DevOps Server: `owner is the project name` | `collection/project` was entered as the owner | Enter only the project; the collection belongs in `AZURE_DEVOPS_SERVER_URL` |
| Azure DevOps Server: `Base branch '...' not found or not accessible (401)` | Wrong PAT or scope, or IIS Basic Authentication enabled on the server | Check the PAT; keep IIS Basic Authentication disabled |
| `No Azure Repos integration configured` | `AZURE_DEVOPS_TOKEN` not set on the server | Create an organization-scoped PAT with Code (read and write), set it and restart |
| Azure Repos: `owner must be '<organization>/<project>'` | Only the organization was given | Enter `myorg/myproject` as the owner (project ID if the name has spaces) |
| Azure Repos: `Base branch '...' not found or not accessible (401)` | PAT expired or revoked, a retired global PAT, missing Code scope, or a wrong base branch | Create a new organization-scoped PAT with Code (read and write) |
| Azure Repos: `Could not push ...` | The push was refused, for example because the `cicd-agent/<run>` branch already exists or the base branch moved (Microsoft does not document the status code) | Delete the stale branch and save a new candidate |
| Jenkins: `unsupported-scripted-pipeline` | Existing Jenkinsfile is scripted (`node { }`) | Not validated by the agent; review manually or migrate to declarative |
| `... is not implemented for gitlab-ci` (blocked) | GitLab with `azure-app-service`, `ghcr`, `codeql` or `dependency-review` | Use `kubernetes`, `--registry gitlab`, `--scan sast`/`secret-detection` |
| GitLab `approval-configured-outside-yaml` warning | Expected on every GitLab production pipeline | Configure the protected environment and its approvers in GitLab |
| GitLab `image-not-digest-pinned` warning | Runtime version not in `image-pins.json` (or supplied through a variable) | Add the tag to `tools/refresh_image_pins.py`, run it, review the diff |
| GitLab `malformed-image-digest` | Hand-edited `@sha256:` value | Use the full 64-hex digest from the registry |
| GitLab image job fails with `Cannot connect to the Docker daemon` | Runner not privileged for dind | Enable privileged mode on the runner, or use a runner that allows dind |
| MR creation refused: `No GitLab integration configured` | `GITLAB_TOKEN` not set on the server | Set `GITLAB_TOKEN` (and `GITLAB_URL` for self-managed GitLab) and restart |
| MR creation fails creating the branch (400) | `cicd-agent/<run>` branch already exists | Delete the stale branch, or save a new candidate |
| `No supported application component detected` | Stack not covered (e.g. Go) or empty repository | Point the agent at the application root, or add a detector |
| Unit test stage missing | No test script, npm placeholder `test` script, or pytest not declared | Add tests, or add a correction with the real command (it is still verified) |
| `tool-not-declared` | Lint or test tool used but not in requirements/pyproject/package.json | Declare the tool in the repository |
| `lockfile-mismatch` | `npm ci` / `--frozen-lockfile` without the matching lockfile | Commit the lockfile |
| Variables like `SERVICES_API_NODE_VERSION` required | Runtime version not declared | Add `.nvmrc` / `.python-version` / `engines`, or set the variable in GitHub |
| `PNPM_VERSION` required | pnpm project without `packageManager` in package.json | Add `"packageManager": "pnpm@<version>"` or set the variable |
| Install refused: file already exists | Candidate path matches an existing workflow | Review the Changes tab, then approve the overwrite (a backup is kept) or choose another `--name` |
| Web UI returns 403 on analyze | Path outside `CICD_AGENT_ALLOWED_ROOTS` | Add the parent folder to the variable and restart |
| `Could not clone ... does not exist or is private` | Wrong URL, or a private repository while Git credentials are off | Check the URL; for a private repository set `CICD_AGENT_GIT_CREDENTIALS=1` and restart, or clone it yourself and enter the local path |
| `Only https:// repository URLs are supported` / `SSH URLs are not supported` | `http://`, `git@...` or `ssh://` URL | Use the HTTPS URL, e.g. `https://github.com/owner/repo` |
| `Remove the user name or token from the URL` | The URL contains `user@` or a token | Remove it; tokens in URLs would be logged. Use `CICD_AGENT_GIT_CREDENTIALS=1` instead |
| Write to repository working tree is disabled after analysing a URL | The agent only has a temporary clone | Use Create draft pull request, or analyze a local working copy |
| `provider linted: NOT EXECUTED - not configured` | Linter credentials or CLI missing | Set the variables in the README's provider-linter table (or install the `circleci` CLI), then pass `--provider-lint` |
| `provider linted: NOT EXECUTED - refused: ... hard-coded secret` | The secret scan found a credential-like value | Remove the value from the file; it is never sent to the provider |
| `provider linted: NOT EXECUTED - Jenkins returned HTTP 403 (... CSRF crumb ...)` | Jenkins requires a crumb or the user lacks permission | Check the user and API token, and whether the server requires a CSRF crumb for API-token requests; crumb handling is not implemented |
| `provider linted: NOT EXECUTED - GitLab returned HTTP 404` | `GITLAB_LINT_PROJECT` wrong, or the token can't see it | Use the numeric project ID or full path, and a token with `api` scope on that project |
| `provider-lint` error | The provider's own linter rejected the pipeline | Fix the reported problem; the report is INVALID until it passes |
| `actionlint is not installed` (info) | Optional linter missing | Install actionlint and put it on `PATH` |
| AI summary unavailable | `CICD_AGENT_LLM` unset, SDK missing, or no Anthropic credentials | `pip install -e ".[llm]"`, set `CICD_AGENT_LLM=1` and credentials |
| Pins out of date | Upstream actions or images released new versions | `python tools/refresh_action_pins.py` / `python tools/refresh_image_pins.py`, review the diff, run the tests |
