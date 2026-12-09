# Security model and limitations

## Controls enforced by the agent

**Secrets**
- Generated pipelines only reference secrets (`${{ secrets.X }}`) and variables (`${{ vars.X }}`).
- A literal secret in any output makes validation INVALID.
- Real `.env` files are never read. Templates are read for key names only.
- Repository secret findings are masked. Audit entries are redacted.

**Pull requests (GitHub Actions; GitLab equivalents below)**
- Pull-request jobs get `contents: read` only and no secrets.
- Secret-using jobs are limited to `push` on the default branch.
- `pull_request_target` is rejected.
- Untrusted event data in scripts is rejected as script injection.

**Least privilege (GitHub Actions)**
- Top-level `permissions: contents: read`.
- Write scopes are granted per job and only where needed:
  - `packages: write` for image push
  - `id-token: write` for OIDC
  - `security-events: write` for CodeQL

**Supply chain (GitHub Actions)**
- Every action is pinned to a full commit SHA, resolved from an upstream tag by `tools/refresh_action_pins.py`.
- Unpinned actions are INVALID.

**Production**
- The production tier always requires approval; this can't be turned off.
- Production deploy jobs run only on push to the default branch.
- They depend on every quality, test, build and security job, and on the earlier environment.
- Rollback is guidance only. There is no automatic rollback.
- Database migrations are never automated, and a migration in a production job is INVALID.

**Repository safety**
- Repository content is untrusted input to the generators. Component names, directory and file names
  (Dockerfile, solution files, artifact paths) and detected commands are written into shell commands,
  Groovy strings and provider expressions (`$(...)`, `${{ }}`, `{{ }}`). Any such value with characters
  outside `A-Z a-z 0-9 . _ @ + - /` (artifact paths may also use `*`; detected commands may also use
  `: = , %`, `&&` and double-quoted literals without `$`, quotes, backslash or braces) blocks generation
  for that component with an explanation. Previously a directory named `web$(touch pwned)` produced
  `cd "$CI_PROJECT_DIR/web$(touch pwned)"` for GitLab and Bitbucket, which the CI shell would run.
  Commands supplied as corrections are the user's own input and are not restricted this way.
- Script injection through contributor-controlled text is an error in every validator where the text is
  substituted before the shell runs: GitHub `${{ github.event... }}`, Azure macros, Jenkins Groovy
  interpolation and CircleCI pipeline values (`<< pipeline.git.branch >>`, tags, commit messages, PR
  title/refs/comments, webhook bodies) in `run` commands. CircleCI documents that pipeline values are
  "interpolated at compilation time"; it publishes no injection guidance, so this rule is the agent's own
  analysis. Passing the value through `environment:` (or `$CIRCLE_BRANCH`) is not flagged. GitLab and
  Bitbucket variables are expanded by the shell at run time and are not text-substituted.
- The analysed repository is read-only.
- Candidates live in the state directory.
- Installing a candidate needs an approver and passes re-validation. Overwriting an existing file needs a separate approval and keeps a backup.
- Install never writes through a link: if any part of the output path (for example a committed `Jenkinsfile` symlink, or `.github` / `.circleci` pointing elsewhere) is a symbolic link or Windows junction, or the path resolves outside the repository, install is refused and audited. The check runs again just before writing, and the file is opened with `O_NOFOLLOW` where the OS has it. Generation marks such a candidate INVALID (`output-path-link`), so it is never shown as a new file and cannot be saved. Found by the branch security review: previously the pipeline was written wherever the link pointed.
- Opening a pull request also re-validates the candidate against the repository's working tree as it is at that moment. If the repository is gone, or the candidate is now INVALID (for example a file its commands use was deleted), nothing is sent and a `pull_request_refused` audit event is recorded. The check uses the local working tree, which may differ from the remote base branch; the PR body says so.
- It is then validated against the target branch on the host (read-only: the file tree plus only the files
  the checks read). GitHub reads one commit snapshot (the branch's commit, its tree, contents at that commit);
  GitLab reads by branch name, so the branch can move between requests. INVALID refuses the request (for
  example a file that exists only locally, never pushed) and is audited. If the check cannot run (host
  without a remote check, truncated listing, unreadable file, listing error) the PR proceeds on the local
  check and the PR body, API result and audit say `NOT EXECUTED - <reason>`; a file that cannot be read is
  never treated as absent. Implemented for all six hosts; tested with mocked HTTP only. Per host:
  - GitHub: commit, then recursive tree, then contents at that commit (one snapshot).
  - GitLab: keyset-paginated tree and raw files by branch name (the branch can move between requests).
  - Bitbucket Cloud: `src` listings at the base commit, 10 levels per request with `next` paging;
    directories at the depth limit are listed by further requests, so the listing is never partial.
    `next` links are followed only on the configured API host. Symlinks and submodules are skipped.
  - Bitbucket Data Center: `/files` (recursive, `start`/`limit` pages) and `/raw` at the base commit.
    The listing's item type is undocumented: only path strings are accepted, anything else stops the
    check. Symlinks and submodules cannot be told apart in that listing.
  - Azure Repos and Azure DevOps Server: one Items - List call (`recursionLevel=Full`) and Items - Get
    with `includeContent` at the base commit. Microsoft documents no paging or item cap for the
    listing and no encoding for `content`.
- The agent never commits, pushes, merges or deploys. Pull requests are opened as drafts on a new branch.

**Web server**
- Answers only requests whose `Host` is `localhost`, `127.0.0.1`, `::1` or listed in
  `CICD_AGENT_ALLOWED_HOSTS` (400 otherwise, before any route runs). Without this, a web page whose
  DNS name is re-pointed to 127.0.0.1 (DNS rebinding) would be same-origin with the agent and could
  read the audit log and candidates, or create pull requests with the server's tokens.
- The `Host` check stops browsers, not people: any other client can send `Host: localhost`. So the API
  has no authentication on loopback (the default), and `serve` refuses any other interface unless
  `CICD_AGENT_API_TOKEN` (32+ characters) is set. With a token, every `/api/` request needs
  `Authorization: Bearer <token>` (compared in constant time; 401 otherwise); the static UI holds no
  data and stays open, and asks for the token, which it keeps in the tab's session storage only. Plain
  HTTP sends the token unencrypted: beyond loopback, serve behind HTTPS. Found by the branch review:
  previously `--host 0.0.0.0` exposed install and pull requests to the network with only a warning.
- Install, reject and recording a lint result on a run are serialised, so two requests for one run (a
  double-click) cannot both install it; an existing backup of the original file is never overwritten.
- Each pull-request attempt uses a new branch (`cicd-agent/<run>-<random>`), so a retry after a partly
  failed attempt is not blocked by the earlier branch. Failed attempts are audited with their branch
  name (`pull_request_failed`); a host response of an unexpected shape is reported as a 502 that says the
  pull request may already exist, never as "Unknown run".
- Analysis sessions (repository profile and file list) are held in memory, capped
  (`CICD_AGENT_MAX_SESSIONS`, default 50, least recently used dropped) and expired when idle
  (`CICD_AGENT_SESSION_TTL_SECONDS`, default 7200), so repeated analyses cannot grow memory without bound.
- Bodies are parsed only from JSON requests: `strict_content_type=True` is set explicitly and FastAPI is
  pinned to >= 0.162.4 (the version verified), so `text/plain`, form and Content-Type-less bodies get 422,
  and no CORS headers are sent, so other sites cannot post to the API from a browser.

**Integrations**
- Credentials come from environment variables only and are never returned or logged.
- Owner, repository and branch names are checked per host before any request: every "/"-separated part
  must be a plain name (no `.`, `..` or empty parts), the owner has the host's number of parts (one; two
  for Azure Repos; GitLab subgroups allowed) and the repository has one. HTTP clients collapse `..`
  segments, so a name like `a/../../user` would otherwise send the server's token to another API path.
- Jira writes check the connected user's permissions first. There is no code path that transitions an issue.

**LLM**
- Off by default.
- When enabled, it receives the plan's explanation data only and writes informational prose.
- It is never used for detection, validation or approval.

## GitLab CI/CD specifics

- Secrets are CI/CD variables: `KUBE_CONFIG` must be a **File**-type, **Protected**, **Masked**
  variable scoped to the environment. The pipeline references `$KUBE_CONFIG`; it never echoes it.
- Jobs that use secrets run only for `push` on the default branch (rules). Merge-request
  pipelines get no secrets; using a secret in a job that can run on an MR is INVALID.
- The image job builds on MRs but logs in to the registry (`--password-stdin`) and pushes only on
  the default branch. Images are tagged with `$CI_COMMIT_SHA`.
- Deploy jobs have no `needs`, so they wait for every earlier stage; one stage per environment;
  `resource_group` serialises deployments; `interruptible: false`, `retry: 0`.
- Production is a manual job (`when: manual` in rules, blocking) with `manual_confirmation`.
  Running it on `when: always`/`on_failure`, `allow_failure` on tests, remote includes,
  `CI_DEBUG_TRACE`, `:latest` images and early `exit` before the last script line are flagged.

## Azure DevOps Pipelines specifics

- Azure gives a step a secret only when it is mapped in that step's `env:`. Every secret-using
  step runs only for CI pushes (`IndividualCI`/`BatchedCI`) to the default branch; a secret step
  that can run for a PR, a secret expanded into script text with `$(NAME)`, and printing a mapped
  secret are INVALID. An undefined secret arrives as the literal `$(NAME)`; scripts treat that as
  unset and fail (or skip, for Slack).
- Environment-scoped values live in one variable group per environment (`<pipeline>-<env>`),
  linked only to that deploy stage. `KUBE_CONFIG` is a base64-encoded kubeconfig secret, decoded
  with `umask 077` into the agent's temp directory and deleted after the deploy.
- ACR login uses `ACR_USERNAME` plus the `ACR_PASSWORD` secret with `--password-stdin`, only in the
  push step; PR builds build and scan the image but never log in or push. Trivy runs from a
  digest-pinned container before the push.
- One `ci` stage holds every gate; deploy stages depend on it and on the previous environment,
  require `succeeded()` and the branch/push condition, and use `lockBehavior: sequential`.
- Production waits for an agentless `ManualValidation@1` job (approvers from `MANUAL_APPROVERS`,
  self-approval disabled, rejects after 3 days). Multi-line scripts start with
  `set -euo pipefail`, because Azure only checks a bash step's last exit code.
- The validator also flags `system.debug: true`, unversioned tasks, `continueOnError` on checks,
  `persistCredentials`, `ubuntu-latest`, `$(System.PullRequest.*)` macros in scripts (injection),
  deploys in plain jobs without an environment, unknown dependencies/artifacts and cycles.

## Jenkins specifics

- A declarative `Jenkinsfile` for a **Multibranch Pipeline** job. Registry push, deployments,
  the production approval and Slack run only when `branch '<default>'` matches and the build is
  not a change request (`when { beforeAgent true; allOf { branch ...; not { changeRequest() } } }`,
  or an equivalent `env.BRANCH_NAME == ... && env.CHANGE_ID == null` guard in `post`).
- Secrets are Jenkins credentials (IDs `<pipeline>-[<env>-]<name>`), bound with `withCredentials`
  only around the commands that need them. Every `sh` script is single-quoted, so Groovy never
  interpolates a secret or PR metadata into the script text. The kubeconfig is a *Secret file*
  credential that Jenkins deletes after the step. `docker login` reads the password from stdin
  into a throw-away `DOCKER_CONFIG` directory.
- Build and test stages run in digest-pinned official images (Docker Pipeline plugin) as the
  Jenkins user. Caches, `HOME` and Python virtualenvs live in the workspace's `@tmp` directory.
  Image, scan and push stages and deployments run on `agent any`, which needs Docker, kubectl,
  curl and jq.
- Phases run in order (quality, tests, security, build, images, deployments). Components run in
  parallel with `failFast`. `skipStagesAfterUnstable()` stops a build with failing test reports
  from deploying, and `disableConcurrentBuilds()` serialises deployments.
- Production waits for an `input` step in an `agent none` stage, so no executor is held. Only
  `MANUAL_APPROVERS_<ENV>` (users or groups) may submit it, and it times out after 3 days, which
  aborts the deployment.
- The validator flags:
  - credentials reachable from pull requests, including `credentials()` in the pipeline
    `environment`
  - Groovy-interpolated secrets and `CHANGE_*` data in `sh "..."`
  - printed credential variables
  - `catchError`/`warnError`/`try`/`returnStatus` around checks
  - unrestricted, ungated or post-failure deployments
  - production without `input`, an `input` without `submitter`, wrapped in `catchError`, holding
    an agent, or without a timeout
  - `latest` or undigested images
  - unknown stashes
  - stages without an agent
  - Groovy outside `script {}`

## Bitbucket Pipelines specifics

- Two pipelines: `pull-requests: '**'` runs every gate (quality, tests, audits, builds, image
  build and Trivy scan) and references no secret; `branches: <default>` runs the same gates,
  then pushes images, deploys and notifies. Nothing runs for pushes to other branches.
- Every step names a digest-pinned image (no `atlassian/default-image:latest`) and a `max-time`.
  Bitbucket can't take a step image from a variable, so an undeclared runtime version blocks
  generation until the user supplies it as a correction.
- Images are built with the Docker service, saved inside the clone directory and scanned by a
  digest-pinned Trivy container (`--exit-code 1` on HIGH/CRITICAL) before the push. The push logs
  in with `--password-stdin`.
- `KUBE_CONFIG` is a secured *deployment* variable (base64 kubeconfig) of each deployment
  environment, so only the step deploying there receives it. It is decoded with `umask 077` to a
  temp file that is deleted on exit. Production is a `trigger: manual` step.
- Failure notifications and rollback guidance run in `after-script`. The validator rejects
  deploy commands in `after-script` or a `final` step, because both also run after failures.
- The validator flags:
  - secrets referenced outside the `branches: <default>` pipeline, and printed secrets
  - deployments without `deployment:`, outside the default-branch pipeline, before or in
    parallel with gates, out of order, or production without `trigger: manual`
  - images without a digest (or none at all), unpinned pipes, `skip-ssl-verify`
  - unknown step keys, a manual first step, a deployment environment used twice, a misplaced
    `final` step
  - missing directories, scripts, Dockerfiles and cache-key files

## CircleCI specifics

- Two workflows share one set of jobs. `ci` (every branch except the default branch, and pull
  requests) runs every gate, including the image build and Trivy scan, with no context attached.
  `ci-cd` (default branch only, decided at compile time with
  `when: equal: [<default>, << pipeline.git.branch >>]`) runs the same gates, then pushes images,
  deploys and notifies. Push and Slack steps sit inside `when: << parameters.X >>` blocks whose
  parameters default to `false`, so the `ci` workflow compiles them away.
- Every job names a digest-pinned image: official node/python/.NET SDK images, `cimg/openjdk` for
  Java, `cimg/base` for image jobs and `cimg/deploy` (kubectl) for deploy jobs. CircleCI does not
  expand environment variables in image names, so an undeclared runtime version blocks generation
  until the user supplies it as a correction. The .NET SDK image has no SSH client, which
  CircleCI's `checkout` needs, so .NET jobs install `openssh-client` from Debian packages first.
- Secrets live in CircleCI contexts, each attached only where it is needed:
  `<project>-registry` (image jobs), `<project>-notify` (Slack, default-branch jobs) and
  `<project>-deploy-<environment>` (base64 `KUBE_CONFIG` and deploy settings, that environment's
  deploy job only). The kubeconfig is decoded with `umask 077` to a temp file deleted on exit.
- Images are built on a remote Docker engine (`setup_remote_docker` can't mount volumes): the image
  is saved to a tarball, copied into a digest-pinned Trivy container with `docker cp` and scanned
  (`--exit-code 1` on HIGH/CRITICAL) before the push, which logs in with `--password-stdin`.
- Production waits for an approval job (`type: approval`). Deploy jobs use a `serial-group`, so two
  workflows never deploy to the same environment at once. Rollback guidance and failure
  notifications are `when: on_fail` steps.
- The validator resolves each workflow's job invocations against their definitions (parameters,
  `when`/`unless` steps, reusable commands) and flags:
  - contexts or secrets used by jobs in workflows not restricted to the default branch, and
    printed secrets
  - deploy jobs without a context, outside the default branch, not after every gate, requiring a
    job with a non-success status, deploying from `on_fail`/`always` steps, out of order, or
    production without an approval job before it
  - images without a digest or with moving tags, orbs not pinned to `x.y.z`, dynamic config
    (`setup: true`)
  - unknown sections and workflow keys, undefined jobs, unknown or cyclic `requires`
  - missing directories, scripts, Dockerfiles and cache-key (`checksum`) files

## Known limitations

- **CircleCI: who may approve, and which branches may use a context, are settings.** Anyone with
  write access can approve the hold job unless the production context is restricted to a
  security group (then the deploy job only runs if the approver belongs to it). Contexts need
  expression restrictions (`pipeline.git.branch == "<default>"`); otherwise anyone who can push a
  branch can change `.circleci/config.yml` on it to use them. Keep "Pass secrets to builds from
  forked pull requests" off. YAML validation can't verify these; the agent flags them on every
  production pipeline.
- **CircleCI: not checked by CircleCI.** Validation uses CircleCI's official language-server JSON
  schema (CircleCI-Public/circleci-yaml-language-server, vendored unchanged; one ECMAScript regex
  escape is translated when it is loaded) plus the agent's checks. Run
  `circleci config validate` before merging (or use the opt-in `--provider-lint`, which runs it
  through the CircleCI CLI when it is installed). Orb jobs and commands can't be inspected and are
  reported as `unresolved-orb`. CircleCI has no job-level timeout: generated `run` steps set
  `no_output_timeout`, and the plan's maximum job runtime applies.
- **CircleCI: other limits.** The `cimg/base` and `cimg/deploy` tags are monthly (2026.11); refresh
  them with `tools/refresh_image_pins.py`. No SAST, secret-scanning or orb-based steps are
  generated; only Kubernetes and a generic Docker registry are implemented. Pull requests for
  CircleCI candidates go to GitHub or Bitbucket Cloud.

- **Bitbucket: repository variables reach pull-request pipelines.** Bitbucket exposes repository
  variables (including secured `REGISTRY_PASSWORD` and `SLACK_WEBHOOK_URL`) to every pipeline of
  the repository, and a pull-request pipeline runs the PR branch's own `bitbucket-pipelines.yml`.
  The generated PR pipeline never references them, but a PR author with write access could. Keep
  fork pipelines disabled, limit write access, and use a push-only registry token.
- **Bitbucket: approvals and deployment rules live in settings.** Who may run the manual
  production step, and from which branches each environment may be deployed, are the
  environment's deployment permissions (Bitbucket Premium). Without them, anyone with write
  access can add a step that deploys to an environment from another branch. YAML validation
  can't verify these settings; the agent flags this on every production pipeline.
- **Bitbucket: not checked by Bitbucket.** Validation uses Atlassian's published schema
  (`api.bitbucket.org/schemas/pipelines-configuration`, vendored) plus the agent's checks. The
  existence of deployment environments and variables is only checked when Bitbucket runs the
  pipeline.
- **Bitbucket: other limits.** Image builds need the Docker service (1 GB memory by default)
  and `docker run` volume mounts inside the clone directory. kubectl and curl are installed from
  Alpine packages at deploy time (not version-pinned). There's no SAST or secret-scanning stage;
  only Kubernetes and a generic Docker registry are implemented.


- **Jenkins: not checked by Jenkins.** Jenkins has no schema, and its declarative linter needs a
  running server. The agent parses the declarative structure (sections, directives, stages,
  `when`, `post`, strings and comments) and checks it, but plugin step arguments and Groovy inside
  `script {}` are not verified. Run the controller's linter before merging (or use the opt-in
  `--provider-lint` with `JENKINS_URL`, `JENKINS_USER` and `JENKINS_API_TOKEN`). Scripted pipelines are reported as
  unsupported, not validated.
- **Jenkins: the approval and branch restrictions live in the Jenkinsfile.** Anyone who can change
  the Jenkinsfile on the default branch can remove them. Protect the branch in the SCM, and don't
  let untrusted forks change the Jenkinsfile (the Multibranch "Trust" setting). Jenkins
  administrators can always approve an `input`. Folder credential scopes and permissions are
  configured in Jenkins and can't be verified.
- **Jenkins: agent assumptions.** Agents need Docker (with access to the Docker socket for image
  builds and Trivy), kubectl, curl and jq. Docker-socket access is equivalent to root on that
  agent: use dedicated agents for image builds. Kubernetes-plugin pod agents are not generated.
- **Jenkins: no SAST, secret scanning or Playwright E2E** (Playwright needs root to install
  browser dependencies; generation is blocked rather than producing a broken stage). Only
  Kubernetes and a generic Docker registry are implemented. Pull requests for Jenkins candidates
  go to GitHub.


- **Azure: the ManualValidation gate lives in the YAML.** Someone who can edit the pipeline on the
  default branch can remove it. Add an **Approvals** check (and **Exclusive lock**) on the Azure
  DevOps environment: that is the authoritative control, and YAML validation can't verify it. If
  `MANUAL_APPROVERS` is not defined, the gate's approver list is the literal `$(MANUAL_APPROVERS)`.
- **Azure: not validated by Azure DevOps.** Validation uses Microsoft's published YAML schema
  (azure-pipelines-vscode, vendored) plus the agent's checks; templates, runtime expressions and
  resource authorisation are only resolved by Azure DevOps. Use **Validate** in the pipeline editor.
- **Azure: Microsoft-hosted agents assumed.** Self-hosted agents need Docker, kubectl, curl, jq
  and the requested Node/Python/JDK/.NET versions (JDKs come from the preinstalled set).
- **Azure: kubeconfig secret, not a service connection.** A Kubernetes service connection is the
  more idiomatic option and is not implemented. Only Kubernetes and ACR (token/service principal)
  are implemented. The `pr` trigger only applies to
  GitHub/Bitbucket repositories; Azure Repos needs a build-validation branch policy.
- **Azure: no SAST or secret scanning** stage is generated (that needs GitHub Advanced Security
  for Azure DevOps or a marketplace extension).

- **GitLab: image digests go stale.** Job images are emitted as `image:tag@sha256:...` from
  `image-pins.json`. Pinned images don't receive upstream security fixes until you run
  `tools/refresh_image_pins.py`. Runtime versions outside the pin list (or supplied through a
  variable) stay tag-pinned and keep the `image-not-digest-pinned` warning. Images pulled by
  GitLab's own security templates are controlled by GitLab, not pinned by the agent.
- **GitLab: security templates are report-only.** SAST, Secret Detection and Container Scanning
  findings block nothing unless you configure security policies / MR approval rules (Ultimate).
- **GitLab: CI Lint is opt-in.** By default validation uses the vendored JSON schema plus the
  agent's own checks. `--provider-lint` (with `GITLAB_TOKEN` and `GITLAB_LINT_PROJECT`) adds a
  static CI Lint check in that project's context; it does not simulate a pipeline.
- **GitLab: Docker-in-Docker** image builds need a runner with privileged mode enabled.
- **GitLab: approvals.** "Required approvals" on protected environments are a Premium feature
  and live in project settings, not YAML. The agent flags this on every production pipeline.
- **GitLab: Kubernetes only** as a deployment target.
- **GitLab merge requests** are opened as drafts (`Draft:` title) on a new `cicd-agent/<run>` branch
  with one commit. Updating an existing `.gitlab-ci.yml` needs overwrite approval and uses
  `last_commit_id`, so the commit fails if the file changed in the meantime. Tested with mocked
  HTTP only.
- **Azure Repos pull requests** are opened as drafts (`isDraft: true`). One push creates the
  `cicd-agent/<run>` branch from the base branch's tip (`oldObjectId` = that commit) with a single
  commit; the base branch is never updated. Overwriting an existing file needs overwrite approval.
  Request shapes follow Microsoft Learn's REST 7.1 reference, which leaves some answers undocumented:
  success is accepted as 200 or 201 (the reference shows both), a missing file is assumed to return
  404 (any other status is an error), and the PR web address is derived from `repository.webUrl`
  (the response says so in `url_source`; otherwise the API URL is returned). Tested with mocked HTTP
  only. Use an organization-scoped PAT with only Code (read and write): Microsoft is retiring
  global PATs. Azure DevOps Server (on-premises) and project names containing spaces are not
  supported (use the project ID).
- **Bitbucket Cloud pull requests** are opened as drafts (`"draft": true`) from a new
  `cicd-agent/<run>` branch created at the base branch's tip. The single commit names that tip as
  its parent, so Bitbucket rejects it (409) if the branch moved. Overwriting an existing file needs
  overwrite approval. The response's `draft` value is reported as returned, never assumed.
  Requests follow Atlassian's published OpenAPI description (`api.bitbucket.org/swagger.json`) and
  were tested with mocked HTTP only; no live Bitbucket call was made. Use a repository access
  token (narrowest scope) rather than a personal API token where possible.
- **Azure DevOps Server pull requests** use the Azure Repos requests above against a collection
  URL, with a configurable `api-version` (default 5.0). Microsoft Learn documents the same Refs,
  Pushes and Pull Requests shapes, including `isDraft`, for server REST 5.0, 6.0 and 7.0, and says a
  REST version works on the server release that introduced it and newer ones. Tested with mocked
  HTTP only. Microsoft notes that IIS Basic Authentication prevents PAT authentication on Azure
  DevOps Server, so it must stay disabled. Use HTTPS for the collection URL: the PAT travels in a
  Basic header. Windows (NTLM/Kerberos) authentication is not supported.
- **Bitbucket Data Center pull requests** (Jenkins candidates only) use one "Edit file" request
  that creates the `cicd-agent/<run>` branch from the base branch and commits the file, then a
  draft pull request. The base branch is never committed to. A new file is sent without
  `sourceCommitId`, so the server refuses it (409) if the file already exists, even if the
  existence check was wrong; an approved overwrite pins `sourceCommitId` to the base commit.
  Requests follow Atlassian's published OpenAPI description (9.6). It leaves two points open: the
  status for a missing file (404 is assumed; anything else is an error) and the PR's web link
  (taken from `links.self` when present, otherwise derived from the server URL; `url_source` says
  which). The `draft` field exists in the 8.19+ descriptions and not in 8.9; the returned value is
  reported, never assumed. Tested with mocked HTTP only. The edit endpoint refuses project and
  repository access tokens, so a personal HTTP access token is needed: give it repository write
  only, and an expiry. Personal repositories (`~user` project keys) are not supported.

- **Approval is set outside the YAML.** GitHub's "Required reviewers" environment protection
  can't be expressed in a workflow file. The agent flags it on every production pipeline, but
  can't verify that it's configured.
- **Provider linting sends the pipeline out.** GitLab, Jenkins and the CircleCI CLI (for orb
  resolution and compilation) receive the full pipeline text. It is opt-in per request, refused when
  the secret scan finds a suspected hard-coded secret, and audited (outcome and content hash only).
  Generated pipelines contain only secret *names*. The linters were tested against mocked HTTP and
  a fake CLI only: their live behaviour (HTTP statuses, Jenkins' HTTP response text, CircleCI exit
  codes) is undocumented in places, so any unrecognised answer is reported as NOT EXECUTED, never
  as a pass. Jenkins with CSRF protection may reject the API-token request (403); the crumb flow is
  not implemented.
- **A provider rejection follows the content.** When a provider's linter answers FAILED, the SHA-256 of
  that exact pipeline is recorded in `provider-rejections.json` in the agent state directory. From then on
  that content is INVALID wherever it appears: a later NOT EXECUTED or PASSED lint, generating the same
  inputs again (the generator is deterministic), saving it, and installing or proposing any saved run with
  it are all refused, and refusals are audited. Change the inputs to get different content. Only a person
  can clear a rejection they are sure was wrong, by deleting its entry from that file. Applying corrections
  discards the pipeline generated before them, so it must be generated again before it can be saved.
- **Static validation only.** Commands are checked to exist in the repository (scripts, files,
  declared tools), not executed. A command that exists can still fail at runtime.
- **`actionlint` is optional.** Without it, expression typos inside `${{ }}` that the JSON
  schema accepts are not caught.
- **GitHub Actions, GitLab, Azure Pipelines, Jenkins (declarative), Bitbucket Pipelines and
  CircleCI validators are implemented.** Other CI files are not detected or validated.
- **Pattern-based secret detection.** It finds common token formats and high-entropy
  assignments. It is not a replacement for GitHub secret scanning or gitleaks.
- **Integration tests use mocked HTTP.** GitHub, Jira and Slack adapters are tested with mocked
  transports. They have not been run against live services.
- **Trivy is third-party.** `aquasecurity/trivy-action` is SHA-pinned, but review its releases
  before enabling container scanning.
- **Repository URLs are cloned.** A URL entered in the UI, API or CLI is cloned with Git: HTTPS only
  (also for redirects and submodules), no credentials in the URL (refused), shallow, without
  submodules, symlinks, hooks or Git LFS downloads, no interactive prompts, and a time limit. Git's
  credential helpers are disabled unless `CICD_AGENT_GIT_CREDENTIALS=1`; with it, anyone who can use
  the API can make the agent clone any repository this machine's Git login can read. A URL is not
  limited by `CICD_AGENT_ALLOWED_ROOTS`; the clone lives under the state directory. Candidates from a
  clone cannot be installed (it is a temporary copy); they can only be proposed as pull requests.
- **Web UI has no authentication.** Keep it on 127.0.0.1 and restrict
  `CICD_AGENT_ALLOWED_ROOTS`. Anyone who can reach the port can analyse allowed paths and save
  candidates.
