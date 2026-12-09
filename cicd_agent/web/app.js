"use strict";
// Workflow UI for the CI/CD Pipeline Generator Agent. All server text is escaped before rendering.

const state = { session: null, options: null, corrections: [], environments: [], result: null, run: null,
                provider: "github-actions", requirements: null, source: null };

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const cls = (s) => "s-" + String(s || "").replace(/\s+/g, "-");

// API token, only when the server sets CICD_AGENT_API_TOKEN. Kept for this browser tab only.
const TOKEN_KEY = "cicd-agent-api-token";

function authHeaders() {
  const token = sessionStorage.getItem(TOKEN_KEY);
  return token ? { Authorization: `Bearer ${token}` } : {};
}

async function api(method, path, body) {
  const res = await fetch(path, { method, headers: { "Content-Type": "application/json", ...authHeaders() },
                                  body: body === undefined ? undefined : JSON.stringify(body) });
  if (res.status === 401) throw new Error("This server requires an API token: enter it on the Repository connection screen.");
  const ct = res.headers.get("content-type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error(typeof data === "string" ? data : (data.detail?.[0]?.msg || data.detail || res.statusText));
  return data;
}

function notice(msg, isError = false) {
  const n = $("notice");
  if (!msg) { n.hidden = true; return; }
  n.hidden = false; n.className = "notice" + (isError ? " error" : ""); n.textContent = msg;
}

function show(screen) {
  document.querySelectorAll(".screen").forEach((s) => (s.hidden = s.id !== screen));
  document.querySelectorAll("#steps li").forEach((li) => li.classList.toggle("active", li.dataset.screen === screen));
  if (screen === "history") loadHistory();
  if (screen === "audit") loadAudit();
  notice("");
}

async function guarded(fn) {
  try { await fn(); } catch (e) { notice(e.message, true); }
}

// ------------------------------------------------------------------ connect + analysis
async function analyze() {
  const data = await api("POST", "/api/analyze", { repo_path: $("repo-path").value.trim(), user: $("user-name").value.trim() || null });
  state.session = data.session_id; state.corrections = []; state.result = null; state.run = null;
  state.source = data.profile.source || null;  // set when the repository was given as a URL and cloned
  if (state.source) { $("pr-owner").value = state.source.owner; $("pr-repo").value = state.source.repo; }
  renderProfile(data);
  show("analysis");
}

function renderProfile(data) {
  const p = data.profile;
  $("repo-badge").textContent = data.repository; $("repo-badge").classList.remove("muted");
  const src = p.source ? `<p>Cloned from <code>${esc(p.source.url)}</code> (${p.source.ref ? "branch " + esc(p.source.ref) : "default branch"}, latest commit only). Pipelines for it can be proposed as pull requests; the agent does not write into its clone.</p>` : "";
  $("analysis-summary").innerHTML = src + `<p>${esc(p.files_scanned)} files scanned · ${esc(p.components.length)} component(s) · monorepo: ${p.monorepo ? "yes" : "no"}</p>`;
  $("report-body").innerHTML = data.report.map((r) => `<tr><td>${esc(r.area)}</td><td>${esc(r.value)}</td>
     <td>${esc(r.evidence)}</td><td class="${cls(r.status)}">${esc(r.status)}</td><td>${Number(r.confidence).toFixed(2)}</td></tr>`).join("");
  const warn = [...p.warnings, ...p.secret_hits.map((h) => `Possible secret ${h.file}:${h.line} [${h.rule}] ${h.masked}`)];
  $("analysis-warnings").innerHTML = warn.length ? `<h3>Warnings</h3><ul>${warn.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>` : "";
  $("components").innerHTML = p.components.map((c) => `<div class="card"><h4>${esc(c.name)} <span class="muted">(${esc(c.path)}, ${esc(c.ecosystem)}, ${esc(c.role)})</span></h4>
     <div>Frameworks: ${esc(c.frameworks.join(", ") || "-")} · Tests: ${esc(c.test_frameworks.join(", ") || "-")} ·
     Runtime: ${esc(c.runtime)} ${esc(c.runtime_version || "(unknown)")} · Package manager: ${esc(c.package_manager || "-")}</div>
     <table class="grid"><tr><th>Kind</th><th>Command</th><th>Dir</th><th>Status</th><th>Evidence</th></tr>
     ${Object.values(c.commands).map((m) => `<tr><td>${esc(m.kind)}</td><td><code>${esc(m.run)}</code></td><td>${esc(m.working_dir)}</td>
       <td class="${cls(m.status)}">${esc(m.status)}</td><td>${esc(m.evidence.map((e) => e.file + (e.line ? ":" + e.line : "")).join("; "))}</td></tr>`).join("")}</table></div>`).join("") || "<p>No supported components.</p>";
  $("corr-component").innerHTML = p.components.map((c) => `<option>${esc(c.name)}</option>`).join("");
  renderCorrections();
}

function renderCorrections() {
  $("corr-list").innerHTML = state.corrections.map((c, i) =>
    `<li>${esc(c.component)}: ${esc(c.field)} ${esc(c.kind || "")} ${esc(c.value ?? "")} <button data-del="${i}">remove</button></li>`).join("");
}

// ------------------------------------------------------------------ provider + config
async function loadOptions() {
  state.options = await api("GET", "/api/options");
  $("provider-list").innerHTML = state.options.providers.map((p) => `<label><input type="radio" name="provider" value="${esc(p.id)}"
     ${p.implemented ? "" : "disabled"} ${p.id === state.provider ? "checked" : ""}> ${esc(p.name)}
     ${p.implemented ? "" : '<span class="muted">(not implemented yet)</span>'}</label>`).join("");
  renderProviderOptions();
}

// Scans, targets and registries differ per provider: only offer what the selected adapter implements.
function renderProviderOptions() {
  const caps = state.options.capabilities[state.provider];
  if (!caps) return;
  $("cfg-scans").innerHTML = caps.scans.map((k) => `<label><input type="checkbox" class="scan" value="${esc(k)}"
     ${caps.default_scans.includes(k) ? "checked" : ""}> ${esc(k)} <span class="muted">${esc(state.options.security_scans[k] || "")}</span></label>`).join("");
  $("cfg-target").innerHTML = '<option value="">None (CI only)</option>' + Object.entries(caps.deployment_targets)
    .map(([k, v]) => `<option value="${esc(k)}">${esc(k)} - ${esc(v)}</option>`).join("");
  $("cfg-registry").innerHTML = '<option value="">None</option>' + Object.entries(caps.registries)
    .map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join("");
  const targets = scmTargets(state.provider);
  $("pr-scm").innerHTML = targets.map((t) => `<option value="${esc(t)}">${esc(SCM_LABEL[t])}</option>`).join("");
  $("pr-scm").hidden = targets.length < 2;
  if (state.source && targets.includes(state.source.scm)) $("pr-scm").value = state.source.scm;
  updatePrLabels();
}

const SCM_LABEL = { github: "GitHub", gitlab: "GitLab", bitbucket: "Bitbucket Cloud", "azure-repos": "Azure Repos", "bitbucket-dc": "Bitbucket Data Center", "azure-devops-server": "Azure DevOps Server" };
const SCM_ENV = { github: "GITHUB_TOKEN", gitlab: "GITLAB_TOKEN", bitbucket: "BITBUCKET_TOKEN", "azure-repos": "AZURE_DEVOPS_TOKEN", "bitbucket-dc": "BITBUCKET_DC_URL and BITBUCKET_DC_TOKEN", "azure-devops-server": "AZURE_DEVOPS_SERVER_URL and AZURE_DEVOPS_SERVER_TOKEN" };

function scmTargets(provider) {
  return (state.options?.integrations?.scm_targets || {})[provider] || [];
}

function selectedScm(provider) {
  const targets = scmTargets(provider);
  const chosen = $("pr-scm").value;
  return targets.includes(chosen) ? chosen : targets[0];
}

function updatePrLabels() {
  const scm = selectedScm(state.provider);
  const gl = scm === "gitlab";
  $("btn-pr").textContent = gl ? "Create draft merge request" : "Create draft pull request";
  $("pr-owner").placeholder = { gitlab: "GitLab group/namespace", bitbucket: "Bitbucket workspace",
    "azure-repos": "organization/project", "bitbucket-dc": "project key", "azure-devops-server": "project" }[scm] || "GitHub owner";
  $("pr-repo").placeholder = gl ? "project" : (scm === "bitbucket" || scm === "bitbucket-dc" ? "repository slug" : "repository");
  $("btn-pr").title = !scm ? "Pull requests are not available for this provider"
    : (scmConfigured(state.provider) ? "" : (state.options?.integrations?.config_errors || {})[scm]
      || `${SCM_ENV[scm]} is not configured on the server`);
}

function scmConfigured(provider) {
  const i = state.options?.integrations || {};
  const scm = selectedScm(provider);
  return !!scm && !!{ github: i.source_control, gitlab: i.gitlab, bitbucket: i.bitbucket, "azure-repos": i.azure_repos, "bitbucket-dc": i.bitbucket_dc, "azure-devops-server": i.azure_devops_server }[scm];
}

function renderEnvs() {
  $("env-list").innerHTML = state.environments.map((e, i) => `<div>${i + 1}. ${esc(e.name)} (${esc(e.tier)})
     ${e.tier === "production" || e.requires_approval ? "· approval required" : ""} <button data-delenv="${i}">remove</button></div>`).join("");
}

function requirements() {
  const v = (id) => $(id).value.trim();
  return {
    provider: document.querySelector("input[name=provider]:checked")?.value || "github-actions",
    pipeline_name: v("cfg-name"), default_branch: v("cfg-branch"),
    run_integration_tests: $("cfg-integration").checked, run_e2e_tests: $("cfg-e2e").checked,
    security_scans: [...document.querySelectorAll(".scan:checked")].map((x) => x.value),
    deployment_target: v("cfg-target") || null, registry: v("cfg-registry") || null,
    deployment_strategy: v("cfg-strategy"), rollback_strategy: v("cfg-rollback"),
    environments: state.environments, notification: v("cfg-notify"), jira_issue_key: v("cfg-jira") || null,
  };
}

async function buildPlan() {
  state.requirements = requirements();
  const data = await api("POST", `/api/sessions/${state.session}/plan`, state.requirements);
  const plan = data.plan;
  $("plan-blocking").innerHTML = plan.blocking_issues.length ? `<div class="notice error"><b>Blocking issues (generation disabled):</b><ul>${plan.blocking_issues.map((b) => `<li>${esc(b)}</li>`).join("")}</ul></div>` : "";
  $("plan-body").innerHTML = plan.stages.map((s) => `<tr><td>${esc(s.name)}<br><span class="muted">${esc(s.id)}</span></td><td>${esc(s.category)}</td>
     <td>${esc(s.needs.join(", ") || "-")}</td><td>${s.mandatory ? "mandatory" : "optional" + (s.optional_recommendation ? " (recommended)" : "")}</td><td>${esc(s.reason)}</td></tr>`).join("");
  const notes = [["Warnings", plan.warnings], ["Assumptions", plan.assumptions], ["Skipped", plan.skipped]];
  $("plan-notes").innerHTML = notes.filter(([, l]) => l.length).map(([t, l]) => `<h3>${t}</h3><ul>${l.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`).join("");
  $("btn-generate").disabled = plan.blocking_issues.length > 0;
  show("plan");
}

// ------------------------------------------------------------------ generate + preview
async function generate() {
  const r = await api("POST", `/api/sessions/${state.session}/generate`, state.requirements || requirements());
  state.result = r; state.run = null;
  resetApprovals();
  if (!r.pipeline) {
    clearGenerated("Generation was blocked; there is no pipeline to review.");
    notice("Generation blocked: " + r.plan.blocking_issues.join("; "), true);
    return;
  }
  $("btn-download").disabled = false; $("saved-run").innerHTML = ""; $("narrative").innerHTML = "";
  const v = r.validation;
  const statusHtml = `<p>Validation: <b class="${cls(v.status)}">${esc(v.status)}</b> · File: <code>${esc(r.pipeline.path)}</code>
     ${r.existing_file ? ' · <b class="s-warning">An existing file with this path will NOT be overwritten without approval.</b>' : ""}</p>`;
  $("preview-status").innerHTML = statusHtml; $("approve-status").innerHTML = statusHtml;
  $("pipeline-text").textContent = r.pipeline.content;
  $("explain-body").innerHTML = r.explanation.map((e) => `<div class="card"><h4>${esc(e.name)}</h4>
     <div><b>Purpose:</b> ${esc(e.purpose)}</div><div><b>Why:</b> ${esc(e.why)}</div><div><b>Trigger:</b> ${esc(e.trigger)}</div>
     <div><b>Commands:</b> ${e.commands.map((c) => `<code>${esc(c.run)}</code> <span class="muted">(${esc(c.origin)}${c.evidence.length ? ": " + esc(c.evidence.join("; ")) : ""})</span>`).join("<br>") || "-"}</div>
     <div><b>Inputs:</b> ${esc(e.input_artifacts.join(", ") || "-")} · <b>Outputs:</b> ${esc(e.output_artifacts.join(", ") || "-")}</div>
     <div><b>Secrets:</b> ${esc(e.required_secrets.join(", ") || "none")} · <b>Approval:</b> ${e.approval_required ? "REQUIRED" : "no"}</div>
     <div><b>On failure:</b> ${esc(e.failure_behavior)} · <b>Retry:</b> ${esc(e.retry_behavior)}</div>
     <div><b>Security:</b> ${esc(e.security_considerations.join(" "))}</div></div>`).join("");
  const secretsHtml = `<table class="grid"><tr><th>Name</th><th>Kind</th><th>Scope</th><th>Reference</th><th>Configure at</th><th>Purpose</th></tr>
     ${r.secrets.map((m) => `<tr><td>${esc(m.name)}</td><td>${esc(m.details.kind)}</td><td>${esc(m.details.scope)}</td><td><code>${esc(m.provider_construct)}</code></td>
     <td>${esc(m.details.configure_at)}</td><td>${esc(m.details.purpose)}</td></tr>`).join("")}</table>`;
  $("secrets-body").innerHTML = secretsHtml; $("secrets-full").innerHTML = secretsHtml;
  renderValidation(v);
  $("changes-body").innerHTML = r.existing_file ? `<pre>${esc(r.diff)}</pre>` : "<p>New file; no existing pipeline at this path.</p>";
  $("btn-compare").disabled = !r.existing_file;
  updateApprovalButtons();
  show("preview");
}

function renderValidation(v) {
  const issues = (filter) => v.issues.filter(filter).map((i) => `<tr><td class="${cls(i.severity)}">${esc(i.severity)}</td><td>${esc(i.category)}</td>
     <td>${esc(i.rule)}</td><td>${esc(i.message)}</td><td>${esc(i.location || "")}</td></tr>`).join("");
  const head = "<tr><th>Severity</th><th>Category</th><th>Rule</th><th>Message</th><th>Location</th></tr>";
  const levels = `<table class="grid levels">${Object.entries(v.levels).map(([k, s]) => `<tr><td>${esc(k.replaceAll("_", " "))}</td><td class="${cls(s.split(" ")[0])}">${esc(s)}</td></tr>`).join("")}</table>`;
  const valHtml = `<p>Overall: <b class="${cls(v.status)}">${esc(v.status)}</b></p>${levels}<table class="grid">${head}${issues((i) => i.category !== "security")}</table>`;
  $("validation-body").innerHTML = valHtml; $("validation-full").innerHTML = valHtml;
  $("security-body").innerHTML = `<table class="grid">${head}${issues((i) => i.category === "security")}</table>`;
}

async function providerLint() {
  const r = state.result;
  if (!r || !r.pipeline) throw new Error("Generate a pipeline first.");
  if (!confirm("This SENDS the generated pipeline to the provider's own linter (GitLab CI Lint API, Jenkins " +
    "server or the CircleCI CLI). Content with a suspected hard-coded secret is never sent. Continue?")) return;
  const out = await api("POST", `/api/sessions/${state.session}/provider-lint`, { confirm_send: true });
  r.validation = out.validation;
  if (out.run) state.run = out.run;  // already saved: a FAILED lint now blocks install and pull requests
  renderValidation(r.validation);
  for (const id of ["preview-status", "approve-status"]) {
    const b = $(id).querySelector("b");
    if (b) { b.textContent = r.validation.status; b.className = cls(r.validation.status); }
  }
  updateApprovalButtons();
  notice(`Provider linter: ${out.lint.status}${out.lint.status === "NOT EXECUTED" ? " - " + out.lint.detail : ""}`,
    out.lint.status === "FAILED");
}

function updateApprovalButtons() {
  const r = state.result;
  const ok = r && r.pipeline && r.validation.status !== "INVALID";
  $("btn-save").disabled = !(ok && $("ack-review").checked && $("ack-secrets").checked && !state.run);
  const lintRejected = state.run?.provider_lint === "FAILED";
  const canAct = state.run && state.run.status === "candidate" && !lintRejected;
  const cloned = Boolean(state.run?.source_url);
  $("btn-install").disabled = !(canAct && !cloned && (!r.existing_file || $("ack-overwrite").checked));
  $("btn-pr").disabled = !(canAct && scmConfigured(state.run.provider));
  const why = lintRejected ? "The provider's linter rejected this candidate; fix the errors and generate again." : "";
  $("btn-install").title = why || (cloned ? "Analyzed from a URL: propose a pull request instead (the agent only has a temporary clone)" : "");
  if (lintRejected) $("btn-pr").title = why; else updatePrLabels();
}

// Approvals belong to one pipeline: a new or cleared pipeline must be reviewed and approved again.
function resetApprovals() {
  for (const id of ["ack-review", "ack-secrets", "ack-overwrite"]) $(id).checked = false;
}

// Forget a generated pipeline on screen (the server already dropped it), so nothing stale can be saved.
function clearGenerated(message) {
  resetApprovals();
  const html = `<p class="s-warning">${esc(message)}</p>`;
  $("preview-status").innerHTML = html; $("approve-status").innerHTML = html;
  $("pipeline-text").textContent = "";
  for (const id of ["explain-body", "secrets-body", "secrets-full", "validation-body", "validation-full",
                    "security-body", "changes-body", "saved-run", "narrative"]) $(id).innerHTML = "";
  $("btn-download").disabled = true; $("btn-compare").disabled = true;
  updateApprovalButtons();
}

async function save() {
  state.run = await api("POST", `/api/sessions/${state.session}/save`, { user: $("user-name").value.trim() || "unknown", jira_issue: $("cfg-jira").value.trim() || null });
  $("saved-run").innerHTML = `<p class="s-VALID">Saved candidate <code>${esc(state.run.run_id)}</code> in the agent state directory (repository not modified).</p>`;
  updateApprovalButtons();
}

async function install() {
  const user = $("user-name").value.trim();
  if (!user) throw new Error("Enter your name on the connection screen to approve.");
  if (!confirm(`Write ${state.run.output_path} into the repository working tree? Nothing will be committed.`)) return;
  state.run = await api("POST", `/api/runs/${state.run.run_id}/install`, { approved_by: user, approve: true, overwrite_existing_approved: $("ack-overwrite").checked });
  notice(`Installed ${state.run.output_path} (working tree only; not committed or pushed).`);
  updateApprovalButtons();
}

async function createPR() {
  const user = $("user-name").value.trim();
  if (!user) throw new Error("Enter your name on the connection screen to approve.");
  const scm = selectedScm(state.run.provider);
  const kind = `${scm === "gitlab" ? "merge request" : "pull request"} on ${SCM_LABEL[scm]}`;
  if (!confirm(`Create a DRAFT ${kind} with this pipeline?`)) return;
  const r = await api("POST", `/api/runs/${state.run.run_id}/pull-request`, { approved_by: user, approve: true,
    owner: $("pr-owner").value.trim(), repo: $("pr-repo").value.trim(), base_branch: $("cfg-branch").value.trim(),
    jira_issue: $("cfg-jira").value.trim() || null, scm, overwrite_existing_approved: $("ack-overwrite").checked });
  notice(`Draft ${kind.split(" on ")[0]} created: ${r.pull_request.url}. `
    + `Check against ${$("cfg-branch").value.trim() || "main"}: ${r.remote_validation || "NOT EXECUTED"}`);
}

// ------------------------------------------------------------------ history + audit
async function loadHistory() {
  const runs = await api("GET", "/api/runs");
  $("history-body").innerHTML = runs.map((r) => `<tr><td>${esc(r.run_id)}</td><td>${esc(r.repository)}</td><td>${esc(r.output_path)}</td>
    <td class="${cls(r.validation_status)}">${esc(r.validation_status)}</td><td>${esc(r.status)}</td><td>${esc(r.approved_by || "-")}</td>
    <td><button data-view-run="${esc(r.run_id)}">view</button></td></tr>`).join("");
}

async function loadAudit() {
  const entries = await api("GET", "/api/audit");
  $("audit-body").innerHTML = entries.reverse().map((e) => {
    const { timestamp, event, user, repository, ...rest } = e;
    return `<tr><td>${esc(timestamp)}</td><td>${esc(event)}</td><td>${esc(user)}</td><td>${esc(repository || "")}</td><td><code>${esc(JSON.stringify(rest))}</code></td></tr>`;
  }).join("");
}

// Fetched (not a plain link) so the API token header is sent; shown as text, never rendered as HTML.
async function viewCandidate(runId) {
  const text = await api("GET", `/api/runs/${encodeURIComponent(runId)}/download`);
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  window.open(url, "_blank", "noopener");
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

// ------------------------------------------------------------------ wiring
document.addEventListener("click", (ev) => {
  const t = ev.target;
  if (t.dataset.goto) show(t.dataset.goto);
  if (t.closest("#steps li")) {
    const s = t.closest("li").dataset.screen;
    if (["connect", "history", "audit"].includes(s) || state.session) show(s);
  }
  if (t.dataset.viewRun) guarded(() => viewCandidate(t.dataset.viewRun));
  if (t.dataset.del !== undefined) { state.corrections.splice(+t.dataset.del, 1); renderCorrections(); }
  if (t.dataset.delenv !== undefined) { state.environments.splice(+t.dataset.delenv, 1); renderEnvs(); }
  if (t.dataset.tab) {
    document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b === t));
    document.querySelectorAll(".tab").forEach((d) => (d.hidden = d.id !== t.dataset.tab));
  }
});
document.addEventListener("change", (ev) => {
  if (ev.target.id?.startsWith("ack-")) updateApprovalButtons();
  if (ev.target.name === "provider") { state.provider = ev.target.value; renderProviderOptions(); }
});

$("btn-analyze").onclick = () => guarded(analyze);
$("btn-add-corr").onclick = () => {
  const field = $("corr-field").value;
  const c = { component: $("corr-component").value, field };
  if (["command", "remove_command"].includes(field)) c.kind = $("corr-kind").value;
  if (!["remove_command", "exclude"].includes(field)) c.value = $("corr-value").value.trim();
  state.corrections.push(c); renderCorrections();
};
$("btn-apply-corr").onclick = () => guarded(async () => {
  renderProfile(await api("POST", `/api/sessions/${state.session}/corrections`, { corrections: state.corrections }));
  const hadPipeline = !!state.result;
  state.result = null; state.run = null;  // the server dropped the old pipeline; generate again
  if (hadPipeline) clearGenerated("Corrections were applied after this pipeline was generated. Generate it again.");
  notice(hadPipeline ? "Corrections applied. Generate the pipeline again to use them." : "Corrections applied.");
});
$("btn-add-env").onclick = () => {
  const name = $("env-name").value.trim();
  if (!name) return;
  const tier = $("env-tier").value;
  state.environments.push({ name, tier, requires_approval: tier === "production" || $("env-approval").checked });
  $("env-name").value = ""; renderEnvs();
};
$("btn-plan").onclick = () => guarded(buildPlan);
$("btn-generate").onclick = () => guarded(generate);
$("btn-regenerate").onclick = () => guarded(generate);
$("btn-compare").onclick = () => document.querySelector('[data-tab="t-changes"]').click();
$("btn-download").onclick = () => {
  if (!state.result?.pipeline) return;
  const blob = new Blob([state.result.pipeline.content], { type: "text/yaml" });
  const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: state.result.pipeline.path.split("/").pop() });
  a.click(); URL.revokeObjectURL(a.href);
};
$("btn-cancel").onclick = () => {
  state.result = null; state.run = null;
  clearGenerated("Cancelled; generate a pipeline to review it.");
  show("config");
};
$("btn-narrative").onclick = () => guarded(async () => {
  const n = await api("POST", `/api/sessions/${state.session}/narrative`);
  $("narrative").innerHTML = n.available ? `<div class="card"><b>${esc(n.label)}</b><p>${esc(n.text)}</p></div>` : `<p class="muted">${esc(n.reason)}</p>`;
});
$("btn-save").onclick = () => guarded(save);
$("btn-install").onclick = () => guarded(install);
$("btn-pr").onclick = () => guarded(createPR);
$("btn-provider-lint").onclick = () => guarded(providerLint);
$("pr-scm").onchange = () => { updatePrLabels(); updateApprovalButtons(); };

$("api-token").value = sessionStorage.getItem(TOKEN_KEY) || "";
$("api-token").onchange = () => {
  const v = $("api-token").value.trim();
  if (v) sessionStorage.setItem(TOKEN_KEY, v); else sessionStorage.removeItem(TOKEN_KEY);
  guarded(async () => { await loadOptions(); notice(v ? "API token set for this tab." : ""); });
};
guarded(loadOptions);
show("connect");
