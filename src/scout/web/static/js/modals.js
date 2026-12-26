import { TOKEN, api, esc, isAdmin, readApiError, state, toast } from "./core.js";
import { captureModalFocusToken, isFallbackProvider, loadConfig, openModal, refreshCaseData, restoreModalFocusToken } from "./shell.js";

function modalRequestToken() {
  return Number(state._modalRequestSeq) || 0;
}

function isCurrentModalRequest(token, mode) {
  if (state.modalMode !== mode) return false;
  if (modalRequestToken() !== token) return false;
  const overlay = document.getElementById("modal-overlay");
  if (overlay && overlay.classList.contains("hidden")) return false;
  return true;
}

function renderConfigLoadError(message = "") {
  state.modalMode = "config";
  const detail = message
    ? `<div class="form-error" role="alert">Could not load local configuration: ${esc(message)}</div>`
    : `<div class="empty-note" role="alert">Could not load local configuration.</div>`;
  openModal("Local configuration", `
    ${detail}
    <div class="modal-actions">
      <button type="button" class="btn btn-primary btn-sm" id="config-retry-load-btn">Retry</button>
    </div>
  `);
  const token = modalRequestToken();
  const isCurrent = () => isCurrentModalRequest(token, "config");
  const retry = document.getElementById("config-retry-load-btn");
  if (retry) {
    retry.addEventListener("click", async () => {
      if (!isCurrent()) return;
      retry.disabled = true;
      retry.textContent = "Loading…";
      const result = await loadConfig({ isCurrent });
      if (!isCurrent()) return;
      if (result && result.ok && state.config) {
        openConfigModal();
        return;
      }
      renderConfigLoadError(result && result.error ? result.error : "");
    });
  }
}

const MCP_SANDBOX_LABELS = {
  direct: "No sandbox (host)",
  bubblewrap: "Bubblewrap sandbox (recommended)",
  docker: "Docker container",
};

function mcpSandboxLabel(value) {
  const key = String(value || "bubblewrap").trim();
  return MCP_SANDBOX_LABELS[key] || key;
}

async function openConfigModal() {
  state.modalMode = "config";
  if (!isAdmin()) {
    openModal("System & diagnostics", `
      <div class="empty-note" role="status">Admin role required to view local settings and diagnostics.</div>
    `);
    return;
  }
  const config = state.config;
  if (!config) {
    renderConfigLoadError();
    return;
  }
  const caseId = state.activeCaseId;
  openModal("System & diagnostics", `<div class="muted">Loading diagnostics…</div>`);
  const token = modalRequestToken();
  const isCurrent = () => isCurrentModalRequest(token, "config");
  let diagnostics = null;
  let diagnosticsError = "";
  let caseDiagnostics = null;
  let caseDiagnosticsError = "";
  try {
    diagnostics = await api("/api/diagnostics");
  } catch (error) {
    if (!isCurrent()) return;
    diagnosticsError = (error && error.message) ? String(error.message) : "Could not load diagnostics";
  }
  if (!isCurrent()) return;
  if (caseId) {
    try {
      caseDiagnostics = await api(`/api/cases/${caseId}/diagnostics`);
    } catch (error) {
      if (!isCurrent()) return;
      caseDiagnosticsError = (error && error.message) ? String(error.message) : "Could not load case diagnostics";
    }
  }
  if (!isCurrent()) return;
  const recentLogs = diagnostics && diagnostics.recent_logs
    ? diagnostics.recent_logs.slice(-8).map((entry) => `
        <div class="timeline-item">
          <div class="timeline-seq">${esc(entry.level || "info")}</div>
          <div class="timeline-type">${esc(entry.event || "log")}</div>
          <div class="timeline-body">${esc(entry.timestamp || "")}
${esc(JSON.stringify(entry, null, 2))}</div>
        </div>
      `).join("")
    : `<div class="empty-note">No local diagnostics entries yet.</div>`;
  const caseBlock = caseDiagnostics
    ? `<h3 class="mt">Case diagnostics: ${esc(caseDiagnostics.case_id)}</h3>
      <div class="diag-grid">
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.event_count)}</div><div class="stat-label">events</div></div>
        <div class="stat"><div class="stat-value">${caseDiagnostics.event_chain_valid ? "valid" : "bad"}</div><div class="stat-label">event chain</div></div>
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.model.turns)}</div><div class="stat-label">model turns</div></div>
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.model.input_tokens + caseDiagnostics.model.output_tokens)}</div><div class="stat-label">tokens</div></div>
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.tools.calls)}</div><div class="stat-label">tool calls</div></div>
        <div class="stat"><div class="stat-value">${esc(caseDiagnostics.evidence.count)}</div><div class="stat-label">evidence items</div></div>
      </div>`
    : "";
  const diagnosticsErrorBlock = diagnosticsError
    ? `<div class="empty-note" role="alert">
        Could not load local diagnostics: ${esc(diagnosticsError)}
        <br><button type="button" class="btn btn-ghost btn-sm" id="config-diagnostics-retry-btn">Retry</button>
      </div>`
    : "";
  const caseDiagnosticsErrorBlock = caseDiagnosticsError
    ? `<div class="empty-note" role="alert">
        Could not load case diagnostics${caseId ? ` for ${esc(caseId)}` : ""}: ${esc(caseDiagnosticsError)}
        <br><button type="button" class="btn btn-ghost btn-sm" id="case-diagnostics-retry-btn">Retry</button>
      </div>`
    : "";
  const settingsBlock = diagnostics
    ? `<h3 class="mt">Local diagnostics & policy settings</h3>
      <div class="kv-table-wrapper">
        <table class="kv-table">
          <tr><td>Log file</td><td class="mono">${esc(diagnostics.log_path)}</td></tr>
          <tr><td>Log lines</td><td>${esc(diagnostics.log_lines)}</td></tr>
          <tr><td>Retention policy</td><td class="mono">${esc(diagnostics.settings.retention_policy)}</td></tr>
          <tr><td>Redaction rules</td><td class="mono">${esc((diagnostics.settings.redaction_rules || []).join(", "))}</td></tr>
          <tr><td>Local-first</td><td>${diagnostics.settings.local_first ? "yes" : "no"}</td></tr>
          <tr><td>Telemetry</td><td>${diagnostics.settings.telemetry ? "yes" : "no"}</td></tr>
          <tr><td>Cases on disk</td><td>${esc(diagnostics.cases)}</td></tr>
        </table>
      </div>
      ${caseBlock}
      ${caseDiagnosticsErrorBlock}`
    : `${diagnosticsErrorBlock}${caseBlock}${caseDiagnosticsErrorBlock}`;
  const providerRow = isFallbackProvider(config.provider)
    ? "local fallback"
    : `${esc(config.provider.name)} (${esc(config.provider.model)}, ${esc(config.provider.mode)})`;
  const redactionPresets = Array.isArray(config.redaction_presets) ? config.redaction_presets : [];
  const redactionRules = Array.isArray(config.redaction_rules) ? config.redaction_rules : [];
  document.getElementById("modal-content").innerHTML = `
    <div class="kv-table-wrapper">
      <table class="kv-table">
        <tr><td>Provider</td><td class="mono">${providerRow}</td></tr>
        <tr><td>Capabilities</td><td class="mono">${esc(JSON.stringify(config.provider.capabilities))}</td></tr>
        <tr><td>Data dir</td><td class="mono">${esc(config.data_dir)}</td></tr>
        <tr><td>Local-first</td><td>${config.local_first ? "yes" : "no"}</td></tr>
        <tr><td>Telemetry</td><td>${config.telemetry ? "yes" : "no"}</td></tr>
        <tr><td>Retention policy</td><td class="mono">${esc(config.retention_policy || "—")}</td></tr>
        <tr><td>Redaction presets</td><td class="mono">${esc(redactionPresets.join(", ") || "—")}</td></tr>
        <tr><td>Redaction rules</td><td class="mono">${esc(redactionRules.join(", ") || "—")}</td></tr>
        <tr><td>Playbooks</td><td class="mono">${esc((config.playbooks || []).map((p) => `${p.name}@${p.version}`).join(", "))}</td></tr>
      </table>
    </div>
    <div class="system-actions">
      <button class="btn btn-ghost btn-sm" id="backup-download-btn">Download local backup</button>
      <button class="btn btn-ghost btn-sm" id="verify-btn">Verify integrity</button>
      <button class="btn btn-ghost btn-sm" id="prune-dry-btn">Prune expired (dry-run)</button>
      <button class="btn btn-danger btn-sm" id="prune-run-btn">Prune expired now</button>
    </div>
    <pre id="system-result" class="raw hidden" style="margin-bottom:14px"></pre>
    ${settingsBlock}
    <h3 class="mt">Recent local logs</h3>
    <div class="timeline">${recentLogs}</div>
    <h3 class="mt">MCP tools</h3>
    ${config.tool_error ? `<div class="fail">${esc(config.tool_error)}</div>` : ""}
    <div class="stack">
      ${(config.tools || []).map((tool) => `
        <div class="item-card">
          <div class="mono" style="color:var(--accent)">${esc(tool.id)}</div>
          <div class="item-card-meta">${esc(tool.tool_class)}, noise ${esc(tool.noise_level)}, parser ${esc(tool.parser_version || "—")}, validator ${esc(tool.output_validator || "—")}</div>
          <div class="muted small" style="margin-top:4px">${esc(tool.description)}</div>
        </div>
      `).join("") || `<div class="empty-note">No MCP tools connected.</div>`}
    </div>
    <h3 class="mt">Raw config</h3>
    <pre class="raw">${esc(JSON.stringify(config, null, 2))}</pre>
  `;
  const resultBox = document.getElementById("system-result");
  const showResult = (value) => {
    if (!resultBox || !isCurrent()) return;
    resultBox.classList.remove("hidden");
    resultBox.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  };
  document.getElementById("config-diagnostics-retry-btn")?.addEventListener("click", () => {
    if (state.modalMode === "config") openConfigModal();
  });
  document.getElementById("case-diagnostics-retry-btn")?.addEventListener("click", () => {
    if (state.modalMode === "config") openConfigModal();
  });
  const backupBtn = document.getElementById("backup-download-btn");
  if (backupBtn) {
    backupBtn.addEventListener("click", async () => {
      try {
        const response = await fetch("/api/backup", { headers: { "X-Scout-Token": TOKEN } });
        if (!response.ok) throw new Error(await readApiError(response));
        const blob = await response.blob();
        if (!isCurrent()) return;
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = "scout-backup.zip";
        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();
        URL.revokeObjectURL(url);
        toast("Backup archive downloaded");
      } catch (error) {
        if (!isCurrent()) return;
        toast(error.message, true);
      }
    });
  }
  const verifyBtn = document.getElementById("verify-btn");
  if (verifyBtn) {
    verifyBtn.addEventListener("click", async () => {
      try {
        const result = await api("/api/verify");
        if (!isCurrent()) return;
        showResult(result);
        toast(result.ok ? "Integrity verified" : "Verification failed", !result.ok);
      } catch (error) {
        if (!isCurrent()) return;
        toast(error.message, true);
      }
    });
  }
  const bindPrune = (buttonId, dryRun) => {
    const button = document.getElementById(buttonId);
    if (!button) return;
    button.addEventListener("click", async () => {
      if (!dryRun) {
        const ok = window.confirm(
          "Permanently prune expired evidence blobs and mark audit tombstones?"
        );
        if (!ok) return;
      }
      try {
        const result = await api("/api/prune", {
          method: "POST",
          body: { dry_run: dryRun },
        });
        if (!isCurrent()) return;
        showResult(result);
        toast(
          dryRun
            ? `Dry-run: ${result.candidate_count} expired item(s)`
            : `Pruned ${result.pruned} item(s)`
        );
        if (!dryRun) {
          await refreshCaseData(false);
          if (!isCurrent()) return;
        }
      } catch (error) {
        if (!isCurrent()) return;
        toast(error.message, true);
      }
    });
  };
  bindPrune("prune-dry-btn", true);
  bindPrune("prune-run-btn", false);
  const modal = document.getElementById("modal");
  if (modal && !modal.contains(document.activeElement)) {
    document.getElementById("close-modal-btn")?.focus({ preventScroll: true });
  }
}

async function openMCPModal() {
  state.modalMode = "mcp";
  if (!isAdmin()) {
    openModal("MCP servers & tools", `
      <div class="empty-note" role="status">Admin role required to view MCP configuration and tools.</div>
    `);
    return;
  }
  openModal("MCP servers & tools", `<div class="muted">Loading MCP configuration…</div>`);
  const token = modalRequestToken();
  const isCurrent = () => isCurrentModalRequest(token, "mcp");
  try {
    const config = await api("/api/mcp/config");
    if (!isCurrent()) return;
    state.mcpConfig = config;
    state.mcpEditingId = null;
    renderMCPModal(token);
  } catch (error) {
    if (!isCurrent()) return;
    const box = document.getElementById("modal-content");
    if (box) {
      box.innerHTML = `
        <div class="form-error" role="alert">
          Could not load MCP configuration: ${esc(error.message)}
        </div>
        <div class="modal-actions">
          <button class="btn btn-primary btn-sm" type="button" id="mcp-retry-load-btn">Retry</button>
        </div>
      `;
      document.getElementById("mcp-retry-load-btn")?.addEventListener("click", () => {
        if (state.modalMode === "mcp") openMCPModal();
      });
      document.getElementById("mcp-retry-load-btn")?.focus({ preventScroll: true });
    }
    toast(error.message, true);
  }
}

function setMcpFormError(message) {
  const box = document.getElementById("mcp-form-error");
  if (!box) return;
  if (!message) {
    box.classList.add("hidden");
    box.textContent = "";
    return;
  }
  box.classList.remove("hidden");
  box.textContent = message;
}

function mcpFormDefaults() {
  return {
    id: "custom",
    command: "python3",
    args: ["-m", "your_mcp_server"],
    env: {},
    sandbox: "bubblewrap",
    allow_network: false,
    timeout_seconds: 20,
    sandbox_image: "python:3.12-slim",
    memory_limit_mb: null,
    cpu_limit: null,
    pids_limit: null,
    max_failures: 3,
    cooldown_seconds: 30,
    tool_overrides: {},
  };
}

function fillMCPForm(config) {
  const values = { ...mcpFormDefaults(), ...(config || {}) };
  const setValue = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.value = value;
  };
  setValue("mcp-id", values.id || "custom");
  setValue("mcp-command", values.command || "python3");
  setValue("mcp-args", (values.args || []).join("\n"));
  setValue(
    "mcp-env",
    Object.entries(values.env || {})
      .map(([key, value]) => `${key}=${value}`)
      .join("\n")
  );
  setValue("mcp-sandbox", values.sandbox || "bubblewrap");
  const allowNetwork = document.getElementById("mcp-allow-network");
  if (allowNetwork) allowNetwork.checked = values.allow_network === true;
  setValue("mcp-timeout", values.timeout_seconds ?? 20);
  setValue("mcp-image", values.sandbox_image || "python:3.12-slim");
  setValue("mcp-memory", values.memory_limit_mb ?? "");
  setValue("mcp-cpu", values.cpu_limit ?? "");
  setValue("mcp-pids", values.pids_limit ?? "");
  setValue("mcp-max-failures", values.max_failures ?? 3);
  setValue("mcp-cooldown", values.cooldown_seconds ?? 30);
  setValue("mcp-overrides", JSON.stringify(values.tool_overrides || {}, null, 2));
}

function mcpFormConfig() {
  const value = (id) => (document.getElementById(id)?.value || "").trim();
  const args = value("mcp-args")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
  const env = {};
  for (const line of value("mcp-env").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const index = trimmed.indexOf("=");
    if (index <= 0) throw new Error(`Invalid env line (expected KEY=VALUE): ${trimmed}`);
    env[trimmed.slice(0, index).trim()] = trimmed.slice(index + 1).trim();
  }
  let toolOverrides = {};
  const overridesRaw = value("mcp-overrides");
  if (overridesRaw) {
    try {
      toolOverrides = JSON.parse(overridesRaw);
    } catch (error) {
      throw new Error(`tool_overrides must be valid JSON: ${error.message}`);
    }
    if (!toolOverrides || typeof toolOverrides !== "object" || Array.isArray(toolOverrides)) {
      throw new Error("tool_overrides must be a JSON object");
    }
  }
  const optionalNumber = (id) => {
    const raw = value(id);
    return raw === "" ? null : Number(raw);
  };
  return {
    id: value("mcp-id"),
    command: value("mcp-command"),
    args,
    env,
    tool_overrides: toolOverrides,
    timeout_seconds: Number(value("mcp-timeout")) || 20,
    sandbox: value("mcp-sandbox") || "bubblewrap",
    allow_network: Boolean(document.getElementById("mcp-allow-network")?.checked),
    sandbox_image: value("mcp-image") || "python:3.12-slim",
    memory_limit_mb: optionalNumber("mcp-memory"),
    cpu_limit: optionalNumber("mcp-cpu"),
    pids_limit: optionalNumber("mcp-pids"),
    max_failures: Number(value("mcp-max-failures")) || 3,
    cooldown_seconds: Number(value("mcp-cooldown")) || 30,
  };
}

function renderMCPModal(token = null) {
  const modalToken = token === null ? modalRequestToken() : token;
  const isMcpCurrent = () => {
    if (state.modalMode === "mcp") return isCurrentModalRequest(modalToken, "mcp");
    if (state.modalMode !== null) return false;
    return modalRequestToken() === modalToken;
  };
  if (!isMcpCurrent()) return;
  const config = state.mcpConfig;
  if (!config) return;
  const focusToken = typeof captureModalFocusToken === "function" ? captureModalFocusToken() : null;
  const servers = config.servers || [];
  const health = config.health || [];
  const editing = state.mcpEditingId;
  const selectedServer = editing ? servers.find((item) => item.id === editing) : null;
  const templates = config.templates || [];
  const serversHtml = servers.map((server) => {
    const serverHealth = health.filter((item) => item && item.server_id === server.id);
    const overrides = Object.keys(server.tool_overrides || {});
    const healthHtml = serverHealth.map((h) => {
      const toolId = String(h.tool_id || "");
      const toolName = toolId.split(".").pop() || "tool";
      const failureCount = Number(h.failures || 0);
      const successCount = Number(h.successes || 0);
      const warning = h.circuit_open ? ` <span class="pill fail">circuit open</span>` : "";
      return `${esc(toolName)} fail=${esc(failureCount)} ok=${esc(successCount)}${warning}`;
    }).join(", ");
    return `
      <div class="mcp-card">
        <div class="row wrap gap-sm">
          <span class="item-card-title">${esc(server.id)}</span>
          <span class="muted small">${esc(mcpSandboxLabel(server.sandbox || "bubblewrap"))}</span>
          <span class="muted small">${server.allow_network === true ? "network: allowed" : "network: none"}</span>
        </div>
        <div class="mcp-meta">
          ${esc(server.command)} ${esc((server.args || []).join(" "))}<br>
          env: ${esc(Object.keys(server.env || {}).join(", ") || "—")}, timeout ${esc(server.timeout_seconds || 20)}s, overrides: ${esc(overrides.length ? overrides.join(", ") : "—")}
          ${serverHealth.length ? `<br>health: ${healthHtml}` : ""}
        </div>
        <div class="item-card-actions">
          <button class="btn btn-ghost btn-sm" data-mcp-test-server="${esc(server.id)}">Test server</button>
          <button class="btn btn-ghost btn-sm" data-mcp-edit="${esc(server.id)}">Edit</button>
          <button class="btn btn-danger btn-sm" data-mcp-delete="${esc(server.id)}">Remove</button>
        </div>
      </div>
    `;
  }).join("");
  const templateOptions = templates
    .map((template) => `<option value="${esc(template.id)}">${esc(template.name)} (${esc(template.category)})</option>`)
    .join("");
  const initial = selectedServer || mcpFormDefaults();
  document.getElementById("modal-content").innerHTML = `
    <div class="mcp-grid">
      <div>
        <h3>Configured MCP servers</h3>
        <div class="mcp-meta" style="margin-bottom:8px">
          UI config: ${esc(config.config_path)}
          ${config.using_ui_file ? "" : " (not saved yet; using env/default fallback)"}
          ${config.env_config_path ? `<br>env config path: ${esc(config.env_config_path)}` : ""}
        </div>
        <div class="stack">${serversHtml || `<div class="empty-note">No MCP servers configured.</div>`}</div>
        <h3 class="mt">Example templates</h3>
        <div class="row wrap gap-sm">
          <select id="mcp-template-select" aria-label="Example MCP server template" title="Starting points only. Use ${"${ENV_VAR}"} references for secrets.">${templateOptions}</select>
          <button class="btn btn-ghost btn-sm" id="mcp-apply-template-btn">Apply template to form</button>
        </div>
        <div class="mcp-form-actions">
          <button class="btn btn-ghost btn-sm" id="mcp-import-btn" type="button">Import JSON</button>
          <input type="file" id="mcp-import-file" accept=".json,application/json" hidden>
          <button class="btn btn-ghost btn-sm" id="mcp-export-btn" type="button">Export JSON</button>
        </div>
        <pre id="mcp-test-result" class="raw mcp-result hidden" role="status" aria-live="polite"></pre>
      </div>
      <div>
        <h3>${editing ? `Edit server ${esc(editing)}` : "Server details"}</h3>
        <div class="form-grid">
          <div class="field-row">
            <div class="field"><label for="mcp-id">Server ID</label><input id="mcp-id" value="${esc(initial.id)}"></div>
            <div class="field"><label for="mcp-sandbox">Sandbox</label>
              <select id="mcp-sandbox" title="Default bubblewrap sandbox with network disabled.">
                ${["direct", "bubblewrap", "docker"].map((mode) => `<option value="${mode}" ${initial.sandbox === mode ? "selected" : ""}>${esc(mcpSandboxLabel(mode))}</option>`).join("")}
              </select>
            </div>
          </div>
          <div class="field"><label for="mcp-command">Command</label><input id="mcp-command" value="${esc(initial.command)}"></div>
          <div class="field"><label for="mcp-args">Arguments (one per line)</label><textarea id="mcp-args">${esc((initial.args || []).join("\n"))}</textarea></div>
          <div class="field"><label for="mcp-env">Environment references (KEY=${"${ENV_VAR}"}, one per line)</label><textarea id="mcp-env">${esc(Object.entries(initial.env || {}).map(([k, v]) => `${k}=${v}`).join("\n"))}</textarea></div>
          <div class="field"><label for="mcp-overrides">Tool overrides JSON</label><textarea id="mcp-overrides" title="Keys: class, noise, rate_limit" placeholder='{"tool_name": {"class": "...", "noise": 0, "rate_limit": 1}}'>${esc(JSON.stringify(initial.tool_overrides || {}, null, 2))}</textarea></div>
          <div class="field-row">
            <div class="field"><label for="mcp-timeout">Timeout (s)</label><input id="mcp-timeout" type="number" min="1" value="${esc(initial.timeout_seconds ?? 20)}"></div>
            <div class="field"><label for="mcp-image">Docker image</label><input id="mcp-image" value="${esc(initial.sandbox_image || "python:3.12-slim")}"></div>
          </div>
          <div class="field-row">
            <div class="field"><label for="mcp-memory">Memory limit MB</label><input id="mcp-memory" type="number" min="16" value="${esc(initial.memory_limit_mb ?? "")}" placeholder="none"></div>
            <div class="field"><label for="mcp-cpu">CPU limit</label><input id="mcp-cpu" type="number" min="0.1" step="0.1" value="${esc(initial.cpu_limit ?? "")}" placeholder="none"></div>
          </div>
          <div class="field-row">
            <div class="field"><label for="mcp-pids">PIDs limit</label><input id="mcp-pids" type="number" min="1" value="${esc(initial.pids_limit ?? "")}" placeholder="none"></div>
            <div class="field"><label for="mcp-max-failures">Circuit max failures</label><input id="mcp-max-failures" type="number" min="1" value="${esc(initial.max_failures ?? 3)}"></div>
            <div class="field"><label for="mcp-cooldown">Cooldown (s)</label><input id="mcp-cooldown" type="number" min="0" value="${esc(initial.cooldown_seconds ?? 30)}"></div>
          </div>
          <label class="checkbox-line" title="Network access is disabled by default."><input type="checkbox" id="mcp-allow-network" ${initial.allow_network === true ? "checked" : ""}> Allow network from sandbox</label>
          <div id="mcp-form-error" class="form-error hidden" role="alert"></div>
          <div class="mcp-form-actions">
            <button class="btn btn-ghost btn-sm" id="mcp-test-form-btn" type="button">Test config</button>
            <button class="btn btn-primary btn-sm" id="mcp-save-btn" type="button">Save server</button>
            <button class="btn btn-ghost btn-sm" id="mcp-reset-btn" type="button">Reset form</button>
          </div>
        </div>
      </div>
    </div>
  `;
  const resultBox = document.getElementById("mcp-test-result");
  const showResult = (value) => {
    if (!resultBox) return;
    resultBox.classList.remove("hidden");
    resultBox.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  };
  const refreshMCPState = async (configResponse) => {
    let next = configResponse;
    if (!next) {
      next = await api("/api/mcp/config");
      if (!isMcpCurrent()) return;
    }
    if (!isMcpCurrent()) return;
    await loadConfig();
    if (!isMcpCurrent()) return;
    if (state.activeCaseId) await refreshCaseData(true);
    if (!isMcpCurrent()) return;
    state.mcpConfig = next;
    state.mcpEditingId = null;
    renderMCPModal(modalToken);
  };
  document.querySelectorAll("[data-mcp-edit]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const server = servers.find((item) => item.id === btn.dataset.mcpEdit);
      state.mcpEditingId = btn.dataset.mcpEdit;
      if (server) {
        state.mcpEditingId = server.id;
        state.mcpConfig = { ...state.mcpConfig };
        renderMCPModal(modalToken);
        fillMCPForm(server);
      }
    });
  });
  document.querySelectorAll("[data-mcp-test-server]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const result = await api("/api/mcp/test", {
          method: "POST",
          body: { server_id: btn.dataset.mcpTestServer },
        });
        if (!isMcpCurrent()) return;
        showResult(result);
        toast(result.ok ? `Server ok: ${result.tools.length} tool(s)` : `Server test failed: ${result.error}`, !result.ok);
      } catch (error) {
        if (!isMcpCurrent()) return;
        toast(error.message, true);
      }
    });
  });
  document.querySelectorAll("[data-mcp-delete]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const serverId = btn.dataset.mcpDelete;
      if (!window.confirm(`Remove MCP server "${serverId}"?`)) return;
      try {
        const next = await api(`/api/mcp/servers/${encodeURIComponent(serverId)}`, {
          method: "DELETE",
        });
        if (!isMcpCurrent()) return;
        toast(`Removed MCP server: ${serverId}`);
        await refreshMCPState(next);
      } catch (error) {
        if (!isMcpCurrent()) return;
        toast(error.message, true);
      }
    });
  });
  const applyTemplateBtn = document.getElementById("mcp-apply-template-btn");
  if (applyTemplateBtn) {
    applyTemplateBtn.addEventListener("click", () => {
      const selected = document.getElementById("mcp-template-select")?.value;
      const template = templates.find((item) => item.id === selected);
      if (!template) return;
      state.mcpEditingId = null;
      fillMCPForm(template.config);
      toast(`Template applied: ${template.name}`);
    });
  }
  const exportBtn = document.getElementById("mcp-export-btn");
  if (exportBtn) {
    exportBtn.addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(servers, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "scout-mcp-servers.json";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    });
  }
  const importBtn = document.getElementById("mcp-import-btn");
  const importInput = document.getElementById("mcp-import-file");
  if (importBtn && importInput) {
    importBtn.addEventListener("click", () => importInput.click());
  }
  if (importInput) {
    importInput.addEventListener("change", async (event) => {
      const file = event.target.files && event.target.files[0];
      if (!file) return;
      try {
        const raw = JSON.parse(await file.text());
        if (!isMcpCurrent()) return;
        const items = Array.isArray(raw) ? raw : raw.servers || [];
        if (!Array.isArray(items) || !items.length) throw new Error("no server configs in file");
        let latest = null;
        for (const item of items) {
          latest = await api("/api/mcp/servers", { method: "POST", body: item });
          if (!isMcpCurrent()) return;
        }
        toast(`Imported ${items.length} MCP server config(s)`);
        await refreshMCPState(latest);
      } catch (error) {
        if (!isMcpCurrent()) return;
        setMcpFormError(error.message);
        toast(error.message, true);
      } finally {
        event.target.value = "";
      }
    });
  }
  const testFormBtn = document.getElementById("mcp-test-form-btn");
  if (testFormBtn) {
    testFormBtn.addEventListener("click", async () => {
      setMcpFormError("");
      let config = null;
      try {
        config = mcpFormConfig();
      } catch (error) {
        setMcpFormError(error.message);
        toast(error.message, true);
        return;
      }
      testFormBtn.disabled = true;
      try {
        const result = await api("/api/mcp/test", {
          method: "POST",
          body: { config },
        });
        if (!isMcpCurrent()) return;
        showResult(result);
        toast(result.ok ? `Config ok: ${result.tools.length} tool(s)` : `Config test failed: ${result.error}`, !result.ok);
      } catch (error) {
        if (!isMcpCurrent()) return;
        setMcpFormError(error.message);
        toast(error.message, true);
      } finally {
        if (isMcpCurrent()) testFormBtn.disabled = false;
      }
    });
  }
  const saveBtn = document.getElementById("mcp-save-btn");
  if (saveBtn) {
    saveBtn.addEventListener("click", async () => {
      setMcpFormError("");
      let config = null;
      try {
        config = mcpFormConfig();
      } catch (error) {
        setMcpFormError(error.message);
        toast(error.message, true);
        return;
      }
      if (!config.id || !config.command) {
        setMcpFormError("Server ID and command are required.");
        toast("Server ID and command are required.", true);
        return;
      }
      saveBtn.disabled = true;
      try {
        const next = await api("/api/mcp/servers", { method: "POST", body: config });
        if (!isMcpCurrent()) return;
        toast(`Saved MCP server: ${config.id}`);
        await refreshMCPState(next);
      } catch (error) {
        if (!isMcpCurrent()) return;
        setMcpFormError(error.message);
        toast(error.message, true);
      } finally {
        if (isMcpCurrent()) saveBtn.disabled = false;
      }
    });
  }
  const resetBtn = document.getElementById("mcp-reset-btn");
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      state.mcpEditingId = null;
      fillMCPForm(mcpFormDefaults());
      renderMCPModal(modalToken);
    });
  }
  fillMCPForm(initial);
  if (!restoreModalFocusToken(focusToken)) {
    const fallback = document.getElementById("mcp-id");
    if (fallback) fallback.focus({ preventScroll: true });
  }
}

// ------------------------------------------------------------------ BYO AI providers

export { modalRequestToken, isCurrentModalRequest, MCP_SANDBOX_LABELS, mcpSandboxLabel, openConfigModal, openMCPModal, setMcpFormError, mcpFormDefaults, fillMCPForm, mcpFormConfig, renderMCPModal };
