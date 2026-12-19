const PROVIDER_PRESETS = [
  {
    key: "deepseek",
    name: "DeepSeek",
    description: "DeepSeek API via OpenAI-compatible endpoint",
    profile: {
      id: "deepseek",
      label: "DeepSeek API",
      kind: "openai",
      model: "deepseek-chat",
      base_url: "https://api.deepseek.com/v1",
      api_key_env: "DEEPSEEK_API_KEY",
      timeout: 60,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "openai-compatible",
    name: "OpenAI-compatible",
    description: "Any /v1 chat-completions compatible endpoint",
    profile: {
      id: "openai",
      label: "OpenAI-compatible",
      kind: "openai",
      model: "gpt-4o-mini",
      base_url: "",
      api_key_env: "OPENAI_API_KEY",
      timeout: 60,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "anthropic",
    name: "Anthropic",
    description: "Claude API via the Anthropic Messages API",
    profile: {
      id: "anthropic",
      label: "Anthropic",
      kind: "anthropic",
      model: "claude-sonnet-4-5",
      base_url: "https://api.anthropic.com",
      api_key_env: "ANTHROPIC_API_KEY",
      timeout: 60,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "opencode",
    name: "OpenCode",
    description: "Drive Scout with your local OpenCode CLI agent",
    profile: {
      id: "opencode",
      label: "OpenCode",
      kind: "opencode",
      model: "opencode",
      base_url: "",
      api_key_env: "",
      command: "opencode run {prompt}",
      timeout: 120,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "ollama",
    name: "Local / Ollama",
    description: "Local OpenAI-compatible model server on 127.0.0.1",
    profile: {
      id: "ollama",
      label: "Local / Ollama",
      kind: "openai",
      model: "llama3.1",
      base_url: "http://127.0.0.1:11434/v1",
      api_key_env: "",
      timeout: 120,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
];

function providerPayloadFromConfig() {
  const cfg = state.config || {};
  const raw = Array.isArray(cfg.provider_profiles) ? cfg.provider_profiles : [];
  const profiles = raw.map((profile) => ({ ...profile }));
  if (!profiles.some((profile) => profile.id === "default")) {
    const configured = Boolean(cfg.provider && cfg.provider.mode === "configured");
    profiles.unshift({
      id: "default",
      label: "Environment-configured provider",
      kind: "env",
      model: cfg.provider?.model || "",
      base_url: null,
      api_key_env: null,
      command: null,
      timeout: 60,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
      api_key_set: false,
      available: configured,
    });
  }
  if (!profiles.some((profile) => profile.id === "demo")) {
    profiles.push({
      id: "demo",
      label: "Offline DemoProvider",
      kind: "demo",
      model: "fixture",
      base_url: null,
      api_key_env: null,
      command: null,
      timeout: 60,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
      api_key_set: false,
      available: true,
    });
  }
  return {
    profiles,
    default_profile: cfg.default_provider_profile || "default",
    active_provider: cfg.provider || null,
  };
}

function applyProvidersPayload(payload) {
  const base = providerPayloadFromConfig();
  const profiles = Array.isArray(payload?.profiles) ? payload.profiles : base.profiles;
  const defaultProfile = payload?.default_profile || base.default_profile || "default";
  const active = payload?.active_provider || state.config?.provider || null;
  state.providers = {
    profiles,
    default_profile: defaultProfile,
    active_provider: active,
  };
  state.providersDefault = defaultProfile;
  state.providersActive = active;
  return state.providers;
}

async function loadProviders() {
  try {
    const payload = await api("/api/providers");
    state.providersError = null;
    return applyProvidersPayload(payload);
  } catch (error) {
    state.providersError = error.message;
    return applyProvidersPayload(providerPayloadFromConfig());
  }
}

function providerProfilesList() {
  const payload = state.providers || providerPayloadFromConfig();
  return Array.isArray(payload.profiles) ? payload.profiles : [];
}

function providerBuiltins() {
  const profiles = providerProfilesList();
  const defaultProfile = profiles.find((profile) => profile.id === "default") || {
    id: "default",
    label: "Environment-configured provider",
    kind: "env",
    available: false,
    api_key_set: false,
  };
  const demoProfile = profiles.find((profile) => profile.id === "demo") || {
    id: "demo",
    label: "Offline DemoProvider",
    kind: "demo",
    available: true,
    api_key_set: false,
  };
  const custom = profiles.filter((profile) => !["default", "demo"].includes(profile.id));
  return { defaultProfile, demoProfile, custom };
}

function providerEditingProfile() {
  if (!state.providersEditingId) return null;
  return providerProfilesList().find((profile) => profile.id === state.providersEditingId) || null;
}

function providerFormDefaults() {
  return {
    id: "",
    label: "",
    kind: "openai",
    model: "",
    base_url: "",
    api_key_env: "",
    command: "",
    timeout: 60,
    json_mode: true,
    input_cost_per_million: 0,
    output_cost_per_million: 0,
  };
}

function syncProviderFormState() {
  const kindEl = document.getElementById("provider-kind");
  const kind = kindEl?.value || "openai";
  const baseField = document.querySelector('[data-provider-field="base_url"]');
  const authField = document.querySelector('[data-provider-field="auth"]');
  const commandField = document.querySelector('[data-provider-field="command"]');
  const jsonField = document.querySelector('[data-provider-field="json_mode"]');
  if (baseField) baseField.classList.toggle("hidden", kind === "opencode");
  if (authField) authField.classList.toggle("hidden", kind === "opencode");
  if (commandField) commandField.classList.toggle("hidden", kind !== "opencode");
  if (jsonField) jsonField.classList.toggle("hidden", kind !== "openai");
  const baseUrl = document.getElementById("provider-base-url");
  const baseHint = document.getElementById("provider-base-url-hint");
  if (baseUrl) {
    baseUrl.placeholder = kind === "anthropic"
      ? "https://api.anthropic.com (optional)"
      : "https://.../v1";
  }
  if (baseHint) {
    baseHint.textContent = kind === "anthropic"
      ? "Optional — defaults to https://api.anthropic.com."
      : "Required for OpenAI-compatible endpoints (e.g. https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1).";
  }
  const command = document.getElementById("provider-command");
  if (kind === "opencode" && command && !command.value.trim()) {
    command.value = "opencode run {prompt}";
  }
  const title = document.getElementById("provider-form-title");
  if (title) {
    title.textContent = state.providersEditingId
      ? `Edit profile: ${state.providersEditingId}`
      : "Add custom profile";
  }
  const idInput = document.getElementById("provider-id");
  if (idInput) idInput.disabled = Boolean(state.providersEditingId);
  const apiKeyInput = document.getElementById("provider-api-key");
  const apiKeyHint = document.getElementById("provider-api-key-hint");
  const existing = providerEditingProfile();
  if (apiKeyInput) {
    apiKeyInput.placeholder = existing && existing.api_key_set
      ? "Stored locally (0600) — never shown again"
      : "Optional — stored locally (0600) and never returned";
  }
  if (apiKeyHint) {
    apiKeyHint.textContent = existing && existing.api_key_set
      ? "A key is stored locally (0600) and never shown. Leave blank to keep it; type a new key to replace it."
      : "Write-only: stored locally (0600) and never returned by the API.";
  }
}

function fillProviderForm(profile) {
  const values = { ...providerFormDefaults(), ...(profile || {}) };
  const setValue = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.value = value;
  };
  setValue("provider-id", values.id || "");
  setValue("provider-label", values.label || "");
  setValue(
    "provider-kind",
    ["openai", "anthropic", "opencode"].includes(values.kind) ? values.kind : "openai"
  );
  setValue("provider-model", values.model || "");
  setValue("provider-base-url", values.base_url || "");
  setValue("provider-api-key", "");
  setValue("provider-api-key-env", values.api_key_env || "");
  setValue("provider-command", values.command || "");
  setValue("provider-timeout", values.timeout ?? 60);
  setValue("provider-input-cost", values.input_cost_per_million ?? 0);
  setValue("provider-output-cost", values.output_cost_per_million ?? 0);
  const jsonMode = document.getElementById("provider-json-mode");
  if (jsonMode) jsonMode.checked = values.json_mode !== false;
  const setDefault = document.getElementById("provider-set-default");
  if (setDefault) {
    setDefault.checked = Boolean(profile && profile.id && profile.id === state.providersDefault);
  }
  syncProviderFormState();
}

function providerFormConfig() {
  const value = (id) => (document.getElementById(id)?.value || "").trim();
  const id = value("provider-id");
  const kind = value("provider-kind") || "openai";
  const label = value("provider-label") || id;
  const model = value("provider-model");
  const baseUrl = value("provider-base-url");
  const envName = value("provider-api-key-env");
  const command = value("provider-command");
  const timeoutRaw = value("provider-timeout");
  const timeout = timeoutRaw === "" ? 60 : Number(timeoutRaw);
  if (!Number.isFinite(timeout) || timeout <= 0) {
    throw new Error("Timeout must be a positive number of seconds");
  }
  const parseCost = (fieldId, labelText) => {
    const raw = value(fieldId);
    if (raw === "") return 0;
    const parsed = Number(raw);
    if (!Number.isFinite(parsed) || parsed < 0) {
      throw new Error(`${labelText} must be a non-negative number`);
    }
    return parsed;
  };
  return {
    id,
    label,
    kind,
    model,
    base_url: kind === "opencode" ? null : (baseUrl || null),
    api_key_env: kind === "opencode" ? null : (envName || null),
    command: kind === "opencode" ? (command || null) : null,
    timeout,
    json_mode: kind === "openai" ? Boolean(document.getElementById("provider-json-mode")?.checked) : false,
    input_cost_per_million: parseCost("provider-input-cost", "Input cost"),
    output_cost_per_million: parseCost("provider-output-cost", "Output cost"),
  };
}

function validateProviderProfile(profile, { requireId = true } = {}) {
  if (requireId) {
    if (!profile.id) throw new Error("Profile ID is required");
    if (!/^[a-z0-9_-]+$/.test(profile.id)) {
      throw new Error("Profile ID may only contain lowercase letters, numbers, hyphens and underscores");
    }
    if (!state.providersEditingId && ["default", "demo"].includes(profile.id)) {
      throw new Error("Profile ID 'default' and 'demo' are reserved for built-in profiles");
    }
  }
  if (profile.kind === "openai" && !profile.base_url) {
    throw new Error("Base URL is required for OpenAI-compatible profiles");
  }
  if (profile.kind === "opencode" && !profile.command) {
    throw new Error("Command is required for OpenCode profiles (include the {prompt} placeholder)");
  }
  return profile;
}

function renderProviderTestResult() {
  const box = document.getElementById("provider-test-result");
  if (!box) return;
  const entry = state.providersTestResult;
  if (!entry) {
    box.className = "provider-test-result hidden";
    box.innerHTML = "";
    return;
  }
  box.classList.remove("hidden");
  if (entry.testing) {
    box.className = "provider-test-result pending";
    box.innerHTML = `
      <div class="provider-test-head">
        <span class="pill status-awaiting_approval">testing…</span>
        <span class="muted small">${esc(entry.label || "Provider test")}</span>
      </div>
    `;
    return;
  }
  if (entry.error) {
    box.className = "provider-test-result fail";
    box.innerHTML = `
      <div class="provider-test-head">
        <span class="pill fail">test failed</span>
        <span class="muted small">${esc(entry.label || "Provider test")}</span>
      </div>
      <div class="fail small">${esc(entry.error)}</div>
    `;
    return;
  }
  const result = entry.result || {};
  const ok = Boolean(result.ok);
  const latency = result.latency_ms !== null && result.latency_ms !== undefined
    ? `${Number(result.latency_ms).toFixed(1)} ms`
    : "—";
  const capabilities = result.capabilities ? JSON.stringify(result.capabilities, null, 2) : "";
  const preview = result.response_preview ? String(result.response_preview) : "";
  box.className = `provider-test-result ${ok ? "ok" : "fail"}`;
  box.innerHTML = `
    <div class="provider-test-head">
      <span class="pill ${ok ? "pass" : "fail"}">${ok ? "connection ok" : "connection failed"}</span>
      <span class="muted small">${esc(entry.label || result.profile_id || "Provider test")}</span>
    </div>
    <div class="provider-test-grid">
      <div><span class="lbl">Provider</span><span class="val">${esc(result.provider || "—")}</span></div>
      <div><span class="lbl">Model</span><span class="val">${esc(result.model || "—")}</span></div>
      <div><span class="lbl">Latency</span><span class="val">${esc(latency)}</span></div>
      <div><span class="lbl">Profile</span><span class="val">${esc(result.profile_id || "—")}</span></div>
    </div>
    ${result.error ? `<div class="fail small">${esc(result.error)}</div>` : ""}
    ${capabilities ? `<span class="eyebrow">CAPABILITIES</span><pre class="raw">${esc(capabilities)}</pre>` : ""}
    ${preview ? `<span class="eyebrow">RESPONSE PREVIEW</span><pre class="raw">${esc(preview)}</pre>` : ""}
  `;
}

async function testProviderRequest(body, label, button) {
  if (button) button.disabled = true;
  state.providersTestResult = { testing: true, label };
  renderProviderTestResult();
  const box = document.getElementById("provider-test-result");
  if (box) box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  try {
    const result = await api("/api/providers/test", { method: "POST", body });
    state.providersTestResult = { testing: false, label, result };
    toast(
      result.ok
        ? `Connection ok: ${result.provider || "provider"} · ${result.model || "model"}`
        : `Provider test failed: ${result.error || "unknown error"}`,
      !result.ok
    );
  } catch (error) {
    state.providersTestResult = { testing: false, label, error: error.message };
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
    renderProviderTestResult();
  }
}

function renderProviderStatusPills(profile) {
  const pills = [];
  if (profile.id === "default") {
    if (profile.api_key_set) pills.push(`<span class="pill pass">API key set</span>`);
    if (profile.available) pills.push(`<span class="pill pass">ready</span>`);
    else pills.push(`<span class="pill fail">not configured</span>`);
    return pills.join("");
  }
  if (profile.id === "demo") {
    pills.push(`<span class="pill">offline</span>`);
    if (profile.available !== false) pills.push(`<span class="pill pass">ready</span>`);
    return pills.join("");
  }
  if (profile.api_key_set) pills.push(`<span class="pill pass">API key set</span>`);
  if (profile.api_key_env && !profile.api_key_set) {
    pills.push(
      profile.available
        ? `<span class="pill pass">env: ${esc(profile.api_key_env)} set</span>`
        : `<span class="pill fail">env: ${esc(profile.api_key_env)} missing</span>`
    );
  }
  if (profile.available) pills.push(`<span class="pill pass">ready</span>`);
  else if (!(profile.api_key_env && !profile.api_key_set)) {
    pills.push(`<span class="pill fail">not ready</span>`);
  }
  return pills.join("");
}

function renderProviderCard(profile, { builtin = false } = {}) {
  const isDefault = profile.id === state.providersDefault;
  const kind = profile.kind || (profile.id === "default" ? "env" : profile.id === "demo" ? "demo" : "custom");
  const label = profile.id === "default"
    ? "Environment-configured provider"
    : profile.id === "demo"
      ? "Offline DemoProvider"
      : (profile.label || profile.id);
  const description = profile.id === "default"
    ? "Uses provider settings from your local environment (env)."
    : profile.id === "demo"
      ? "Offline fixture planner — no internet sources; for tests/demos"
      : "Custom provider profile stored locally in Scout.";
  const meta = [];
  if (profile.id !== "default" && profile.id !== "demo") {
    meta.push(`id: ${profile.id}`);
  }
  if (profile.model) meta.push(`model: ${profile.model}`);
  if (profile.base_url) meta.push(`base URL: ${profile.base_url}`);
  if (profile.api_key_env && !profile.api_key_set) meta.push(`env: ${profile.api_key_env}`);
  if (profile.id === "default" && profile.label && profile.label !== label) meta.push(profile.label);
  const buttons = [
    `<button class="btn btn-ghost btn-sm" data-provider-default="${esc(profile.id)}" ${isDefault ? "disabled" : ""}>Make default</button>`,
    `<button class="btn btn-ghost btn-sm" data-provider-test="${esc(profile.id)}">Test</button>`,
  ];
  if (!builtin) {
    buttons.push(`<button class="btn btn-ghost btn-sm" data-provider-edit="${esc(profile.id)}">Edit</button>`);
    buttons.push(`<button class="btn btn-danger btn-sm" data-provider-delete="${esc(profile.id)}">Delete</button>`);
  }
  return `
    <article class="provider-card ${isDefault ? "is-default" : ""}">
      <div class="provider-card-head">
        <div>
          <div class="provider-card-title">${esc(label)}</div>
          <div class="provider-card-sub">${esc(profile.id)}${builtin ? "" : ` · kind ${esc(kind)}`}</div>
        </div>
        <div class="provider-pills">
          ${isDefault ? `<span class="pill pill-default">default</span>` : ""}
          <span class="pill provider-kind kind-${esc(kind)}">${esc(kind)}</span>
        </div>
      </div>
      <p class="provider-card-desc">${esc(description)}</p>
      <div class="provider-pills">${renderProviderStatusPills(profile)}</div>
      ${meta.length ? `<div class="provider-meta">${esc(meta.join(" · "))}</div>` : ""}
      <div class="provider-card-actions">${buttons.join("")}</div>
    </article>
  `;
}

function renderProviderActiveSummary(profiles, defaultId) {
  const defaultProfile = profiles.find((profile) => profile.id === defaultId) || {
    id: defaultId,
    label: defaultId,
    available: false,
  };
  const active = state.providersActive || state.config?.provider || {};
  const fallback = isFallbackProvider(active);
  const defaultLabel = defaultProfile.id === "default"
    ? "Environment-configured provider"
    : defaultProfile.id === "demo"
      ? "Offline DemoProvider"
      : (defaultProfile.label || defaultProfile.id);
  return `
    <div class="provider-active-summary">
      <div class="provider-summary-card">
        <span class="eyebrow">DEFAULT PROFILE</span>
        <div class="provider-summary-value">${esc(defaultLabel)} <span class="pill">${esc(defaultId)}</span></div>
        <div class="provider-pills">
          ${defaultProfile.available ? `<span class="pill pass">available</span>` : `<span class="pill">not available</span>`}
        </div>
      </div>
      <div class="provider-summary-card">
        <span class="eyebrow">ACTIVE PROVIDER</span>
        <div class="provider-summary-value">${esc(active.name || "—")} · ${esc(active.model || "—")}</div>
        <div class="provider-pills"><span class="pill">mode ${esc(active.mode || "—")}</span></div>
      </div>
      <div class="provider-summary-card">
        <span class="eyebrow">STATUS</span>
        <div class="provider-pills">
          ${fallback
            ? `<span class="pill status-awaiting_approval">local fallback</span>`
            : `<span class="pill pass">external AI connected</span>`}
        </div>
        <div class="hint">${fallback
          ? "No external AI yet — pick a real preset below or fill the form."
          : "Your model is driving Scout's tools, map, evidence and policy gates."}</div>
      </div>
    </div>
  `;
}

function renderProvidersModal() {
  if (state.modalMode !== "providers") return;
  const modal = document.getElementById("modal");
  if (modal) modal.classList.add("modal-wide");
  document.getElementById("modal-eyebrow").textContent = "BRING YOUR AI · SCOUT IS THE SHOVEL";
  document.getElementById("modal-title").textContent = "Connect your AI";
  const { defaultProfile, demoProfile, custom } = providerBuiltins();
  const profiles = [defaultProfile, demoProfile, ...custom];
  const activeSummary = renderProviderActiveSummary(profiles, state.providersDefault || "default");
  const defaultCard = renderProviderCard(defaultProfile, { builtin: true });
  const demoCard = renderProviderCard(demoProfile, { builtin: true });
  const customCards = custom.map((profile) => renderProviderCard(profile)).join("");
  const customEmpty = custom.length
    ? ""
    : `<div class="empty-note" style="margin:-8px 0 22px">No custom provider profiles yet. Pick a preset below or fill the form to connect your AI.</div>`;
  const presetsHtml = PROVIDER_PRESETS.map((preset) => `
    <button type="button" class="preset-card" data-provider-preset="${esc(preset.key)}">
      <span class="preset-kind">${esc(preset.profile.kind)}</span>
      <span class="preset-name">${esc(preset.name)}</span>
      <span class="preset-desc">${esc(preset.description)}</span>
    </button>
  `).join("");
  const editing = providerEditingProfile();
  const formValues = editing || providerFormDefaults();
  document.getElementById("modal-content").innerHTML = `
    <div class="providers-modal">
      <div class="provider-intro">
        Scout doesn't ship a model. Connect your provider — OpenCode, DeepSeek API, OpenAI-compatible endpoint, or Anthropic. Your key stays local; the agent gets only real registered MCP tools, the research map, evidence and policy gates.
      </div>
      ${state.providersError ? `<div class="provider-notice">Provider management API unavailable (${esc(state.providersError)}). Showing local config fallback; saving changes requires the backend provider routes.</div>` : ""}
      ${activeSummary}
      <div id="provider-test-result" class="provider-test-result hidden"></div>
      <div class="provider-section-head">
        <div>
          <div class="eyebrow">YOUR PROVIDERS</div>
          <h3>Profiles &amp; built-ins</h3>
        </div>
        <div class="muted small">Secrets are write-only and stay on this machine.</div>
      </div>
      <div class="provider-cards-grid">
        ${defaultCard}
        ${demoCard}
        ${customCards}
      </div>
      ${customEmpty}
      <div class="provider-section-head">
        <div>
          <div class="eyebrow">QUICK PRESETS</div>
          <h3>Start from a provider preset</h3>
        </div>
        <div class="muted small">Presets only prefill the form — nothing is saved until you click Save profile.</div>
      </div>
      <div class="preset-grid">${presetsHtml}</div>
      <div class="provider-form-card">
        <div class="provider-form-head">
          <div>
            <div class="eyebrow">CUSTOM PROFILE</div>
            <h3 id="provider-form-title">${editing ? `Edit profile: ${esc(editing.id)}` : "Add custom profile"}</h3>
          </div>
          <span class="pill">write-only keys</span>
        </div>
        <div class="form-grid">
          <div class="field-row">
            <div class="field">
              <label for="provider-id">Profile ID</label>
              <input id="provider-id" placeholder="e.g. deepseek" autocomplete="off" spellcheck="false">
              <span class="hint">Lowercase letters, numbers, - and _ only. Shown as the profile id.</span>
            </div>
            <div class="field">
              <label for="provider-label">Label</label>
              <input id="provider-label" placeholder="e.g. DeepSeek API">
            </div>
          </div>
          <div class="field-row">
            <div class="field">
              <label for="provider-kind">Kind</label>
              <select id="provider-kind">
                <option value="openai">openai · OpenAI-compatible</option>
                <option value="anthropic">anthropic</option>
                <option value="opencode">opencode · CLI command</option>
              </select>
              <span class="hint">Built-in env and demo profiles stay in Scout's built-in list.</span>
            </div>
            <div class="field">
              <label for="provider-model">Model</label>
              <input id="provider-model" placeholder="deepseek-chat">
            </div>
          </div>
          <div class="field" data-provider-field="base_url">
            <label for="provider-base-url">Base URL</label>
            <input id="provider-base-url" placeholder="https://.../v1" spellcheck="false">
            <span class="hint" id="provider-base-url-hint">Required for OpenAI-compatible endpoints (e.g. https://api.deepseek.com/v1 or http://127.0.0.1:11434/v1).</span>
          </div>
          <div class="field-row" data-provider-field="auth">
            <div class="field">
              <label for="provider-api-key">API key (write-only)</label>
              <input id="provider-api-key" type="password" autocomplete="new-password" placeholder="Optional — stored locally (0600) and never returned">
              <span class="hint" id="provider-api-key-hint">Write-only: stored locally (0600) and never returned by the API.</span>
            </div>
            <div class="field">
              <label for="provider-api-key-env">Environment variable for key</label>
              <input id="provider-api-key-env" placeholder="DEEPSEEK_API_KEY" spellcheck="false">
              <span class="hint">Optional env var name (e.g. DEEPSEEK_API_KEY or ANTHROPIC_API_KEY). If both key and env are set, the stored key takes precedence.</span>
            </div>
          </div>
          <div class="field" data-provider-field="command">
            <label for="provider-command">Command (opencode only)</label>
            <input id="provider-command" placeholder="opencode run {prompt}" spellcheck="false">
            <span class="hint">OpenCode CLI command template; include the {prompt} placeholder. For example: opencode run {prompt}</span>
          </div>
          <div class="field-row provider-small-grid">
            <div class="field"><label for="provider-timeout">Timeout (seconds)</label><input id="provider-timeout" type="number" min="1" value="60"></div>
            <div class="field"><label for="provider-input-cost">Input $ / 1M tokens</label><input id="provider-input-cost" type="number" min="0" step="0.0001" placeholder="0"></div>
            <div class="field"><label for="provider-output-cost">Output $ / 1M tokens</label><input id="provider-output-cost" type="number" min="0" step="0.0001" placeholder="0"></div>
          </div>
          <label class="checkbox-line" data-provider-field="json_mode"><input type="checkbox" id="provider-json-mode" checked> JSON mode (request structured JSON from OpenAI-compatible endpoints)</label>
          <label class="checkbox-line"><input type="checkbox" id="provider-set-default"> Use as default AI</label>
          <div class="provider-form-actions">
            <button type="button" class="btn btn-ghost btn-sm" id="provider-test-form-btn">Test connection</button>
            <button type="button" class="btn btn-primary btn-sm" id="provider-save-btn">Save profile</button>
            <button type="button" class="btn btn-ghost btn-sm" id="provider-reset-btn">Reset</button>
          </div>
        </div>
      </div>
    </div>
  `;
  fillProviderForm(formValues);
  renderProviderTestResult();
  document.querySelectorAll("[data-provider-preset]").forEach((button) => {
    button.addEventListener("click", () => {
      const preset = PROVIDER_PRESETS.find((item) => item.key === button.dataset.providerPreset);
      if (!preset) return;
      state.providersEditingId = null;
      state.providersTestResult = null;
      fillProviderForm(preset.profile);
      renderProviderTestResult();
      toast(`Preset loaded: ${preset.name}`);
    });
  });
  document.querySelectorAll("[data-provider-default]").forEach((button) => {
    button.addEventListener("click", () => setDefaultProviderProfile(button.dataset.providerDefault));
  });
  document.querySelectorAll("[data-provider-test]").forEach((button) => {
    button.addEventListener("click", () => {
      const profileId = button.dataset.providerTest;
      testProviderRequest(
        { profile_id: profileId, profile: null, api_key: null },
        `profile ${profileId}`,
        button
      );
    });
  });
  document.querySelectorAll("[data-provider-edit]").forEach((button) => {
    button.addEventListener("click", () => {
      state.providersEditingId = button.dataset.providerEdit;
      state.providersTestResult = null;
      renderProvidersModal();
    });
  });
  document.querySelectorAll("[data-provider-delete]").forEach((button) => {
    button.addEventListener("click", () => deleteProviderProfile(button.dataset.providerDelete));
  });
  const kindSelect = document.getElementById("provider-kind");
  if (kindSelect) kindSelect.addEventListener("change", syncProviderFormState);
  const testFormBtn = document.getElementById("provider-test-form-btn");
  if (testFormBtn) testFormBtn.addEventListener("click", testProviderForm);
  const saveBtn = document.getElementById("provider-save-btn");
  if (saveBtn) saveBtn.addEventListener("click", saveProviderProfile);
  const resetBtn = document.getElementById("provider-reset-btn");
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      state.providersEditingId = null;
      state.providersTestResult = null;
      fillProviderForm(providerFormDefaults());
      renderProviderTestResult();
    });
  }
}

async function openProvidersModal() {
  state.modalMode = "providers";
  state.providersEditingId = null;
  state.providersTestResult = null;
  state.providersError = null;
  openModal(
    "BRING YOUR AI · SCOUT IS THE SHOVEL",
    "Connect your AI",
    `<div class="muted">Loading provider profiles…</div>`
  );
  const modal = document.getElementById("modal");
  if (modal) modal.classList.add("modal-wide");
  await loadProviders();
  if (state.modalMode !== "providers") return;
  renderProvidersModal();
}

async function refreshProvidersAfterChange() {
  await loadConfig();
  if (state.activeCaseId) await refreshCaseData(true);
}

async function setDefaultProviderProfile(profileId) {
  try {
    const next = await api(`/api/providers/${encodeURIComponent(profileId)}/default`, {
      method: "POST",
    });
    applyProvidersPayload(next);
    await refreshProvidersAfterChange();
    renderProvidersModal();
    toast(`Default AI profile: ${profileId}`);
  } catch (error) {
    toast(error.message, true);
  }
}

async function deleteProviderProfile(profileId) {
  if (!window.confirm(`Delete provider profile "${profileId}"?`)) return;
  try {
    const next = await api(`/api/providers/${encodeURIComponent(profileId)}`, {
      method: "DELETE",
    });
    if (state.providersEditingId === profileId) state.providersEditingId = null;
    state.providersTestResult = null;
    applyProvidersPayload(next);
    await refreshProvidersAfterChange();
    renderProvidersModal();
    toast(`Profile deleted: ${profileId}`);
  } catch (error) {
    toast(error.message, true);
  }
}

async function saveProviderProfile() {
  let profile;
  try {
    profile = providerFormConfig();
    validateProviderProfile(profile, { requireId: true });
  } catch (error) {
    toast(error.message, true);
    return;
  }
  const editingId = state.providersEditingId;
  if (editingId) profile.id = editingId;
  const apiKey = (document.getElementById("provider-api-key")?.value || "").trim();
  const setDefault = Boolean(document.getElementById("provider-set-default")?.checked);
  const button = document.getElementById("provider-save-btn");
  if (button) button.disabled = true;
  try {
    const body = { profile, set_default: setDefault };
    if (apiKey) body.api_key = apiKey;
    const next = editingId
      ? await api(`/api/providers/${encodeURIComponent(editingId)}`, { method: "PUT", body })
      : await api("/api/providers", { method: "POST", body });
    applyProvidersPayload(next);
    await refreshProvidersAfterChange();
    state.providersEditingId = null;
    state.providersTestResult = null;
    renderProvidersModal();
    toast(editingId ? `Profile updated: ${editingId}` : `Profile saved: ${profile.id}`);
  } catch (error) {
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
  }
}

async function testProviderForm() {
  let profile;
  try {
    profile = providerFormConfig();
    validateProviderProfile(profile, { requireId: true });
  } catch (error) {
    toast(error.message, true);
    return;
  }
  const editingId = state.providersEditingId;
  if (editingId) profile.id = editingId;
  const apiKey = (document.getElementById("provider-api-key")?.value || "").trim();
  const button = document.getElementById("provider-test-form-btn");
  await testProviderRequest(
    { profile_id: null, profile, api_key: apiKey || null },
    `form · ${profile.id}`,
    button
  );
}
