import { api, canWrite, esc, isAdmin, isAnalyst, prefersReducedMotion, readOnlyMessage, state, toast } from "./core.js";
import { captureModalFocusToken, hasActiveRun, isFallbackProvider, loadConfig, openModal, refreshCaseData, restoreModalFocusToken } from "./shell.js";
import { isCurrentModalRequest, modalRequestToken } from "./modals.js";

function providerRequestGuard() {
  const startedInModal = state.modalMode === "providers";
  const token = modalRequestToken();
  return () => (startedInModal
    ? isCurrentModalRequest(token, "providers")
    : state.modalMode === null);
}

const PROVIDER_PRESETS = [
  {
    key: "openai",
    name: "OpenAI",
    tag: "api",
    description: "OpenAI API",
    needsKey: true,
    showBaseUrlMain: false,
    models: ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "gpt-4.1"],
    profile: {
      id: "openai",
      label: "OpenAI",
      kind: "openai",
      model: "gpt-4o-mini",
      base_url: "https://api.openai.com/v1",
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
    tag: "api",
    description: "Claude API",
    needsKey: true,
    showBaseUrlMain: false,
    models: ["claude-sonnet-4-5", "claude-haiku-4-5", "claude-opus-4-1"],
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
    key: "deepseek",
    name: "DeepSeek",
    tag: "api",
    description: "DeepSeek API",
    needsKey: true,
    showBaseUrlMain: false,
    models: ["deepseek-flash", "deepseek-v4-pro"],
    profile: {
      id: "deepseek",
      label: "DeepSeek",
      kind: "openai",
      model: "deepseek-flash",
      base_url: "https://api.deepseek.com/v1",
      api_key_env: "DEEPSEEK_API_KEY",
      timeout: 60,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "openrouter",
    name: "OpenRouter",
    tag: "api",
    description: "OpenRouter API",
    needsKey: true,
    showBaseUrlMain: false,
    models: [
      "openai/gpt-4o-mini",
      "anthropic/claude-sonnet-4",
      "deepseek/deepseek-chat",
      "meta-llama/llama-3.1-70b-instruct",
    ],
    profile: {
      id: "openrouter",
      label: "OpenRouter",
      kind: "openai",
      model: "openai/gpt-4o-mini",
      base_url: "https://openrouter.ai/api/v1",
      api_key_env: "OPENROUTER_API_KEY",
      timeout: 60,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "opencode-go",
    name: "OpenCode Go",
    tag: "api",
    description: "OpenCode Go subscription API key",
    needsKey: true,
    showBaseUrlMain: false,
    models: ["deepseek-v4.1-flash", "glm-5.3", "gpt-5.6-luna", "kimi-k3"],
    profile: {
      id: "opencode-go",
      label: "OpenCode Go",
      kind: "openai",
      model: "deepseek-v4.1-flash",
      base_url: "https://opencode.ai/inference/go/openai/v1",
      api_key_env: "OPENCODE_API_KEY",
      timeout: 120,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "ollama",
    name: "Ollama (local)",
    tag: "local",
    description: "Local model server",
    needsKey: false,
    showBaseUrlMain: true,
    models: ["llama3.1", "llama3.2", "qwen2.5", "mistral", "deepseek-r1"],
    profile: {
      id: "ollama",
      label: "Ollama (local)",
      kind: "openai",
      model: "llama3.1",
      base_url: "http://localhost:11434/v1",
      api_key_env: "",
      timeout: 120,
      json_mode: true,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "opencode",
    name: "OpenCode CLI (legacy)",
    tag: "cli",
    description: "Deprecated local CLI bridge; creates an OpenCode session per call",
    needsKey: false,
    menuHidden: true,
    showBaseUrlMain: false,
    models: ["opencode/deepseek-v4.1-flash-free"],
    profile: {
      id: "opencode",
      label: "OpenCode",
      kind: "opencode",
      model: "opencode/deepseek-v4.1-flash-free",
      base_url: "",
      api_key_env: "",
      command: "opencode run --model {model} --format json {prompt}",
      timeout: 120,
      json_mode: false,
      input_cost_per_million: 0,
      output_cost_per_million: 0,
    },
  },
  {
    key: "custom",
    name: "Custom OpenAI-compatible",
    tag: "openai-compatible",
    description: "Any /v1 endpoint",
    needsKey: true,
    showBaseUrlMain: true,
    models: ["gpt-4o-mini", "gpt-4o", "llama3.1", "deepseek-chat", "qwen2.5"],
    profile: {
      id: "custom",
      label: "Custom OpenAI-compatible",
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
];

const DEFAULT_PROVIDER_PRESET_KEY = "openai";
const CUSTOM_MODEL_VALUE = "__custom__";

function filterProviderProfiles(profiles) {
  return (Array.isArray(profiles) ? profiles : []).filter(Boolean);
}

function sanitizeProviderDefaultId(value) {
  const id = String(value || "").trim();
  return id || "default";
}

function providerPresetByKey(key) {
  return PROVIDER_PRESETS.find((preset) => preset.key === key) || PROVIDER_PRESETS[0];
}

function providerSelectedPreset() {
  return providerPresetByKey(state.providersPresetKey || DEFAULT_PROVIDER_PRESET_KEY);
}

function providerPresetModels(preset) {
  const models = Array.isArray(preset?.models) ? preset.models.slice() : [];
  if (preset?.profile?.model && !models.includes(preset.profile.model)) {
    models.unshift(preset.profile.model);
  }
  return models;
}

function providerSlug(value) {
  return String(value || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function providerModelOptionsHtml(preset) {
  return [
    ...providerPresetModels(preset).map((model) => `<option value="${esc(model)}">${esc(model)}</option>`),
    `<option value="${CUSTOM_MODEL_VALUE}">Custom model…</option>`,
  ].join("");
}

function providerModelValue() {
  const select = document.getElementById("provider-model");
  const custom = document.getElementById("provider-model-custom");
  if (select && select.value === CUSTOM_MODEL_VALUE) return (custom?.value || "").trim();
  if (select) return (select.value || "").trim();
  return (custom?.value || "").trim();
}

let _openCodeCatalog = null;

async function loadOpenCodeCatalog() {
  if (Array.isArray(_openCodeCatalog)) return _openCodeCatalog;
  try {
    const payload = await api("/api/opencode/go/models");
    _openCodeCatalog = Array.isArray(payload?.models) ? payload.models : [];
  } catch (_) {
    _openCodeCatalog = [];
  }
  return _openCodeCatalog;
}

function applyOpenCodeCatalogOptions(models) {
  const select = document.getElementById("provider-model");
  if (!select) return;
  const custom = document.getElementById("provider-model-custom");
  const entries = [];
  const seen = new Set();
  for (const item of Array.isArray(models) ? models : []) {
    const id = String(typeof item === "string" ? item : (item && (item.id || item.model)) || "").trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    const name = String((item && typeof item === "object" && item.name) || id).trim();
    entries.push({ id, name });
  }
  if (!entries.length) return;
  const ids = entries.map((entry) => entry.id);
  const customValue = custom ? String(custom.value || "").trim() : "";
  const current = select.value === CUSTOM_MODEL_VALUE
    ? customValue
    : String(select.value || "").trim();
  select.innerHTML = [
    ...entries.map((entry) => {
      const label = entry.name && entry.name.toLowerCase() !== entry.id.toLowerCase()
        ? `${entry.name} (${entry.id})`
        : entry.id;
      return `<option value="${esc(entry.id)}">${esc(label)}</option>`;
    }),
    `<option value="${CUSTOM_MODEL_VALUE}">Custom model…</option>`,
  ].join("");
  if (current && ids.includes(current)) {
    select.value = current;
    if (custom) custom.value = "";
  } else if (customValue) {
    select.value = CUSTOM_MODEL_VALUE;
  } else {
    select.value = entries[0].id;
    if (custom) custom.value = "";
  }
  syncProviderFormState();
}

function presetKeyForProfile(profile) {
  if (!profile) return DEFAULT_PROVIDER_PRESET_KEY;
  const id = String(profile.id || "");
  const direct = PROVIDER_PRESETS.find((preset) => preset.key === id || preset.profile.id === id);
  if (direct) return direct.key;
  const kind = String(profile.kind || "");
  if (kind === "opencode") return "opencode";
  if (kind === "anthropic") return "anthropic";
  if (kind === "openai" || kind === "env") {
    const base = String(profile.base_url || "").toLowerCase();
    if (base.includes("opencode.ai/inference/go")) return "opencode-go";
    if (base.includes("openrouter.ai")) return "openrouter";
    if (base.includes("api.deepseek.com")) return "deepseek";
    if (base.includes("11434") || base.includes("localhost") || base.includes("127.0.0.1")) return "ollama";
    if (base.includes("api.openai.com")) return "openai";
    return "custom";
  }
  return "custom";
}

function providerPayloadFromConfig() {
  const cfg = state.config || {};
  const raw = Array.isArray(cfg.provider_profiles) ? cfg.provider_profiles : [];
  const profiles = filterProviderProfiles(raw).map((profile) => ({ ...profile }));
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
  let defaultProfile = sanitizeProviderDefaultId(cfg.default_provider_profile || "default");
  if (defaultProfile !== "default" && !profiles.some((profile) => profile.id === defaultProfile)) {
    defaultProfile = "default";
  }
  return {
    profiles,
    default_profile: defaultProfile,
    active_provider: cfg.provider || null,
  };
}

function applyProvidersPayload(payload) {
  const base = providerPayloadFromConfig();
  const rawProfiles = Array.isArray(payload?.profiles) ? payload.profiles : base.profiles;
  const profiles = filterProviderProfiles(rawProfiles).map((profile) => ({ ...profile }));
  if (!profiles.some((profile) => profile.id === "default")) {
    const fallbackDefault = (base.profiles || []).find((profile) => profile.id === "default");
    if (fallbackDefault) profiles.unshift({ ...fallbackDefault });
  }
  let defaultProfile = sanitizeProviderDefaultId(payload?.default_profile || base.default_profile || "default");
  if (defaultProfile !== "default" && !profiles.some((profile) => profile.id === defaultProfile)) {
    defaultProfile = "default";
  }
  const active = payload?.active_provider || state.config?.provider || null;
  state.providers = {
    profiles,
    default_profile: defaultProfile,
    active_provider: active,
  };
  state.providersDefault = defaultProfile;
  state.providersActive = active;
  if (typeof renderComposerModelSelectors === "function") renderComposerModelSelectors();
  if (typeof loadProviderModels === "function") void loadProviderModels();
  return state.providers;
}

async function loadProviders(options = {}) {
  const isCurrent = typeof options?.isCurrent === "function" ? options.isCurrent : null;
  try {
    const payload = await api("/api/providers");
    if (isCurrent && !isCurrent()) return null;
    state.providersError = null;
    return applyProvidersPayload(payload);
  } catch (error) {
    if (isCurrent && !isCurrent()) return null;
    state.providersError = error.message;
    return applyProvidersPayload(providerPayloadFromConfig());
  }
}

function providerProfilesList() {
  const payload = state.providers || providerPayloadFromConfig();
  return filterProviderProfiles(payload.profiles);
}

const MODEL_SELECTION_STORAGE_KEY = "scout.modelSelection";

function humanizeProviderName(name) {
  const raw = String(name || "").trim();
  const lowered = raw.toLowerCase();
  if (!raw) return "";
  if (["web-local", "scripted", "base", "local"].includes(lowered)) return "Local planner";
  if (lowered === "openai-compatible" || lowered === "openai") return "OpenAI-compatible";
  if (lowered === "anthropic") return "Anthropic";
  if (lowered === "opencode") return "OpenCode";
  if (lowered === "command") return "Command";
  if (lowered === "env") return "Environment";
  return raw.replace(/[-_]+/g, " ").replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function providerCompositeLabel(providerLabel, modelName, modelId = "") {
  const provider = String(providerLabel || "").trim();
  const name = String(modelName || "").trim();
  const id = String(modelId || "").trim();
  const baseName = name || id;
  if (!provider) {
    if (name && id && name.toLowerCase() !== id.toLowerCase()) return `${name} (${id})`;
    return baseName;
  }
  if (!baseName) return provider;
  const providerHasParens = /[()]/.test(provider);
  if (provider.toLowerCase() === baseName.toLowerCase()) {
    if (name && id && name.toLowerCase() !== id.toLowerCase()) {
      return providerHasParens ? `${provider}, ${id}` : `${provider} (${id})`;
    }
    return provider;
  }
  if (provider.toLowerCase() === id.toLowerCase()) return provider;
  const modelHasParens = /[()]/.test(baseName);
  if (name && id && name.toLowerCase() !== id.toLowerCase()) {
    if (providerHasParens || modelHasParens) return `${provider}, ${name}, ${id}`;
    return `${provider}, ${name} (${id})`;
  }
  if (providerHasParens || modelHasParens) return `${provider}, ${baseName}`;
  return `${provider} (${baseName})`;
}

function providerLabelFromBaseUrl(baseUrl) {
  const raw = String(baseUrl || "").trim().toLowerCase();
  if (!raw) return "";
  if (raw.includes("opencode.ai/inference/go")) return "OpenCode Go";
  if (raw.includes("opencode.ai")) return "OpenCode";
  if (raw.includes("deepseek.com")) return "DeepSeek";
  if (raw.includes("openrouter.ai")) return "OpenRouter";
  if (raw.includes("api.openai.com")) return "OpenAI";
  if (raw.includes("anthropic.com")) return "Anthropic";
  if (raw.includes("generativelanguage.googleapis.com")) return "Google";
  if (raw.includes("groq.com")) return "Groq";
  if (raw.includes("mistral.ai")) return "Mistral";
  if (raw.includes("11434")) return "Ollama";
  if (raw.includes("localhost") || raw.includes("127.0.0.1") || raw.includes("0.0.0.0")) return "Local server";
  try {
    const url = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : `https://${raw}`);
    return (url.hostname || "").replace(/^www\./i, "").replace(/^api\./i, "") || "Custom";
  } catch (_) {
    return "Custom";
  }
}

function providerDisplayName(profile) {
  if (!profile) return "LLM";
  const kind = String(profile.kind || "").toLowerCase();
  if (kind === "env" || profile.id === "default") {
    const active = state.providersActive || state.config?.provider || {};
    const fallback = typeof isFallbackProvider === "function"
      ? isFallbackProvider(active)
      : String(active.mode || "").toLowerCase() !== "configured";
    if (fallback) return "Local planner";
    return active.provider_label
      || providerLabelFromBaseUrl(active.base_url || "")
      || humanizeProviderName(active.name || profile.label || "LLM")
      || "LLM";
  }
  const explicit = String(profile.provider_label || "").trim();
  if (explicit && explicit !== "Environment") return explicit;
  if (kind === "anthropic") return "Anthropic";
  if (kind === "opencode") return "OpenCode";
  const fromUrl = providerLabelFromBaseUrl(profile.base_url || "");
  if (fromUrl) return fromUrl;
  const label = String(profile.label || "").trim();
  if (label.includes(" · ")) {
    const prefix = label.split(" · ")[0].trim();
    if (prefix) return prefix;
  }
  const model = String(profile.model || "").trim();
  if (model) {
    const suffix = ` (${model})`;
    if (label.endsWith(suffix)) {
      const prefix = label.slice(0, -suffix.length).trim();
      if (prefix) return prefix;
    }
  }
  if (label) return label;
  return humanizeProviderName(kind) || "OpenAI-compatible";
}

function providerDisplayNameFromRun(run) {
  const data = run && typeof run === "object" ? run : {};
  const profileId = String(data.provider_profile || "");
  let profile = null;
  if (profileId) profile = providerProfilesList().find((item) => item.id === profileId) || null;
  if (profile) {
    if (String(profile.kind || "").toLowerCase() === "env") {
      const active = state.providersActive || state.config?.provider || {};
      const runProviderName = String(data.provider_name || "");
      if (runProviderName && ["web-local", "scripted", "base"].includes(runProviderName.toLowerCase())) {
        return "Local planner";
      }
      if (typeof isFallbackProvider === "function" && !isFallbackProvider(active) && active.provider_label) {
        return active.provider_label;
      }
      return humanizeProviderName(runProviderName || active.name || "") || providerDisplayName(profile);
    }
    return providerDisplayName(profile);
  }
  return humanizeProviderName(data.provider_name || "") || "LLM";
}

function providerLabelForRun(run) {
  if (!run || typeof run !== "object") return "";
  const label = providerDisplayNameFromRun(run);
  let model = String(run.model_name || "").trim();
  if (model) {
    const profileId = String(run.provider_profile || "");
    const profile = profileId
      ? providerProfilesList().find((item) => item.id === profileId) || null
      : null;
    if (profile) {
      const remote = providerRemoteModelEntry(profile);
      if (remote && remote.status === "ready" && Array.isArray(remote.models)) {
        const match = remote.models.find((item) => {
          if (!item || typeof item !== "object") return false;
          const id = String(item.id || item.model || "").trim();
          return id === model;
        });
        if (match && match.name && String(match.name).trim() !== model) {
          const matchName = String(match.name).trim();
          model = /[()]/.test(matchName) ? `${matchName}, ${model}` : `${matchName} (${model})`;
        }
      }
    }
  }
  if (!label && !model) return "";
  if (!label) return model;
  if (!model) return label;
  return providerCompositeLabel(label, model);
}

function composerVisibleProfiles() {
  const profiles = providerProfilesList();
  const hasCustom = profiles.some((profile) => profile.id !== "default");
  return profiles.filter((profile) => {
    const kind = String(profile.kind || "").toLowerCase();
    if (profile.id === "default" && kind === "env" && hasCustom && state.providersDefault !== "default") {
      return false;
    }
    return true;
  });
}

function providerModelFingerprint(profile) {
  return [
    String(profile.kind || ""),
    String(profile.base_url || ""),
    String(profile.model || ""),
    profile.available === false ? "0" : "1",
  ].join("|");
}

function providerRemoteModelEntry(profile) {
  const cache = state.providerModels && typeof state.providerModels === "object"
    ? state.providerModels
    : {};
  const entry = cache[profile.id];
  if (!entry || typeof entry !== "object") return null;
  if (entry.fingerprint && entry.fingerprint !== providerModelFingerprint(profile)) return null;
  return entry;
}

function providerModelsForProfile(profile) {
  const remote = providerRemoteModelEntry(profile);
  if (remote && remote.status === "ready" && Array.isArray(remote.models) && remote.models.length) {
    const normalized = remote.models
      .map((item) => {
        if (typeof item === "string") return { id: item.trim(), name: item.trim() };
        if (!item || typeof item !== "object") return null;
        const id = String(item.id || item.model || "").trim();
        const name = String(item.name || item.display_name || id).trim();
        return id ? { id, name: name || id } : null;
      })
      .filter(Boolean);
    const seen = new Set();
    const unique = normalized.filter((item) => {
      if (seen.has(item.id)) return false;
      seen.add(item.id);
      return true;
    });
    const configured = String(profile.model || "").trim();
    if (configured) {
      const idx = unique.findIndex((item) => item.id === configured);
      if (idx > 0) {
        const [match] = unique.splice(idx, 1);
        unique.unshift(match);
      }
    }
    if (unique.length) return unique;
  }
  const fallback = [];
  const add = (id) => {
    const value = String(id || "").trim();
    if (value && !fallback.some((item) => item.id === value)) {
      fallback.push({ id: value, name: value });
    }
  };
  const active = state.providersActive || state.config?.provider || {};
  const activeFallback = typeof isFallbackProvider === "function"
    ? isFallbackProvider(active)
    : String(active.mode || "").toLowerCase() !== "configured";
  if (profile.id === "default" || String(profile.kind || "").toLowerCase() === "env") {
    if (!activeFallback) add(active.model);
    add(profile.model);
    return fallback;
  }
  add(profile.model);
  return fallback;
}

function composerModelOptions() {
  const profiles = composerVisibleProfiles();
  const options = [];
  for (const profile of profiles) {
    const providerLabel = providerDisplayName(profile);
    const kind = String(profile.kind || "").toLowerCase();
    const models = providerModelsForProfile(profile);
    const disabled = profile.available === false && profile.id !== "default";
    if (!models.length) {
      if (profile.id === "default" || kind === "env") {
        const model = "deterministic";
        options.push({
          value: `${profile.id}::`,
          profileId: profile.id,
          model: null,
          kind,
          providerLabel,
          modelName: model,
          modelId: "",
          label: providerCompositeLabel(providerLabel, model),
          disabled,
        });
      }
      continue;
    }
    for (const entry of models) {
      const modelId = entry.id;
      const modelName = entry.name || modelId;
      const isEnv = kind === "env";
      const label = providerCompositeLabel(providerLabel, modelName, modelId);
      options.push({
        value: `${profile.id}::${isEnv ? "" : modelId}`,
        profileId: profile.id,
        model: isEnv ? null : modelId,
        kind,
        providerLabel,
        modelName,
        modelId,
        label,
        disabled,
      });
    }
  }
  return options;
}

async function loadProviderModels(options = {}) {
  if (!isAnalyst()) {
    if (typeof renderComposerModelSelectors === "function") renderComposerModelSelectors();
    return;
  }
  const force = Boolean(options.force);
  const profiles = composerVisibleProfiles().filter(
    (profile) => profile && profile.id && (profile.available !== false || profile.id === "default")
  );
  if (!state.providerModels || typeof state.providerModels !== "object") {
    state.providerModels = {};
  }
  const currentIds = new Set(profiles.map((profile) => profile.id));
  for (const id of Object.keys(state.providerModels)) {
    if (!currentIds.has(id)) delete state.providerModels[id];
  }
  const targets = [];
  for (const profile of profiles) {
    const fingerprint = providerModelFingerprint(profile);
    const existing = state.providerModels[profile.id];
    const sameFingerprint = Boolean(existing && existing.fingerprint === fingerprint);
    if (!force && sameFingerprint && (existing.status === "loading" || existing.status === "ready")) {
      continue;
    }
    // Failed lookups are retried on the next explicit selector load/refresh;
    // in-flight "loading" entries and cached "ready" entries prevent storms.
    const failedAttempts = sameFingerprint && existing.status === "error"
      ? Math.max(1, Number(existing.attempts) || 1)
      : 0;
    state.providerModels[profile.id] = {
      status: "loading",
      models: [],
      error: null,
      fingerprint,
      attempts: failedAttempts,
    };
    targets.push({ profile, fingerprint, failedAttempts });
  }
  if (!targets.length) {
    if (typeof renderComposerModelSelectors === "function") renderComposerModelSelectors();
    return;
  }
  if (typeof renderComposerModelSelectors === "function") renderComposerModelSelectors();
  await Promise.all(targets.map(async ({ profile, fingerprint, failedAttempts }) => {
    try {
      const payload = await api(`/api/providers/${encodeURIComponent(profile.id)}/models`);
      const models = Array.isArray(payload?.models) ? payload.models : [];
      state.providerModels[profile.id] = {
        status: models.length ? "ready" : "error",
        models,
        error: payload?.error || (models.length ? null : "No models returned"),
        fingerprint,
        attempts: models.length ? 0 : failedAttempts + 1,
      };
    } catch (error) {
      if (error && error.status === 403) {
        state.providerModels[profile.id] = {
          status: "unavailable",
          models: [],
          error: null,
          fingerprint,
          attempts: 0,
        };
      } else {
        state.providerModels[profile.id] = {
          status: "error",
          models: [],
          error: error?.message || "Unable to load models",
          fingerprint,
          attempts: failedAttempts + 1,
        };
      }
    }
  }));
  if (typeof renderComposerModelSelectors === "function") renderComposerModelSelectors();
}

function invalidateProviderModelCache(profileId) {
  if (!state.providerModels || typeof state.providerModels !== "object") return;
  if (profileId) delete state.providerModels[profileId];
  else state.providerModels = {};
}

function selectedComposerModel() {
  const options = composerModelOptions();
  if (!options.length) return null;
  let stored = state.selectedModelSelection;
  if (!stored) {
    try {
      stored = window.localStorage.getItem(MODEL_SELECTION_STORAGE_KEY) || "";
    } catch (_) {
      stored = "";
    }
  }
  if (stored) state.selectedModelSelection = stored;
  const enabled = options.filter((option) => !option.disabled);
  let chosen = options.find((option) => option.value === stored && !option.disabled);
  if (!chosen) {
    chosen = enabled.find((option) => option.profileId === state.providersDefault)
      || enabled[0]
      || options[0];
  }
  if (chosen && state.selectedModelSelection !== chosen.value) {
    state.selectedModelSelection = chosen.value;
    try {
      window.localStorage.setItem(MODEL_SELECTION_STORAGE_KEY, chosen.value);
    } catch (_) {
      // selection remains in-memory
    }
  }
  return chosen;
}

function renderComposerModelSelectors() {
  const options = composerModelOptions();
  const chosen = selectedComposerModel();
  const html = options.length
    ? options.map((option) => (
      `<option value="${esc(option.value)}" ${option.disabled ? "disabled" : ""}>${esc(option.label)}${option.disabled ? " (not ready)" : ""}</option>`
    )).join("")
    : `<option value="">Default LLM</option>`;
  for (const id of ["run-model-select", "new-run-model-select"]) {
    const select = document.getElementById(id);
    if (!select) continue;
    select.innerHTML = html;
    if (chosen) select.value = chosen.value;
    const writable = canWrite();
    const active = id === "run-model-select"
      && typeof hasActiveRun === "function"
      && hasActiveRun();
    select.disabled = !options.length || active || !writable;
    select.title = !writable
      ? readOnlyMessage()
      : chosen
        ? `LLM provider: ${chosen.label}${chosen.profileId ? ` (${chosen.profileId})` : ""}`
        : "LLM provider and model";
    select.setAttribute("aria-label", chosen ? `Model: ${chosen.label}` : "LLM provider and model");
  }
  return chosen;
}

function initComposerModelSelectors() {
  for (const id of ["run-model-select", "new-run-model-select"]) {
    const select = document.getElementById(id);
    if (!select) continue;
    select.addEventListener("change", (event) => {
      const value = String(event.target.value || "");
      state.selectedModelSelection = value;
      try {
        window.localStorage.setItem(MODEL_SELECTION_STORAGE_KEY, value);
      } catch (_) {
        // ignore storage failures
      }
      renderComposerModelSelectors();
    });
  }
  renderComposerModelSelectors();
}

function followDefaultComposerModel() {
  const options = composerModelOptions();
  const chosen = options.find((option) => option.profileId === state.providersDefault && !option.disabled)
    || options.find((option) => option.profileId === state.providersDefault)
    || options.find((option) => !option.disabled)
    || options[0];
  state.selectedModelSelection = chosen ? chosen.value : null;
  try {
    if (chosen) window.localStorage.setItem(MODEL_SELECTION_STORAGE_KEY, chosen.value);
    else window.localStorage.removeItem(MODEL_SELECTION_STORAGE_KEY);
  } catch (_) {
    // ignore storage failures
  }
  renderComposerModelSelectors();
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
  const custom = profiles.filter((profile) => profile.id !== "default");
  return { defaultProfile, custom };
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

function generateProviderProfileId() {
  const preset = providerSelectedPreset();
  const model = providerModelValue() || preset.profile.model || "";
  const modelSlug = providerSlug(model);
  let base = providerSlug(preset.key) || "provider";
  if (modelSlug && modelSlug !== base) base = `${base}-${modelSlug}`;
  base = base.replace(/-+/g, "-").replace(/^-+|-+$/g, "") || "provider";
  const existing = new Set(providerProfilesList().map((profile) => profile.id));
  let candidate = base;
  let suffix = 2;
  while (existing.has(candidate) || candidate === "default") {
    candidate = `${base}-${suffix}`;
    suffix += 1;
  }
  return candidate;
}

function syncProviderFormState() {
  const preset = providerSelectedPreset();
  const kindEl = document.getElementById("provider-kind");
  const kind = (kindEl?.value || preset.profile.kind || "openai").trim();
  const needsKey = Boolean(preset.needsKey) && kind !== "opencode" && kind !== "env";
  const baseField = document.querySelector('[data-provider-field="base_url"]');
  const apiKeyField = document.querySelector('[data-provider-field="api_key"]');
  const envField = document.querySelector('[data-provider-field="env"]');
  const commandField = document.querySelector('[data-provider-field="command"]');
  const jsonField = document.querySelector('[data-provider-field="json_mode"]');
  if (baseField) baseField.classList.toggle("hidden", kind === "opencode" || kind === "env");
  if (apiKeyField) apiKeyField.classList.toggle("hidden", !needsKey);
  if (envField) envField.classList.toggle("hidden", !needsKey);
  if (commandField) commandField.classList.toggle("hidden", kind !== "opencode");
  if (jsonField) jsonField.classList.toggle("hidden", kind !== "openai");

  const modelSelect = document.getElementById("provider-model");
  const modelCustom = document.getElementById("provider-model-custom");
  if (modelSelect && modelCustom) {
    const isCustom = modelSelect.value === CUSTOM_MODEL_VALUE;
    modelCustom.classList.toggle("hidden", !isCustom);
  }

  const baseUrl = document.getElementById("provider-base-url");
  if (baseUrl) {
    baseUrl.placeholder = kind === "anthropic"
      ? "https://api.anthropic.com (optional)"
      : "https://.../v1";
    baseUrl.title = kind === "anthropic"
      ? "Defaults to https://api.anthropic.com"
      : "OpenAI-compatible endpoint, for example https://api.openai.com/v1";
  }

  const command = document.getElementById("provider-command");
  if (kind === "opencode" && command && !command.value.trim()) {
    command.value = "opencode run --model {model} --format json {prompt}";
  }

  const editing = providerEditingProfile();
  const title = document.getElementById("provider-form-title");
  if (title) {
    title.textContent = editing
      ? `Edit ${editing.label || editing.id}`
      : `Connect ${preset.name}`;
  }
  const idInput = document.getElementById("provider-id");
  if (idInput) {
    idInput.disabled = Boolean(state.providersEditingId);
    idInput.placeholder = state.providersEditingId
      ? ""
      : "Auto-generated from provider + model";
  }
  const labelInput = document.getElementById("provider-label");
  if (labelInput) {
    const model = providerModelValue();
    labelInput.placeholder = `Auto: ${providerCompositeLabel(preset.name, model)}`;
  }
  const apiKeyInput = document.getElementById("provider-api-key");
  if (apiKeyInput) {
    const keyPlaceholder = preset.key === "opencode-go" ? "oc_sk_…" : "sk-…";
    apiKeyInput.placeholder = editing && editing.api_key_set
      ? "Stored locally, leave blank to keep"
      : keyPlaceholder;
    apiKeyInput.title = editing && editing.api_key_set
      ? "Stored locally, never returned. Leave blank to keep the saved key; type a new key to replace it."
      : "Stored locally, never returned.";
  }
}

function fillProviderForm(profile) {
  const preset = providerSelectedPreset();
  const editing = Boolean(state.providersEditingId);
  const values = { ...providerFormDefaults(), ...(preset.profile || {}), ...(profile || {}) };
  const setValue = (id, value) => {
    const element = document.getElementById(id);
    if (element) element.value = value;
  };
  setValue("provider-id", editing ? (values.id || "") : "");
  setValue("provider-label", editing ? (values.label || "") : "");
  setValue("provider-kind", values.kind || preset.profile.kind || "openai");

  const modelSelect = document.getElementById("provider-model");
  const modelCustom = document.getElementById("provider-model-custom");
  const currentModel = String(values.model || "");
  const models = providerPresetModels(preset);
  if (modelSelect) {
    modelSelect.innerHTML = providerModelOptionsHtml(preset);
    if (currentModel && models.includes(currentModel)) {
      modelSelect.value = currentModel;
      if (modelCustom) modelCustom.value = "";
    } else if (currentModel) {
      modelSelect.value = CUSTOM_MODEL_VALUE;
      if (modelCustom) modelCustom.value = currentModel;
    } else {
      modelSelect.value = models[0] || CUSTOM_MODEL_VALUE;
      if (modelCustom) modelCustom.value = "";
    }
  } else if (modelCustom) {
    modelCustom.value = currentModel;
  }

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
    if (state.providersEditingId) {
      const existing = providerEditingProfile();
      setDefault.checked = Boolean(existing && existing.id === state.providersDefault);
    } else {
      setDefault.checked = true;
    }
  }
  syncProviderFormState();
}

function providerFormConfig() {
  const value = (id) => (document.getElementById(id)?.value || "").trim();
  const preset = providerSelectedPreset();
  const kind = value("provider-kind") || preset.profile.kind || "openai";
  const model = providerModelValue();
  let id = value("provider-id");
  if (!id) id = state.providersEditingId || generateProviderProfileId();
  const labelInput = value("provider-label");
  const label = labelInput || providerCompositeLabel(preset.name, model);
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
    base_url: kind === "opencode" || kind === "env" ? null : (baseUrl || null),
    api_key_env: kind === "opencode" || kind === "env" ? null : (envName || null),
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
    if (!state.providersEditingId && profile.id === "default") {
      throw new Error("Profile ID 'default' is reserved for a built-in profile");
    }
  }
  if (!profile.model) {
    throw new Error("Model is required");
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
      <div class="provider-test-line">
        <span class="muted small">testing…</span>
        <span class="muted small">${esc(entry.label || "Provider test")}</span>
      </div>
    `;
    return;
  }
  if (entry.error) {
    box.className = "provider-test-result fail";
    box.innerHTML = `
      <div class="provider-test-line">
        <span class="pill fail">failed</span>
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
    : "";
  const modelLine = `${result.provider || "provider"} (${result.model || "model"})`;
  box.className = `provider-test-result ${ok ? "ok" : "fail"}`;
  box.innerHTML = `
    <div class="provider-test-line">
      ${ok
        ? `<span class="muted small">connected</span>`
        : `<span class="pill fail">failed</span>`}
      <span class="provider-test-name">${esc(modelLine)}</span>
      ${latency ? `<span class="muted small">${esc(latency)}</span>` : ""}
    </div>
    ${result.error ? `<div class="fail small">${esc(result.error)}</div>` : ""}
  `;
}

async function testProviderRequest(body, label, button) {
  const isCurrent = providerRequestGuard();
  if (!isCurrent()) return;
  if (button) button.disabled = true;
  state.providersTestResult = { testing: true, label };
  renderProviderTestResult();
  const box = document.getElementById("provider-test-result");
  if (box) box.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "nearest" });
  try {
    const result = await api("/api/providers/test", { method: "POST", body });
    if (!isCurrent()) return;
    state.providersTestResult = { testing: false, label, result };
    toast(
      result.ok
        ? `Connection ok: ${result.provider || "provider"} (${result.model || "model"})`
        : `Provider test failed: ${result.error || "unknown error"}`,
      !result.ok
    );
  } catch (error) {
    if (!isCurrent()) return;
    state.providersTestResult = { testing: false, label, error: error.message };
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
    if (isCurrent()) renderProviderTestResult();
  }
}

function renderProviderStatusPills(profile) {
  const parts = [];
  if (profile.id === "default") {
    if (profile.api_key_set) parts.push(`<span class="muted small">API key set</span>`);
    if (profile.available) parts.push(`<span class="muted small">ready</span>`);
    else parts.push(`<span class="pill fail">not configured</span>`);
    return parts.join(" ");
  }
  if (profile.api_key_set) parts.push(`<span class="muted small">API key set</span>`);
  if (profile.api_key_env && !profile.api_key_set) {
    parts.push(
      profile.available
        ? `<span class="muted small">env: ${esc(profile.api_key_env)} set</span>`
        : `<span class="pill fail">env: ${esc(profile.api_key_env)} missing</span>`
    );
  }
  if (profile.available) parts.push(`<span class="muted small">ready</span>`);
  else if (!(profile.api_key_env && !profile.api_key_set)) {
    parts.push(`<span class="pill fail">not ready</span>`);
  }
  return parts.join(" ");
}

function renderProviderCard(profile, { builtin = false, canManage = isAdmin() } = {}) {
  const isDefault = profile.id === state.providersDefault;
  const title = profile.id === "default" ? "Environment fallback" : (profile.label || profile.id);
  const subBits = [];
  const modelText = String(profile.model || "").trim();
  if (modelText && !title.toLowerCase().includes(modelText.toLowerCase())) subBits.push(modelText);
  if (profile.id === "default") subBits.push("environment variables");
  else subBits.push(profile.available ? "ready" : "needs setup");
  const actions = [];
  if (canManage && !isDefault) {
    actions.push(`<button class="btn btn-ghost btn-sm" data-provider-default="${esc(profile.id)}" title="Set as default provider" aria-label="Set ${esc(title)} as default provider">Set as default</button>`);
  }
  if (canManage && !builtin) {
    actions.push(`<button class="btn btn-ghost btn-sm" data-provider-edit="${esc(profile.id)}">Edit</button>`);
    actions.push(`<button class="btn btn-danger btn-sm" data-provider-delete="${esc(profile.id)}">Delete</button>`);
  }
  return `
    <div class="provider-row ${isDefault ? "is-default" : ""}" title="${esc(profile.id)}">
      <div class="provider-row-main">
        <div class="provider-row-title">${esc(title)}${isDefault ? ` <span class="muted small">default</span>` : ""}</div>
        <div class="provider-row-sub">${esc(subBits.join(", "))}</div>
      </div>
      ${actions.length ? `<div class="provider-row-actions">${actions.join("")}</div>` : ""}
    </div>
  `;
}

function renderProviderActiveSummary(profiles, defaultId) {
  const cleanDefaultId = sanitizeProviderDefaultId(defaultId);
  const defaultProfile = profiles.find((profile) => profile.id === cleanDefaultId) || {
    id: cleanDefaultId,
    label: cleanDefaultId,
    available: false,
  };
  const active = state.providersActive || state.config?.provider || {};
  const fallback = isFallbackProvider(active);
  const providerName = fallback
    ? "Local planner"
    : (typeof providerDisplayName === "function" ? providerDisplayName(defaultProfile) : "")
      || active.provider_label
      || active.name
      || "LLM";
  const model = fallback ? "deterministic" : (defaultProfile.model || active.model || "—");
  const statusPill = fallback
    ? `<span class="pill status-awaiting_approval">local fallback</span>`
    : `<span class="muted small">connected</span>`;
  return `
    <div class="provider-current-strip">
      <div class="provider-current-main">
        <div class="provider-current-value">${esc(providerName)} (${esc(model)})</div>
      </div>
      <div class="provider-current-status">${statusPill}</div>
    </div>
  `;
}

function providerPresetChipLabel(preset) {
  const labels = {
    openai: "OpenAI",
    anthropic: "Anthropic",
    deepseek: "DeepSeek",
    openrouter: "OpenRouter",
    "opencode-go": "OpenCode Go",
    ollama: "Ollama",
    opencode: "OpenCode CLI",
    custom: "Custom endpoint",
  };
  return labels[preset?.key] || preset?.name || "";
}

function setProviderFormError(message) {
  const box = document.getElementById("provider-form-error");
  if (!box) return;
  if (!message) {
    box.classList.add("hidden");
    box.textContent = "";
    return;
  }
  box.classList.remove("hidden");
  box.textContent = message;
}

function renderProvidersModal(token = null) {
  if (state.modalMode !== "providers") return;
  if (token !== null && !isCurrentModalRequest(token, "providers")) return;
  const modalToken = token === null ? modalRequestToken() : token;
  const canManage = isAdmin();
  const focusToken = typeof captureModalFocusToken === "function" ? captureModalFocusToken() : null;
  const modal = document.getElementById("modal");
  if (modal) modal.classList.add("modal-wide");
  document.getElementById("modal-title").textContent = "Connect AI";
  const { defaultProfile, custom } = providerBuiltins();
  const profiles = [defaultProfile, ...custom];
  const activeSummary = renderProviderActiveSummary(profiles, state.providersDefault || "default");
  const defaultCard = renderProviderCard(defaultProfile, { builtin: true, canManage });
  const customCards = custom.map((profile) => renderProviderCard(profile, { canManage })).join("");
  const customEmpty = custom.length
    ? ""
    : `<div class="empty-note">No connected providers yet.</div>`;
  const editing = providerEditingProfile();
  const selectedPreset = providerSelectedPreset();
  const selectedKind = (editing && editing.kind) || selectedPreset.profile.kind || "openai";
  const needsKey = Boolean(selectedPreset.needsKey) && selectedKind !== "opencode" && selectedKind !== "env";
  const showBaseMain = Boolean(selectedPreset.showBaseUrlMain) && selectedKind !== "opencode" && selectedKind !== "env";
  const visiblePresets = PROVIDER_PRESETS.filter(
    (preset) => !preset.menuHidden || preset.key === selectedPreset.key
  );
  const presetsHtml = visiblePresets.map((preset) => {
    const isSelected = preset.key === selectedPreset.key;
    return `
      <button type="button" class="provider-pill ${isSelected ? "active is-active" : ""}" data-provider-preset="${esc(preset.key)}" aria-pressed="${isSelected ? "true" : "false"}">${esc(providerPresetChipLabel(preset))}</button>
    `;
  }).join("");
  const baseFieldHtml = `
    <div class="field ${selectedKind === "opencode" || selectedKind === "env" ? "hidden" : ""}" data-provider-field="base_url">
      <label for="provider-base-url">Base URL</label>
      <input id="provider-base-url" placeholder="https://.../v1" spellcheck="false" autocomplete="off">
    </div>
  `;
  const noKeyHint = needsKey
    ? ""
    : selectedKind === "opencode"
      ? "Legacy local CLI bridge; for OpenCode Go use the OpenCode Go API-key preset."
      : selectedKind === "env"
        ? "Uses environment variables."
        : "Local endpoint; no key needed.";
  const keyFieldHtml = needsKey
    ? `
      <div class="field" data-provider-field="api_key">
        <label for="provider-api-key">API key</label>
        <input id="provider-api-key" type="password" autocomplete="new-password" placeholder="sk-…">
      </div>
    `
    : "";
  document.getElementById("modal-content").innerHTML = `
    <div class="providers-modal providers-simple">
      ${state.providersError ? `<div class="provider-notice">Provider API unavailable (${esc(state.providersError)}).</div>` : ""}
      ${!canManage ? `<div class="provider-notice">Admin role required to change AI providers.</div>` : ""}
      ${activeSummary}
      ${canManage ? `
      <section class="provider-block">
        <div class="provider-simple-head">
          <h3>${editing ? "Edit provider" : "Add provider"}</h3>
        </div>
        <div class="provider-preset-pills" role="group" aria-label="Provider presets">
          ${presetsHtml}
        </div>
        <div class="provider-form-card provider-connect-card"${noKeyHint ? ` title="${esc(noKeyHint)}"` : ""}>
          <input type="hidden" id="provider-kind" value="${esc(selectedKind)}">
          <div class="provider-form-head provider-form-head-simple">
            <h3 id="provider-form-title">${editing ? `Edit ${esc(editing.label || editing.id)}` : `Connect ${esc(selectedPreset.name)}`}</h3>
          </div>
          <div class="form-grid provider-connect-fields">
            ${keyFieldHtml}
            <div class="field">
              <label for="provider-model">Model</label>
              <select id="provider-model">${providerModelOptionsHtml(selectedPreset)}</select>
              <input id="provider-model-custom" class="hidden" placeholder="Enter model name" autocomplete="off" spellcheck="false" aria-label="Custom model">
            </div>
            ${showBaseMain ? baseFieldHtml : ""}
            <label class="checkbox-line provider-default-line"><input type="checkbox" id="provider-set-default" checked> Set as default</label>
          </div>
          <details class="provider-advanced">
            <summary>Advanced settings</summary>
            <div class="form-grid provider-advanced-body">
              <div class="field-row">
                <div class="field">
                  <label for="provider-id">Profile ID</label>
                  <input id="provider-id" placeholder="Auto-generated from provider + model" autocomplete="off" spellcheck="false">
                </div>
                <div class="field">
                  <label for="provider-label">Label</label>
                  <input id="provider-label" placeholder="Auto from provider + model">
                </div>
              </div>
              ${showBaseMain ? "" : baseFieldHtml}
              <div class="field" data-provider-field="env">
                <label for="provider-api-key-env">Environment variable for key</label>
                <input id="provider-api-key-env" placeholder="OPENAI_API_KEY" spellcheck="false" autocomplete="off" title="Optional fallback when no stored key is set">
              </div>
              <div class="field ${selectedKind === "opencode" ? "" : "hidden"}" data-provider-field="command">
                <label for="provider-command">Command</label>
                <input id="provider-command" placeholder="opencode run {prompt}" spellcheck="false" autocomplete="off" title="Include the {prompt} placeholder">
              </div>
              <div class="field-row provider-small-grid">
                <div class="field"><label for="provider-timeout">Timeout (sec)</label><input id="provider-timeout" type="number" min="1" value="60"></div>
                <div class="field"><label for="provider-input-cost">Input $ / 1M</label><input id="provider-input-cost" type="number" min="0" step="0.0001" placeholder="0"></div>
                <div class="field"><label for="provider-output-cost">Output $ / 1M</label><input id="provider-output-cost" type="number" min="0" step="0.0001" placeholder="0"></div>
              </div>
              <label class="checkbox-line" data-provider-field="json_mode"><input type="checkbox" id="provider-json-mode" checked> JSON mode</label>
            </div>
          </details>
          <div id="provider-form-error" class="form-error hidden" role="alert"></div>
          <div class="provider-form-actions">
            <button type="button" class="btn btn-primary btn-sm" id="provider-save-btn">${editing ? "Save & use" : "Connect"}</button>
            <button type="button" class="btn btn-ghost btn-sm" id="provider-test-form-btn">Test connection</button>
            <button type="button" class="btn btn-ghost btn-sm" id="provider-reset-btn">${editing ? "Cancel edit" : "Reset"}</button>
          </div>
        </div>
      </section>` : ""}
      <div id="provider-test-result" class="provider-test-result hidden" role="status" aria-live="polite"></div>
      <section class="provider-block">
        <div class="provider-simple-head">
          <h3>Saved providers</h3>
        </div>
        <div class="provider-simple-list">
          ${defaultCard}
          ${customCards}
        </div>
        ${customEmpty}
      </section>
    </div>
  `;
  if (canManage) {
    fillProviderForm(editing || selectedPreset.profile);
    renderProviderTestResult();
    if (selectedPreset.key === "opencode-go") {
      void loadOpenCodeCatalog().then((models) => {
        if (!isCurrentModalRequest(modalToken, "providers")) return;
        if (providerSelectedPreset().key !== "opencode-go") return;
        applyOpenCodeCatalogOptions(models);
      });
    }
  }
  document.querySelectorAll("[data-provider-preset]").forEach((button) => {
    button.addEventListener("click", () => {
      const presetKey = button.dataset.providerPreset;
      if (!state.providersEditingId && state.providersPresetKey === presetKey) return;
      state.providersEditingId = null;
      state.providersPresetKey = presetKey;
      state.providersTestResult = null;
      renderProvidersModal();
    });
  });
  document.querySelectorAll("[data-provider-default]").forEach((button) => {
    button.addEventListener("click", () => setDefaultProviderProfile(button.dataset.providerDefault));
  });
  document.querySelectorAll("[data-provider-edit]").forEach((button) => {
    button.addEventListener("click", () => {
      const profile = providerProfilesList().find((item) => item.id === button.dataset.providerEdit);
      if (!profile) return;
      state.providersEditingId = profile.id;
      state.providersPresetKey = presetKeyForProfile(profile);
      state.providersTestResult = null;
      renderProvidersModal();
    });
  });
  document.querySelectorAll("[data-provider-delete]").forEach((button) => {
    button.addEventListener("click", () => deleteProviderProfile(button.dataset.providerDelete));
  });
  const modelSelect = document.getElementById("provider-model");
  if (modelSelect) modelSelect.addEventListener("change", syncProviderFormState);
  const modelCustom = document.getElementById("provider-model-custom");
  if (modelCustom) modelCustom.addEventListener("input", syncProviderFormState);
  const testFormBtn = document.getElementById("provider-test-form-btn");
  if (testFormBtn) testFormBtn.addEventListener("click", testProviderForm);
  const saveBtn = document.getElementById("provider-save-btn");
  if (saveBtn) saveBtn.addEventListener("click", saveProviderProfile);
  const resetBtn = document.getElementById("provider-reset-btn");
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      state.providersEditingId = null;
      state.providersTestResult = null;
      renderProvidersModal();
    });
  }
  document.getElementById("modal-content")?.querySelectorAll("input, select, textarea").forEach((field) => {
    field.addEventListener("input", () => setProviderFormError(""));
  });
  if (!restoreModalFocusToken(focusToken)) {
    const fallback = document.getElementById("provider-api-key")
      || document.getElementById("provider-base-url")
      || document.getElementById("provider-model")
      || document.querySelector("#modal-content button:not([disabled])");
    if (fallback && typeof fallback.focus === "function") fallback.focus({ preventScroll: true });
  }
}

async function openProvidersModal() {
  state.modalMode = "providers";
  state.providersEditingId = null;
  state.providersTestResult = null;
  state.providersError = null;
  state.providersPresetKey = DEFAULT_PROVIDER_PRESET_KEY;
  openModal("Connect AI", `<div class="muted">Loading providers…</div>`);
  const modal = document.getElementById("modal");
  if (modal) modal.classList.add("modal-wide");
  const token = modalRequestToken();
  const isCurrent = () => isCurrentModalRequest(token, "providers");
  await loadProviders({ isCurrent });
  if (!isCurrent()) return;
  const defaultProfile = providerProfilesList().find((profile) => profile.id === state.providersDefault);
  if (defaultProfile && defaultProfile.id !== "default" && defaultProfile.kind !== "env") {
    state.providersPresetKey = presetKeyForProfile(defaultProfile);
  }
  renderProvidersModal(token);
}

async function refreshProvidersAfterChange(isCurrent = null) {
  await loadConfig(isCurrent ? { isCurrent } : undefined);
  if (isCurrent && !isCurrent()) return false;
  renderComposerModelSelectors();
  if (state.activeCaseId) await refreshCaseData(true);
  if (isCurrent && !isCurrent()) return false;
  return true;
}

async function setDefaultProviderProfile(profileId) {
  if (!isAdmin()) {
    toast("Admin role required to change AI providers.", true);
    return;
  }
  const isCurrent = providerRequestGuard();
  try {
    const next = await api(`/api/providers/${encodeURIComponent(profileId)}/default`, {
      method: "POST",
    });
    if (!isCurrent()) return;
    applyProvidersPayload(next);
    followDefaultComposerModel();
    await refreshProvidersAfterChange(isCurrent);
    if (!isCurrent()) return;
    renderProvidersModal();
    toast(`Default AI profile: ${profileId}`);
  } catch (error) {
    if (!isCurrent()) return;
    toast(error.message, true);
  }
}

async function deleteProviderProfile(profileId) {
  if (!isAdmin()) {
    toast("Admin role required to change AI providers.", true);
    return;
  }
  if (!window.confirm(`Delete provider profile "${profileId}"?`)) return;
  const isCurrent = providerRequestGuard();
  try {
    const next = await api(`/api/providers/${encodeURIComponent(profileId)}`, {
      method: "DELETE",
    });
    if (!isCurrent()) return;
    if (state.providersEditingId === profileId) state.providersEditingId = null;
    state.providersTestResult = null;
    invalidateProviderModelCache(profileId);
    applyProvidersPayload(next);
    await refreshProvidersAfterChange(isCurrent);
    if (!isCurrent()) return;
    renderProvidersModal();
    toast(`Profile deleted: ${profileId}`);
  } catch (error) {
    if (!isCurrent()) return;
    toast(error.message, true);
  }
}

async function saveProviderProfile() {
  if (!isAdmin()) {
    toast("Admin role required to change AI providers.", true);
    return;
  }
  const isCurrent = providerRequestGuard();
  setProviderFormError("");
  let profile;
  try {
    profile = providerFormConfig();
    validateProviderProfile(profile, { requireId: true });
  } catch (error) {
    setProviderFormError(error.message);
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
    if (!isCurrent()) return;
    invalidateProviderModelCache(profile.id);
    applyProvidersPayload(next);
    if (setDefault) followDefaultComposerModel();
    await refreshProvidersAfterChange(isCurrent);
    if (!isCurrent()) return;
    state.providersEditingId = null;
    state.providersTestResult = null;
    renderProvidersModal();
    toast(editingId ? `Profile updated: ${editingId}` : `Connected: ${profile.label}`);
  } catch (error) {
    if (!isCurrent()) return;
    setProviderFormError(error.message);
    toast(error.message, true);
  } finally {
    if (button) button.disabled = false;
  }
}

async function testProviderForm() {
  if (!isAdmin()) {
    toast("Admin role required to test AI providers.", true);
    return;
  }
  setProviderFormError("");
  let profile;
  try {
    profile = providerFormConfig();
    validateProviderProfile(profile, { requireId: true });
  } catch (error) {
    setProviderFormError(error.message);
    toast(error.message, true);
    return;
  }
  const editingId = state.providersEditingId;
  if (editingId) profile.id = editingId;
  const apiKey = (document.getElementById("provider-api-key")?.value || "").trim();
  const button = document.getElementById("provider-test-form-btn");
  await testProviderRequest(
    { profile_id: null, profile, api_key: apiKey || null },
    `form ${profile.id}`,
    button
  );
}

export { PROVIDER_PRESETS, DEFAULT_PROVIDER_PRESET_KEY, CUSTOM_MODEL_VALUE, filterProviderProfiles, sanitizeProviderDefaultId, providerPresetByKey, providerSelectedPreset, providerPresetModels, providerSlug, providerModelOptionsHtml, providerModelValue, _openCodeCatalog, loadOpenCodeCatalog, applyOpenCodeCatalogOptions, presetKeyForProfile, providerPayloadFromConfig, applyProvidersPayload, loadProviders, providerProfilesList, MODEL_SELECTION_STORAGE_KEY, humanizeProviderName, providerLabelFromBaseUrl, providerDisplayName, providerDisplayNameFromRun, providerLabelForRun, composerVisibleProfiles, providerModelFingerprint, providerRemoteModelEntry, providerModelsForProfile, composerModelOptions, loadProviderModels, invalidateProviderModelCache, selectedComposerModel, renderComposerModelSelectors, initComposerModelSelectors, followDefaultComposerModel, providerBuiltins, providerEditingProfile, providerFormDefaults, generateProviderProfileId, syncProviderFormState, fillProviderForm, providerFormConfig, validateProviderProfile, renderProviderTestResult, testProviderRequest, renderProviderStatusPills, renderProviderCard, renderProviderActiveSummary, providerPresetChipLabel, setProviderFormError, renderProvidersModal, openProvidersModal, refreshProvidersAfterChange, setDefaultProviderProfile, deleteProviderProfile, saveProviderProfile, testProviderForm };
