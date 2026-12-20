/**
 * Quanty AI control plane repository (Wave 16B, extended Wave 35B Bifrost).
 *
 * Owns:
 *   - the user-facing tier ladder (Crust / Mantle / Core, ADR-026) and their
 *     admin-only model/alias bindings
 *   - AI provider / API registry (add, edit, delete, activate) persisted in
 *     SQLite `ai_providers`
 *   - the Bifrost gateway client: live health, model catalog (/v1/models with
 *     virtual key + key_statuses), per-tier test calls with honest status,
 *     latency and error reporting
 *
 * Provider API keys are write-only. They are encrypted at rest (AES-256-GCM),
 * returned masked (`••••` + last 4) from every API view, and never audited or
 * logged in raw form.
 */

import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { nowIso } from "./store.mjs";

export const AI_TIER_IDS = Object.freeze(["crust", "mantle", "core"]);
export const AI_PROVIDER_KINDS = Object.freeze(["bifrost", "openai-compatible", "custom"]);
export const AI_PROVIDER_PRESETS = Object.freeze([
  Object.freeze({
    id: "bifrost",
    code: "BF",
    name: "Bifrost Gateway",
    kind: "bifrost",
    base_url: "http://127.0.0.1:8080",
    models: Object.freeze(["quant-crust", "quant-mantle", "quant-core"]),
    upstream_provider: "quanty",
    upstream_base_url: "https://ai.quantrinity.in",
    upstream_chat_path: "/v1/chat/completions",
    key_label: "Virtual Key (x-bf-vk)",
  }),
  Object.freeze({
    id: "openai",
    code: "OA",
    name: "OpenAI",
    kind: "openai-compatible",
    base_url: "https://api.openai.com/v1",
    models: Object.freeze(["gpt-4.1-mini", "gpt-4.1", "gpt-4o-mini", "o4-mini"]),
    upstream_provider: "openai",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "OpenAI API Key (sk-...)",
  }),
  Object.freeze({
    id: "gemini",
    code: "GM",
    name: "Google Gemini",
    kind: "openai-compatible",
    base_url: "https://generativelanguage.googleapis.com/v1beta/openai",
    models: Object.freeze(["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"]),
    upstream_provider: "gemini",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "Gemini API Key (AIza...)",
  }),
  Object.freeze({
    id: "anthropic",
    code: "AN",
    name: "Anthropic",
    kind: "custom",
    base_url: "https://api.anthropic.com/v1",
    models: Object.freeze(["claude-sonnet-4-5", "claude-haiku-4-5", "claude-opus-4-1"]),
    upstream_provider: "anthropic",
    upstream_base_url: "",
    upstream_chat_path: "/messages",
    key_label: "Anthropic API Key (sk-ant-...)",
  }),
  Object.freeze({
    id: "deepseek",
    code: "DS",
    name: "DeepSeek",
    kind: "openai-compatible",
    base_url: "https://api.deepseek.com/v1",
    models: Object.freeze(["deepseek-chat", "deepseek-reasoner"]),
    upstream_provider: "deepseek",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "DeepSeek API Key (sk-...)",
  }),
  Object.freeze({
    id: "openrouter",
    code: "OR",
    name: "OpenRouter",
    kind: "openai-compatible",
    base_url: "https://openrouter.ai/api/v1",
    models: Object.freeze(["deepseek/deepseek-chat-v3-0324", "google/gemini-2.5-flash", "anthropic/claude-sonnet-4"]),
    upstream_provider: "openrouter",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "OpenRouter Key (sk-or-...)",
  }),
  Object.freeze({
    id: "groq",
    code: "GQ",
    name: "Groq",
    kind: "openai-compatible",
    base_url: "https://api.groq.com/openai/v1",
    models: Object.freeze(["llama-3.3-70b-versatile", "llama-3.1-8b-instant"]),
    upstream_provider: "groq",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "Groq API Key (gsk_...)",
  }),
  Object.freeze({
    id: "xai",
    code: "XA",
    name: "xAI",
    kind: "openai-compatible",
    base_url: "https://api.x.ai/v1",
    models: Object.freeze(["grok-3-mini", "grok-3"]),
    upstream_provider: "xai",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "xAI API Key (xai-...)",
  }),
  Object.freeze({
    id: "together",
    code: "TG",
    name: "Together AI",
    kind: "openai-compatible",
    base_url: "https://api.together.xyz/v1",
    models: Object.freeze(["meta-llama/Llama-4-Scout-17B-16E-Instruct", "deepseek-ai/DeepSeek-V3"]),
    upstream_provider: "together",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "Together API Key",
  }),
  Object.freeze({
    id: "fireworks",
    code: "FW",
    name: "Fireworks AI",
    kind: "openai-compatible",
    base_url: "https://api.fireworks.ai/inference/v1",
    models: Object.freeze(["accounts/fireworks/models/deepseek-v3", "accounts/fireworks/models/llama4-scout-instruct-basic"]),
    upstream_provider: "fireworks",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "Fireworks API Key",
  }),
  Object.freeze({
    id: "custom",
    code: "CU",
    name: "Custom OpenAI-Compatible",
    kind: "openai-compatible",
    base_url: "",
    models: Object.freeze([]),
    upstream_provider: "",
    upstream_base_url: "",
    upstream_chat_path: "",
    key_label: "API Key",
  }),
]);
const ENCRYPTED_PREFIX = "enc:v1:";
const BLOCKED_HOSTS = new Set([
  "metadata.google.internal",
  "metadata",
  "instance-data",
  "169.254.169.254",
  "100.100.100.200",
  "fd00:ec2::254",
  "0.0.0.0",
]);

const TIER_SEEDS = Object.freeze([
  {
    id: "crust",
    name: "Crust",
    summary: "Fastest tier for quick everyday answers and lightweight tasks.",
    capability: "fastest",
    model_binding: "@cf/meta/llama-4-scout-17b-16e-instruct",
    enabled: true,
    premium: false,
    sort: 1,
  },
  {
    id: "mantle",
    name: "Mantle",
    summary: "Balanced tier and default for most Quanty conversations.",
    capability: "balanced",
    model_binding: "@cf/deepseek-ai/deepseek-v4.1-flash-1017",
    enabled: true,
    premium: false,
    sort: 2,
  },
  {
    id: "core",
    name: "Core",
    summary: "Most capable tier for deep reasoning and complex work.",
    capability: "most capable",
    model_binding: "@cf/zai-org/glm-5.3",
    enabled: true,
    premium: true,
    sort: 3,
  },
]);

const PROVIDER_SEEDS = Object.freeze([
  {
    id: "builtin-workers-ai",
    name: "Cloudflare Workers AI (built-in)",
    kind: "cloudflare-workers-ai",
    status: "active",
    base_url: "",
    api_key: "",
    enabled: true,
    health: "active",
    models: [],
    upstream_provider: "",
    upstream_base_url: "",
    upstream_chat_path: "",
  },
  {
    id: "bifrost",
    name: "Bifrost Gateway",
    kind: "bifrost",
    status: "standby",
    base_url: "",
    api_key: "",
    enabled: false,
    health: "not configured",
    models: ["quant-crust", "quant-mantle", "quant-core"],
    upstream_provider: "quanty",
    upstream_base_url: "https://ai.quantrinity.in",
    upstream_chat_path: "/v1/chat/completions",
  },
]);

export function maskApiKey(key) {
  if (typeof key !== "string" || key.length === 0) return "";
  return `••••${key.slice(-4)}`;
}

function invalid(field) {
  return Object.assign(new Error(`invalid_${field}`), { status: 400 });
}

function notFound(code) {
  return Object.assign(new Error(code), { status: 404 });
}

function conflict(code) {
  return Object.assign(new Error(code), { status: 409 });
}

// ---- API key encryption at rest (AES-256-GCM) ----
function deriveKey(secret) {
  return createHash("sha256").update(`quant-admin:ai-provider-key:v1:${String(secret || "")}`).digest();
}

export function encryptApiKey(plain, secret) {
  if (typeof plain !== "string" || plain.length === 0) return "";
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", deriveKey(secret), iv);
  const encrypted = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENCRYPTED_PREFIX}${iv.toString("base64url")}:${tag.toString("base64url")}:${encrypted.toString("base64url")}`;
}

export function decryptApiKey(stored, secret) {
  if (typeof stored !== "string" || stored.length === 0) return "";
  if (!stored.startsWith(ENCRYPTED_PREFIX)) return stored; // legacy plaintext row
  const parts = stored.split(":");
  if (parts.length !== 5) return "";
  try {
    const decipher = createDecipheriv("aes-256-gcm", deriveKey(secret), Buffer.from(parts[2], "base64url"));
    decipher.setAuthTag(Buffer.from(parts[3], "base64url"));
    const decrypted = Buffer.concat([decipher.update(Buffer.from(parts[4], "base64url")), decipher.final()]);
    return decrypted.toString("utf8");
  } catch {
    return "";
  }
}

// ---- Base URL validation (SSRF-safe) ----
function isLoopbackHost(host) {
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "::1" || host === "0:0:0:0:0:0:0:1") return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)) {
    return host.split(".").every((part) => Number(part) <= 255);
  }
  return false;
}

function isBlockedHost(host) {
  if (BLOCKED_HOSTS.has(host)) return true;
  if (host.startsWith("169.254.")) return true;
  if (host.startsWith("fe80:") || host.startsWith("fd00:ec2:")) return true;
  if (host.endsWith(".metadata.google.internal")) return true;
  return false;
}

export function validateBaseUrl(raw, { allowEmpty = true } = {}) {
  if (typeof raw !== "string" || raw.length > 512) throw invalid("base_url");
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (trimmed.length === 0) {
    if (allowEmpty) return "";
    throw invalid("base_url");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw invalid("base_url");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw invalid("base_url");
  if (parsed.username || parsed.password) throw invalid("base_url");
  const host = parsed.hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  if (!host || isBlockedHost(host)) throw invalid("base_url");
  if (parsed.protocol === "http:" && !isLoopbackHost(host)) throw invalid("base_url");
  return trimmed;
}

function normalizeModels(input) {
  let list;
  if (Array.isArray(input)) {
    list = input.map((item) => (typeof item === "string" ? item.trim() : ""));
  } else if (typeof input === "string") {
    list = input.split(/[,\n]/).map((item) => item.trim());
  } else {
    throw invalid("models");
  }
  const cleaned = [];
  for (const item of list) {
    if (!item) continue;
    if (item.length > 128) throw invalid("models");
    if (!cleaned.includes(item)) cleaned.push(item);
    if (cleaned.length > 100) throw invalid("models");
  }
  return cleaned;
}

function parseModels(raw) {
  if (typeof raw !== "string" || raw.length === 0) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed.filter((item) => typeof item === "string");
  } catch {
    /* fall through to comma parse */
  }
  return raw.split(",").map((item) => item.trim()).filter(Boolean);
}

function tierView(row) {
  return {
    id: row.id,
    name: row.name,
    summary: row.summary,
    capability: row.capability,
    model_binding: row.model_binding,
    provider_id: row.provider_id || "",
    fallback_models: parseModels(row.fallback_models),
    enabled: Boolean(row.enabled),
    premium: Boolean(row.premium),
    sort: row.sort,
    updated_at: row.updated_at,
  };
}

function slugifyId(name) {
  const slug = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return slug || "provider";
}

export function createAiControlRepo(db, options = {}) {
  const encryptionSecret = options.encryptionSecret ?? "";
  const decodeStoredKey = (stored) => decryptApiKey(stored, encryptionSecret);

  const seedTierStmt = db.prepare(`
    INSERT OR IGNORE INTO ai_tiers
      (id, name, summary, capability, model_binding, enabled, premium, sort, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const seedProviderStmt = db.prepare(`
    INSERT OR IGNORE INTO ai_providers
      (id, name, kind, status, base_url, api_key, enabled, health, models, upstream_provider,
       upstream_base_url, upstream_chat_path, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const seededAt = nowIso();
  for (const tier of TIER_SEEDS) {
    seedTierStmt.run(
      tier.id,
      tier.name,
      tier.summary,
      tier.capability,
      tier.model_binding,
      tier.enabled ? 1 : 0,
      tier.premium ? 1 : 0,
      tier.sort,
      seededAt,
    );
  }
  for (const provider of PROVIDER_SEEDS) {
    seedProviderStmt.run(
      provider.id,
      provider.name,
      provider.kind,
      provider.status,
      provider.base_url,
      provider.api_key,
      provider.enabled ? 1 : 0,
      provider.health,
      JSON.stringify(provider.models),
      provider.upstream_provider,
      provider.upstream_base_url,
      provider.upstream_chat_path,
      seededAt,
    );
  }

  // Backfill Wave 30B / pre-35B rows that predate the extended columns.
  const getRawStmt = db.prepare("SELECT * FROM ai_providers WHERE id = ?");
  const patchMetaStmt = db.prepare(`
    UPDATE ai_providers
    SET name = ?, models = ?, upstream_provider = ?, upstream_base_url = ?,
        upstream_chat_path = ?, api_key_last4 = ?
    WHERE id = ?
  `);
  const bifrostLegacy = getRawStmt.get("bifrost");
  if (bifrostLegacy) {
    const legacyKey = decodeStoredKey(bifrostLegacy.api_key || "");
    const needsBackfill =
      !bifrostLegacy.name ||
      !bifrostLegacy.upstream_provider ||
      !bifrostLegacy.upstream_base_url ||
      !bifrostLegacy.upstream_chat_path ||
      (bifrostLegacy.api_key && !bifrostLegacy.api_key_last4) ||
      (Array.isArray(parseModels(bifrostLegacy.models)) && parseModels(bifrostLegacy.models).length === 0);
    if (needsBackfill) {
      const models = parseModels(bifrostLegacy.models);
      patchMetaStmt.run(
        bifrostLegacy.name || "Bifrost Gateway",
        JSON.stringify(models.length > 0 ? models : ["quant-crust", "quant-mantle", "quant-core"]),
        bifrostLegacy.upstream_provider || "quanty",
        bifrostLegacy.upstream_base_url || "https://ai.quantrinity.in",
        bifrostLegacy.upstream_chat_path || "/v1/chat/completions",
        bifrostLegacy.api_key_last4 || (legacyKey ? legacyKey.slice(-4) : ""),
        "bifrost",
      );
    }
  }
  const builtinLegacy = getRawStmt.get("builtin-workers-ai");
  if (builtinLegacy && !builtinLegacy.name) {
    patchMetaStmt.run(
      "Cloudflare Workers AI (built-in)",
      builtinLegacy.models || "[]",
      builtinLegacy.upstream_provider || "",
      builtinLegacy.upstream_base_url || "",
      builtinLegacy.upstream_chat_path || "",
      builtinLegacy.api_key_last4 || "",
      "builtin-workers-ai",
    );
  }

  // Encrypt any legacy plaintext key rows at rest on startup.
  const encryptLegacyStmt = db.prepare("UPDATE ai_providers SET api_key = ?, api_key_last4 = ? WHERE id = ?");
  for (const row of db.prepare("SELECT id, api_key, api_key_last4 FROM ai_providers").all()) {
    if (typeof row.api_key === "string" && row.api_key.length > 0 && !row.api_key.startsWith(ENCRYPTED_PREFIX)) {
      encryptLegacyStmt.run(
        encryptApiKey(row.api_key, encryptionSecret),
        row.api_key_last4 || row.api_key.slice(-4),
        row.id,
      );
    }
  }

  const listTiersStmt = db.prepare("SELECT * FROM ai_tiers ORDER BY sort ASC, id ASC");
  const getTierStmt = db.prepare("SELECT * FROM ai_tiers WHERE id = ?");
  const updateTierStmt = db.prepare(
    "UPDATE ai_tiers SET summary = ?, enabled = ?, model_binding = ?, provider_id = ?, fallback_models = ?, updated_at = ? WHERE id = ?",
  );

  const listProvidersStmt = db.prepare(`
    SELECT * FROM ai_providers
    ORDER BY CASE id WHEN 'builtin-workers-ai' THEN 0 WHEN 'bifrost' THEN 1 ELSE 2 END, id ASC
  `);
  const getProviderStmt = db.prepare("SELECT * FROM ai_providers WHERE id = ?");
  const insertProviderStmt = db.prepare(`
    INSERT INTO ai_providers
      (id, name, kind, status, base_url, api_key, api_key_last4, enabled, health, models,
       upstream_provider, upstream_base_url, upstream_chat_path, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const updateProviderStmt = db.prepare(`
    UPDATE ai_providers
    SET name = ?, kind = ?, status = ?, base_url = ?, api_key = ?, api_key_last4 = ?,
        enabled = ?, health = ?, models = ?, upstream_provider = ?, upstream_base_url = ?,
        upstream_chat_path = ?, updated_at = ?
    WHERE id = ?
  `);
  const updateHealthStmt = db.prepare("UPDATE ai_providers SET health = ?, updated_at = ? WHERE id = ?");
  const deleteProviderStmt = db.prepare("DELETE FROM ai_providers WHERE id = ?");
  const standbyAllStmt = db.prepare("UPDATE ai_providers SET status = 'standby', updated_at = ? WHERE id <> ?");
  const setStatusStmt = db.prepare("UPDATE ai_providers SET status = ?, updated_at = ? WHERE id = ?");

  function providerView(row) {
    if (row.id === "builtin-workers-ai") {
      return { id: row.id, kind: row.kind, status: row.status };
    }
    const configured = Boolean(row.api_key);
    let last4 = row.api_key_last4 || "";
    if (configured && !last4) {
      const raw = decodeStoredKey(row.api_key);
      last4 = raw ? raw.slice(-4) : "";
    }
    return {
      id: row.id,
      name: row.name || row.id,
      kind: row.kind,
      status: row.status,
      active: row.status === "active",
      base_url: row.base_url,
      api_key: configured ? `••••${last4}` : "",
      api_key_configured: configured,
      api_key_last4: configured ? last4 : "",
      models: parseModels(row.models),
      enabled: Boolean(row.enabled),
      health: row.health,
      upstream_provider: row.upstream_provider || "",
      upstream_base_url: row.upstream_base_url || "",
      upstream_chat_path: row.upstream_chat_path || "",
      updated_at: row.updated_at,
    };
  }

  function listTiers() {
    return listTiersStmt.all().map(tierView);
  }

  function getTier(id) {
    const row = getTierStmt.get(id);
    return row ? tierView(row) : null;
  }

  function updateTier(id, patch = {}) {
    if (!AI_TIER_IDS.includes(id)) throw notFound("tier_not_found");
    const row = getTierStmt.get(id);
    if (!row) throw notFound("tier_not_found");

    let {
      summary,
      enabled,
      model_binding: modelBinding,
      provider_id: providerId = "",
      fallback_models: fallbackModelsRaw = "[]",
    } = row;
    let touched = false;

    if (patch.summary !== undefined) {
      if (typeof patch.summary !== "string" || patch.summary.trim().length === 0 || patch.summary.length > 1000) {
        throw invalid("summary");
      }
      summary = patch.summary.trim();
      touched = true;
    }
    if (patch.enabled !== undefined) {
      if (typeof patch.enabled !== "boolean") throw invalid("enabled");
      enabled = patch.enabled ? 1 : 0;
      touched = true;
    }
    if (patch.model_binding !== undefined) {
      if (
        typeof patch.model_binding !== "string" ||
        patch.model_binding.trim().length === 0 ||
        patch.model_binding.length > 256
      ) {
        throw invalid("model_binding");
      }
      modelBinding = patch.model_binding.trim();
      touched = true;
    }
    if (patch.provider_id !== undefined) {
      if (typeof patch.provider_id !== "string") throw invalid("provider_id");
      const trimmed = patch.provider_id.trim();
      if (trimmed.length > 0) {
        if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(trimmed) || !getProviderStmt.get(trimmed)) {
          throw invalid("provider_id");
        }
      }
      providerId = trimmed;
      touched = true;
    }
    if (patch.fallback_models !== undefined) {
      let normalized;
      try {
        normalized = normalizeModels(patch.fallback_models);
      } catch {
        throw invalid("fallback_models");
      }
      if (normalized.length > 10) throw invalid("fallback_models");
      fallbackModelsRaw = JSON.stringify(normalized);
      touched = true;
    }
    if (!touched) throw Object.assign(new Error("no_updatable_fields"), { status: 400 });

    updateTierStmt.run(summary, enabled, modelBinding, providerId || "", fallbackModelsRaw || "[]", nowIso(), id);
    return tierView(getTierStmt.get(id));
  }

  function listProviders() {
    return listProvidersStmt.all().map(providerView);
  }

  function getProvider(id) {
    const row = getProviderStmt.get(id);
    return row ? providerView(row) : null;
  }

  /** Internal runtime view with the decrypted key. Never return this over HTTP. */
  function getProviderRuntime(id) {
    const row = getProviderStmt.get(id);
    if (!row) return null;
    return {
      id: row.id,
      name: row.name || row.id,
      kind: row.kind,
      base_url: row.base_url,
      api_key: decodeStoredKey(row.api_key),
      api_key_configured: Boolean(row.api_key),
      enabled: Boolean(row.enabled),
      models: parseModels(row.models),
      status: row.status,
      health: row.health,
    };
  }

  function createProvider(input = {}) {
    if (typeof input.name !== "string" || input.name.trim().length === 0 || input.name.length > 128) {
      throw invalid("name");
    }
    const name = input.name.trim();
    let id;
    if (input.id !== undefined && input.id !== null && input.id !== "") {
      if (typeof input.id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(input.id)) {
        throw invalid("id");
      }
      id = input.id;
    } else {
      const base = slugifyId(name);
      id = base;
      let suffix = 2;
      while (getRawStmt.get(id)) id = `${base}-${suffix++}`;
    }
    if (id === "builtin-workers-ai" || getRawStmt.get(id)) throw conflict("provider_exists");

    const kind = input.kind === undefined ? "openai-compatible" : input.kind;
    if (typeof kind !== "string" || !AI_PROVIDER_KINDS.includes(kind)) throw invalid("kind");

    const baseUrl = input.base_url === undefined ? "" : validateBaseUrl(input.base_url, { allowEmpty: false });
    if (!baseUrl) throw invalid("base_url");

    let storedKey = "";
    let last4 = "";
    if (input.api_key !== undefined && input.api_key !== null) {
      if (typeof input.api_key !== "string" || input.api_key.length > 1024) throw invalid("api_key");
      const candidate = input.api_key.trim();
      if (candidate.length > 0 && !candidate.startsWith("••••") && !candidate.startsWith(ENCRYPTED_PREFIX)) {
        storedKey = encryptApiKey(candidate, encryptionSecret);
        last4 = candidate.slice(-4);
      }
    }

    const models = input.models === undefined ? [] : normalizeModels(input.models);
    const enabled = input.enabled === undefined ? true : Boolean(input.enabled);
    if (input.enabled !== undefined && typeof input.enabled !== "boolean") throw invalid("enabled");
    const active = input.active === true;
    if (input.active !== undefined && typeof input.active !== "boolean") throw invalid("active");

    const upstreamProvider =
      input.upstream_provider === undefined ? "" : String(input.upstream_provider).trim().slice(0, 128);
    const upstreamBaseUrl =
      input.upstream_base_url === undefined ? "" : validateBaseUrl(input.upstream_base_url, { allowEmpty: true });
    let upstreamChatPath = input.upstream_chat_path === undefined ? "" : String(input.upstream_chat_path).trim();
    if (upstreamChatPath.length > 256 || (upstreamChatPath.length > 0 && !upstreamChatPath.startsWith("/"))) {
      throw invalid("upstream_chat_path");
    }

    const ts = nowIso();
    if (active) standbyAllStmt.run(ts, id);
    insertProviderStmt.run(
      id,
      name,
      kind,
      active ? "active" : "standby",
      baseUrl,
      storedKey,
      last4,
      enabled ? 1 : 0,
      baseUrl ? "unchecked" : "not configured",
      JSON.stringify(models),
      upstreamProvider,
      upstreamBaseUrl,
      upstreamChatPath,
      ts,
    );
    return providerView(getProviderStmt.get(id));
  }

  function updateProvider(id, patch = {}) {
    const row = getProviderStmt.get(id);
    if (!row) throw notFound("provider_not_found");
    if (id === "builtin-workers-ai") {
      throw Object.assign(new Error("provider_read_only"), { status: 400 });
    }

    let name = row.name || id;
    if (patch.name !== undefined) {
      if (typeof patch.name !== "string" || patch.name.trim().length === 0 || patch.name.length > 128) {
        throw invalid("name");
      }
      name = patch.name.trim();
    }

    let kind = row.kind;
    if (patch.kind !== undefined) {
      if (typeof patch.kind !== "string" || !AI_PROVIDER_KINDS.includes(patch.kind)) throw invalid("kind");
      kind = patch.kind;
    }

    let baseUrl = row.base_url;
    if (patch.base_url !== undefined) {
      baseUrl = validateBaseUrl(patch.base_url, { allowEmpty: true });
    }

    let storedKey = row.api_key;
    let last4 = row.api_key_last4 || "";
    if (patch.clear_api_key === true) {
      storedKey = "";
      last4 = "";
    }
    if (patch.api_key !== undefined) {
      if (typeof patch.api_key !== "string" || patch.api_key.length > 1024) throw invalid("api_key");
      const candidate = patch.api_key.trim();
      if (candidate.length > 0 && !candidate.startsWith("••••") && !candidate.startsWith(ENCRYPTED_PREFIX)) {
        storedKey = encryptApiKey(candidate, encryptionSecret);
        last4 = candidate.slice(-4);
      }
    }

    let modelsRaw = row.models || "[]";
    if (patch.models !== undefined) {
      modelsRaw = JSON.stringify(normalizeModels(patch.models));
    }

    let enabled = Boolean(row.enabled);
    if (patch.enabled !== undefined) {
      if (typeof patch.enabled !== "boolean") throw invalid("enabled");
      enabled = patch.enabled;
    } else if (patch.base_url !== undefined && id === "bifrost") {
      enabled = baseUrl.length > 0;
    }

    let status = row.status;
    if (patch.active !== undefined) {
      if (typeof patch.active !== "boolean") throw invalid("active");
      status = patch.active ? "active" : "standby";
    }

    let upstreamProvider = row.upstream_provider || "";
    if (patch.upstream_provider !== undefined) {
      if (typeof patch.upstream_provider !== "string" || patch.upstream_provider.length > 128) {
        throw invalid("upstream_provider");
      }
      upstreamProvider = patch.upstream_provider.trim();
    }
    let upstreamBaseUrl = row.upstream_base_url || "";
    if (patch.upstream_base_url !== undefined) {
      upstreamBaseUrl = validateBaseUrl(patch.upstream_base_url, { allowEmpty: true });
    }
    let upstreamChatPath = row.upstream_chat_path || "";
    if (patch.upstream_chat_path !== undefined) {
      if (typeof patch.upstream_chat_path !== "string" || patch.upstream_chat_path.length > 256) {
        throw invalid("upstream_chat_path");
      }
      const candidate = patch.upstream_chat_path.trim();
      if (candidate.length > 0 && !candidate.startsWith("/")) throw invalid("upstream_chat_path");
      upstreamChatPath = candidate;
    }

    const touched = [
      "name",
      "kind",
      "base_url",
      "api_key",
      "clear_api_key",
      "models",
      "enabled",
      "active",
      "upstream_provider",
      "upstream_base_url",
      "upstream_chat_path",
    ].some((key) => patch[key] !== undefined);
    if (!touched) throw Object.assign(new Error("no_updatable_fields"), { status: 400 });

    let health = row.health;
    if (baseUrl.length === 0) health = "not configured";
    else if (baseUrl !== row.base_url) health = "unchecked";

    let ts = nowIso();
    if (patch.active === true) {
      standbyAllStmt.run(ts, id);
      ts = nowIso();
    }
    updateProviderStmt.run(
      name,
      kind,
      status,
      baseUrl,
      storedKey,
      last4,
      enabled ? 1 : 0,
      health,
      modelsRaw,
      upstreamProvider,
      upstreamBaseUrl,
      upstreamChatPath,
      ts,
      id,
    );
    return providerView(getProviderStmt.get(id));
  }

  function deleteProvider(id) {
    if (id === "builtin-workers-ai") {
      throw Object.assign(new Error("provider_protected"), { status: 400 });
    }
    const row = getProviderStmt.get(id);
    if (!row) throw notFound("provider_not_found");
    deleteProviderStmt.run(id);
    return { id, deleted: true };
  }

  function setActiveProvider(id) {
    const row = getProviderStmt.get(id);
    if (!row) throw notFound("provider_not_found");
    if (id === "builtin-workers-ai") {
      throw Object.assign(new Error("provider_protected"), { status: 400 });
    }
    const ts = nowIso();
    standbyAllStmt.run(ts, id);
    setStatusStmt.run("active", nowIso(), id);
    return providerView(getProviderStmt.get(id));
  }

  function setProviderHealth(id, health) {
    const row = getProviderStmt.get(id);
    if (!row) throw notFound("provider_not_found");
    updateHealthStmt.run(String(health).slice(0, 128), nowIso(), id);
    return providerView(getProviderStmt.get(id));
  }

  return {
    listTiers,
    getTier,
    updateTier,
    listProviders,
    getProvider,
    getProviderRuntime,
    createProvider,
    updateProvider,
    deleteProvider,
    setActiveProvider,
    setProviderHealth,
  };
}

// ---- Bifrost gateway client ----
function sanitizeText(text, secret, limit = 300) {
  let out = String(text ?? "");
  if (secret && out.includes(secret)) out = out.split(secret).join(maskApiKey(secret));
  if (out.length > limit) out = `${out.slice(0, limit)}…`;
  return out;
}

function extractErrorMessage(data, fallback, secret) {
  if (data && typeof data === "object") {
    const err = data.error;
    if (typeof err === "string" && err.length > 0) return sanitizeText(err, secret);
    if (err && typeof err === "object" && typeof err.message === "string") {
      return sanitizeText(err.message, secret);
    }
    if (typeof data.message === "string" && data.message.length > 0) return sanitizeText(data.message, secret);
  }
  return sanitizeText(fallback, secret);
}

function sanitizeKeyStatuses(rawStatuses, secret) {
  if (!Array.isArray(rawStatuses)) return null;
  return rawStatuses.slice(0, 50).map((entry) => {
    if (!entry || typeof entry !== "object") return { status: sanitizeText(entry, secret, 80) };
    const out = {};
    for (const field of ["key_id", "key_name", "status", "provider", "error", "message"]) {
      if (entry[field] !== undefined && entry[field] !== null) {
        out[field] = typeof entry[field] === "string" ? sanitizeText(entry[field], secret, 160) : entry[field];
      }
    }
    return out;
  });
}

export function createBifrostService(repo, options = {}) {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  function runtime(id = "bifrost") {
    return repo.getProviderRuntime(id);
  }

  function isAnthropicBase(baseUrl) {
    return typeof baseUrl === "string" && baseUrl.toLowerCase().includes("api.anthropic.com");
  }

  function authHeaders(kind, apiKey, extra = {}, baseUrl = "") {
    const headers = {
      accept: "application/json",
      "user-agent": "QuantAdmin/1.0 (+https://admin.quantrinity.in)",
      ...extra,
    };
    if (apiKey) {
      if (isAnthropicBase(baseUrl)) {
        headers["x-api-key"] = apiKey;
        headers["anthropic-version"] = "2023-06-01";
      } else {
        headers.authorization = `Bearer ${apiKey}`;
        if (kind === "bifrost") headers["x-bf-vk"] = apiKey;
        else if (kind === undefined) headers["x-bf-vk"] = apiKey;
      }
    }
    return headers;
  }

  async function readJsonSafe(response) {
    try {
      const text = await response.text();
      if (!text) return { data: null, text: "" };
      try {
        return { data: JSON.parse(text), text };
      } catch {
        return { data: null, text };
      }
    } catch {
      return { data: null, text: "" };
    }
  }

  async function healthCheck(id = "bifrost") {
    const provider = runtime(id);
    if (!provider) throw notFound("provider_not_found");
    if (!provider.base_url) {
      const updated = repo.setProviderHealth(id, "not configured");
      return {
        id,
        configured: false,
        reachable: false,
        status: null,
        health: updated.health,
        latency_ms: 0,
        detail: null,
        error: null,
      };
    }
    const started = Date.now();
    try {
      const response = await fetchImpl(`${provider.base_url.replace(/\/+$/, "")}/health`, {
        method: "GET",
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(3000),
        redirect: "error",
      });
      const latency = Date.now() - started;
      const { data, text } = await readJsonSafe(response);
      const reachable = response.ok;
      const health = reachable ? "reachable" : "unreachable";
      repo.setProviderHealth(id, health);
      let detail = null;
      if (data && typeof data === "object" && !Array.isArray(data)) {
        detail = {
          status: typeof data.status === "string" ? sanitizeText(data.status, provider.api_key, 60) : null,
          components:
            data.components && typeof data.components === "object" && !Array.isArray(data.components)
              ? data.components
              : null,
        };
      }
      return {
        id,
        configured: true,
        reachable,
        status: response.status,
        health,
        latency_ms: latency,
        detail,
        error: reachable ? null : extractErrorMessage(data, text || `http_${response.status}`, provider.api_key),
      };
    } catch (error) {
      const latency = Date.now() - started;
      repo.setProviderHealth(id, "unreachable");
      return {
        id,
        configured: true,
        reachable: false,
        status: null,
        health: "unreachable",
        latency_ms: latency,
        detail: null,
        error: error?.name === "TimeoutError" || error?.name === "AbortError" ? "timeout" : "unreachable",
      };
    }
  }

  async function fetchModels(id = "bifrost") {
    const provider = runtime(id);
    if (!provider) throw notFound("provider_not_found");
    if (!provider.base_url) {
      return {
        ok: false,
        configured: false,
        provider_id: id,
        status: null,
        latency_ms: 0,
        models: [],
        key_statuses: null,
        key_configured: provider.api_key_configured,
        error: "not_configured",
      };
    }
    const base = provider.base_url.replace(/\/+$/, "");
    const path =
      provider.kind === "bifrost"
        ? "/v1/models"
        : base.endsWith("/v1") || base.endsWith("/openai")
          ? "/models"
          : "/v1/models";
    const started = Date.now();
    try {
      const response = await fetchImpl(`${base}${path}`, {
        method: "GET",
        headers: authHeaders(provider.kind, provider.api_key, {}, base),
        signal: AbortSignal.timeout(6000),
        redirect: "error",
      });
      const latency = Date.now() - started;
      const { data, text } = await readJsonSafe(response);
      if (!response.ok) {
        return {
          ok: false,
          configured: true,
          provider_id: id,
          status: response.status,
          latency_ms: latency,
          models: [],
          key_statuses: sanitizeKeyStatuses(data?.key_statuses, provider.api_key),
          key_configured: provider.api_key_configured,
          error: extractErrorMessage(data, text || `http_${response.status}`, provider.api_key),
        };
      }
      const rawList = Array.isArray(data?.data)
        ? data.data
        : Array.isArray(data?.models)
          ? data.models
          : Array.isArray(data)
            ? data
            : [];
      const models = [];
      for (const item of rawList.slice(0, 200)) {
        if (typeof item === "string") {
          if (item) models.push({ id: item });
          continue;
        }
        if (!item || typeof item !== "object") continue;
        const modelId = item.id ?? item.name ?? item.model;
        if (typeof modelId !== "string" || modelId.length === 0) continue;
        models.push({
          id: modelId,
          object: typeof item.object === "string" ? item.object : null,
          owned_by: typeof item.owned_by === "string" ? item.owned_by : null,
          created: typeof item.created === "number" ? item.created : null,
          provider: typeof item.provider === "string" ? item.provider : null,
        });
      }
      return {
        ok: true,
        configured: true,
        provider_id: id,
        status: response.status,
        latency_ms: latency,
        models,
        key_statuses: sanitizeKeyStatuses(data?.key_statuses, provider.api_key),
        key_configured: provider.api_key_configured,
        error: null,
        upstream_request_type: typeof data?.extra_fields?.request_type === "string" ? data.extra_fields.request_type : null,
      };
    } catch (error) {
      const latency = Date.now() - started;
      return {
        ok: false,
        configured: true,
        provider_id: id,
        status: null,
        latency_ms: latency,
        models: [],
        key_statuses: null,
        key_configured: provider.api_key_configured,
        error: error?.name === "TimeoutError" || error?.name === "AbortError" ? "timeout" : "upstream_unreachable",
      };
    }
  }

  function resolveChatEndpoint(provider) {
    const base = provider.base_url.replace(/\/+$/, "");
    if (isAnthropicBase(base)) {
      const path = base.endsWith("/v1") ? "/messages" : "/v1/messages";
      return { url: `${base}${path}`, anthropic: true, base };
    }
    if (provider.kind === "bifrost") {
      return { url: `${base}/v1/chat/completions`, anthropic: false, base };
    }
    const path = base.endsWith("/v1") || base.endsWith("/openai") ? "/chat/completions" : "/v1/chat/completions";
    return { url: `${base}${path}`, anthropic: false, base };
  }

  async function invokeSingleModel({ provider, model, prompt, maxTokens, timeoutMs }) {
    const endpoint = resolveChatEndpoint(provider);
    const payload = endpoint.anthropic
      ? { model, max_tokens: maxTokens, messages: [{ role: "user", content: prompt }] }
      : {
          model,
          messages: [{ role: "user", content: prompt }],
          max_tokens: maxTokens,
          temperature: 0,
          stream: false,
        };
    const started = Date.now();
    try {
      const response = await fetchImpl(endpoint.url, {
        method: "POST",
        headers: authHeaders(provider.kind, provider.api_key, { "content-type": "application/json" }, endpoint.base),
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
        redirect: "error",
      });
      const latency = Date.now() - started;
      const { data, text } = await readJsonSafe(response);
      if (!response.ok) {
        return {
          ok: false,
          configured: true,
          provider_id: provider.id,
          model,
          status: response.status,
          latency_ms: latency,
          reply: null,
          error: extractErrorMessage(data, text || `http_${response.status}`, provider.api_key),
          error_code:
            typeof data?.error?.code === "string"
              ? data.error.code
              : typeof data?.error_type === "string"
                ? data.error_type
                : response.status === 429
                  ? "rate_limited"
                  : `http_${response.status}`,
          rate_limited: response.status === 429,
          retry_after: response.headers.get("retry-after") || null,
          resolved_model: response.headers.get("x-bf-resolved-model") || null,
          provider_header: response.headers.get("x-bf-provider") || null,
        };
      }
      let reply = "";
      if (endpoint.anthropic && Array.isArray(data?.content)) {
        reply = data.content
          .map((part) => (typeof part?.text === "string" ? part.text : ""))
          .join("");
      } else {
        const choice = Array.isArray(data?.choices) ? data.choices[0] : null;
        reply = choice?.message?.content ?? choice?.text ?? "";
        if (Array.isArray(reply)) {
          reply = reply
            .map((part) => (typeof part === "string" ? part : typeof part?.text === "string" ? part.text : ""))
            .join("");
        }
      }
      reply = sanitizeText(reply, provider.api_key, 1200);
      const usageRaw = data?.usage;
      const usage =
        usageRaw && typeof usageRaw === "object"
          ? {
              prompt_tokens: Number(usageRaw.prompt_tokens ?? usageRaw.input_tokens) || 0,
              completion_tokens: Number(usageRaw.completion_tokens ?? usageRaw.output_tokens) || 0,
              total_tokens:
                Number(usageRaw.total_tokens) ||
                (Number(usageRaw.prompt_tokens ?? usageRaw.input_tokens) || 0) +
                  (Number(usageRaw.completion_tokens ?? usageRaw.output_tokens) || 0),
            }
          : null;
      return {
        ok: true,
        configured: true,
        provider_id: provider.id,
        model: typeof data?.model === "string" ? data.model : model,
        status: response.status,
        latency_ms: latency,
        reply,
        error: null,
        error_code: null,
        rate_limited: false,
        retry_after: null,
        resolved_model: response.headers.get("x-bf-resolved-model") || null,
        provider_header: response.headers.get("x-bf-provider") || null,
        usage,
      };
    } catch (error) {
      const latency = Date.now() - started;
      return {
        ok: false,
        configured: true,
        provider_id: provider.id,
        model,
        status: null,
        latency_ms: latency,
        reply: null,
        error: error?.name === "TimeoutError" || error?.name === "AbortError" ? "timeout" : "upstream_unreachable",
        error_code: error?.name === "TimeoutError" || error?.name === "AbortError" ? "timeout" : "network_error",
        rate_limited: false,
        retry_after: null,
      };
    }
  }

  function isRetryableFailure(res) {
    if (!res || res.ok) return false;
    if (res.rate_limited || res.status === 429) return true;
    if (typeof res.status === "number" && res.status >= 500) return true;
    if (res.status === null && (res.error_code === "timeout" || res.error_code === "network_error")) return true;
    return false;
  }

  async function testCall(input, { timeoutMs = 12000 } = {}) {
    const opts = typeof input === "string" ? { tier: input } : input && typeof input === "object" ? input : {};
    const hasTier = typeof opts.tier === "string" && opts.tier.trim().length > 0;
    let tierId = null;
    let tier = null;
    if (hasTier) {
      tierId = opts.tier.trim().toLowerCase();
      if (!AI_TIER_IDS.includes(tierId)) throw invalid("tier");
      tier = repo.getTier(tierId);
    }

    const explicitProviderId =
      typeof opts.provider_id === "string" && opts.provider_id.trim().length > 0 ? opts.provider_id.trim() : "";
    const providerId = explicitProviderId || tier?.provider_id || "bifrost";
    const provider = runtime(providerId);
    if (!provider) throw notFound("provider_not_found");

    const explicitModel = typeof opts.model === "string" && opts.model.trim().length > 0 ? opts.model.trim() : "";
    if (explicitModel.length > 256) throw invalid("model");
    const primaryModel =
      explicitModel || tier?.model_binding || (tierId ? `quant-${tierId}` : provider.models?.[0] || "");
    if (!primaryModel) throw invalid("model");

    let prompt = "Reply: ok";
    let isDefaultPrompt = true;
    if (opts.prompt !== undefined && opts.prompt !== null) {
      if (typeof opts.prompt !== "string") throw invalid("prompt");
      const trimmedPrompt = opts.prompt.trim();
      if (trimmedPrompt.length > 0) {
        if (trimmedPrompt.length > 2000) throw invalid("prompt");
        prompt = trimmedPrompt;
        isDefaultPrompt = prompt === "Reply: ok";
      }
    }

    let maxTokens = isDefaultPrompt ? 16 : 256;
    if (opts.max_tokens !== undefined && opts.max_tokens !== null && opts.max_tokens !== "") {
      const parsedMax = Number(opts.max_tokens);
      if (!Number.isFinite(parsedMax) || parsedMax < 1 || parsedMax > 1024) throw invalid("max_tokens");
      maxTokens = Math.round(parsedMax);
    }

    if (!provider.base_url) {
      return {
        ok: false,
        configured: false,
        tier: tierId,
        provider_id: providerId,
        model: primaryModel,
        prompt_used: prompt,
        fallback_used: false,
        attempts: [],
        status: null,
        latency_ms: 0,
        reply: null,
        error: "not_configured",
        error_code: "not_configured",
        rate_limited: false,
        retry_after: null,
      };
    }

    const candidates = [primaryModel];
    if (tier && opts.try_fallbacks !== false && !explicitModel && Array.isArray(tier.fallback_models)) {
      for (const fb of tier.fallback_models) {
        if (fb && !candidates.includes(fb)) candidates.push(fb);
      }
    }

    const attempts = [];
    let finalResult = null;
    for (let i = 0; i < candidates.length; i += 1) {
      const candidateModel = candidates[i];
      const result = await invokeSingleModel({
        provider,
        model: candidateModel,
        prompt,
        maxTokens,
        timeoutMs,
      });
      attempts.push({
        model: candidateModel,
        provider_id: provider.id,
        status: result.status,
        ok: result.ok,
        latency_ms: result.latency_ms,
        error: result.error,
        error_code: result.error_code,
        rate_limited: result.rate_limited,
      });
      finalResult = result;
      if (result.ok || !isRetryableFailure(result)) break;
    }

    return {
      ...finalResult,
      tier: tierId,
      prompt_used: prompt,
      fallback_used: Boolean(finalResult?.ok && attempts.length > 1),
      attempts,
    };
  }

  function overview() {
    const provider = repo.getProvider("bifrost");
    const raw = runtime("bifrost");
    return {
      base_url: provider?.base_url || "",
      configured: Boolean(provider?.base_url),
      virtual_key: provider?.api_key || "",
      virtual_key_configured: Boolean(provider?.api_key_configured),
      virtual_key_last4: provider?.api_key_last4 || "",
      enabled: Boolean(provider?.enabled),
      active: Boolean(provider?.active),
      health: provider?.health || "not configured",
      upstream_provider: provider?.upstream_provider || "",
      upstream_base_url: provider?.upstream_base_url || "",
      upstream_chat_path: provider?.upstream_chat_path || "",
      provider: provider || null,
      tiers: repo.listTiers(),
      has_key_material: Boolean(raw?.api_key),
    };
  }

  return {
    healthCheck,
    fetchModels,
    testCall,
    overview,
  };
}
