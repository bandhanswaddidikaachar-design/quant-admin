/**
 * Quanty AI control plane repository (Wave 16B).
 *
 * Owns the user-facing tier ladder (Crust / Mantle / Core, ADR-026) and the
 * upstream provider configuration (built-in Cloudflare Workers AI + optional
 * Bifrost). Internal upstream model bindings are admin-only state; user-facing
 * products only ever see the tier name, summary and capability.
 *
 * Provider API keys are stored server-side in SQLite and returned masked
 * (`••••` + last 4) from every API view.
 */

import { nowIso } from "./store.mjs";

export const AI_TIER_IDS = Object.freeze(["crust", "mantle", "core"]);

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
    kind: "cloudflare-workers-ai",
    status: "active",
    base_url: "",
    api_key: "",
    enabled: true,
    health: "active",
  },
  {
    id: "bifrost",
    kind: "bifrost",
    status: "standby",
    base_url: "",
    api_key: "",
    enabled: false,
    health: "not configured",
  },
]);

export function maskApiKey(key) {
  if (typeof key !== "string" || key.length === 0) return "";
  return `••••${key.slice(-4)}`;
}

function tierView(row) {
  return {
    id: row.id,
    name: row.name,
    summary: row.summary,
    capability: row.capability,
    model_binding: row.model_binding,
    enabled: Boolean(row.enabled),
    premium: Boolean(row.premium),
    sort: row.sort,
  };
}

function providerView(row) {
  if (row.id === "builtin-workers-ai") {
    return { id: row.id, kind: row.kind, status: row.status };
  }
  return {
    id: row.id,
    kind: row.kind,
    base_url: row.base_url,
    api_key: maskApiKey(row.api_key),
    enabled: Boolean(row.enabled),
    health: row.health,
  };
}

function invalid(field) {
  return Object.assign(new Error(`invalid_${field}`), { status: 400 });
}

function notFound(code) {
  return Object.assign(new Error(code), { status: 404 });
}

export function createAiControlRepo(db) {
  const seedTierStmt = db.prepare(`
    INSERT OR IGNORE INTO ai_tiers
      (id, name, summary, capability, model_binding, enabled, premium, sort, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const seedProviderStmt = db.prepare(`
    INSERT OR IGNORE INTO ai_providers
      (id, kind, status, base_url, api_key, enabled, health, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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
      provider.kind,
      provider.status,
      provider.base_url,
      provider.api_key,
      provider.enabled ? 1 : 0,
      provider.health,
      seededAt,
    );
  }

  const listTiersStmt = db.prepare("SELECT * FROM ai_tiers ORDER BY sort ASC, id ASC");
  const getTierStmt = db.prepare("SELECT * FROM ai_tiers WHERE id = ?");
  const updateTierStmt = db.prepare(
    "UPDATE ai_tiers SET summary = ?, enabled = ?, model_binding = ?, updated_at = ? WHERE id = ?",
  );

  const listProvidersStmt = db.prepare(`
    SELECT * FROM ai_providers
    ORDER BY CASE id WHEN 'builtin-workers-ai' THEN 0 WHEN 'bifrost' THEN 1 ELSE 2 END, id ASC
  `);
  const getProviderStmt = db.prepare("SELECT * FROM ai_providers WHERE id = ?");
  const updateProviderStmt = db.prepare(
    "UPDATE ai_providers SET base_url = ?, api_key = ?, enabled = ?, health = ?, updated_at = ? WHERE id = ?",
  );
  const updateHealthStmt = db.prepare("UPDATE ai_providers SET health = ?, updated_at = ? WHERE id = ?");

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

    let { summary, enabled, model_binding: modelBinding } = row;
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
    if (!touched) throw Object.assign(new Error("no_updatable_fields"), { status: 400 });

    updateTierStmt.run(summary, enabled, modelBinding, nowIso(), id);
    return tierView(getTierStmt.get(id));
  }

  function listProviders() {
    return listProvidersStmt.all().map(providerView);
  }

  function getProvider(id) {
    const row = getProviderStmt.get(id);
    return row ? providerView(row) : null;
  }

  function updateProvider(id, patch = {}) {
    if (id !== "bifrost") throw notFound("provider_not_found");
    const row = getProviderStmt.get(id);
    if (!row) throw notFound("provider_not_found");

    let baseUrl = row.base_url;
    if (patch.base_url !== undefined) {
      if (typeof patch.base_url !== "string" || patch.base_url.length > 512) throw invalid("base_url");
      baseUrl = patch.base_url.trim().replace(/\/+$/, "");
      if (baseUrl.length > 0) {
        let parsed;
        try {
          parsed = new URL(baseUrl);
        } catch {
          throw invalid("base_url");
        }
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw invalid("base_url");
      }
    }

    let apiKey = row.api_key;
    if (patch.api_key !== undefined) {
      if (typeof patch.api_key !== "string" || patch.api_key.length > 1024) throw invalid("api_key");
      const candidate = patch.api_key.trim();
      if (candidate.length > 0 && !candidate.startsWith("••••")) apiKey = candidate;
    }

    let enabled = Boolean(row.enabled);
    if (patch.enabled !== undefined) {
      if (typeof patch.enabled !== "boolean") throw invalid("enabled");
      enabled = patch.enabled;
    } else if (patch.base_url !== undefined) {
      enabled = baseUrl.length > 0;
    }

    let health = row.health;
    if (baseUrl.length === 0) health = "not configured";
    else if (baseUrl !== row.base_url) health = "unchecked";

    updateProviderStmt.run(baseUrl, apiKey, enabled ? 1 : 0, health, nowIso(), id);
    return providerView(getProviderStmt.get(id));
  }

  function setProviderHealth(id, health) {
    if (id !== "bifrost") throw notFound("provider_not_found");
    const row = getProviderStmt.get(id);
    if (!row) throw notFound("provider_not_found");
    updateHealthStmt.run(health, nowIso(), id);
    return providerView(getProviderStmt.get(id));
  }

  return {
    listTiers,
    getTier,
    updateTier,
    listProviders,
    getProvider,
    updateProvider,
    setProviderHealth,
  };
}
