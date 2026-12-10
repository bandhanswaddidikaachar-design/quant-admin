/**
 * Per-product Admin Plugin Registry contract.
 *
 * A product admin module (gram/tube/max/ads) registers a capability manifest
 * that describes its connectors (OpenBao vault references only), AI gateway
 * tier limits (Crust/Mantle/Core, ADR-026) and vault metadata. Raw credential
 * material is rejected at registration and never returned by the API.
 */

import { ACTIONS } from "./rbac.mjs";
import { findSecretPaths, maskVaultRef, redact } from "./util.mjs";
import { nowIso } from "./store.mjs";

export const PRODUCTS = Object.freeze(["gram", "tube", "max", "ads", "platform"]);
export const AI_TIERS = Object.freeze(["Crust", "Mantle", "Core"]);

const NAME_PATTERN = /^[a-z][a-z0-9-]{1,62}$/;
const VERSION_PATTERN = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const CAPABILITY_PATTERN = /^[a-z][a-z0-9._-]{2,80}$/;
const MAX_MANIFEST_BYTES = 64 * 1024;

export function validatePluginManifest(manifest) {
  const errors = [];
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return { ok: false, errors: ["manifest_must_be_object"] };
  }
  if (Buffer.byteLength(JSON.stringify(manifest), "utf8") > MAX_MANIFEST_BYTES) {
    return { ok: false, errors: ["manifest_too_large"] };
  }

  const secretPaths = findSecretPaths(manifest);
  if (secretPaths.length > 0) {
    return { ok: false, errors: secretPaths.map((path) => `secret_material_forbidden:${path}`) };
  }

  if (typeof manifest.name !== "string" || !NAME_PATTERN.test(manifest.name)) {
    errors.push("invalid_name");
  }
  if (!PRODUCTS.includes(manifest.product)) errors.push("invalid_product");
  if (typeof manifest.version !== "string" || !VERSION_PATTERN.test(manifest.version)) {
    errors.push("invalid_version");
  }

  const capabilities = manifest.capabilities;
  if (!Array.isArray(capabilities) || capabilities.length === 0) {
    errors.push("capabilities_required");
  } else {
    const seen = new Set();
    capabilities.forEach((capability, index) => {
      if (!capability || typeof capability !== "object") {
        errors.push(`invalid_capability:${index}`);
        return;
      }
      if (typeof capability.id !== "string" || !CAPABILITY_PATTERN.test(capability.id)) {
        errors.push(`invalid_capability_id:${index}`);
      } else if (seen.has(capability.id)) {
        errors.push(`duplicate_capability_id:${capability.id}`);
      } else {
        seen.add(capability.id);
      }
      if (typeof capability.action !== "string" || !CAPABILITY_PATTERN.test(capability.action)) {
        errors.push(`invalid_capability_action:${index}`);
      }
      if ("coreAction" in capability && !ACTIONS.includes(capability.coreAction)) {
        errors.push(`unknown_core_action:${index}`);
      }
    });
  }

  if (manifest.connectors !== undefined) {
    if (!Array.isArray(manifest.connectors)) {
      errors.push("connectors_must_be_array");
    } else {
      manifest.connectors.forEach((connector, index) => {
        if (!connector || typeof connector !== "object") {
          errors.push(`invalid_connector:${index}`);
          return;
        }
        if (typeof connector.id !== "string" || !CAPABILITY_PATTERN.test(connector.id)) {
          errors.push(`invalid_connector_id:${index}`);
        }
        if (typeof connector.vaultRef !== "string" || !connector.vaultRef.startsWith("openbao://")) {
          errors.push(`connector_requires_openbao_vault_ref:${index}`);
        }
      });
    }
  }

  if (manifest.aiTiers !== undefined) {
    const tiers = manifest.aiTiers;
    if (!tiers || typeof tiers !== "object" || Array.isArray(tiers)) {
      errors.push("ai_tiers_must_be_object");
    } else {
      for (const tier of AI_TIERS) {
        if (tier in tiers && typeof tiers[tier] !== "boolean") {
          errors.push(`ai_tier_not_boolean:${tier}`);
        }
      }
      if ("monthlySpendCapUsd" in tiers && typeof tiers.monthlySpendCapUsd !== "number") {
        errors.push("ai_spend_cap_not_number");
      }
      if (typeof tiers.monthlySpendCapUsd === "number" && tiers.monthlySpendCapUsd < 0) {
        errors.push("ai_spend_cap_negative");
      }
    }
  }

  if (errors.length > 0) return { ok: false, errors };
  return { ok: true, value: manifest };
}

/** API view: vault references masked, no credential material echoed. */
export function publicPluginView(manifest) {
  return maskVaultFields(redact(manifest));
}

function maskVaultFields(value) {
  if (Array.isArray(value)) return value.map(maskVaultFields);
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, child] of Object.entries(value)) {
      if (key === "vaultRef" && typeof child === "string") {
        out.vaultRefMasked = maskVaultRef(child);
        continue;
      }
      if (key === "vaultRefs" && Array.isArray(child)) {
        out.vaultRefsMasked = child.map(maskVaultRef);
        continue;
      }
      out[key] = maskVaultFields(child);
    }
    return out;
  }
  return value;
}

export function createPluginsRepo(db) {
  const insertStmt = db.prepare(`
    INSERT INTO admin_plugins (name, product, version, manifest, registered_by, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  const getStmt = db.prepare("SELECT * FROM admin_plugins WHERE name = ?");
  const listStmt = db.prepare("SELECT * FROM admin_plugins ORDER BY product ASC, name ASC");

  function register({ manifest, registeredBy }) {
    try {
      insertStmt.run(
        manifest.name,
        manifest.product,
        manifest.version,
        JSON.stringify(manifest),
        registeredBy,
        nowIso(),
      );
    } catch (error) {
      if (String(error.message).includes("UNIQUE")) {
        throw Object.assign(new Error("plugin_exists"), { status: 409 });
      }
      throw error;
    }
    return toRow(getStmt.get(manifest.name));
  }

  function toRow(row) {
    if (!row) return null;
    return { ...row, manifest: JSON.parse(row.manifest) };
  }

  function get(name) {
    return toRow(getStmt.get(name));
  }

  function list() {
    return listStmt.all().map(toRow);
  }

  return { register, get, list };
}
